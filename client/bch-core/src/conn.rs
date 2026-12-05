use crate::proto::Msg;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha256};
use std::{
    collections::VecDeque,
    io,
    sync::{Arc, Mutex},
};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpStream, ToSocketAddrs};
use tokio_rustls::TlsConnector;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Tls(#[from] rustls::Error),
    #[error("hub certificate pin mismatch (wanted {want}, got {got})")]
    PinMismatch { want: String, got: String },
    #[error("login rejected")]
    LoginRejected(Box<Msg>),
    #[error("unexpected login reply: {0}")]
    UnexpectedLoginReply(String),
}

pub fn fingerprint(der: &[u8]) -> String {
    Sha256::digest(der)
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

pub fn normalize_fp(pin: &str) -> String {
    pin.trim().replace(':', "").to_uppercase()
}

#[derive(Debug)]
struct PinVerifier {
    want: String,
    mismatch: Mutex<Option<String>>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let got = fingerprint(cert.as_ref());
        if normalize_fp(&got) == self.want {
            return Ok(ServerCertVerified::assertion());
        }
        *self.mismatch.lock().unwrap_or_else(|err| err.into_inner()) = Some(got);
        Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::ApplicationVerificationFailure,
        ))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, signed, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, signed, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

pub(crate) trait Transport: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Transport for T {}

pub struct Conn {
    stream: BufReader<Box<dyn Transport>>,
    pending: Vec<u8>,
    replay: VecDeque<Vec<u8>>,
}

pub(crate) async fn connect_transport(
    addr: impl ToSocketAddrs,
    pin: Option<&str>,
) -> Result<Box<dyn Transport>, Error> {
    let tcp = TcpStream::connect(addr).await?;
    Ok(if let Some(pin) = pin {
        let provider = rustls::crypto::ring::default_provider();
        let verifier = Arc::new(PinVerifier {
            want: normalize_fp(pin),
            mismatch: Mutex::new(None),
            algorithms: provider.signature_verification_algorithms,
        });
        let config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(verifier.clone())
            .with_no_client_auth();
        // Using the peer IP avoids DNS-based SNI. The pin identifies the hub.
        let server_name = ServerName::IpAddress(tcp.peer_addr()?.ip().into());
        match TlsConnector::from(Arc::new(config))
            .connect(server_name, tcp)
            .await
        {
            Ok(tls) => Box::new(tls),
            Err(err) => {
                let got = verifier
                    .mismatch
                    .lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .take();
                return Err(match got {
                    Some(got) => Error::PinMismatch {
                        want: pin.into(),
                        got,
                    },
                    None => err.into(),
                });
            }
        }
    } else {
        Box::new(tcp)
    })
}

impl Conn {
    pub async fn connect(addr: impl ToSocketAddrs, pin: Option<&str>) -> Result<Self, Error> {
        let stream = connect_transport(addr, pin).await?;
        Ok(Self {
            stream: BufReader::new(stream),
            pending: Vec::new(),
            replay: VecDeque::new(),
        })
    }

    pub async fn send(&mut self, msg: &Msg) -> Result<(), Error> {
        self.send_raw(&serde_json::to_vec(msg)?).await
    }

    pub async fn recv(&mut self) -> Result<Msg, Error> {
        Ok(serde_json::from_slice(&self.recv_line().await?)?)
    }

    /// Send one frame. The caller supplies the payload without a line ending.
    pub async fn send_raw(&mut self, payload: &[u8]) -> Result<(), Error> {
        let mut line = Vec::with_capacity(payload.len() + 1);
        line.extend_from_slice(payload);
        line.push(b'\n');
        self.stream.write_all(&line).await?;
        self.stream.flush().await?;
        Ok(())
    }

    /// Read one complete frame, retaining partial input across cancelled reads.
    pub async fn recv_line(&mut self) -> Result<Vec<u8>, Error> {
        if let Some(line) = self.replay.pop_front() {
            return Ok(line);
        }
        self.read_wire_line().await
    }

    async fn read_wire_line(&mut self) -> Result<Vec<u8>, Error> {
        self.stream.read_until(b'\n', &mut self.pending).await?;
        let mut line = std::mem::take(&mut self.pending);
        if line.last() != Some(&b'\n') {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed before a complete frame",
            )
            .into());
        }
        while matches!(line.last(), Some(b'\r' | b'\n')) {
            line.pop();
        }
        Ok(line)
    }

    /// Send hello and return the login reply. Legacy frames sent before ok are
    /// available through the normal receive methods after login.
    pub async fn login(&mut self, hello: &Msg) -> Result<Msg, Error> {
        self.send(hello).await?;
        loop {
            let line = self.read_wire_line().await?;
            let reply: Msg = serde_json::from_slice(&line)?;
            match reply.t.as_str() {
                "ok" => return Ok(reply),
                "err" => return Err(Error::LoginRejected(Box::new(reply))),
                _ if hello.v < 2 => self.replay.push_back(line),
                _ => return Err(Error::UnexpectedLoginReply(reply.t)),
            }
        }
    }
}
