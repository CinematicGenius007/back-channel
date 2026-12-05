use crate::proto::Msg;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha256};
use std::{
    collections::VecDeque,
    io,
    net::Ipv4Addr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpStream, ToSocketAddrs};
use tokio::time::Instant;
use tokio_rustls::TlsConnector;

pub const DEFAULT_PEER_QUIET: Duration = Duration::from_secs(120);
pub const DEFAULT_PEER_ANSWER: Duration = Duration::from_secs(30);

/// Relayed chat keepalive parameters (`PROTOCOL.md` §1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Keepalive {
    /// Silence before sending `{"t":"ping"}`.
    pub quiet: Duration,
    /// Maximum wait for any frame from the hub after sending `{"t":"ping"}`.
    pub answer: Duration,
}

impl Default for Keepalive {
    fn default() -> Self {
        Self {
            quiet: DEFAULT_PEER_QUIET,
            answer: DEFAULT_PEER_ANSWER,
        }
    }
}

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
    #[error("relayed hub stopped responding")]
    PeerDead,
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
    keepalive: Option<Keepalive>,
    last_heard: Instant,
    ping_deadline: Option<Instant>,
    pending_keepalive_pongs: usize,
    dead: bool,
}

pub(crate) async fn tls_handshake<S>(
    stream: S,
    pin: &str,
) -> Result<tokio_rustls::client::TlsStream<S>, Error>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let provider = rustls::crypto::ring::default_provider();
    let verifier = Arc::new(PinVerifier {
        want: normalize_fp(pin),
        mismatch: Mutex::new(None),
        algorithms: provider.signature_verification_algorithms,
    });
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();
    config.enable_sni = false;
    let server_name = ServerName::IpAddress(Ipv4Addr::UNSPECIFIED.into());
    match TlsConnector::from(Arc::new(config))
        .connect(server_name, stream)
        .await
    {
        Ok(tls) => Ok(tls),
        Err(err) => {
            let got = verifier
                .mismatch
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .take();
            Err(match got {
                Some(got) => Error::PinMismatch {
                    want: pin.into(),
                    got,
                },
                None => err.into(),
            })
        }
    }
}

pub(crate) async fn connect_transport(
    addr: impl ToSocketAddrs,
    pin: Option<&str>,
) -> Result<Box<dyn Transport>, Error> {
    let tcp = TcpStream::connect(addr).await?;
    let _ = tcp.set_nodelay(true);
    Ok(if let Some(pin) = pin {
        Box::new(tls_handshake(tcp, pin).await?)
    } else {
        Box::new(tcp)
    })
}

impl Conn {
    pub async fn connect(addr: impl ToSocketAddrs, pin: Option<&str>) -> Result<Self, Error> {
        let stream = connect_transport(addr, pin).await?;
        Ok(Self::from_boxed(stream, None))
    }

    /// Wrap an already-connected stream (for example one returned by [`crate::transport::race`]).
    pub fn from_stream<S>(stream: S) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::from_boxed(Box::new(stream), None)
    }

    /// Wrap a [`crate::transport::RacedStream`], enabling relayed chat keepalive automatically
    /// when the winning route went through a relay.
    pub fn from_raced(stream: crate::transport::RacedStream) -> Self {
        let keepalive = stream.is_relayed().then(Keepalive::default);
        Self::from_boxed(Box::new(stream), keepalive)
    }

    /// Race `routes` and wrap the winning stream into a [`Conn`].
    pub async fn connect_raced(
        routes: &[crate::transport::Route],
        pin: Option<&str>,
    ) -> Result<(Self, crate::transport::PathLabel), Error> {
        let (stream, label) = crate::transport::race(routes, pin).await?;
        Ok((Self::from_raced(stream), label))
    }

    fn from_boxed(stream: Box<dyn Transport>, keepalive: Option<Keepalive>) -> Self {
        Self {
            stream: BufReader::new(stream),
            pending: Vec::new(),
            replay: VecDeque::new(),
            keepalive,
            last_heard: Instant::now(),
            ping_deadline: None,
            pending_keepalive_pongs: 0,
            dead: false,
        }
    }

    /// Configure or disable the relayed chat keepalive timers (injectable for tests).
    pub fn with_keepalive(mut self, keepalive: Option<Keepalive>) -> Self {
        self.set_keepalive(keepalive);
        self
    }

    /// Update the relayed chat keepalive timers on an active connection.
    pub fn set_keepalive(&mut self, keepalive: Option<Keepalive>) {
        self.keepalive = keepalive;
        self.last_heard = Instant::now();
        self.ping_deadline = None;
    }

    pub async fn send(&mut self, msg: &Msg) -> Result<(), Error> {
        self.send_raw(&serde_json::to_vec(msg)?).await
    }

    pub async fn recv(&mut self) -> Result<Msg, Error> {
        Ok(serde_json::from_slice(&self.recv_line().await?)?)
    }

    /// Send one frame. The caller supplies the payload without a line ending.
    pub async fn send_raw(&mut self, payload: &[u8]) -> Result<(), Error> {
        if self.dead {
            return Err(Error::PeerDead);
        }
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
        loop {
            let line = self.read_wire_line().await?;
            if self.pending_keepalive_pongs > 0
                && let Ok(msg) = serde_json::from_slice::<Msg>(&line)
                && msg.t == "pong"
            {
                self.pending_keepalive_pongs -= 1;
                continue;
            }
            return Ok(line);
        }
    }

    fn finish_line(&mut self) -> Result<Vec<u8>, Error> {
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

    async fn mark_dead(&mut self) -> Error {
        self.dead = true;
        let _ = self.stream.get_mut().shutdown().await;
        Error::PeerDead
    }

    async fn read_wire_line(&mut self) -> Result<Vec<u8>, Error> {
        if self.dead {
            return Err(Error::PeerDead);
        }
        let Some(ka) = self.keepalive else {
            self.stream.read_until(b'\n', &mut self.pending).await?;
            self.last_heard = Instant::now();
            return self.finish_line();
        };

        loop {
            let waiting_for_answer = self.ping_deadline.is_some();
            let deadline = self
                .ping_deadline
                .unwrap_or_else(|| self.last_heard + ka.quiet);
            let prev_len = self.pending.len();

            tokio::select! {
                biased;
                res = self.stream.read_until(b'\n', &mut self.pending) => {
                    res?;
                    let line = self.finish_line()?;
                    self.last_heard = Instant::now();
                    self.ping_deadline = None;
                    return Ok(line);
                }
                () = tokio::time::sleep_until(deadline) => {
                    if self.pending.len() > prev_len {
                        self.last_heard = Instant::now();
                        self.ping_deadline = None;
                        continue;
                    }
                    if waiting_for_answer {
                        return Err(self.mark_dead().await);
                    }
                    let answer_deadline = Instant::now() + ka.answer;
                    self.ping_deadline = Some(answer_deadline);
                    self.pending_keepalive_pongs = self.pending_keepalive_pongs.saturating_add(1);
                    let ping_res = tokio::time::timeout_at(answer_deadline, async {
                        self.stream.write_all(b"{\"t\":\"ping\"}\n").await?;
                        self.stream.flush().await
                    })
                    .await;
                    if !matches!(ping_res, Ok(Ok(()))) {
                        return Err(self.mark_dead().await);
                    }
                }
            }
        }
    }

    /// Send hello and return the login reply. Legacy frames sent before ok are
    /// available through the normal receive methods after login.
    pub async fn login(&mut self, hello: &Msg) -> Result<Msg, Error> {
        self.send(hello).await?;
        loop {
            let line = self.read_wire_line().await?;
            let reply: Msg = serde_json::from_slice(&line)?;
            if self.pending_keepalive_pongs > 0 && reply.t == "pong" {
                self.pending_keepalive_pongs -= 1;
                continue;
            }
            match reply.t.as_str() {
                "ok" => return Ok(reply),
                "err" => return Err(Error::LoginRejected(Box::new(reply))),
                _ if hello.v < 2 => self.replay.push_back(line),
                _ => return Err(Error::UnexpectedLoginReply(reply.t)),
            }
        }
    }
}
