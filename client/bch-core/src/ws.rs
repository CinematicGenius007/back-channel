//! WebSocket byte-stream client over TCP or CA-verified TLS (`wss://`).
use futures_util::{Sink, Stream};
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use std::{
    io::{self, IoSlice},
    pin::Pin,
    sync::{Arc, OnceLock},
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::{
    WebSocketStream, client_async_with_config,
    tungstenite::{
        self, Bytes, Message, client::IntoClientRequest, http::Uri, protocol::WebSocketConfig,
    },
};

/// Maximum payload written in a single binary WebSocket message (256 KiB).
pub const MAX_WRITE_BYTES: usize = 256 * 1024;
const MAX_READ_BYTES: usize = 1 << 20;

pub trait IoStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> IoStream for T {}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid websocket URL")]
    InvalidUrl,
    #[error("websocket upgrade refused (HTTP {status})")]
    Refused { status: u16 },
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Tls(#[from] rustls::Error),
    #[error("websocket error: {0}")]
    Protocol(String),
}

impl From<Error> for io::Error {
    fn from(err: Error) -> Self {
        match err {
            Error::Io(io_err) => io_err,
            other => io::Error::other(other),
        }
    }
}

struct ParsedUrl {
    request_url: String,
    host: String,
    port: u16,
    tls: bool,
}

fn parse_ws_url(raw: &str) -> Result<ParsedUrl, Error> {
    if raw.is_empty()
        || raw.contains('#')
        || raw
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(Error::InvalidUrl);
    }
    let uri: Uri = raw.parse().map_err(|_| Error::InvalidUrl)?;
    let tls = match uri.scheme_str() {
        Some(s) if s.eq_ignore_ascii_case("wss") => true,
        Some(s) if s.eq_ignore_ascii_case("ws") => false,
        _ => return Err(Error::InvalidUrl),
    };
    let authority = uri.authority().ok_or(Error::InvalidUrl)?;
    if authority.as_str().contains('@') {
        return Err(Error::InvalidUrl);
    }
    let raw_host = uri.host().ok_or(Error::InvalidUrl)?;
    let host = if let Some(inner) = raw_host.strip_prefix('[') {
        let bare = inner.strip_suffix(']').ok_or(Error::InvalidUrl)?;
        if bare.is_empty() || !bare.contains(':') {
            return Err(Error::InvalidUrl);
        }
        bare.to_owned()
    } else {
        if raw_host.is_empty() || raw_host.contains('[') || raw_host.contains(']') {
            return Err(Error::InvalidUrl);
        }
        raw_host.to_owned()
    };
    let port = match uri.port() {
        Some(p) => {
            let num = p.as_u16();
            if num == 0 {
                return Err(Error::InvalidUrl);
            }
            num
        }
        None => {
            if authority.as_str().ends_with(':') {
                return Err(Error::InvalidUrl);
            }
            if tls { 443 } else { 80 }
        }
    };
    let path = uri.path_and_query().map_or("/", |pq| pq.as_str());
    let scheme = if tls { "wss" } else { "ws" };
    Ok(ParsedUrl {
        request_url: format!("{scheme}://{authority}{path}"),
        host,
        port,
        tls,
    })
}

/// Standard CA-verified TLS configuration backed by `ring` and Mozilla root certificates.
pub fn ca_tls_config() -> Result<Arc<ClientConfig>, rustls::Error> {
    static CONFIG: OnceLock<Result<Arc<ClientConfig>, rustls::Error>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let config = ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()?
                .with_root_certificates(roots)
                .with_no_client_auth();
            Ok(Arc::new(config))
        })
        .clone()
}

fn ws_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .write_buffer_size(0)
        .max_message_size(Some(MAX_READ_BYTES))
        .max_frame_size(Some(MAX_READ_BYTES))
}

fn map_handshake_err(err: tungstenite::Error) -> Error {
    match err {
        tungstenite::Error::Http(resp) => Error::Refused {
            status: resp.status().as_u16(),
        },
        tungstenite::Error::Io(io_err) => Error::Io(io_err),
        tungstenite::Error::Tls(tls_err) => Error::Protocol(tls_err.to_string()),
        tungstenite::Error::Url(_) | tungstenite::Error::HttpFormat(_) => Error::InvalidUrl,
        other => Error::Protocol(other.to_string()),
    }
}

fn ws_to_io(err: tungstenite::Error) -> io::Error {
    match err {
        tungstenite::Error::Io(io_err) => io_err,
        tungstenite::Error::ConnectionClosed | tungstenite::Error::AlreadyClosed => {
            io::Error::new(io::ErrorKind::BrokenPipe, "websocket closed")
        }
        other => io::Error::other(other),
    }
}

/// A WebSocket connection exposed as an `AsyncRead + AsyncWrite` byte stream.
///
/// Binary messages form a continuous byte stream; receiving a text message closes
/// the socket and ends the stream at EOF. Each write emits binary messages of at
/// most [`MAX_WRITE_BYTES`] (256 KiB).
pub struct WsStream<S = Box<dyn IoStream>> {
    inner: WebSocketStream<S>,
    read_buf: Bytes,
    read_pos: usize,
    eof: bool,
}

impl WsStream<Box<dyn IoStream>> {
    /// Dial `ws://` over TCP or `wss://` over CA-verified TLS and complete the upgrade.
    pub async fn connect(url: &str) -> Result<Self, Error> {
        let parsed = parse_ws_url(url)?;
        let tcp = TcpStream::connect((parsed.host.as_str(), parsed.port)).await?;
        let _ = tcp.set_nodelay(true);
        let stream: Box<dyn IoStream> = if parsed.tls {
            let tls_cfg = ca_tls_config()?;
            let server_name =
                ServerName::try_from(parsed.host.clone()).map_err(|_| Error::InvalidUrl)?;
            let tls = TlsConnector::from(tls_cfg)
                .connect(server_name, tcp)
                .await?;
            Box::new(tls)
        } else {
            Box::new(tcp)
        };
        Self::client_over(&parsed.request_url, stream).await
    }

    /// Dial with a caller-supplied TLS configuration for `wss://` (useful for tests).
    pub async fn connect_with_tls(url: &str, tls_cfg: Arc<ClientConfig>) -> Result<Self, Error> {
        let parsed = parse_ws_url(url)?;
        let tcp = TcpStream::connect((parsed.host.as_str(), parsed.port)).await?;
        let _ = tcp.set_nodelay(true);
        let stream: Box<dyn IoStream> = if parsed.tls {
            let server_name =
                ServerName::try_from(parsed.host.clone()).map_err(|_| Error::InvalidUrl)?;
            let tls = TlsConnector::from(tls_cfg)
                .connect(server_name, tcp)
                .await?;
            Box::new(tls)
        } else {
            Box::new(tcp)
        };
        Self::client_over(&parsed.request_url, stream).await
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> WsStream<S> {
    /// Perform the client WebSocket handshake over an already-connected TCP or TLS stream.
    pub async fn client_over(url: &str, stream: S) -> Result<Self, Error> {
        let parsed = parse_ws_url(url)?;
        let request = parsed
            .request_url
            .as_str()
            .into_client_request()
            .map_err(|_| Error::InvalidUrl)?;
        let (ws, response) = client_async_with_config(request, stream, Some(ws_config()))
            .await
            .map_err(map_handshake_err)?;
        if response.headers().contains_key("sec-websocket-extensions")
            || response.headers().contains_key("sec-websocket-protocol")
        {
            return Err(Error::Protocol(
                "unexpected websocket extension or protocol".into(),
            ));
        }
        Ok(Self {
            inner: ws,
            read_buf: Bytes::new(),
            read_pos: 0,
            eof: false,
        })
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> AsyncRead for WsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = &mut *self;
        while this.read_pos >= this.read_buf.len() {
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            match Pin::new(&mut this.inner).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(
                    tungstenite::Error::ConnectionClosed | tungstenite::Error::AlreadyClosed,
                ))) => {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(err))) => return Poll::Ready(Err(ws_to_io(err))),
                Poll::Ready(Some(Ok(msg))) => match msg {
                    Message::Binary(bytes) => {
                        if bytes.is_empty() {
                            continue;
                        }
                        this.read_buf = bytes;
                        this.read_pos = 0;
                    }
                    Message::Text(_) => {
                        this.eof = true;
                        let _ = Pin::new(&mut this.inner).start_send(Message::Close(None));
                        let _ = Pin::new(&mut this.inner).poll_flush(cx);
                        return Poll::Ready(Ok(()));
                    }
                    Message::Close(_) => {
                        this.eof = true;
                        let _ = Pin::new(&mut this.inner).poll_flush(cx);
                        return Poll::Ready(Ok(()));
                    }
                    Message::Ping(_) => {
                        let _ = Pin::new(&mut this.inner).poll_flush(cx);
                    }
                    Message::Pong(_) | Message::Frame(_) => {}
                },
            }
        }
        let available = &this.read_buf[this.read_pos..];
        let n = available.len().min(buf.remaining());
        buf.put_slice(&available[..n]);
        this.read_pos += n;
        if this.read_pos >= this.read_buf.len() {
            this.read_buf = Bytes::new();
            this.read_pos = 0;
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> AsyncWrite for WsStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = &mut *self;
        match Pin::new(&mut this.inner).poll_ready(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(ws_to_io(err))),
            Poll::Ready(Ok(())) => {}
        }
        let n = buf.len().min(MAX_WRITE_BYTES);
        Pin::new(&mut this.inner)
            .start_send(Message::Binary(Bytes::copy_from_slice(&buf[..n])))
            .map_err(ws_to_io)?;
        if let Poll::Ready(Err(err)) = Pin::new(&mut this.inner).poll_flush(cx) {
            return Poll::Ready(Err(ws_to_io(err)));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let mut total = 0usize;
        for slice in bufs {
            total = total.saturating_add(slice.len()).min(MAX_WRITE_BYTES);
            if total == MAX_WRITE_BYTES {
                break;
            }
        }
        if total == 0 {
            return Poll::Ready(Ok(0));
        }
        let this = &mut *self;
        match Pin::new(&mut this.inner).poll_ready(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(ws_to_io(err))),
            Poll::Ready(Ok(())) => {}
        }
        let mut combined = Vec::with_capacity(total);
        for slice in bufs {
            let room = total - combined.len();
            if room == 0 {
                break;
            }
            let take = slice.len().min(room);
            combined.extend_from_slice(&slice[..take]);
        }
        let written = combined.len();
        Pin::new(&mut this.inner)
            .start_send(Message::Binary(Bytes::from(combined)))
            .map_err(ws_to_io)?;
        if let Poll::Ready(Err(err)) = Pin::new(&mut this.inner).poll_flush(cx) {
            return Poll::Ready(Err(ws_to_io(err)));
        }
        Poll::Ready(Ok(written))
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx).map_err(ws_to_io)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match Pin::new(&mut self.inner).poll_close(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(()))
            | Poll::Ready(Err(
                tungstenite::Error::ConnectionClosed | tungstenite::Error::AlreadyClosed,
            )) => Poll::Ready(Ok(())),
            Poll::Ready(Err(err)) => Poll::Ready(Err(ws_to_io(err))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::{SinkExt, StreamExt};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use tokio::net::TcpListener;
    use tokio_tungstenite::accept_async;

    #[tokio::test]
    async fn binary_chunks_and_text_eof() {
        let (client_io, server_io) = duplex(1 << 20);
        let server = tokio::spawn(async move {
            let mut ws = accept_async(server_io).await.unwrap();
            let mut received = Vec::new();
            let mut max_frame = 0usize;
            while received.len() < 600 * 1024 {
                match ws.next().await.unwrap().unwrap() {
                    Message::Binary(data) => {
                        max_frame = max_frame.max(data.len());
                        received.extend_from_slice(&data);
                    }
                    other => panic!("unexpected frame: {other:?}"),
                }
            }
            assert!(max_frame <= MAX_WRITE_BYTES, "frame {max_frame} > 256 KiB");
            ws.send(Message::Binary(Bytes::from_static(b"part1-")))
                .await
                .unwrap();
            ws.send(Message::Binary(Bytes::new())).await.unwrap();
            ws.send(Message::Binary(Bytes::from_static(b"part2")))
                .await
                .unwrap();
            ws.send(Message::Text("stop".into())).await.unwrap();
            received
        });

        let mut ws = WsStream::client_over("ws://localhost/stream", client_io)
            .await
            .unwrap();
        let payload = vec![0x5au8; 600 * 1024];
        ws.write_all(&payload).await.unwrap();
        ws.flush().await.unwrap();

        let mut reply = Vec::new();
        ws.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"part1-part2");
        assert_eq!(server.await.unwrap(), payload);
    }

    #[tokio::test]
    async fn upgrade_refusal_reports_status_only() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req = [0u8; 512];
            let _ = sock.read(&mut req).await;
            sock.write_all(
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 13\r\n\r\nsecret-detail",
            )
            .await
            .unwrap();
        });

        let err =
            match WsStream::connect(&format!("ws://{addr}/h/0123456789abcdef/c?svc=chat")).await {
                Err(err) => err,
                Ok(_) => panic!("expected refusal"),
            };
        assert!(matches!(err, Error::Refused { status: 503 }), "{err:?}");
        assert!(!err.to_string().contains("secret-detail"));
    }

    #[test]
    fn url_validation() {
        assert!(parse_ws_url("wss://relay.example.workers.dev/h/0123456789abcdef").is_ok());
        assert!(parse_ws_url("ws://127.0.0.1:8080/c?svc=chat").is_ok());
        assert!(parse_ws_url("ws://[::1]:8080/c?svc=file").is_ok());
        for bad in [
            "",
            "https://relay.example",
            "wss://user:pass@relay.example/x",
            "wss://relay.example/x#frag",
            "wss://:443/x",
        ] {
            assert!(parse_ws_url(bad).is_err(), "{bad:?}");
        }
    }
}
