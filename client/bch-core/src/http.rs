//! Minimal HTTP/1.1 transport for the hub's separate HTTP port.
use crate::{
    conn::{Error, Transport, connect_transport},
    transport::{Route, Service, race},
};
use std::{collections::BTreeMap, io, sync::Mutex, time::Duration};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};

enum Endpoint {
    Direct {
        addr: String,
        pin: Option<String>,
    },
    Stream(Mutex<Option<Box<dyn Transport>>>),
    Routes {
        routes: Vec<Route>,
        pin: Option<String>,
    },
}

pub struct HubHttp {
    host: String,
    endpoint: Endpoint,
    pub(crate) device: String,
}

pub struct Response {
    pub status: u16,
    /// Header names are lowercase.
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl HubHttp {
    /// Pass the HTTP address (usually the protocol port plus one).
    pub fn new(addr: impl Into<String>, pin: Option<&str>) -> Self {
        let addr = addr.into();
        Self {
            host: addr.clone(),
            endpoint: Endpoint::Direct {
                addr,
                pin: pin.map(str::to_owned),
            },
            device: String::new(),
        }
    }

    /// Construct a single-request HTTP client over an already-connected stream
    /// (for example one returned by [`crate::transport::race`] with `svc=file`).
    pub fn from_stream<S>(stream: S) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self {
            host: "hub.local".into(),
            endpoint: Endpoint::Stream(Mutex::new(Some(Box::new(stream)))),
            device: String::new(),
        }
    }

    /// Construct an HTTP client that races `routes` (using `svc=file` on relay routes)
    /// for each HTTP request.
    pub fn from_routes(routes: Vec<Route>, pin: Option<&str>) -> Self {
        let routes = routes
            .into_iter()
            .map(|r| match r {
                Route::Relay { url, .. } => Route::Relay {
                    url,
                    svc: Service::File,
                },
                other => other,
            })
            .collect();
        Self {
            host: "hub.local".into(),
            endpoint: Endpoint::Routes {
                routes,
                pin: pin.map(str::to_owned),
            },
            device: String::new(),
        }
    }

    pub fn with_device(mut self, device: impl Into<String>) -> Self {
        self.device = device.into();
        self
    }

    /// A present body, including an empty slice, uses Expect: 100-continue.
    pub async fn request(
        &self,
        method: &str,
        path: &str,
        session: &str,
        body: Option<&[u8]>,
    ) -> Result<Response, Error> {
        self.request_with_size(method, path, session, body, None)
            .await
    }

    pub(crate) async fn request_with_size(
        &self,
        method: &str,
        path: &str,
        session: &str,
        body: Option<&[u8]>,
        expected_size: Option<u64>,
    ) -> Result<Response, Error> {
        let (stream, head) = self.open_request(method, path, session, body).await?;
        Ok(exchange(stream, method, &head, body, expected_size).await?)
    }

    /// Stream a fixed-length GET into a caller-owned temporary file.
    pub(crate) async fn download_to(
        &self,
        path: &str,
        session: &str,
        size: u64,
        output: &mut (impl AsyncWrite + Unpin),
        idle: Duration,
    ) -> Result<(), Error> {
        let (stream, response) = tokio::time::timeout(idle, async {
            let (mut stream, head) = self.open_request("GET", path, session, None).await?;
            let response = exchange_head(&mut stream, &head, None).await?;
            Ok::<_, Error>((stream, response))
        })
        .await
        .map_err(io::Error::other)??;
        if response.status != 200 {
            return Err(io::Error::other(format!(
                "hub refused the export download (HTTP {})",
                response.status
            ))
            .into());
        }
        if response.headers.contains_key("transfer-encoding")
            || response
                .headers
                .get("content-length")
                .and_then(|s| s.parse().ok())
                != Some(size)
        {
            return Err(invalid("export download length differs from the hub's offer").into());
        }
        let mut body = stream.take(size);
        let mut buffer = [0; 32 * 1024];
        while body.limit() > 0 {
            let n = tokio::time::timeout(idle, body.read(&mut buffer))
                .await
                .map_err(io::Error::other)??;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated export download",
                )
                .into());
            }
            output.write_all(&buffer[..n]).await?;
        }
        output.flush().await?;
        Ok(())
    }

    async fn open_request(
        &self,
        method: &str,
        path: &str,
        session: &str,
        body: Option<&[u8]>,
    ) -> Result<(BufReader<Box<dyn Transport>>, String), Error> {
        if [method, path, &self.host, session].iter().any(|s| {
            s.bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        }) || !path.starts_with('/')
        {
            return Err(invalid("invalid HTTP request field").into());
        }
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
            self.host
        );
        if !session.is_empty() {
            head.push_str(&format!("Authorization: Bearer {session}\r\n"));
        }
        if let Some(body) = body {
            head.push_str(&format!(
                "Content-Length: {}\r\nExpect: 100-continue\r\n",
                body.len()
            ));
        }
        head.push_str("\r\n");
        let stream: Box<dyn Transport> = match &self.endpoint {
            Endpoint::Direct { addr, pin } => {
                connect_transport(addr.as_str(), pin.as_deref()).await?
            }
            Endpoint::Stream(slot) => slot
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .take()
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::NotConnected, "HTTP stream already consumed")
                })?,
            Endpoint::Routes { routes, pin } => {
                let (raced, _) = race(routes, pin.as_deref()).await?;
                Box::new(raced)
            }
        };
        Ok((BufReader::new(stream), head))
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

async fn line(stream: &mut (impl AsyncBufRead + Unpin)) -> io::Result<String> {
    let mut line = String::new();
    stream.take(8192).read_line(&mut line).await?;
    line.strip_suffix("\r\n")
        .map(str::to_owned)
        .ok_or_else(|| invalid("incomplete or oversized HTTP line"))
}

async fn response_head(stream: &mut (impl AsyncBufRead + Unpin)) -> io::Result<Response> {
    let status_line = line(stream).await?;
    let mut parts = status_line.split_ascii_whitespace();
    if !matches!(parts.next(), Some("HTTP/1.1" | "HTTP/1.0")) {
        return Err(invalid("invalid HTTP version"));
    }
    let status = parts
        .next()
        .filter(|s| s.len() == 3)
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|s| (100..600).contains(s))
        .ok_or_else(|| invalid("invalid HTTP status"))?;
    let mut headers = BTreeMap::new();
    let mut header_bytes = 0;
    loop {
        let line = line(stream).await?;
        header_bytes += line.len() + 2;
        if header_bytes > 64 * 1024 {
            return Err(invalid("oversized HTTP response headers"));
        }
        if line.is_empty() {
            break;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| invalid("invalid HTTP header"))?;
        let name = name.to_ascii_lowercase();
        if let Some(previous) = headers.insert(name.clone(), value.trim().to_owned())
            && name == "content-length"
            && previous != value.trim()
        {
            return Err(invalid("conflicting Content-Length headers"));
        }
    }
    Ok(Response {
        status,
        headers,
        body: Vec::new(),
    })
}

async fn read_exact_body(
    stream: &mut (impl AsyncBufRead + Unpin),
    length: u64,
    body: &mut Vec<u8>,
) -> io::Result<()> {
    if stream.take(length).read_to_end(body).await? as u64 != length {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated HTTP body",
        ));
    }
    Ok(())
}

async fn exchange_head(
    stream: &mut (impl AsyncBufRead + AsyncWrite + Unpin),
    head: &str,
    mut body: Option<&[u8]>,
) -> io::Result<Response> {
    stream.write_all(head.as_bytes()).await?;
    stream.flush().await?;
    loop {
        let response = response_head(stream).await?;
        match response.status {
            100 => {
                if let Some(body) = body.take() {
                    stream.write_all(body).await?;
                    stream.flush().await?;
                }
            }
            101 => return Err(invalid("HTTP upgrade is unsupported")),
            102..=199 => {}
            _ => return Ok(response),
        }
    }
}

async fn exchange(
    mut stream: impl AsyncBufRead + AsyncWrite + Unpin,
    method: &str,
    head: &str,
    body: Option<&[u8]>,
    expected_size: Option<u64>,
) -> io::Result<Response> {
    let mut response = exchange_head(&mut stream, head, body).await?;
    if let Some(expected) = expected_size {
        if (200..300).contains(&response.status) {
            let length = response
                .headers
                .get("content-length")
                .and_then(|s| s.parse().ok());
            if length != Some(expected) || response.headers.contains_key("transfer-encoding") {
                return Err(invalid("peer file size differs from the signed offer"));
            }
            read_exact_body(&mut stream, expected, &mut response.body).await?;
        } else if let Some(length) = response
            .headers
            .get("content-length")
            .and_then(|s| s.parse().ok())
            && length <= 8192
            && !response.headers.contains_key("transfer-encoding")
        {
            read_exact_body(&mut stream, length, &mut response.body).await?;
        }
        return Ok(response);
    }
    if method == "HEAD" || matches!(response.status, 204 | 304) {
        return Ok(response);
    }
    if let Some(encoding) = response.headers.get("transfer-encoding") {
        if !encoding.eq_ignore_ascii_case("chunked") {
            return Err(invalid("unsupported transfer encoding"));
        }
        loop {
            let size = line(&mut stream).await?;
            let size = size.split(';').next().unwrap_or_default();
            let size =
                u64::from_str_radix(size, 16).map_err(|_| invalid("invalid HTTP chunk size"))?;
            if size == 0 {
                break;
            }
            read_exact_body(&mut stream, size, &mut response.body).await?;
            if !line(&mut stream).await?.is_empty() {
                return Err(invalid("invalid HTTP chunk ending"));
            }
        }
    } else if let Some(length) = response.headers.get("content-length") {
        let length = length
            .parse()
            .map_err(|_| invalid("invalid Content-Length"))?;
        read_exact_body(&mut stream, length, &mut response.body).await?;
    } else {
        stream.read_to_end(&mut response.body).await?;
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn status_and_headers() {
        let response =
            response_head(&mut &b"HTTP/1.1 206 Partial Content\r\nX-Test:  a:b \r\n\r\n"[..])
                .await
                .unwrap();
        assert_eq!(response.status, 206);
        assert_eq!(response.headers["x-test"], "a:b");
        for bad in [
            "bogus 200 OK\r\n\r\n",
            "HTTP/1.1 yes\r\n\r\n",
            "HTTP/1.1 200 OK\r\nmissing colon\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
        ] {
            assert!(response_head(&mut bad.as_bytes()).await.is_err(), "{bad:?}");
        }
    }

    async fn scripted(reply: &'static [u8], upload: Option<&[u8]>) -> io::Result<Response> {
        let (client, mut server) = duplex(1024);
        let peer = async move {
            let mut head = [0; 4];
            server.read_exact(&mut head).await.unwrap();
            assert_eq!(&head, b"head");
            server.write_all(reply).await.unwrap();
        };
        let (response, ()) = tokio::join!(
            exchange(BufReader::new(client), "GET", "head", upload, None),
            peer
        );
        response
    }

    #[tokio::test]
    async fn body_framing() {
        let response = scripted(
            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabcignored",
            None,
        )
        .await
        .unwrap();
        assert_eq!(response.body, b"abc");
        let response = scripted(b"HTTP/1.1 200 OK\r\n\r\nabc", None).await.unwrap();
        assert_eq!(response.body, b"abc");
        let err = scripted(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabc", None)
            .await
            .err()
            .unwrap();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn streaming_download_checks_length() {
        for (reply, expected, written) in [
            (
                &b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc"[..],
                true,
                &b"abc"[..],
            ),
            (
                &b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nab"[..],
                false,
                &b"ab"[..],
            ),
            (
                &b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabcd"[..],
                false,
                &b""[..],
            ),
            (
                &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n"[..],
                false,
                &b""[..],
            ),
        ] {
            let (client, server) = duplex(1024);
            let peer = async move {
                let mut server = BufReader::new(server);
                while !line(&mut server).await.unwrap().is_empty() {}
                server.write_all(reply).await.unwrap();
            };
            let http = HubHttp::from_stream(client);
            let mut output = Vec::new();
            let (result, ()) = tokio::join!(
                http.download_to(
                    "/export/test",
                    "session",
                    3,
                    &mut output,
                    Duration::from_secs(2)
                ),
                peer,
            );
            assert_eq!(result.is_ok(), expected);
            assert_eq!(output, written);
        }
    }

    #[tokio::test]
    async fn expect_continue_and_early_refusal() {
        for permitted in [true, false] {
            let (client, mut server) = duplex(1024);
            let peer = async move {
                let mut reader = BufReader::new(&mut server);
                assert_eq!(line(&mut reader).await.unwrap(), "head");
                assert!(reader.buffer().is_empty());
                if permitted {
                    reader
                        .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                        .await
                        .unwrap();
                    let mut payload = [0; 3];
                    reader.read_exact(&mut payload).await.unwrap();
                    assert_eq!(&payload, b"abc");
                    reader
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                        .await
                        .unwrap();
                } else {
                    reader
                        .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                        .await
                        .unwrap();
                    assert_eq!(reader.read(&mut [0]).await.unwrap(), 0);
                }
            };
            let (response, ()) = tokio::join!(
                exchange(
                    BufReader::new(client),
                    "PUT",
                    "head\r\n",
                    Some(b"abc"),
                    None
                ),
                peer
            );
            assert_eq!(response.unwrap().status, if permitted { 200 } else { 403 });
        }
    }
}
