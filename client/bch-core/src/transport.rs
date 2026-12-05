//! Route selection, 250 ms staggered connection racing, and route learning.
use crate::{
    conn::{self, Transport, tls_handshake},
    proto::Msg,
    storage::unix_time,
    ws::{self, WsStream},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt,
    future::Future,
    io::{self, IoSlice},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpStream,
    sync::{mpsc, watch},
};

pub const RACE_STAGGER: Duration = Duration::from_millis(250);
const TCP_WAIT: Duration = Duration::from_secs(5);
const RELAY_DIAL_WAIT: Duration = Duration::from_secs(10);
const MAX_HUB_ADDRS: usize = 16;
const MAX_KEPT_ADDRS: usize = 4;
const KEPT_ADDR_TTL_MS: i64 = 7 * 24 * 60 * 60 * 1000;
const RELAY_ID_LEN: usize = 16;

/// Relay stream service (`chat` on TCP port N, `file` on TCP port N+1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Service {
    #[default]
    Chat,
    File,
}

impl Service {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Chat => "chat",
            Self::File => "file",
        }
    }
}

impl fmt::Display for Service {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One candidate path to a hub.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    Tcp(String),
    Relay { url: String, svc: Service },
}

impl Route {
    pub fn tcp(addr: impl Into<String>) -> Self {
        Self::Tcp(addr.into())
    }

    pub fn relay(url: impl Into<String>, svc: Service) -> Self {
        Self::Relay {
            url: url.into(),
            svc,
        }
    }

    pub const fn is_relay(&self) -> bool {
        matches!(self, Self::Relay { .. })
    }

    /// Key stored in `RouteConfig::last_path` (`HOST:PORT` for chat TCP, or relay hub URL).
    pub fn config_key(&self) -> String {
        match self {
            Self::Tcp(addr) => split_hub(addr, 7777).0,
            Self::Relay { url, .. } => relay_hub_url(url).unwrap_or_else(|_| url.clone()),
        }
    }

    /// Convert a chat route into a file route (or vice versa).
    pub fn for_service(&self, svc: Service) -> Self {
        match self {
            Self::Tcp(addr) => {
                let (tcp, http, _) = split_hub(addr, 7777);
                Self::Tcp(match svc {
                    Service::Chat => tcp,
                    Service::File => http,
                })
            }
            Self::Relay { url, .. } => Self::Relay {
                url: url.clone(),
                svc,
            },
        }
    }
}

/// Label describing the network path of an established connection, matching Go's `pathLabel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathLabel {
    Lan,
    Direct,
    Relay,
    Tailscale,
}

impl PathLabel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lan => "lan",
            Self::Direct => "direct",
            Self::Relay => "relay",
            Self::Tailscale => "tailscale",
        }
    }
}

impl fmt::Display for PathLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl AsRef<str> for PathLabel {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl PartialEq<&str> for PathLabel {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl PartialEq<str> for PathLabel {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

/// Winning stream from [`race`], carrying the route and path label it took.
pub struct RacedStream {
    stream: Box<dyn Transport>,
    route: Route,
    label: PathLabel,
}

impl RacedStream {
    pub fn route(&self) -> &Route {
        &self.route
    }

    pub const fn path_label(&self) -> PathLabel {
        self.label
    }

    pub const fn is_relayed(&self) -> bool {
        self.route.is_relay()
    }
}

impl AsyncRead for RacedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for RacedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.stream).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.stream).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.stream).poll_shutdown(cx)
    }
}

/// Client route configuration matching the route fields in Go's `Config`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RouteConfig {
    pub hub: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub fingerprint: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hub_addrs: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub relay: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub last_path: String,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub hub_kept: BTreeMap<String, i64>,
}

impl RouteConfig {
    /// Merge `ok.addrs` and `ok.relay` into this configuration (`learnRoutes` in Go).
    pub fn learn(&mut self, ok: &Msg) {
        let now_ms = i64::try_from(unix_time().as_millis()).unwrap_or(i64::MAX);
        self.learn_at(ok, None, now_ms);
    }

    /// Merge `ok.addrs` and `ok.relay`, and record `used` as `last_path`.
    pub fn learn_route(&mut self, ok: &Msg, used: &Route) {
        let now_ms = i64::try_from(unix_time().as_millis()).unwrap_or(i64::MAX);
        self.learn_at(ok, Some(used), now_ms);
    }

    /// Deterministic variant of [`Self::learn_route`] taking `now_ms`.
    pub fn learn_at(&mut self, ok: &Msg, used: Option<&Route>, now_ms: i64) {
        if self.fingerprint.trim().is_empty() {
            return;
        }
        if !ok.addrs.is_empty() {
            let (addrs, kept) = merge_addrs(&ok.addrs, &self.hub_addrs, &self.hub_kept, now_ms);
            self.hub_addrs = addrs;
            self.hub_kept = kept;
            self.relay = relay_hub_url(&ok.relay).unwrap_or_default();
        } else if !ok.relay.is_empty()
            && let Ok(url) = relay_hub_url(&ok.relay)
        {
            self.relay = url;
        }
        if let Some(route) = used {
            self.last_path = route.config_key();
        }
    }

    pub fn clear_routes(&mut self) {
        self.hub_addrs.clear();
        self.hub_kept.clear();
        self.relay.clear();
        self.last_path.clear();
    }
}

/// Merge `ok.addrs` and `ok.relay` into `config`.
pub fn learn(config: &mut RouteConfig, ok: &Msg) {
    config.learn(ok);
}

/// Parse `"host"`, `"host:port"`, `"[v6]:port"`, or `"tls://host:port"` into
/// `(chat_tcp_addr, file_http_addr, use_tls)`, matching Go's `splitHub`.
pub fn split_hub(hub: &str, default_port: u16) -> (String, String, bool) {
    let hub = hub.trim();
    let (use_tls, rest) = match hub.strip_prefix("tls://") {
        Some(stripped) => (true, stripped),
        None => (false, hub),
    };
    let mut host = rest;
    let mut port = default_port;
    if let Some(idx) = rest.rfind(':')
        && idx > 0
        && !rest[idx..].contains(']')
    {
        host = &rest[..idx];
        let digits: String = rest[idx + 1..]
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        if let Ok(parsed) = digits.parse::<u16>()
            && parsed > 0
        {
            port = parsed;
        }
    }
    let formatted_host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    (
        format!("{formatted_host}:{port}"),
        format!("{formatted_host}:{}", port.saturating_add(1)),
        use_tls,
    )
}

fn extract_host(addr: &str) -> &str {
    let addr = addr.trim();
    if let Some(rest) = addr.strip_prefix('[') {
        if let Some((inside, _)) = rest.split_once(']') {
            return inside;
        }
        return addr;
    }
    if let Some((host, port)) = addr.rsplit_once(':')
        && !host.contains(':')
        && !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
    {
        return host;
    }
    addr
}

fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn is_tailscale_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 100 && (o[1] & 0xc0) == 64
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_tailscale_ip(IpAddr::V4(v4));
            }
            let s = v6.segments();
            s[0] == 0xfd7a && s[1] == 0x115c && s[2] == 0xa1e0
        }
    }
}

fn is_private_or_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_v4(v4);
            }
            is_private_v6(v6)
        }
    }
}

fn is_private_v4(v4: Ipv4Addr) -> bool {
    v4.is_loopback() || v4.is_private() || v4.is_link_local()
}

fn is_private_v6(v6: Ipv6Addr) -> bool {
    v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local()
}

/// Reports whether `addr` is a nearby/LAN literal or `.local`/`localhost` name, matching Go's `privateHost`.
pub fn private_host(addr: &str) -> bool {
    let host = extract_host(addr);
    if let Ok(ip) = host.parse::<IpAddr>() {
        return is_private_or_local_ip(ip);
    }
    host.eq_ignore_ascii_case("localhost")
        || host
            .get(host.len().saturating_sub(6)..)
            .is_some_and(|suffix| suffix.eq_ignore_ascii_case(".local"))
}

/// Name the route a connection took, matching Go's `pathLabel`.
pub fn path_label(route: &Route, remote: Option<SocketAddr>) -> PathLabel {
    if route.is_relay() {
        return PathLabel::Relay;
    }
    if let Some(peer) = remote {
        let ip = peer.ip();
        if is_tailscale_ip(ip) {
            return PathLabel::Tailscale;
        }
        if is_private_or_local_ip(ip) {
            return PathLabel::Lan;
        }
        return PathLabel::Direct;
    }
    let Route::Tcp(addr) = route else {
        return PathLabel::Relay;
    };
    let host = extract_host(addr);
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_tailscale_ip(ip) {
            return PathLabel::Tailscale;
        }
        if is_private_or_local_ip(ip) {
            return PathLabel::Lan;
        }
        return PathLabel::Direct;
    }
    if private_host(addr) {
        PathLabel::Lan
    } else {
        PathLabel::Direct
    }
}

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Validate and normalize a hub relay URL (`wss://HOST/h/<16-hex>`, or `ws://` for loopback only).
pub fn relay_hub_url(raw: &str) -> Result<String, ws::Error> {
    let s = raw.trim();
    if s.is_empty()
        || s.contains('?')
        || s.contains('#')
        || s.contains('@')
        || s.bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(ws::Error::InvalidUrl);
    }
    let (scheme, rest) = if let Some(r) = s.strip_prefix("wss://") {
        ("wss", r)
    } else if let Some(r) = s.strip_prefix("ws://") {
        ("ws", r)
    } else {
        return Err(ws::Error::InvalidUrl);
    };
    let (authority, path_rest) = rest.split_once('/').ok_or(ws::Error::InvalidUrl)?;
    if authority.is_empty() {
        return Err(ws::Error::InvalidUrl);
    }
    let host = if let Some(v6_rest) = authority.strip_prefix('[') {
        let (inside, after) = v6_rest.split_once(']').ok_or(ws::Error::InvalidUrl)?;
        if inside.parse::<Ipv6Addr>().is_err() {
            return Err(ws::Error::InvalidUrl);
        }
        if let Some(port_str) = after.strip_prefix(':') {
            let port: u16 = port_str.parse().map_err(|_| ws::Error::InvalidUrl)?;
            if port == 0 {
                return Err(ws::Error::InvalidUrl);
            }
        } else if !after.is_empty() {
            return Err(ws::Error::InvalidUrl);
        }
        inside
    } else if let Some((h, port_str)) = authority.rsplit_once(':') {
        if h.is_empty() || h.contains(':') {
            return Err(ws::Error::InvalidUrl);
        }
        let port: u16 = port_str.parse().map_err(|_| ws::Error::InvalidUrl)?;
        if port == 0 {
            return Err(ws::Error::InvalidUrl);
        }
        h
    } else {
        if authority.contains('[') || authority.contains(']') {
            return Err(ws::Error::InvalidUrl);
        }
        authority
    };
    if scheme == "ws" && !is_loopback_host(host) {
        return Err(ws::Error::InvalidUrl);
    }
    let id = path_rest.strip_prefix("h/").ok_or(ws::Error::InvalidUrl)?;
    if !is_lower_hex(id, RELAY_ID_LEN) {
        return Err(ws::Error::InvalidUrl);
    }
    Ok(format!("{scheme}://{authority}/h/{id}"))
}

/// Candidate chat routes in Go's starting order:
/// `last_path` (if still known), LAN addresses, other direct addresses, then the relay.
///
/// Without a fingerprint (`config.fingerprint` empty), returns at most the single
/// configured hub address and never a relay.
pub fn candidates(config: &RouteConfig) -> Vec<Route> {
    candidates_for(config, Service::Chat)
}

/// Candidate routes for `svc` (`Service::Chat` or `Service::File`) in Go's starting order.
pub fn candidates_for(config: &RouteConfig, svc: Service) -> Vec<Route> {
    if config.fingerprint.trim().is_empty() {
        let primary = config.hub.trim();
        if primary.is_empty() {
            return Vec::new();
        }
        let (tcp, http, _) = split_hub(primary, 7777);
        return vec![Route::Tcp(match svc {
            Service::Chat => tcp,
            Service::File => http,
        })];
    }

    let mut lan: Vec<(String, Route)> = Vec::new();
    let mut direct: Vec<(String, Route)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    let mut add = |raw: &str| {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return;
        }
        let (tcp, http, _) = split_hub(trimmed, 7777);
        if !seen.insert(tcp.clone()) {
            return;
        }
        let addr = match svc {
            Service::Chat => tcp.clone(),
            Service::File => http,
        };
        let route = Route::Tcp(addr);
        if private_host(&tcp) {
            lan.push((tcp, route));
        } else {
            direct.push((tcp, route));
        }
    };

    add(&config.hub);
    for addr in config.hub_addrs.iter().take(MAX_HUB_ADDRS) {
        add(addr);
    }

    let mut out = lan;
    out.extend(direct);
    if let Ok(url) = relay_hub_url(&config.relay) {
        out.push((url.clone(), Route::Relay { url, svc }));
    }

    let last = config.last_path.trim();
    if !last.is_empty()
        && let Some(idx) = out.iter().position(|(key, _)| key == last)
        && idx > 0
    {
        let item = out.remove(idx);
        out.insert(0, item);
    }

    out.into_iter().map(|(_, route)| route).collect()
}

/// Merge newly-listed hub addresses with previously-known public addresses, matching Go's `mergeAddrs`.
pub fn merge_addrs(
    listed: &[String],
    old: &[String],
    since: &BTreeMap<String, i64>,
    now_ms: i64,
) -> (Vec<String>, BTreeMap<String, i64>) {
    let mut addrs: Vec<String> = listed.iter().take(MAX_HUB_ADDRS).cloned().collect();
    let norm = |a: &str| split_hub(a, 7777).0;
    let mut seen: HashSet<String> = addrs.iter().map(|a| norm(a)).collect();

    let mut extra: Vec<String> = Vec::new();
    let mut at: HashMap<String, i64> = HashMap::new();
    for addr in old {
        let key = norm(addr);
        if seen.contains(&key) || private_host(&key) {
            continue;
        }
        seen.insert(key);
        let ts = match since.get(addr).copied() {
            Some(t) if t != 0 => t,
            _ => now_ms,
        };
        if now_ms.saturating_sub(ts) < KEPT_ADDR_TTL_MS {
            extra.push(addr.clone());
            at.insert(addr.clone(), ts);
        }
    }

    extra.sort_by(|a, b| {
        let ta = at.get(a).copied().unwrap_or(0);
        let tb = at.get(b).copied().unwrap_or(0);
        tb.cmp(&ta)
    });

    let mut kept = BTreeMap::new();
    let limit = extra
        .len()
        .min(MAX_KEPT_ADDRS)
        .min(MAX_HUB_ADDRS.saturating_sub(addrs.len()));
    for addr in extra.into_iter().take(limit) {
        if let Some(&ts) = at.get(&addr) {
            kept.insert(addr.clone(), ts);
        }
        addrs.push(addr);
    }
    (addrs, kept)
}

async fn dial_route(route: &Route, pin: &str) -> Result<RacedStream, conn::Error> {
    if pin.trim().is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "no pinned fingerprint").into());
    }
    match route {
        Route::Tcp(addr) => {
            let tcp = tokio::time::timeout(TCP_WAIT, TcpStream::connect(addr.as_str()))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TCP connect timed out"))??;
            let _ = tcp.set_nodelay(true);
            let peer = tcp.peer_addr().ok();
            let tls = tokio::time::timeout(TCP_WAIT, tls_handshake(tcp, pin))
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "TLS handshake timed out")
                })??;
            let label = path_label(route, peer);
            Ok(RacedStream {
                stream: Box::new(tls),
                route: route.clone(),
                label,
            })
        }
        Route::Relay { url, svc } => {
            let hub_url = relay_hub_url(url)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
            let ws_url = format!("{hub_url}/c?svc={}", svc.as_str());
            let tls = tokio::time::timeout(RELAY_DIAL_WAIT, async {
                let ws = WsStream::connect(&ws_url).await.map_err(map_relay_ws_err)?;
                tls_handshake(ws, pin).await
            })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "relay dial timed out"))??;
            Ok(RacedStream {
                stream: Box::new(tls),
                route: Route::Relay {
                    url: hub_url,
                    svc: *svc,
                },
                label: PathLabel::Relay,
            })
        }
    }
}

fn map_relay_ws_err(err: ws::Error) -> conn::Error {
    match err {
        ws::Error::Refused { status: 503 } => {
            io::Error::other("the hub is not connected to the relay").into()
        }
        ws::Error::Refused { status: 429 } => {
            io::Error::other("the relay has too many connections open for this hub").into()
        }
        ws::Error::Tls(tls_err) => conn::Error::Tls(tls_err),
        other => io::Error::from(other).into(),
    }
}

fn race_error(routes: &[Route], mut errs: Vec<Option<conn::Error>>) -> conn::Error {
    let mut main_idx: Option<usize> = None;
    let mut relay_idx: Option<usize> = None;

    for (i, route) in routes.iter().enumerate() {
        let is_pin_mismatch = matches!(errs.get(i), Some(Some(conn::Error::PinMismatch { .. })));
        if (i == 0 || route.is_relay())
            && is_pin_mismatch
            && let Some(err) = errs[i].take()
        {
            return err;
        }
        if route.is_relay() {
            relay_idx = Some(i);
        } else if main_idx.is_none() {
            main_idx = Some(i);
        }
    }

    let direct_err = main_idx.and_then(|idx| {
        let err = errs[idx].take()?;
        if idx > 0 && matches!(err, conn::Error::PinMismatch { .. }) {
            let addr = match &routes[idx] {
                Route::Tcp(a) => a.as_str(),
                Route::Relay { url, .. } => url.as_str(),
            };
            Some(
                io::Error::other(format!(
                    "{addr} is some other machine (not the pinned certificate)"
                ))
                .into(),
            )
        } else {
            Some(err)
        }
    });
    let relay_err = relay_idx.and_then(|idx| errs[idx].take());

    match (direct_err, relay_err) {
        (Some(d), None) => d,
        (None, Some(r)) => r,
        (Some(d), Some(r)) => io::Error::other(format!("{d}; relay: {r}")).into(),
        (None, None) => io::Error::other("all routes failed").into(),
    }
}

async fn wait_cancelled(cancel: &mut watch::Receiver<bool>) {
    if *cancel.borrow_and_update() {
        return;
    }
    let _ = cancel.changed().await;
}

async fn race_with<S, F, Fut>(
    routes: &[Route],
    stagger: Duration,
    dial: F,
) -> Result<(S, usize), conn::Error>
where
    S: AsyncWrite + Unpin + Send + 'static,
    F: Fn(Route, watch::Receiver<bool>) -> Fut,
    Fut: Future<Output = Result<S, conn::Error>> + Send + 'static,
{
    if routes.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "no hub address").into());
    }
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let (res_tx, mut res_rx) = mpsc::unbounded_channel::<(usize, Result<S, conn::Error>)>();
    let mut errs: Vec<Option<conn::Error>> = (0..routes.len()).map(|_| None).collect();
    let mut next = 0usize;
    let mut pending = 0usize;

    let timer = tokio::time::sleep(stagger);
    tokio::pin!(timer);

    let start_one =
        |next: &mut usize, pending: &mut usize, timer: &mut Pin<&mut tokio::time::Sleep>| {
            if *next >= routes.len() {
                return;
            }
            let idx = *next;
            *next += 1;
            *pending += 1;
            let fut = dial(routes[idx].clone(), cancel_rx.clone());
            let tx = res_tx.clone();
            tokio::spawn(async move {
                let out = fut.await;
                let _ = tx.send((idx, out));
            });
            timer.as_mut().reset(tokio::time::Instant::now() + stagger);
        };

    start_one(&mut next, &mut pending, &mut timer);

    while pending > 0 {
        tokio::select! {
            () = &mut timer, if next < routes.len() => {
                start_one(&mut next, &mut pending, &mut timer);
            }
            maybe_res = res_rx.recv() => {
                let Some((idx, outcome)) = maybe_res else {
                    break;
                };
                pending -= 1;
                match outcome {
                    Err(err) => {
                        errs[idx] = Some(err);
                        start_one(&mut next, &mut pending, &mut timer);
                    }
                    Ok(winner) => {
                        let _ = cancel_tx.send(true);
                        drop(res_tx);
                        if pending > 0 {
                            tokio::spawn(async move {
                                while let Some((_, late)) = res_rx.recv().await {
                                    if let Ok(mut stream) = late {
                                        let _ = stream.shutdown().await;
                                    }
                                }
                            });
                        }
                        return Ok((winner, idx));
                    }
                }
            }
        }
    }

    Err(race_error(routes, errs))
}

/// Race `routes` 250 ms apart (starting the next immediately when one fails), winning on
/// the first completed pinned TLS handshake and closing all losers.
///
/// When `pin` is `None`, only a single plain-TCP route is permitted (never a relay and
/// never multiple plaintext routes).
pub async fn race(
    routes: &[Route],
    pin: Option<&str>,
) -> Result<(RacedStream, PathLabel), conn::Error> {
    if routes.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "no hub address").into());
    }
    let Some(pin) = pin else {
        if routes.len() > 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "plaintext hub allows only the single configured address",
            )
            .into());
        }
        let Route::Tcp(addr) = &routes[0] else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "relay route requires a pinned fingerprint",
            )
            .into());
        };
        let tcp = tokio::time::timeout(TCP_WAIT, TcpStream::connect(addr.as_str()))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TCP connect timed out"))??;
        let _ = tcp.set_nodelay(true);
        let label = path_label(&routes[0], tcp.peer_addr().ok());
        return Ok((
            RacedStream {
                stream: Box::new(tcp),
                route: routes[0].clone(),
                label,
            },
            label,
        ));
    };

    let pin_owned = pin.to_owned();
    let (winner, _) = race_with(routes, RACE_STAGGER, move |route, mut cancel| {
        let pin = pin_owned.clone();
        async move {
            tokio::select! {
                biased;
                () = wait_cancelled(&mut cancel) => {
                    Err(io::Error::new(io::ErrorKind::Interrupted, "route race cancelled").into())
                }
                res = dial_route(&route, &pin) => res,
            }
        }
    })
    .await?;
    let label = winner.path_label();
    Ok((winner, label))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, duplex};
    use tokio::time::Instant;

    #[test]
    fn route_order_and_labels() {
        let hub_url = "wss://r.example/h/0123456789abcdef";
        let mut cfg = RouteConfig {
            hub: "hub.example.net:7777".into(),
            fingerprint: "AB".into(),
            relay: hub_url.into(),
            hub_addrs: vec![
                "203.0.113.9:7777".into(),
                "192.168.1.20:7777".into(),
                "hub.example.net".into(),
                "192.168.1.20:7777".into(),
            ],
            ..Default::default()
        };
        let keys = |c: &RouteConfig| -> Vec<String> {
            candidates(c).into_iter().map(|r| r.config_key()).collect()
        };
        let want = vec![
            "192.168.1.20:7777",
            "hub.example.net:7777",
            "203.0.113.9:7777",
            hub_url,
        ];
        assert_eq!(keys(&cfg), want);

        cfg.last_path = hub_url.into();
        let reordered = keys(&cfg);
        assert_eq!(reordered[0], hub_url);
        assert_eq!(reordered.len(), 4);

        cfg.last_path = "10.9.9.9:7777".into();
        assert_eq!(keys(&cfg), want);

        for (addr, expected) in [
            ("127.0.0.1:1", PathLabel::Lan),
            ("192.168.0.4:7777", PathLabel::Lan),
            ("[fe80::1]:7", PathLabel::Lan),
            ("mac.local:7777", PathLabel::Lan),
            ("203.0.113.9:7777", PathLabel::Direct),
            ("[2001:db8::1]:7", PathLabel::Direct),
            ("hub.example.net:1", PathLabel::Direct),
            ("100.101.2.3:7777", PathLabel::Tailscale),
            ("[fd7a:115c:a1e0::5]:7", PathLabel::Tailscale),
        ] {
            let got = path_label(&Route::Tcp(addr.into()), None);
            assert_eq!(got, expected, "{addr}");
            assert_eq!(got, expected.as_str());
        }
        assert_eq!(
            path_label(
                &Route::Relay {
                    url: hub_url.into(),
                    svc: Service::Chat,
                },
                Some("127.0.0.1:80".parse().unwrap()),
            ),
            PathLabel::Relay
        );
    }

    #[test]
    fn relay_url_rules_and_no_pin_candidates() {
        for good in [
            "wss://r.example.workers.dev/h/0123456789abcdef",
            "ws://127.0.0.1:9/h/0123456789abcdef",
            "ws://localhost:9/h/0123456789abcdef",
            "ws://[::1]:9/h/0123456789abcdef",
        ] {
            assert!(relay_hub_url(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            "https://r.example/h/0123456789abcdef",
            "ws://r.example/h/0123456789abcdef",
            "ws://192.168.1.2/h/0123456789abcdef",
            "wss://u:p@r.example/h/0123456789abcdef",
            "wss://r.example/h/XYZ",
            "wss://r.example/h/0123456789abcdef/s/1",
            "wss://r.example/h/0123456789abcdef?x=1",
        ] {
            assert!(relay_hub_url(bad).is_err(), "{bad}");
        }

        let no_pin = RouteConfig {
            hub: "h:7777".into(),
            hub_addrs: vec!["192.168.1.2:7777".into()],
            relay: "wss://r.example.workers.dev/h/0123456789abcdef".into(),
            ..Default::default()
        };
        assert_eq!(candidates(&no_pin), vec![Route::Tcp("h:7777".into())]);
    }

    #[test]
    fn merge_addrs_and_learn() {
        let day = 24 * 60 * 60 * 1000;
        let now = 100 * day;
        let old = vec![
            "192.168.1.10:7777".to_owned(),
            "198.51.100.1:7777".to_owned(),
            "198.51.100.2:7777".to_owned(),
            "198.51.100.3:7777".to_owned(),
        ];
        let since = BTreeMap::from([
            ("198.51.100.1:7777".to_owned(), now - 8 * day), // expired (> 7d)
            ("198.51.100.2:7777".to_owned(), now - 2 * day),
            ("198.51.100.3:7777".to_owned(), now - day),
        ]);
        let listed = vec!["192.168.1.99:7777".to_owned()];
        let (merged, kept) = merge_addrs(&listed, &old, &since, now);
        assert_eq!(
            merged,
            vec![
                "192.168.1.99:7777",
                "198.51.100.3:7777",
                "198.51.100.2:7777"
            ]
        );
        assert_eq!(kept.len(), 2);
        assert!(!kept.contains_key("198.51.100.1:7777"));

        let mut cfg = RouteConfig {
            hub: "tls://192.168.1.10:7777".into(),
            fingerprint: "AA:BB".into(),
            hub_addrs: old,
            hub_kept: since,
            ..Default::default()
        };
        let relay_url = "wss://r.example/h/0123456789abcdef";
        let ok = Msg {
            t: "ok".into(),
            addrs: listed,
            relay: relay_url.into(),
            ..Default::default()
        };
        cfg.learn_at(
            &ok,
            Some(&Route::Relay {
                url: relay_url.into(),
                svc: Service::Chat,
            }),
            now,
        );
        assert_eq!(cfg.relay, relay_url);
        assert_eq!(cfg.last_path, relay_url);
        assert_eq!(cfg.hub_addrs.len(), 3);
    }

    #[tokio::test]
    async fn stagger_immediate_failover_and_loser_close() {
        let routes = vec![
            Route::Tcp("slow".into()),
            Route::Tcp("bad".into()),
            Route::Tcp("good".into()),
        ];
        let (late_client, mut late_peer) = duplex(64);
        let late_slot = Arc::new(Mutex::new(Some(late_client)));
        let timings = Arc::new(Mutex::new((Duration::ZERO, Duration::ZERO)));
        let started = Instant::now();

        let slot_cl = late_slot.clone();
        let tim_cl = timings.clone();
        let (_winner, idx) = race_with(&routes, RACE_STAGGER, move |route, mut cancel| {
            let slot = slot_cl.clone();
            let tim = tim_cl.clone();
            async move {
                match route {
                    Route::Tcp(a) if a == "slow" => {
                        wait_cancelled(&mut cancel).await;
                        Ok(slot.lock().unwrap().take().unwrap())
                    }
                    Route::Tcp(a) if a == "bad" => {
                        tim.lock().unwrap().0 = started.elapsed();
                        Err(io::Error::new(io::ErrorKind::ConnectionRefused, "refused").into())
                    }
                    _ => {
                        tim.lock().unwrap().1 = started.elapsed();
                        let (good_client, _good_peer) = duplex(64);
                        Ok(good_client)
                    }
                }
            }
        })
        .await
        .unwrap();

        assert_eq!(idx, 2);
        let (bad_at, good_at) = *timings.lock().unwrap();
        assert!(bad_at >= Duration::from_millis(200), "bad_at = {bad_at:?}");
        assert!(
            good_at.saturating_sub(bad_at) < Duration::from_millis(150),
            "bad_at = {bad_at:?}, good_at = {good_at:?}"
        );

        let mut buf = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(2), late_peer.read(&mut buf))
            .await
            .expect("late connection should close promptly")
            .unwrap();
        assert_eq!(n, 0, "loser stream was not closed");
    }

    #[tokio::test]
    async fn race_rejects_relay_or_multiple_routes_without_pin() {
        let relay_only = vec![Route::Relay {
            url: "ws://127.0.0.1:9/h/0123456789abcdef".into(),
            svc: Service::Chat,
        }];
        assert!(race(&relay_only, None).await.is_err());

        let multi = vec![
            Route::Tcp("127.0.0.1:1".into()),
            Route::Tcp("127.0.0.1:2".into()),
        ];
        assert!(race(&multi, None).await.is_err());
    }
}
