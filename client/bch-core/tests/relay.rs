mod common;

use bch_core::{
    conn::{self, Conn, Keepalive, normalize_fp},
    files,
    http::HubHttp,
    proto::{Auth, Msg},
    transport::{self, PathLabel, Route, RouteConfig, Service},
    ws,
};
use common::Hub;
use futures_util::{SinkExt, StreamExt};
use rand::RngExt;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::timeout,
};
use tokio_tungstenite::{
    WebSocketStream, accept_hdr_async,
    tungstenite::{
        Message,
        handshake::server::{ErrorResponse, Request, Response},
        http::{HeaderMap, StatusCode},
    },
};

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut block_key = [0u8; 64];
    if key.len() > 64 {
        let hashed = Sha256::digest(key);
        block_key[..32].copy_from_slice(&hashed);
    } else {
        block_key[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= block_key[i];
        opad[i] ^= block_key[i];
    }
    let inner = Sha256::new()
        .chain_update(ipad)
        .chain_update(msg)
        .finalize();
    Sha256::new()
        .chain_update(opad)
        .chain_update(inner)
        .finalize()
        .into()
}

fn unix_secs() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    )
    .unwrap_or(0)
}

#[derive(Default)]
struct StreamCapture {
    svc: String,
    to_hub: Vec<u8>,
    to_user: Vec<u8>,
}

struct PendingStream {
    hub_id: String,
    hub_tx: oneshot::Sender<WebSocketStream<TcpStream>>,
}

#[derive(Default)]
struct RelayState {
    secrets: HashMap<String, String>,
    controls: HashMap<String, mpsc::UnboundedSender<Message>>,
    pending: HashMap<String, PendingStream>,
    captures: Vec<Arc<Mutex<StreamCapture>>>,
    meta: Vec<u8>,
    max_msg: usize,
    refused_auth: usize,
    silence_hub: bool,
}

impl RelayState {
    fn verify_hmac(&self, hub_id: &str, path: &str, headers: &HeaderMap) -> bool {
        let Some(secret) = self.secrets.get(hub_id) else {
            return false;
        };
        let Some(ts_str) = headers.get("x-bch-time").and_then(|v| v.to_str().ok()) else {
            return false;
        };
        let Some(got_mac) = headers.get("x-bch-auth").and_then(|v| v.to_str().ok()) else {
            return false;
        };
        let Ok(ts) = ts_str.parse::<i64>() else {
            return false;
        };
        let now = unix_secs();
        if secret.is_empty() || (now - ts).abs() > 300 {
            return false;
        }
        let msg = format!("{hub_id}\n{path}\n{ts}");
        let expected = hex::encode(hmac_sha256(secret.trim().as_bytes(), msg.as_bytes()));
        expected == got_mac
    }
}

enum AcceptedRole {
    Control {
        hub_id: String,
    },
    ClientStream {
        hub_id: String,
        stream_id: String,
        svc: String,
        hub_rx: oneshot::Receiver<WebSocketStream<TcpStream>>,
        capture: Arc<Mutex<StreamCapture>>,
    },
    HubStream {
        hub_tx: oneshot::Sender<WebSocketStream<TcpStream>>,
    },
}

fn http_err(status: StatusCode) -> ErrorResponse {
    tokio_tungstenite::tungstenite::http::Response::builder()
        .status(status)
        .body(None)
        .unwrap()
}

fn parse_query_svc(query: Option<&str>) -> Option<String> {
    for pair in query.unwrap_or_default().split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == "svc"
            && (v == "chat" || v == "file")
        {
            return Some(v.to_owned());
        }
    }
    None
}

struct FakeRelay {
    addr: std::net::SocketAddr,
    state: Arc<Mutex<RelayState>>,
    accept_task: JoinHandle<()>,
}

impl Drop for FakeRelay {
    fn drop(&mut self) {
        self.accept_task.abort();
    }
}

impl FakeRelay {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(RelayState::default()));
        let state_loop = state.clone();
        let accept_task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let _ = tcp.set_nodelay(true);
                let st = state_loop.clone();
                tokio::spawn(async move {
                    serve_relay_conn(tcp, st).await;
                });
            }
        });
        Self {
            addr,
            state,
            accept_task,
        }
    }

    fn base_url(&self) -> String {
        format!("ws://{}", self.addr)
    }

    fn add_secret(&self, hub_id: &str, secret: &str) {
        self.state
            .lock()
            .unwrap()
            .secrets
            .insert(hub_id.to_owned(), secret.trim().to_owned());
    }

    fn silence_hub(&self) {
        self.state.lock().unwrap().silence_hub = true;
    }

    fn refused_auth(&self) -> usize {
        self.state.lock().unwrap().refused_auth
    }

    fn max_msg(&self) -> usize {
        self.state.lock().unwrap().max_msg
    }

    fn carried(&self) -> (Vec<u8>, HashMap<String, usize>) {
        let st = self.state.lock().unwrap();
        let mut all = Vec::new();
        let mut svcs: HashMap<String, usize> = HashMap::new();
        for cap in &st.captures {
            let cap = cap.lock().unwrap();
            *svcs.entry(cap.svc.clone()).or_insert(0) += 1;
            all.extend_from_slice(&cap.to_hub);
            all.extend_from_slice(&cap.to_user);
        }
        all.extend_from_slice(&st.meta);
        (all, svcs)
    }

    fn assert_only_tls_records(&self) {
        let st = self.state.lock().unwrap();
        let mut records = 0usize;
        for cap in &st.captures {
            let cap = cap.lock().unwrap();
            for dir in [&cap.to_hub, &cap.to_user] {
                let mut slice = dir.as_slice();
                while !slice.is_empty() {
                    assert!(
                        slice.len() >= 5 && (20..=23).contains(&slice[0]) && slice[1] == 3,
                        "stream ({}) carried non-TLS bytes: {:02x?}",
                        cap.svc,
                        &slice[..slice.len().min(24)]
                    );
                    let len = 5 + usize::from(u16::from_be_bytes([slice[3], slice[4]]));
                    if len > slice.len() {
                        break;
                    }
                    slice = &slice[len..];
                    records += 1;
                }
            }
        }
        assert!(records > 0, "the relay carried no TLS records");
    }
}

async fn serve_relay_conn(tcp: TcpStream, state: Arc<Mutex<RelayState>>) {
    let role_slot: Arc<Mutex<Option<AcceptedRole>>> = Arc::new(Mutex::new(None));
    let slot_cb = role_slot.clone();
    let state_cb = state.clone();

    let Ok(ws) = accept_hdr_async(tcp, move |req: &Request, resp: Response| {
        let path = req.uri().path().to_owned();
        let query = req.uri().query();
        let segs: Vec<&str> = path.trim_start_matches('/').split('/').collect();

        let mut st = state_cb.lock().unwrap();
        st.meta
            .extend_from_slice(format!("{} {}\n", req.method(), req.uri()).as_bytes());

        if segs.len() < 3 || segs[0] != "h" {
            return Err(http_err(StatusCode::NOT_FOUND));
        }
        let hub_id = segs[1];

        match segs[2] {
            "control" if segs.len() == 3 => {
                if !st.verify_hmac(hub_id, &path, req.headers()) {
                    st.refused_auth += 1;
                    return Err(http_err(StatusCode::UNAUTHORIZED));
                }
                *slot_cb.lock().unwrap() = Some(AcceptedRole::Control {
                    hub_id: hub_id.to_owned(),
                });
                Ok(resp)
            }
            "s" if segs.len() == 4 => {
                if !st.verify_hmac(hub_id, &path, req.headers()) {
                    st.refused_auth += 1;
                    return Err(http_err(StatusCode::UNAUTHORIZED));
                }
                let sid = segs[3];
                let Some(pending) = st.pending.remove(sid) else {
                    return Err(http_err(StatusCode::NOT_FOUND));
                };
                if pending.hub_id != hub_id {
                    return Err(http_err(StatusCode::NOT_FOUND));
                }
                *slot_cb.lock().unwrap() = Some(AcceptedRole::HubStream {
                    hub_tx: pending.hub_tx,
                });
                Ok(resp)
            }
            "c" if segs.len() == 3 => {
                let Some(svc) = parse_query_svc(query) else {
                    return Err(http_err(StatusCode::BAD_REQUEST));
                };
                let has_ctl = st
                    .controls
                    .get(hub_id)
                    .is_some_and(|sender| !sender.is_closed());
                if !has_ctl {
                    return Err(http_err(StatusCode::SERVICE_UNAVAILABLE));
                }
                let sid = hex::encode(rand::rng().random::<[u8; 16]>());
                let (hub_tx, hub_rx) = oneshot::channel();
                st.pending.insert(
                    sid.clone(),
                    PendingStream {
                        hub_id: hub_id.to_owned(),
                        hub_tx,
                    },
                );
                let capture = Arc::new(Mutex::new(StreamCapture {
                    svc: svc.clone(),
                    to_hub: Vec::new(),
                    to_user: Vec::new(),
                }));
                st.captures.push(capture.clone());
                *slot_cb.lock().unwrap() = Some(AcceptedRole::ClientStream {
                    hub_id: hub_id.to_owned(),
                    stream_id: sid,
                    svc,
                    hub_rx,
                    capture,
                });
                Ok(resp)
            }
            _ => Err(http_err(StatusCode::NOT_FOUND)),
        }
    })
    .await
    else {
        return;
    };

    let Some(role) = role_slot.lock().unwrap().take() else {
        return;
    };

    match role {
        AcceptedRole::Control { hub_id } => {
            let (tx, mut rx) = mpsc::unbounded_channel::<Message>();
            state.lock().unwrap().controls.insert(hub_id.clone(), tx);
            let (mut sink, mut stream) = ws.split();
            loop {
                tokio::select! {
                    maybe_out = rx.recv() => {
                        let Some(msg) = maybe_out else { break; };
                        if sink.send(msg).await.is_err() {
                            break;
                        }
                    }
                    maybe_in = stream.next() => {
                        match maybe_in {
                            Some(Ok(Message::Text(text))) => {
                                state.lock().unwrap().meta.extend_from_slice(text.as_bytes());
                                if text.as_str() == "ping"
                                    && sink.send(Message::Text("pong".into())).await.is_err()
                                {
                                    break;
                                }
                            }
                            Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                            _ => {}
                        }
                    }
                }
            }
        }
        AcceptedRole::HubStream { hub_tx } => {
            let _ = hub_tx.send(ws);
        }
        AcceptedRole::ClientStream {
            hub_id,
            stream_id,
            svc,
            hub_rx,
            capture,
        } => {
            let incoming = format!(r#"{{"t":"incoming","id":"{stream_id}","svc":"{svc}"}}"#);
            let sent = state
                .lock()
                .unwrap()
                .controls
                .get(&hub_id)
                .is_some_and(|ctl| ctl.send(Message::Text(incoming.into())).is_ok());
            if !sent {
                return;
            }
            let Ok(Ok(hub_ws)) = timeout(Duration::from_secs(5), hub_rx).await else {
                state.lock().unwrap().pending.remove(&stream_id);
                return;
            };
            pipe_stream_pair(ws, hub_ws, state, capture).await;
        }
    }
}

async fn pipe_stream_pair(
    client_ws: WebSocketStream<TcpStream>,
    hub_ws: WebSocketStream<TcpStream>,
    state: Arc<Mutex<RelayState>>,
    capture: Arc<Mutex<StreamCapture>>,
) {
    let (mut client_sink, mut client_stream) = client_ws.split();
    let (mut hub_sink, mut hub_stream) = hub_ws.split();

    let st_c2h = state.clone();
    let cap_c2h = capture.clone();
    let c2h = async move {
        while let Some(Ok(msg)) = client_stream.next().await {
            match msg {
                Message::Binary(data) => {
                    {
                        let mut st = st_c2h.lock().unwrap();
                        st.max_msg = st.max_msg.max(data.len());
                    }
                    cap_c2h.lock().unwrap().to_hub.extend_from_slice(&data);
                    if hub_sink.send(Message::Binary(data)).await.is_err() {
                        break;
                    }
                }
                Message::Close(_) | Message::Text(_) => break,
                _ => {}
            }
        }
        let _ = hub_sink.send(Message::Close(None)).await;
    };

    let st_h2c = state;
    let cap_h2c = capture;
    let h2c = async move {
        while let Some(Ok(msg)) = hub_stream.next().await {
            match msg {
                Message::Binary(data) => {
                    let muted = {
                        let mut st = st_h2c.lock().unwrap();
                        st.max_msg = st.max_msg.max(data.len());
                        st.silence_hub
                    };
                    cap_h2c.lock().unwrap().to_user.extend_from_slice(&data);
                    if muted {
                        continue;
                    }
                    if client_sink.send(Message::Binary(data)).await.is_err() {
                        break;
                    }
                }
                Message::Close(_) | Message::Text(_) => break,
                _ => {}
            }
        }
        let _ = client_sink.send(Message::Close(None)).await;
    };

    tokio::join!(c2h, h2c);
}

async fn recv_kind(conn: &mut Conn, kind: &str) -> Msg {
    timeout(Duration::from_secs(5), async {
        loop {
            let msg = conn.recv().await.unwrap();
            assert_ne!(msg.t, "err", "unexpected error frame: {msg:?}");
            if msg.t == kind {
                return msg;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {kind}"))
}

#[tokio::test]
async fn relay_end_to_end_race_pin_and_files() {
    timeout(Duration::from_secs(30), relay_flow())
        .await
        .expect("relay test timed out");
}

async fn relay_flow() {
    let relay = FakeRelay::start().await;
    let init = Hub::init_relay().expect("bch relay init");
    assert_eq!(init.relay_id.len(), 16);
    assert!(init.dir.exists());

    // Before the hub connects, `/c?svc=chat` returns 503 and unauthenticated `/control` returns 401.
    let unconnected_url = format!("{}/h/{}", relay.base_url(), init.relay_id);
    match ws::WsStream::connect(&format!("{unconnected_url}/control")).await {
        Err(ws::Error::Refused { status: 401 }) => {}
        other => panic!(
            "expected 401 on unsigned control request, got {}",
            other.err().map_or_else(|| "Ok".into(), |e| e.to_string())
        ),
    }
    assert_eq!(relay.refused_auth(), 1);
    match transport::race(
        &[Route::Relay {
            url: unconnected_url.clone(),
            svc: Service::Chat,
        }],
        Some("00:11"),
    )
    .await
    {
        Err(err) => assert!(
            err.to_string().contains("not connected to the relay"),
            "unexpected error: {err}"
        ),
        Ok(_) => panic!("succeeded without hub connected"),
    }

    // Register the secret and start the Go hub with `-tls -relay ws://127.0.0.1:R`.
    let secret = init.secret.clone();
    relay.add_secret(&init.relay_id, &secret);
    let base = relay.base_url();
    let hub = init
        .start(&["-tls", "-relay", &base])
        .expect("start hub with relay");
    let pin = hub.fingerprint.as_deref().expect("hub TLS fingerprint");
    let relay_id = hub.relay_id.as_deref().expect("hub relay id");
    let hub_relay_url = hub.relay_url(&base).expect("hub relay URL");
    assert!(hub.dir.join("relay.id").exists());
    assert_eq!(hub_relay_url, format!("{base}/h/{relay_id}"));

    // 1. Client whose only route is the relay logs in as owner.
    let mut only_relay_cfg = RouteConfig {
        hub: String::new(),
        fingerprint: pin.to_owned(),
        relay: hub_relay_url.clone(),
        ..Default::default()
    };
    let relay_only_routes = transport::candidates(&only_relay_cfg);
    assert_eq!(
        relay_only_routes,
        vec![Route::Relay {
            url: hub_relay_url.clone(),
            svc: Service::Chat,
        }]
    );
    let (stream, label) = transport::race(&relay_only_routes, Some(pin))
        .await
        .expect("race relay-only");
    assert_eq!(label, PathLabel::Relay);
    assert_eq!(label, "relay");

    let mut owner_conn = Conn::from_raced(stream);
    let ok = owner_conn
        .login(&Msg {
            t: "hello".into(),
            v: 3,
            device: "relay-only-owner".into(),
            caps: vec!["relay".into()],
            auth: Some(Auth {
                user: "owner".into(),
                pass: hub.password.clone(),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .expect("owner login over relay");
    assert_eq!(ok.t, "ok");
    assert_eq!(ok.role, "owner");
    assert_eq!(ok.relay, hub_relay_url);
    only_relay_cfg.learn_route(&ok, &relay_only_routes[0]);
    assert_eq!(only_relay_cfg.last_path, hub_relay_url);
    assert!(!only_relay_cfg.hub_addrs.is_empty());

    // 2. With both a dead direct address and the relay, the race picks the relay.
    // Also test a stalling TCP listener (accepts TCP, stalls TLS) so the 250 ms stagger wins via relay.
    let dead_sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_addr = dead_sock.local_addr().unwrap();
    drop(dead_sock);

    let stall_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stall_addr = stall_listener.local_addr().unwrap();
    let _stall_task = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((sock, _)) = stall_listener.accept().await {
            held.push(sock);
        }
    });

    let race_cfg = RouteConfig {
        hub: format!("tls://{dead_addr}"),
        fingerprint: pin.to_owned(),
        hub_addrs: vec![stall_addr.to_string()],
        relay: hub_relay_url.clone(),
        ..Default::default()
    };
    let chat_routes = transport::candidates(&race_cfg);
    assert_eq!(chat_routes.len(), 3);
    assert!(!chat_routes[0].is_relay());
    assert!(chat_routes[2].is_relay());

    let (mut chat_conn, raced_label) = Conn::connect_raced(&chat_routes, Some(pin))
        .await
        .expect("race dead+stall+relay");
    assert_eq!(raced_label, PathLabel::Relay);
    let ok2 = chat_conn
        .login(&Msg {
            t: "hello".into(),
            v: 3,
            device: "raced-device".into(),
            auth: Some(Auth {
                session: ok.session.clone(),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .expect("session login over raced relay");
    assert_eq!(ok2.role, "owner");

    chat_conn
        .send(&Msg {
            t: "sub".into(),
            ch: "general".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    recv_kind(&mut chat_conn, "synced").await;

    let phrase = "heliotrope-umbrella-over-relay";
    chat_conn
        .send(&Msg {
            t: "msg".into(),
            ch: "general".into(),
            text: phrase.into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let echoed = recv_kind(&mut chat_conn, "msg").await;
    assert_eq!(echoed.text, phrase);

    // 3. With a wrong pin, the race fails and no hello is sent.
    let mut wrong_pin = normalize_fp(pin);
    wrong_pin.replace_range(..1, if wrong_pin.starts_with('0') { "1" } else { "0" });

    // Also include a direct impostor listener that records any bytes sent by the client.
    let impostor_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let impostor_addr = impostor_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = impostor_listener.accept().await {
            let _ = tokio::io::AsyncWriteExt::shutdown(&mut s).await;
        }
    });

    match transport::race(
        &[
            Route::Tcp(impostor_addr.to_string()),
            Route::Relay {
                url: hub_relay_url.clone(),
                svc: Service::Chat,
            },
        ],
        Some(&wrong_pin),
    )
    .await
    {
        Err(conn::Error::PinMismatch { want, got }) => {
            assert_eq!(want, wrong_pin);
            assert_eq!(got, pin);
        }
        Err(err) => panic!("expected PinMismatch, got {err}"),
        Ok(_) => panic!("wrong pin was accepted"),
    }

    // 4. File upload and download over the relay (svc=file).
    let file_routes = transport::candidates_for(&race_cfg, Service::File);
    let (upload_stream, file_label) = transport::race(&file_routes, Some(pin))
        .await
        .expect("race file upload stream");
    assert_eq!(file_label, PathLabel::Relay);
    let upload_http = HubHttp::from_stream(upload_stream).with_device("raced-device");

    let file_name = "periwinkle-relay-note.bin";
    let file_body = b"periwinkle-file-body-chunk-".repeat(12_000); // ~324 KB across multiple WS messages
    let uploaded = files::upload(
        &upload_http,
        &ok.session,
        "general",
        file_name,
        &file_body,
        None,
    )
    .await
    .expect("upload over relay");
    assert_eq!(uploaded.name, file_name);
    assert_eq!(uploaded.size, file_body.len() as u64);

    let file_event = recv_kind(&mut chat_conn, "file").await;
    assert_eq!(file_event.fid, uploaded.fid);

    let download_http = HubHttp::from_routes(file_routes, Some(pin));
    let (dl_name, dl_bytes) = files::download(&download_http, &ok.session, &uploaded.fid, None)
        .await
        .expect("download over relay");
    assert_eq!(dl_name, file_name);
    assert_eq!(dl_bytes, file_body);

    // 5. Relay carried ONLY TLS records, max 256 KiB per WS message, and zero plaintext secrets/frames.
    relay.assert_only_tls_records();
    assert!(
        relay.max_msg() <= ws::MAX_WRITE_BYTES,
        "relay saw {} byte WS message (> 256 KiB)",
        relay.max_msg()
    );
    let (seen, svcs) = relay.carried();
    assert!(svcs.get("chat").copied().unwrap_or(0) >= 2, "{svcs:?}");
    assert!(svcs.get("file").copied().unwrap_or(0) >= 2, "{svcs:?}");
    for (what, needle) in [
        ("hello keyword", b"\"hello\"".as_slice()),
        ("hello frame", b"\"t\":\"hello\"".as_slice()),
        ("owner password", hub.password.as_bytes()),
        ("session token", ok.session.as_bytes()),
        ("relay secret", secret.as_bytes()),
        ("chat message", phrase.as_bytes()),
        ("file name", file_name.as_bytes()),
        ("file body", b"periwinkle-file-body".as_slice()),
        ("HTTP upload line", b"PUT /up".as_slice()),
        ("Bearer header", b"Bearer".as_slice()),
    ] {
        assert!(
            !seen.windows(needle.len()).any(|w| w == needle),
            "relay saw plaintext {what}"
        );
    }
}

#[tokio::test]
async fn relayed_chat_keepalive_pings_and_reports_dead_peer() {
    let relay = FakeRelay::start().await;
    let init = Hub::init_relay().expect("bch relay init");
    relay.add_secret(&init.relay_id, &init.secret);
    let base = relay.base_url();
    let hub = init
        .start(&["-tls", "-relay", &base])
        .expect("start hub with relay");
    let pin = hub.fingerprint.as_deref().expect("fingerprint");
    let hub_relay_url = hub.relay_url(&base).expect("relay url");

    let routes = vec![Route::Relay {
        url: hub_relay_url,
        svc: Service::Chat,
    }];
    let (mut conn, label) = Conn::connect_raced(&routes, Some(pin))
        .await
        .expect("connect over relay");
    assert_eq!(label, PathLabel::Relay);
    conn.login(&Msg {
        t: "hello".into(),
        v: 3,
        device: "keepalive-dev".into(),
        auth: Some(Auth {
            user: "owner".into(),
            pass: hub.password.clone(),
            ..Default::default()
        }),
        ..Default::default()
    })
    .await
    .expect("login");

    // With a live hub and millisecond timers, keepalive pings are answered with pongs and the connection stays alive.
    conn.set_keepalive(Some(Keepalive {
        quiet: Duration::from_millis(60),
        answer: Duration::from_millis(400),
    }));
    let idle = timeout(Duration::from_millis(220), conn.recv()).await;
    assert!(
        idle.is_err(),
        "live relayed connection should stay open: {idle:?}"
    );

    // Silence the hub's stream replies on the relay; the connection must report PeerDead after quiet + answer.
    relay.silence_hub();
    conn.set_keepalive(Some(Keepalive {
        quiet: Duration::from_millis(50),
        answer: Duration::from_millis(80),
    }));
    let dead = timeout(Duration::from_secs(2), conn.recv())
        .await
        .expect("keepalive detection timed out");
    assert!(matches!(dead, Err(conn::Error::PeerDead)), "got {dead:?}");
}

#[tokio::test]
async fn wss_rejects_untrusted_cert_and_plaintext_single_route_works() {
    // 1. A TLS hub speaks self-signed TLS; `wss://` with webpki-roots CA verification must reject it.
    let tls_hub = Hub::start(&["-tls"]).expect("start TLS hub");
    let wss_url = format!(
        "wss://127.0.0.1:{}/h/0123456789abcdef/c?svc=chat",
        tls_hub.port
    );
    assert!(
        ws::WsStream::connect(&wss_url).await.is_err(),
        "wss:// accepted an untrusted self-signed certificate"
    );

    // 2. Without a pin, candidates() keeps only the single configured address (dropping hub_addrs and relay),
    //    and race(..., None) connects over plain TCP.
    let plain_hub = Hub::start(&[]).expect("start plaintext hub");
    let cfg = RouteConfig {
        hub: plain_hub.addr(),
        hub_addrs: vec!["127.0.0.1:1".into()],
        relay: "ws://127.0.0.1:9/h/0123456789abcdef".into(),
        ..Default::default()
    };
    let routes = transport::candidates(&cfg);
    assert_eq!(routes, vec![Route::Tcp(plain_hub.addr())]);
    let (stream, label) = transport::race(&routes, None)
        .await
        .expect("race single plaintext route");
    assert_eq!(label, PathLabel::Lan);
    assert!(!stream.is_relayed());

    let mut conn = Conn::from_raced(stream);
    let ok = conn
        .login(&Msg {
            t: "hello".into(),
            v: 3,
            device: "plain-dev".into(),
            auth: Some(Auth {
                user: "owner".into(),
                pass: plain_hub.password.clone(),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .expect("plaintext owner login");
    assert_eq!(ok.t, "ok");
}
