mod common;

use bch_core::{
    conn::Conn,
    e2e,
    files::{self, Error},
    http::HubHttp,
    keys::{KeyRing, peers_request, rotate_request},
    proto::{Auth, Msg},
};
use common::Hub;
use std::{fs, time::Duration};
use tokio::time::timeout;

async fn login(hub: &Hub, ring: &KeyRing, device: &str) -> (Conn, Msg) {
    let mut conn = Conn::connect(hub.addr(), hub.fingerprint.as_deref())
        .await
        .unwrap();
    let reply = conn
        .login(&Msg {
            t: "hello".into(),
            v: 3,
            device: device.into(),
            r#pub: ring.public_key(),
            auth: Some(Auth {
                user: "owner".into(),
                pass: hub.password.clone(),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    (conn, reply)
}

async fn receive(conn: &mut Conn, kind: &str, rid: &str) -> Msg {
    timeout(Duration::from_secs(5), async {
        loop {
            let msg = conn.recv().await.unwrap();
            assert_ne!(msg.t, "err", "{msg:?}");
            if msg.t == kind && (rid.is_empty() || msg.rid == rid) {
                return msg;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {kind} {rid}"))
}

async fn subscribe(conn: &mut Conn) {
    conn.send(&Msg {
        t: "sub".into(),
        ch: "vault".into(),
        ..Default::default()
    })
    .await
    .unwrap();
    receive(conn, "synced", "").await;
}

async fn send_text(
    a: &mut Conn,
    b: &mut Conn,
    ka: &KeyRing,
    kb: &KeyRing,
    expected_epoch: i64,
    plaintext: &str,
) -> String {
    let (text, epoch) = ka.seal_text("vault", plaintext).unwrap();
    assert_eq!(epoch, expected_epoch);
    assert_ne!(text, plaintext);
    a.send(&Msg {
        t: "msg".into(),
        ch: "vault".into(),
        text: text.clone(),
        epoch,
        ..Default::default()
    })
    .await
    .unwrap();
    let frame = receive(b, "msg", "").await;
    assert_eq!(frame.text, text);
    assert_eq!(kb.open_text(&frame).unwrap(), plaintext);
    text
}

#[tokio::test]
async fn encrypted_channel_flow() {
    timeout(Duration::from_secs(30), flow())
        .await
        .expect("E2E flow timed out");
}

async fn flow() {
    let hub = Hub::start(&["-tls"]).unwrap();
    let pin = hub.fingerprint.as_deref().expect("TLS pin");
    let addr = format!("127.0.0.1:{}", hub.port + 1);
    let http = HubHttp::new(&addr, Some(pin)).with_device("device-a");
    let mut ka = KeyRing::new();
    let mut kb = KeyRing::new();
    let (mut a, login_a) = login(&hub, &ka, "device-a").await;
    a.send(&Msg {
        t: "cmd".into(),
        rid: "create".into(),
        name: "create".into(),
        args: [("name".into(), "vault".into()), ("e2e".into(), "on".into())].into(),
        ..Default::default()
    })
    .await
    .unwrap();
    let created = receive(&mut a, "res", "create").await;
    assert!(created.ok, "{created:?}");
    assert!(!created.channels[0].uid.is_empty());
    let (epoch, key) = ka.rotate(created.channels[0].clone());
    assert_eq!(epoch, 1);
    subscribe(&mut a).await;

    let (mut b, login_b) = login(&hub, &kb, "device-b").await;
    kb.update_channel(
        login_b
            .channels
            .iter()
            .find(|ch| ch.name == "vault")
            .unwrap()
            .clone(),
    );
    subscribe(&mut b).await;
    b.send(&kb.maybe_request_key("vault").unwrap())
        .await
        .unwrap();
    assert!(kb.maybe_request_key("vault").is_none());
    let request = receive(&mut a, "keyreq", "").await;
    assert_eq!(request.from_dev, "device-b");
    a.send(&ka.on_keyreq(&request).unwrap()).await.unwrap();
    assert!(
        kb.on_keyshare(&receive(&mut b, "keyshare", "").await)
            .unwrap()
    );
    assert_eq!(kb.chan_key("vault", 1), Some(&key));

    let plaintext = "private chat from A";
    let ciphertext = send_text(&mut a, &mut b, &ka, &kb, 1, plaintext).await;

    let name = "a private + résumé.txt";
    let bytes = b"private file bytes\0\xff";
    let file = files::upload(
        &http,
        &login_a.session,
        "vault",
        name,
        bytes,
        Some((&key, epoch)),
    )
    .await
    .unwrap();
    let frame = receive(&mut b, "file", "").await;
    assert_eq!(frame.fid, file.fid);
    assert_eq!(frame.device, "device-a");
    assert_eq!(frame.name, file.name);
    assert_eq!(frame.epoch, epoch);
    assert_ne!(frame.name, name);
    let received = files::download(
        &http,
        &login_b.session,
        &file.fid,
        Some((&frame.ch, kb.chan_key("vault", epoch).unwrap(), epoch)),
    )
    .await
    .unwrap();
    assert_eq!(received, (name.to_owned(), bytes.to_vec()));
    let disk = fs::read(
        hub.dir
            .join("files")
            .join(format!("{}_{}", file.fid, file.name)),
    )
    .unwrap();
    assert_ne!(disk, bytes);
    assert_eq!(e2e::decrypt_file(&key, "vault", 1, &disk).unwrap(), bytes);
    let log = fs::read_to_string(hub.dir.join("messages.jsonl")).unwrap();
    let stored = log
        .lines()
        .filter_map(|line| serde_json::from_str::<Msg>(line).ok())
        .find(|msg| msg.text == ciphertext)
        .expect("ciphertext in hub log");
    assert_eq!(stored.epoch, 1);
    assert!(!log.contains(plaintext));
    assert!(!log.contains(name));

    let error = files::download(&http, "", &file.fid, None)
        .await
        .unwrap_err();
    assert!(matches!(error, Error::Status { status: 401, body } if !body.is_empty()));

    a.send(&rotate_request("vault", "rotate")).await.unwrap();
    let rotated = receive(&mut a, "res", "rotate").await;
    assert!(rotated.ok, "{rotated:?}");
    let (epoch, key) = ka.rotate(rotated.channels[0].clone());
    assert_eq!(epoch, 2);
    assert_eq!(ka.chan_key("vault", 1), kb.chan_key("vault", 1));
    a.send(&peers_request("vault", "peers")).await.unwrap();
    let peers = receive(&mut a, "res", "peers").await;
    assert!(peers.ok, "{peers:?}");
    let shares = ka.reshare("vault", epoch, &peers.peers, ("owner", "device-a"));
    assert_eq!(shares.len(), 1);
    a.send(&shares[0]).await.unwrap();
    assert!(
        kb.on_keyshare(&receive(&mut b, "keyshare", "").await)
            .unwrap()
    );
    assert_eq!(kb.latest("vault"), Some((2, &key)));
    send_text(&mut a, &mut b, &ka, &kb, 2, "private chat after rotation").await;
}
