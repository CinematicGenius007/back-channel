mod common;

use bch_core::{
    client::{Client, ClientConfig, Event},
    conn::Conn,
    proto::{Auth, Msg},
    secrets::MemoryKeyStore,
};
use common::Hub;
use std::{sync::Arc, time::Duration};
use tokio::{
    io::copy_bidirectional,
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot},
    time::timeout,
};

// The Go harness picks two adjacent ports and releases them before starting the hub.
static HUB_TEST: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn event(events: &mut mpsc::Receiver<Event>, predicate: impl Fn(&Event) -> bool) -> Event {
    timeout(Duration::from_secs(8), async {
        loop {
            let item = events.recv().await.expect("session stopped");
            if predicate(&item) {
                return item;
            }
            if let Event::Error { code, text } = item {
                panic!("unexpected session error {code}: {text}");
            }
        }
    })
    .await
    .expect("expected session event")
}

async fn channels(events: &mut mpsc::Receiver<Event>, name: &str) {
    event(events, |item| matches!(item, Event::Channels(channels) if channels.iter().any(|ch| ch.name == name))).await;
}

async fn login_owner(hub: &Hub) -> (Conn, String) {
    let mut owner = Conn::connect(hub.addr(), hub.fingerprint.as_deref())
        .await
        .unwrap();
    let ok = owner
        .login(&Msg {
            t: "hello".into(),
            v: 3,
            device: "owner-test".into(),
            auth: Some(Auth {
                user: "owner".into(),
                pass: hub.password.clone(),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    (
        owner,
        ok.channels.into_iter().find(|ch| ch.default).unwrap().name,
    )
}

async fn wire_event(conn: &mut Conn, predicate: impl Fn(&Msg) -> bool) -> Msg {
    timeout(Duration::from_secs(8), async {
        loop {
            let msg = conn.recv().await.unwrap();
            if predicate(&msg) {
                return msg;
            }
        }
    })
    .await
    .expect("expected hub frame")
}

#[tokio::test]
async fn peers_pin_and_reject_tampered_history_in_a_mixed_batch() {
    let _guard = HUB_TEST.lock().await;
    let hub = Hub::start(&[]).unwrap();
    let mut holder = Conn::connect(hub.addr(), None).await.unwrap();
    let welcome = holder
        .login(&Msg {
            t: "hello".into(),
            v: 3,
            caps: vec!["peers".into()],
            device: "history-holder".into(),
            auth: Some(Auth {
                user: "owner".into(),
                pass: hub.password.clone(),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    let ch = "signed-history";
    holder
        .send(&Msg {
            t: "cmd".into(),
            name: "create".into(),
            rid: "create-peer".into(),
            args: [("name".into(), ch.into()), ("store".into(), "peers".into())].into(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(
        wire_event(&mut holder, |msg| msg.rid == "create-peer")
            .await
            .ok
    );
    holder
        .send(&Msg {
            t: "sub".into(),
            ch: ch.into(),
            ..Default::default()
        })
        .await
        .unwrap();
    wire_event(&mut holder, |msg| msg.t == "synced" && msg.ch == ch).await;
    let mut signed = Vec::new();
    for text in [
        "first valid message",
        "second valid message",
        "original third message",
    ] {
        holder
            .send(&Msg {
                t: "msg".into(),
                ch: ch.into(),
                text: text.into(),
                ..Default::default()
            })
            .await
            .unwrap();
        signed.push(wire_event(&mut holder, |msg| msg.t == "msg" && msg.text == text).await);
    }

    let root = tempfile::tempdir().unwrap();
    let (rust, mut events) =
        Client::start_with_store(root.path(), Arc::new(MemoryKeyStore::default()));
    rust.set_hub(hub.addr(), None).await.unwrap();
    let bogus_key = bch_core::e2e::encode_key(&[7; 32]);
    rust.reset_hub_signing_key(Some(bogus_key)).await.unwrap();
    assert!(matches!(
        rust.sign_in("owner", &hub.password).await,
        Err(bch_core::client::Error::HubSigningKey { .. })
    ));
    event(&mut events, |item| matches!(item, Event::Error { text, .. } if text.contains("HUB SIGNING KEY CHANGED"))).await;
    rust.reset_hub_signing_key(None).await.unwrap();
    rust.sign_in("owner", &hub.password).await.unwrap();
    assert!(
        ClientConfig::load(root.path())
            .unwrap()
            .hub_sign_pubs
            .values()
            .any(|key| key == &welcome.hub_pub)
    );

    let req = wire_event(&mut holder, |msg| msg.t == "histreq" && msg.ch == ch).await;
    let mut tampered = signed[2].clone();
    tampered.text = "forged third message".into();
    let reply = |req: Msg, msgs| Msg {
        t: "histdata".into(),
        ch: ch.into(),
        rid: req.rid,
        to_user: req.from_user,
        to_device: req.from_dev,
        msgs,
        ..Default::default()
    };
    holder
        .send(&reply(
            req,
            vec![tampered, signed[1].clone(), signed[0].clone()],
        ))
        .await
        .unwrap();
    event(&mut events, |item| matches!(item, Event::Error { code, text } if code == "signature" && text.contains("tampered history"))).await;
    let req = wire_event(&mut holder, |msg| {
        msg.t == "histreq" && msg.ch == ch && msg.after == 2
    })
    .await;
    holder.send(&reply(req, vec![])).await.unwrap();
    event(&mut events, |item| matches!(item, Event::HistoryGap { ch: room, text } if room == ch && text == "1 message is not on any online device")).await;
    let history = rust.history(ch).await.unwrap();
    assert_eq!(
        history
            .iter()
            .map(|msg| msg.text.as_str())
            .collect::<Vec<_>>(),
        ["first valid message", "second valid message"]
    );
    // Re-subscribing emits peerjoin without a user-level join. The client retries the gap.
    holder
        .send(&Msg {
            t: "sub".into(),
            ch: ch.into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let req = wire_event(&mut holder, |msg| {
        msg.t == "histreq" && msg.ch == ch && msg.after == 2
    })
    .await;
    holder
        .send(&reply(req, vec![signed[2].clone()]))
        .await
        .unwrap();
    event(&mut events, |item| matches!(item, Event::HistoryGap { ch: room, text } if room == ch && text.is_empty())).await;
    assert!(
        rust.history(ch)
            .await
            .unwrap()
            .iter()
            .any(|msg| msg.text == "original third message")
    );
    holder
        .send(&Msg {
            t: "cmd".into(),
            name: "del".into(),
            ch: ch.into(),
            rid: "delete-peer".into(),
            args: [("id".into(), signed[2].id.to_string())].into(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(
        wire_event(&mut holder, |msg| msg.rid == "delete-peer")
            .await
            .ok
    );
    event(&mut events, |item| matches!(item, Event::RemovedMessages { ch: room, ids } if room == ch && ids.contains(&signed[2].id))).await;
    assert!(
        !rust
            .history(ch)
            .await
            .unwrap()
            .iter()
            .any(|msg| msg.id == signed[2].id)
    );
    rust.shutdown().await.unwrap();
}

#[tokio::test]
async fn invite_signup_message_and_resume() {
    let _guard = HUB_TEST.lock().await;
    let hub = Hub::start(&["-tls", "-public-addr", "127.0.0.1"]).unwrap();
    let (mut owner, ch) = login_owner(&hub).await;
    owner
        .send(&Msg {
            t: "cmd".into(),
            name: "invite".into(),
            ch: ch.clone(),
            rid: "invite".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let invite = timeout(Duration::from_secs(5), owner.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(invite.ok && invite.rid == "invite");
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryKeyStore::default());
    let (client, mut events) = Client::start_with_store(dir.path(), store.clone());
    event(&mut events, |item| matches!(item, Event::NeedsSignIn)).await;
    let code = client.apply_link(&invite.link).await.unwrap();
    client
        .sign_up(code, "tester", "test-pass-123")
        .await
        .unwrap();
    channels(&mut events, &ch).await;
    owner
        .send(&Msg {
            t: "msg".into(),
            ch: ch.clone(),
            text: "first message".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    event(
        &mut events,
        |item| matches!(item, Event::Message { msg, .. } if msg.text == "first message"),
    )
    .await;
    let history = client.history(&ch).await.unwrap();
    let config = ClientConfig::load(dir.path()).unwrap();
    assert_eq!(config.last_ids[&ch], history.last().unwrap().id);
    let json = std::fs::read_to_string(dir.path().join("config.json")).unwrap();
    for secret in ["session", "e2e_priv", "e2e_keys", "test-pass-123"] {
        assert!(!json.contains(secret));
    }
    let dm = client.open_dm("@owner").await.unwrap();
    assert_eq!(dm, "@owner+tester");
    let listed = event(&mut events, |item| {
        matches!(item, Event::Channels(infos) if infos.iter().any(|info| info.name == dm && info.e2e && info.epoch == 1))
    }).await;
    assert!(matches!(listed, Event::Channels(_)));
    assert_eq!(client.key_status().await.unwrap(), vec![(dm.clone(), 1)]);
    client.send(&dm, "private message").await.unwrap();
    event(&mut events, |item| matches!(item, Event::Message { ch, msg } if ch == &dm && msg.text == "private message")).await;

    owner
        .send(&Msg {
            t: "cmd".into(),
            name: "dmlink".into(),
            rid: "dm-test-link".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let link = timeout(Duration::from_secs(5), async {
        loop {
            let reply = owner.recv().await.unwrap();
            if reply.rid == "dm-test-link" {
                assert!(reply.ok);
                break reply.link;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(client.redeem_dm_link(&link).await.unwrap(), dm);
    assert!(client.redeem_dm_link(&link).await.is_err());
    assert_eq!(client.key_status().await.unwrap(), vec![(dm.clone(), 1)]);
    client.share_keys(&dm, true).await.unwrap();
    assert_eq!(client.key_status().await.unwrap(), vec![(dm, 2)]);
    client.shutdown().await.unwrap();

    owner
        .send(&Msg {
            t: "msg".into(),
            ch: ch.clone(),
            text: "while away".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let (resumed, mut events) = Client::start_with_store(dir.path(), store);
    let item = event(&mut events, |item| {
        matches!(
            item,
            Event::NeedsSignIn
                | Event::State {
                    connected: true,
                    ..
                }
        )
    })
    .await;
    assert!(matches!(item, Event::State { user, .. } if user == "tester"));
    channels(&mut events, &ch).await;
    event(
        &mut events,
        |item| matches!(item, Event::Message { msg, .. } if msg.text == "while away"),
    )
    .await;
    let history = resumed.history(ch).await.unwrap();
    assert_eq!(history.len(), 1);
    assert!(history[0].hist);
    resumed.shutdown().await.unwrap();
}

#[tokio::test]
async fn encrypted_room_replays_held_message_on_second_device() {
    let _guard = HUB_TEST.lock().await;
    let hub = Hub::start(&[]).unwrap();
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryKeyStore::default());
    let (owner, mut owner_events) = Client::start_with_store(a.path(), store.clone());
    owner.set_hub(hub.addr(), None).await.unwrap();
    owner.sign_in("owner", &hub.password).await.unwrap();
    owner.create_channel("vault", true).await.unwrap();
    channels(&mut owner_events, "vault").await;
    let (mut admin, _) = login_owner(&hub).await;
    admin
        .send(&Msg {
            t: "cmd".into(),
            name: "settings".into(),
            ch: "vault".into(),
            args: [("expire".into(), "10m".into())].into(),
            ..Default::default()
        })
        .await
        .unwrap();
    event(&mut owner_events, |item| {
        matches!(item, Event::Channels(channels) if
            channels.iter().any(|ch| ch.name == "vault" && ch.e2e && ch.expire == 600)
        )
    })
    .await;
    owner.send("VAULT", "private note").await.unwrap();
    event(
        &mut owner_events,
        |item| matches!(item, Event::Message { msg, .. } if msg.text == "private note"),
    )
    .await;

    let (device, mut events) = Client::start_with_store(b.path(), store.clone());
    device.set_hub(hub.addr(), None).await.unwrap();
    device.sign_in("owner", &hub.password).await.unwrap();
    channels(&mut events, "vault").await;
    let held = event(
        &mut events,
        |item| matches!(item, Event::Message { ch, msg } if ch == "vault" && msg.held),
    )
    .await;
    let clear = event(&mut events, |item| matches!(item, Event::Message { ch, msg } if ch == "vault" && msg.text == "private note")).await;
    assert!(
        matches!((held, clear), (Event::Message { msg: held, .. }, Event::Message { msg: clear, .. }) if held.id == clear.id && held.text.is_empty())
    );
    assert_eq!(device.history("vault").await.unwrap().len(), 1);
    device.shutdown().await.unwrap();

    let (resumed, mut events) = Client::start_with_store(b.path(), store);
    channels(&mut events, "vault").await;
    resumed.send("vault", "key survived restart").await.unwrap();
    event(
        &mut owner_events,
        |item| matches!(item, Event::Message { msg, .. } if msg.text == "key survived restart"),
    )
    .await;
    resumed.shutdown().await.unwrap();
    owner.shutdown().await.unwrap();
}

#[tokio::test]
async fn reconnects_after_socket_drop() {
    let _guard = HUB_TEST.lock().await;
    let hub = Hub::start(&[]).unwrap();
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = proxy.local_addr().unwrap().to_string();
    let upstream = hub.addr();
    let (cut, mut cutting) = oneshot::channel();
    let (stop, stopping) = oneshot::channel();
    let forward = tokio::spawn(async move {
        let (mut peer, _) = proxy.accept().await.unwrap();
        let mut server = TcpStream::connect(&upstream).await.unwrap();
        tokio::select! {
            result = copy_bidirectional(&mut peer, &mut server) => { result.unwrap(); }
            _ = &mut cutting => {}
        }
        drop((peer, server));
        let (mut peer, _) = proxy.accept().await.unwrap();
        let mut server = TcpStream::connect(&upstream).await.unwrap();
        tokio::select! {
            result = copy_bidirectional(&mut peer, &mut server) => { result.unwrap(); }
            _ = stopping => {}
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let (client, mut events) =
        Client::start_with_store(dir.path(), Arc::new(MemoryKeyStore::default()));
    client.set_hub(address, None).await.unwrap();
    client.sign_in("owner", &hub.password).await.unwrap();
    event(&mut events, |item| {
        matches!(
            item,
            Event::State {
                connected: true,
                ..
            }
        )
    })
    .await;
    cut.send(()).unwrap();
    event(
        &mut events,
        |item| matches!(item, Event::Error { code, .. } if code == "connection"),
    )
    .await;
    event(&mut events, |item| {
        matches!(
            item,
            Event::State {
                connected: false,
                ..
            }
        )
    })
    .await;
    event(&mut events, |item| {
        matches!(
            item,
            Event::State {
                connected: true,
                ..
            }
        )
    })
    .await;
    // Stop forwarding before shutdown closes the client socket with frames in flight.
    stop.send(()).unwrap();
    forward.await.unwrap();
    client.shutdown().await.unwrap();
}

#[tokio::test]
async fn attachment_round_trips_and_device_comparison() {
    let _guard = HUB_TEST.lock().await;
    let hub = Hub::start(&["-tls"]).unwrap();
    let (_, plain) = login_owner(&hub).await;
    let owner_dir = tempfile::tempdir().unwrap();
    let peer_dir = tempfile::tempdir().unwrap();
    let source = tempfile::tempdir().unwrap();
    let downloads = tempfile::tempdir().unwrap();
    let path = source.path().join("meeting notes.txt");
    let bytes = b"attachment contents\0\xff";
    std::fs::write(&path, bytes).unwrap();
    let store = Arc::new(MemoryKeyStore::default());
    let (owner, mut owner_events) = Client::start_with_store(owner_dir.path(), store.clone());
    owner
        .set_hub(hub.addr(), hub.fingerprint.as_deref())
        .await
        .unwrap();
    owner.sign_in("owner", &hub.password).await.unwrap();
    owner.create_channel("vault", true).await.unwrap();
    assert!(owner.create_channel("vault", true).await.is_err());
    let link = owner.invite("vault", Default::default()).await.unwrap();
    let (peer, mut peer_events) = Client::start_with_store(peer_dir.path(), store);
    let code = peer.apply_link(&link).await.unwrap();
    peer.sign_up(code, "tester", "test-pass-123").await.unwrap();
    channels(&mut peer_events, "vault").await;
    event(&mut owner_events, |item| matches!(item, Event::Presence { ch, peers, .. } if ch == "vault" && peers.iter().any(|user| user == "tester"))).await;
    let devices = owner.verify_info("vault", "TESTER").await.unwrap();
    assert_eq!(devices.len(), 1);
    assert_eq!(
        devices[0].fingerprint,
        peer.device_fingerprint().await.unwrap()
    );
    assert_ne!(
        devices[0].fingerprint,
        owner.device_fingerprint().await.unwrap()
    );
    assert!(
        owner
            .verify_info("vault", "offline")
            .await
            .unwrap()
            .is_empty()
    );
    assert!(owner.verify_info(&plain, "tester").await.is_err());

    for (room, encrypted) in [(plain.as_str(), false), ("vault", true)] {
        let reply = owner.upload(room, &path).await.unwrap();
        assert_eq!(reply.name == "meeting notes.txt", !encrypted);
        assert_eq!(reply.size > bytes.len() as u64, encrypted);
        let (receiver, events) = if encrypted {
            (&peer, &mut peer_events)
        } else {
            (&owner, &mut owner_events)
        };
        let item = event(events, |item| {
            matches!(item,
            Event::Message { ch, msg } if ch == room && msg.fid == reply.fid && !msg.held)
        })
        .await;
        let Event::Message { msg, .. } = item else {
            unreachable!()
        };
        assert_eq!(msg.text, "meeting notes.txt");
        assert_eq!(msg.size as u64, reply.size);
        let saved = receiver
            .download(room, msg.id, downloads.path())
            .await
            .unwrap();
        assert_eq!(std::fs::read(&saved).unwrap(), bytes);
        let expected = if encrypted {
            "meeting notes (1).txt"
        } else {
            "meeting notes.txt"
        };
        assert_eq!(saved.file_name().unwrap(), expected);
    }
    peer.shutdown().await.unwrap();
    owner.shutdown().await.unwrap();
}

#[tokio::test]
async fn tampered_reply_rejected_and_held_e2e_reply_preserves_target() {
    let _guard = HUB_TEST.lock().await;
    let hub = Hub::start(&[]).unwrap();
    let mut holder = Conn::connect(hub.addr(), None).await.unwrap();
    let welcome = holder
        .login(&Msg {
            t: "hello".into(),
            v: 3,
            caps: vec!["peers".into(), "re".into()],
            device: "holder".into(),
            auth: Some(Auth {
                user: "owner".into(),
                pass: hub.password.clone(),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(welcome.caps.iter().any(|cap| cap == "re"));

    let ch = "peer-re-tamper";
    holder
        .send(&Msg {
            t: "cmd".into(),
            name: "create".into(),
            rid: "create-peer-re".into(),
            args: [("name".into(), ch.into()), ("store".into(), "peers".into())].into(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(
        wire_event(&mut holder, |msg| msg.rid == "create-peer-re")
            .await
            .ok
    );
    holder
        .send(&Msg {
            t: "sub".into(),
            ch: ch.into(),
            ..Default::default()
        })
        .await
        .unwrap();
    wire_event(&mut holder, |msg| msg.t == "synced" && msg.ch == ch).await;

    holder
        .send(&Msg {
            t: "msg".into(),
            ch: ch.into(),
            text: "target message".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let target = wire_event(&mut holder, |msg| {
        msg.t == "msg" && msg.text == "target message"
    })
    .await;
    holder
        .send(&Msg {
            t: "msg".into(),
            ch: ch.into(),
            text: "other message".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let other = wire_event(&mut holder, |msg| {
        msg.t == "msg" && msg.text == "other message"
    })
    .await;
    holder
        .send(&Msg {
            t: "msg".into(),
            ch: ch.into(),
            text: "signed reply".into(),
            re: target.id,
            ..Default::default()
        })
        .await
        .unwrap();
    let reply = wire_event(&mut holder, |msg| {
        msg.t == "msg" && msg.text == "signed reply"
    })
    .await;
    assert_eq!(reply.re, target.id);

    let root = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryKeyStore::default());
    let (rust, mut events) = Client::start_with_store(root.path(), store.clone());
    rust.set_hub(hub.addr(), None).await.unwrap();
    rust.sign_in("owner", &hub.password).await.unwrap();
    event(&mut events, |item| {
        matches!(
            item,
            Event::State {
                connected: true,
                replies: true,
                ..
            }
        )
    })
    .await;

    let req = wire_event(&mut holder, |msg| msg.t == "histreq" && msg.ch == ch).await;
    let mut forged = reply.clone();
    forged.re = other.id;
    let histdata = |req: Msg, msgs| Msg {
        t: "histdata".into(),
        ch: ch.into(),
        rid: req.rid,
        to_user: req.from_user,
        to_device: req.from_dev,
        msgs,
        ..Default::default()
    };
    holder
        .send(&histdata(req, vec![target.clone(), other.clone(), forged]))
        .await
        .unwrap();
    event(&mut events, |item| {
        matches!(item, Event::Error { code, text } if code == "signature" && text.contains("tampered history"))
    })
    .await;
    let req = wire_event(&mut holder, |msg| {
        msg.t == "histreq" && msg.ch == ch && msg.after == other.seq
    })
    .await;
    let mut stripped = reply.clone();
    stripped.re = 0;
    holder.send(&histdata(req, vec![stripped])).await.unwrap();
    event(&mut events, |item| {
        matches!(item, Event::HistoryGap { ch: room, text } if room == ch && text == "1 message is not on any online device")
    })
    .await;
    holder
        .send(&Msg {
            t: "sub".into(),
            ch: ch.into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let req = wire_event(&mut holder, |msg| {
        msg.t == "histreq" && msg.ch == ch && msg.after == other.seq
    })
    .await;
    holder
        .send(&histdata(req, vec![reply.clone()]))
        .await
        .unwrap();
    event(&mut events, |item| {
        matches!(item, Event::Message { ch: room, msg } if room == ch && msg.id == reply.id && msg.re == target.id)
    })
    .await;

    // Held E2E reply preserves `re` through key arrival.
    rust.shutdown().await.unwrap();
    let mut sender_keys = bch_core::keys::KeyRing::new();
    let mut sender = Conn::connect(hub.addr(), None).await.unwrap();
    sender
        .login(&Msg {
            t: "hello".into(),
            v: 3,
            caps: vec!["re".into()],
            device: "e2e-sender".into(),
            r#pub: sender_keys.public_key(),
            auth: Some(Auth {
                user: "owner".into(),
                pass: hub.password.clone(),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    let vault = "held-reply-vault";
    sender
        .send(&Msg {
            t: "cmd".into(),
            name: "create".into(),
            rid: "create-vault".into(),
            args: [("name".into(), vault.into()), ("e2e".into(), "on".into())].into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let created = wire_event(&mut sender, |msg| msg.rid == "create-vault").await;
    assert!(created.ok);
    let info = created
        .channels
        .into_iter()
        .find(|info| info.name == vault)
        .unwrap();
    sender_keys.rotate(info);
    sender
        .send(&Msg {
            t: "sub".into(),
            ch: vault.into(),
            ..Default::default()
        })
        .await
        .unwrap();
    wire_event(&mut sender, |msg| msg.t == "synced" && msg.ch == vault).await;

    let (sealed_first, epoch) = sender_keys
        .seal_text(vault, "secret original\nline 2")
        .unwrap();
    sender
        .send(&Msg {
            t: "msg".into(),
            ch: vault.into(),
            text: sealed_first,
            epoch,
            ..Default::default()
        })
        .await
        .unwrap();
    let first = wire_event(&mut sender, |msg| msg.t == "msg" && msg.ch == vault).await;
    let (sealed_reply, epoch) = sender_keys.seal_text(vault, "secret answer").unwrap();
    sender
        .send(&Msg {
            t: "msg".into(),
            ch: vault.into(),
            text: sealed_reply,
            epoch,
            re: first.id,
            ..Default::default()
        })
        .await
        .unwrap();
    let second = wire_event(&mut sender, |msg| {
        msg.t == "msg" && msg.ch == vault && msg.id != first.id
    })
    .await;
    assert_eq!(second.re, first.id);

    // Restart Rust so it receives the encrypted history while held, before sender shares the key.
    let (rust, mut events) = Client::start_with_store(root.path(), store);
    let held_reply = event(&mut events, |item| {
        matches!(item, Event::Message { ch: room, msg } if room == vault && msg.id == second.id)
    })
    .await;
    let Event::Message { msg, .. } = held_reply else {
        unreachable!()
    };
    assert!(msg.held);
    assert_eq!(msg.re, first.id);

    let keyreq = wire_event(&mut sender, |msg| msg.t == "keyreq" && msg.ch == vault).await;
    let share = sender_keys.on_keyreq(&keyreq).unwrap();
    sender.send(&share).await.unwrap();

    let decrypted = event(&mut events, |item| {
        matches!(item, Event::Message { ch: room, msg } if room == vault && msg.id == second.id && !msg.held)
    })
    .await;
    let Event::Message { msg, .. } = decrypted else {
        unreachable!()
    };
    assert_eq!(msg.text, "secret answer");
    assert_eq!(msg.re, first.id);
    rust.shutdown().await.unwrap();
}
