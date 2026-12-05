mod common;

use bch_core::{
    conn::Conn,
    prefs::{
        BadPart, CAP_PREFS, DEFAULT_MAX_MSG_BYTES, Error, PREF_KEYS, PartBuf, Profile, first_sync,
        part_frames, split_text,
    },
    proto::{Auth, Msg},
    secrets::{MemoryKeyStore, Secrets},
};
use common::Hub;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    net::TcpStream as StdTcpStream,
    sync::Mutex,
    thread,
    time::{Duration, Instant},
};
use tokio::time::timeout;

static HUB_START: Mutex<()> = Mutex::new(());

fn start_hub(extra: &[&str]) -> Hub {
    let _guard = HUB_START.lock().unwrap_or_else(|e| e.into_inner());
    let hub = Hub::start(extra).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if StdTcpStream::connect(("127.0.0.1", hub.port)).is_ok()
            && StdTcpStream::connect(("127.0.0.1", hub.port + 1)).is_ok()
        {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    hub
}

async fn login_device(hub: &Hub, device: &str, caps: &[&str]) -> (Conn, Profile) {
    let mut conn = Conn::connect(hub.addr(), hub.fingerprint.as_deref())
        .await
        .unwrap();
    let reply = conn
        .login(&Msg {
            t: "hello".into(),
            v: 3,
            device: device.into(),
            caps: caps.iter().map(|c| (*c).to_owned()).collect(),
            auth: Some(Auth {
                user: "owner".into(),
                pass: hub.password.clone(),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(reply.t, "ok", "{reply:?}");
    if caps.contains(&CAP_PREFS) {
        assert!(
            reply.caps.iter().any(|c| c == CAP_PREFS),
            "hub did not advertise prefs cap: {reply:?}"
        );
    }
    let mut prof = Profile::new();
    prof.apply_welcome(&reply);
    (conn, prof)
}

async fn recv_matching(conn: &mut Conn, kind: &str, rid: &str) -> Msg {
    timeout(Duration::from_secs(5), async {
        loop {
            let msg = conn.recv().await.unwrap();
            assert_ne!(msg.t, "err", "unexpected hub error: {msg:?}");
            if msg.t == kind && (rid.is_empty() || msg.rid == rid) {
                return msg;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {kind} (rid={rid})"))
}

async fn send_set_frames(conn: &mut Conn, frames: &[Msg]) {
    assert!(!frames.is_empty());
    for (idx, frame) in frames.iter().enumerate() {
        assert_eq!(frame.t, "cmd");
        assert_eq!(frame.name, "prefs");
        assert_eq!(frame.args.get("op").map(String::as_str), Some("set"));
        assert!(!frame.rid.is_empty());
        conn.send(frame).await.unwrap();
        let res = recv_matching(conn, "res", &frame.rid).await;
        assert!(res.ok, "part {} rejected: {res:?}", idx + 1);
    }
}

async fn sync_get(conn: &mut Conn, prof: &mut Profile, rid: &str) -> usize {
    let req = prof.begin_get(rid);
    conn.send(&req).await.unwrap();
    let mut count = 0;
    while !prof.is_synced() {
        let msg = recv_matching(conn, "res", rid).await;
        count += 1;
        let to_send = prof.on_get(&msg).unwrap();
        if !to_send.is_empty() {
            send_set_frames(conn, &to_send).await;
        }
    }
    count
}

async fn recv_push(conn: &mut Conn, prof: &mut Profile) -> usize {
    let mut count = 0;
    loop {
        let msg = recv_matching(conn, "prefs", "").await;
        count += 1;
        let to_send = prof.on_push(&msg).unwrap();
        assert!(to_send.is_empty());
        if !prof.push_in_progress() {
            return count;
        }
    }
}

async fn expect_no_prefs_push(conn: &mut Conn, wait: Duration) {
    let got = timeout(wait, async {
        loop {
            let msg = conn.recv().await.unwrap();
            if msg.t == "prefs" {
                return msg;
            }
        }
    })
    .await;
    assert!(
        got.is_err(),
        "unexpected prefs push arrived: {:?}",
        got.ok()
    );
}

#[tokio::test]
async fn account_sync_device_override_and_push_across_devices() {
    let hub = start_hub(&[]);

    // Device A logs in, fetches initial empty profile, and sets theme + watch (+ an unknown key).
    let (mut conn_a, mut prof_a) = login_device(&hub, "mac", &[CAP_PREFS]).await;
    assert_eq!(sync_get(&mut conn_a, &mut prof_a, "g-a1").await, 1);
    assert!(prof_a.account().is_empty());

    let set_theme = prof_a.set("theme", Some(json!("amber")), false);
    send_set_frames(&mut conn_a, &set_theme).await;
    let set_watch = prof_a.set("watch", Some(json!(["ops", "general"])), false);
    send_set_frames(&mut conn_a, &set_watch).await;
    let set_unknown = prof_a.set(
        "future_feature",
        Some(json!({"enabled": true, "level": 3})),
        false,
    );
    send_set_frames(&mut conn_a, &set_unknown).await;

    // Sender does not get its own push.
    expect_no_prefs_push(&mut conn_a, Duration::from_millis(100)).await;

    // Device B (same user) logs in and fetches, getting the exact same account prefs.
    let (mut conn_b, mut prof_b) = login_device(&hub, "phone", &[CAP_PREFS]).await;
    assert_eq!(sync_get(&mut conn_b, &mut prof_b, "g-b1").await, 1);
    assert_eq!(prof_b.account(), prof_a.account());
    assert_eq!(prof_b.resolve("theme"), Some(&json!("amber")));
    assert_eq!(prof_b.resolve("watch"), Some(&json!(["ops", "general"])));
    assert_eq!(
        prof_b.resolve("future_feature"),
        Some(&json!({"enabled": true, "level": 3}))
    );
    assert_eq!(prof_b.effective().theme, "amber");
    assert_eq!(prof_b.effective().watch, vec!["ops", "general"]);

    // Device B sets a device-only override that A does not see.
    let local_frames = prof_b.set("theme", Some(json!("telex")), true);
    assert!(local_frames.is_empty());
    assert_eq!(prof_b.resolve("theme"), Some(&json!("telex")));
    assert_eq!(prof_b.effective().theme, "telex");
    assert_eq!(prof_a.resolve("theme"), Some(&json!("amber")));

    expect_no_prefs_push(&mut conn_a, Duration::from_millis(100)).await;
    assert_eq!(sync_get(&mut conn_a, &mut prof_a, "g-a2").await, 1);
    assert_eq!(prof_a.resolve("theme"), Some(&json!("amber")));

    // Device A changes an account pref and B receives the push while keeping its device override.
    let update = prof_a.set("watch", Some(json!(["alerts"])), false);
    send_set_frames(&mut conn_a, &update).await;
    let update2 = prof_a.set("notify", Some(json!("desktop")), false);
    send_set_frames(&mut conn_a, &update2).await;

    assert_eq!(recv_push(&mut conn_b, &mut prof_b).await, 1);
    assert_eq!(recv_push(&mut conn_b, &mut prof_b).await, 1);
    assert_eq!(prof_b.resolve("watch"), Some(&json!(["alerts"])));
    assert_eq!(prof_b.resolve("notify"), Some(&json!("desktop")));
    assert_eq!(
        prof_b.resolve("future_feature"),
        Some(&json!({"enabled": true, "level": 3}))
    );
    // B's local override still beats the account theme.
    assert_eq!(prof_b.resolve("theme"), Some(&json!("telex")));
    assert_eq!(prof_b.account().get("theme"), Some(&json!("amber")));

    // Device C starts with pre-sync unsynced prefs, persists/reloads config JSON, and runs first_sync.
    let mut pre_c = Profile::new();
    pre_c.set_unsynced("typing", Some(json!("off"))); // absent on account -> uploads
    pre_c.set_unsynced("notify", Some(json!("off"))); // differs from "desktop" -> stays device override
    let saved_json = pre_c.to_config_json().unwrap();
    let mut prof_c = Profile::from_config_json(&saved_json).unwrap();

    let (mut conn_c, welcome_c) = login_device(&hub, "tablet", &[CAP_PREFS]).await;
    prof_c.set_max_msg(welcome_c.max_msg());
    sync_get(&mut conn_c, &mut prof_c, "g-c1").await;

    assert_eq!(prof_c.resolve("typing"), Some(&json!("off")));
    assert_eq!(prof_c.account().get("typing"), Some(&json!("off")));
    assert!(!prof_c.device().contains_key("typing"));
    assert_eq!(prof_c.resolve("notify"), Some(&json!("off")));
    assert_eq!(prof_c.account().get("notify"), Some(&json!("desktop")));
    assert!(prof_c.unsynced().is_empty());

    // Both A and B receive the push caused by C's first_sync upload!
    assert_eq!(recv_push(&mut conn_a, &mut prof_a).await, 1);
    assert_eq!(recv_push(&mut conn_b, &mut prof_b).await, 1);
    assert_eq!(prof_a.resolve("typing"), Some(&json!("off")));
    assert_eq!(prof_b.resolve("typing"), Some(&json!("off")));
    assert_eq!(prof_b.resolve("notify"), Some(&json!("desktop")));
}

#[tokio::test]
async fn multipart_profile_round_trips_intact_across_set_push_and_get() {
    let hub = start_hub(&[]);
    let (mut conn_a, mut prof_a) = login_device(&hub, "mac", &[CAP_PREFS]).await;
    let (mut conn_b, mut prof_b) = login_device(&hub, "win", &[CAP_PREFS]).await;

    assert_eq!(prof_a.max_msg(), DEFAULT_MAX_MSG_BYTES);
    sync_get(&mut conn_a, &mut prof_a, "g0").await;
    sync_get(&mut conn_b, &mut prof_b, "g0").await;

    // Build a profile > 240 KiB (>= 4 parts at the default 64 KiB max_msg) with multi-byte UTF-8
    // characters of varying byte lengths so UTF-8 codepoints land across cut points.
    let watch: Vec<Value> = (0..9000)
        .map(|i| Value::String(format!("chän-ü€😀-{i}-{}", "x".repeat(i % 11))))
        .collect();
    let expected_watch = Value::Array(watch);

    let _ = prof_a.set("theme", Some(json!("telex")), false);
    let _ = prof_a.set(
        "aliases",
        Some(json!({"g": "/get", "shrug": "¯\\_(ツ)_/¯"})),
        false,
    );
    let set_frames = prof_a.set("watch", Some(expected_watch.clone()), false);
    assert!(
        set_frames.len() >= 4,
        "expected multi-part upload, got {} frame(s)",
        set_frames.len()
    );
    for (idx, frame) in set_frames.iter().enumerate() {
        assert!(frame.text.len() <= DEFAULT_MAX_MSG_BYTES);
        assert_eq!(
            frame.args.get("part").map(String::as_str),
            Some((idx + 1).to_string().as_str())
        );
        assert_eq!(
            frame.args.get("parts").map(String::as_str),
            Some(set_frames.len().to_string().as_str())
        );
    }

    send_set_frames(&mut conn_a, &set_frames).await;

    // Device B receives the push split across multiple frames and reassembles it intact.
    let push_frames = recv_push(&mut conn_b, &mut prof_b).await;
    assert_eq!(push_frames, set_frames.len());
    assert_eq!(prof_b.account(), prof_a.account());
    assert_eq!(prof_b.resolve("watch"), Some(&expected_watch));
    assert_eq!(
        prof_b.resolve("aliases"),
        Some(&json!({"g": "/get", "shrug": "¯\\_(ツ)_/¯"}))
    );

    // A newly connected Device C fetches the multi-part profile via op=get and reassembles it intact.
    let (mut conn_c, mut prof_c) = login_device(&hub, "linux", &[CAP_PREFS]).await;
    let get_frames = sync_get(&mut conn_c, &mut prof_c, "g-big").await;
    assert_eq!(get_frames, set_frames.len());
    assert_eq!(prof_c.account(), prof_a.account());
    assert_eq!(prof_c.resolve("watch"), Some(&expected_watch));
    assert_eq!(prof_c.effective().theme, "telex");
}

#[test]
fn split_and_reassemble_utf8_at_part_boundaries() {
    assert_eq!(PREF_KEYS, ["theme", "notify", "watch", "mouse", "typing"]);

    // Place 2-byte (ä), 3-byte (€), and 4-byte (😀) UTF-8 runes directly across every boundary.
    let text = "012ä345€678😀9".repeat(30);
    for max in [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 16, 23] {
        let effective_max = max.max(4);
        let pieces = split_text(&text, max);
        assert_eq!(pieces.join(""), text, "max={max}");
        for piece in &pieces {
            assert!(
                piece.len() <= effective_max,
                "max={max} len={}",
                piece.len()
            );
            assert!(!piece.contains('\u{FFFD}'));
        }

        let frames = part_frames(
            &Msg {
                t: "prefs".into(),
                ..Default::default()
            },
            &text,
            max,
        );
        let mut buf = PartBuf::new();
        let mut assembled = None;
        for frame in &frames {
            assembled = buf.add_msg(frame).unwrap();
        }
        assert_eq!(assembled.as_deref(), Some(text.as_str()));
        assert!(!buf.is_in_progress());
    }
}

#[test]
fn reassembly_rejects_missing_and_duplicate_parts() {
    let args = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    };

    let mut buf = PartBuf::new();

    // Missing part 1 (starts at part 2 of 3).
    assert_eq!(
        buf.add("two", &args(&[("part", "2"), ("parts", "3")])),
        Err(BadPart)
    );
    assert_eq!(buf.size(), 0);

    // Missing part 2 (part 1 of 3 followed by part 3 of 3) drops collected bytes.
    assert_eq!(
        buf.add("one", &args(&[("part", "1"), ("parts", "3")])),
        Ok(None)
    );
    assert_eq!(buf.size(), 3);
    assert_eq!(
        buf.add("three", &args(&[("part", "3"), ("parts", "3")])),
        Err(BadPart)
    );
    assert_eq!(buf.size(), 0);
    assert!(!buf.is_in_progress());

    // Duplicate non-first part (part 1, part 2, duplicate part 2) errors and clears state.
    assert_eq!(
        buf.add("one-", &args(&[("part", "1"), ("parts", "3")])),
        Ok(None)
    );
    assert_eq!(
        buf.add("two-", &args(&[("part", "2"), ("parts", "3")])),
        Ok(None)
    );
    assert_eq!(
        buf.add("two-", &args(&[("part", "2"), ("parts", "3")])),
        Err(BadPart)
    );
    assert!(!buf.is_in_progress());
    // And a trailing part 3 after the reset also fails because part 1/2 were dropped.
    assert_eq!(
        buf.add("three", &args(&[("part", "3"), ("parts", "3")])),
        Err(BadPart)
    );

    // Profile::on_get and Profile::on_push propagate BadPart cleanly without corrupting account prefs.
    let mut prof = Profile::new();
    let _ = prof.set("theme", Some(json!("amber")), false);
    assert_eq!(
        prof.on_push(&Msg {
            t: "prefs".into(),
            text: r#"{"theme":"broken"}"#.into(),
            args: args(&[("part", "2"), ("parts", "2")]),
            ..Default::default()
        }),
        Err(Error::BadPart)
    );
    assert_eq!(prof.resolve("theme"), Some(&json!("amber")));

    assert_eq!(
        prof.on_get(&Msg {
            t: "res".into(),
            rid: "g1".into(),
            ok: true,
            text: "{}".into(),
            args: args(&[("part", "3"), ("parts", "3")]),
            ..Default::default()
        }),
        Err(Error::BadPart)
    );
    assert_eq!(prof.resolve("theme"), Some(&json!("amber")));
}

#[test]
fn config_serialization_coexists_with_secrets_and_holds_no_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let store = MemoryKeyStore::default();
    let (mut secrets, mut blob) = Secrets::with_store(dir.path(), &store).unwrap();
    blob.session = "super-secret-session-token".into();
    blob.token = "super-secret-guest-token".into();
    blob.e2e_priv = "super-secret-e2e-priv".into();
    secrets.save(&blob).unwrap();

    let config_path = dir.path().join("config.json");
    let mut config_obj: serde_json::Map<String, Value> =
        serde_json::from_str(&fs::read_to_string(&config_path).unwrap()).unwrap();

    let mut prof = Profile::new();
    let _ = prof.on_get(&Msg {
        t: "res".into(),
        rid: "g1".into(),
        ok: true,
        text: r#"{"notify":"desktop","watch":["ops"],"archive":{"ops":"90d"}}"#.into(),
        ..Default::default()
    });
    prof.set("theme", Some(json!("amber")), true);
    prof.set_unsynced("mouse", Some(json!("off")));
    prof.write_to_config_map(&mut config_obj);

    let text = serde_json::to_string_pretty(&config_obj).unwrap();
    fs::write(&config_path, &text).unwrap();

    for secret in [&blob.session, &blob.token, &blob.e2e_priv] {
        assert!(!text.contains(secret));
    }

    let reloaded = Profile::from_config_json(&fs::read_to_string(&config_path).unwrap()).unwrap();
    assert_eq!(reloaded, prof);
    assert_eq!(reloaded.resolve("theme"), Some(&json!("amber")));
    assert_eq!(reloaded.resolve("mouse"), Some(&json!("off")));
    assert_eq!(reloaded.resolve("notify"), Some(&json!("desktop")));
    assert_eq!(reloaded.resolve("archive"), Some(&json!({"ops": "90d"})));
    assert_eq!(reloaded.unsynced(), &["mouse".to_owned()]);

    // Secrets store still opens cleanly from the combined config.json.
    let (_, recovered_blob) = Secrets::with_store(dir.path(), &store).unwrap();
    assert!(recovered_blob == blob);

    // Direct first_sync check with plain override (nothing unsynced -> changed == false).
    let (acct, dev, changed) = first_sync(reloaded.account(), reloaded.device(), &[], None);
    assert!(!changed);
    assert_eq!(&acct, reloaded.account());
    assert_eq!(&dev, reloaded.device());
}
