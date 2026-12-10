use bch_core::{
    archive::Archive,
    keys::KeyRing,
    proto::{ChanInfo, Msg},
    secrets::{FileKeyStore, KeyStore, MemoryKeyStore, SecretBlob, Secrets},
};
use std::{fs, io::Write, path::Path};

#[test]
fn device_state_survives_restart_and_quarantines_wrong_key() {
    let dir = tempfile::tempdir().unwrap();
    let store = MemoryKeyStore::default();
    let (mut secrets, mut blob) = Secrets::with_store(dir.path(), &store).unwrap();
    blob.session = "fixture-session".into();
    let archive_key = blob.archive_key_or_create().unwrap();
    let mut keys = KeyRing::new();
    keys.update_channel(ChanInfo {
        name: "vault".into(),
        uid: "fixture.1".into(),
        e2e: true,
        epoch: 7,
        ..Default::default()
    });
    keys.store("vault", 6, [6; 32]);
    keys.store("vault", 7, [7; 32]);
    keys.to_blob(&mut blob).unwrap();
    secrets.save(&blob).unwrap();
    let config_text = fs::read_to_string(dir.path().join("config.json")).unwrap();
    for secret in [
        &blob.session,
        &blob.e2e_priv,
        &blob.e2e_keys["vault|fixture.1"][&7],
        &blob.archive_key,
    ] {
        assert!(!config_text.contains(secret));
    }
    let config: serde_json::Value = serde_json::from_str(&config_text).unwrap();
    let id = config["secrets_id"].as_str().unwrap();
    assert_eq!(config.as_object().unwrap().len(), 2);
    let (_, mut recovered) = Secrets::with_store(dir.path(), &store).unwrap();
    assert!(blob == recovered);
    assert_eq!(recovered.archive_key_or_create().unwrap(), archive_key);
    let restored = KeyRing::from_blob(&recovered).unwrap();
    assert_eq!(restored.public_key(), keys.public_key());
    assert_eq!(restored.chan_key("vault", 6), Some(&[6; 32]));
    assert_eq!(restored.latest("vault"), Some((7, &[7; 32])));

    let wrong_store = MemoryKeyStore::default();
    wrong_store.set(id, &[42; 32]).unwrap();
    let (state, empty) = Secrets::with_store(dir.path(), &wrong_store).unwrap();
    assert!(empty == SecretBlob::default());
    assert_eq!(state.notes.len(), 1);
    assert!(!dir.path().join("secrets.bin").exists());
    assert!(fs::read_dir(dir.path()).unwrap().any(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("secrets.bin.unreadable-")
    }));
}

#[test]
fn file_backend_uses_private_permissions() {
    let dir = tempfile::tempdir().unwrap();
    let file = FileKeyStore::new(dir.path());
    file.set("test", &[42; 32]).unwrap();
    assert_eq!(file.get("test").unwrap(), Some([42; 32]));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(dir.path().join("secrets.key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    file.delete("test").unwrap();
    assert_eq!(file.get("test").unwrap(), None);
}

const FP: &str = "0123456789abcdef";
const JAN: i64 = 1_704_067_200_000;
const FEB: i64 = 1_706_745_600_000;

fn frame(id: i64, ts: i64) -> Msg {
    Msg {
        t: "msg".into(),
        ch: "con".into(),
        id,
        ts,
        text: format!("message {id}"),
        ..Default::default()
    }
}

#[test]
fn archive_round_trip_and_tail_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let mut archive = Archive::open(dir.path(), FP, "", [7; 32]).unwrap();
    archive.bind("con", "first").unwrap();
    assert!(
        archive
            .add("con", "channel", true, &frame(2, JAN + 1))
            .unwrap()
    );
    assert!(archive.add("con", "channel", true, &frame(1, JAN)).unwrap());
    assert!(!archive.add("con", "channel", true, &frame(1, FEB)).unwrap());
    assert!(
        !archive
            .add(
                "con",
                "channel",
                true,
                &Msg {
                    t: "keyshare".into(),
                    ..frame(3, JAN)
                }
            )
            .unwrap()
    );
    drop(archive);

    let path = dir
        .path()
        .join("archive")
        .join(FP)
        .join("con%/2024-01.bcha");
    fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(&[0, 0, 0, 60, 1, 2])
        .unwrap();
    let mut archive = Archive::open(dir.path(), FP, "", [7; 32]).unwrap();
    assert_eq!(
        archive.read("con").unwrap(),
        (vec![frame(1, JAN), frame(2, JAN + 1)], false)
    );
    assert!(
        archive
            .add("con", "channel", true, &frame(3, JAN + 2))
            .unwrap()
    );
    assert!(archive.add("con", "channel", true, &frame(4, FEB)).unwrap());
    archive.tombstone("con", &[2]).unwrap();
    archive.sweep("con", "forever", FEB).unwrap();
    assert_eq!(
        archive.read("con").unwrap(),
        (vec![frame(1, JAN), frame(3, JAN + 2), frame(4, FEB)], false)
    );
    assert_eq!(archive.last_id("con").unwrap(), 4);
    assert_eq!(archive.list().unwrap()[0].uid, "first");
    archive.sweep("con", "30d", FEB + 30 * 86_400_000).unwrap();
    assert_eq!(archive.read("con").unwrap(), (vec![frame(4, FEB)], false));
    archive.bind("con", "second").unwrap();
    assert_eq!(archive.last_id("con").unwrap(), 0);
    archive.sweep("con", "off", FEB).unwrap();
    assert!(archive.list().unwrap().is_empty());
}

#[test]
fn damaged_archive_month_is_preserved() {
    let dir = tempfile::tempdir().unwrap();
    let mut archive = Archive::open(dir.path(), FP, "", [7; 32]).unwrap();
    archive
        .add("con", "channel", false, &frame(1, JAN))
        .unwrap();
    drop(archive);
    let path = dir
        .path()
        .join("archive")
        .join(FP)
        .join("con%/2024-01.bcha");
    let mut data = fs::read(&path).unwrap();
    data[20] ^= 1;
    fs::write(&path, &data).unwrap();
    let mut archive = Archive::open(dir.path(), FP, "", [7; 32]).unwrap();
    assert_eq!(archive.read("con").unwrap(), (vec![], true));
    assert!(
        archive
            .add("con", "channel", false, &frame(2, JAN))
            .is_err()
    );
    archive.sweep("con", "30d", FEB + 30 * 86_400_000).unwrap();
    assert_eq!(fs::read(path).unwrap(), data);
}

#[test]
fn reads_go_written_archive() {
    let dir = tempfile::tempdir().unwrap();
    let hub = dir.path().join("archive").join(FP).join("con%");
    fs::create_dir_all(&hub).unwrap();
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/go-archive/archive");
    fs::copy(fixture.join("key.id"), dir.path().join("archive/key.id")).unwrap();
    for name in ["index.json", "2024-01.bcha", "2024-02.bcha", "deleted.bcha"] {
        fs::copy(fixture.join(FP).join("con%").join(name), hub.join(name)).unwrap();
    }
    let mut archive = Archive::open(dir.path(), FP, "", [0; 32]).unwrap();
    let (messages, damaged) = archive.read("CON").unwrap();
    assert!(!damaged);
    assert_eq!(
        messages.iter().map(|msg| msg.id).collect::<Vec<_>>(),
        vec![1, 3]
    );
    assert_eq!(messages[0].text, "hello from Go");
    assert_eq!(messages[1].name, "hello.txt");
    assert_eq!(messages[1].epoch, 3);
    let list = archive.list().unwrap();
    assert_eq!(list[0].uid, "fixture.1");
    assert!(list[0].e2e);
    assert_eq!(archive.last_id("con").unwrap(), 3);
}

#[test]
fn archive_preserves_reply_target_on_messages_only() {
    let dir = tempfile::tempdir().unwrap();
    let mut archive = Archive::open(dir.path(), FP, "", [9; 32]).unwrap();
    let target = frame(10, JAN);
    let reply = Msg {
        re: 10,
        ..frame(11, JAN + 1)
    };
    let file = Msg {
        t: "file".into(),
        ch: "con".into(),
        id: 12,
        re: 10,
        ts: JAN + 2,
        name: "note.txt".into(),
        fid: "deadbeef01020304".into(),
        ..Default::default()
    };
    assert!(archive.add("con", "channel", false, &target).unwrap());
    assert!(archive.add("con", "channel", false, &reply).unwrap());
    assert!(archive.add("con", "channel", false, &file).unwrap());
    drop(archive);

    let mut archive = Archive::open(dir.path(), FP, "", [9; 32]).unwrap();
    let (messages, damaged) = archive.read("con").unwrap();
    assert!(!damaged);
    assert_eq!(messages.len(), 3);
    assert_eq!(messages[0].re, 0);
    assert_eq!(messages[1].re, 10);
    assert_eq!(messages[2].re, 0);
}
