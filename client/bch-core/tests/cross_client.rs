mod common;

use bch_core::{
    client::{Client, Event, Message},
    conn::Conn,
    proto::{Auth, Msg},
    secrets::MemoryKeyStore,
};
use common::Hub;
use std::{
    collections::VecDeque,
    fmt::Debug,
    future::Future,
    io::{Read, Write},
    path::Path,
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};
use tokio::{
    sync::mpsc,
    time::{sleep, timeout},
};

const WAIT: Duration = Duration::from_secs(10);
static HUB_TEST: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct GoClient {
    child: Child,
    stdout: Arc<Mutex<VecDeque<u8>>>,
    stderr: Arc<Mutex<VecDeque<u8>>>,
}

fn capture(mut pipe: impl Read + Send + 'static) -> Arc<Mutex<VecDeque<u8>>> {
    let bytes = Arc::new(Mutex::new(VecDeque::new()));
    let output = bytes.clone();
    thread::spawn(move || {
        let mut buf = [0; 4096];
        while let Ok(n) = pipe.read(&mut buf) {
            if n == 0 {
                break;
            }
            let mut output = output.lock().unwrap();
            output.extend(&buf[..n]);
            let excess = output.len().saturating_sub(32 * 1024);
            output.drain(..excess);
        }
    });
    bytes
}

fn plain(output: &Mutex<VecDeque<u8>>) -> String {
    let mut output = output.lock().unwrap();
    let mut bytes = output.make_contiguous().iter().copied();
    let mut plain = Vec::new();
    while let Some(byte) = bytes.next() {
        match byte {
            0x1b => {
                if bytes.next() == Some(b'[') {
                    // The classic TUI emits CSI sequences and two-byte cursor escapes.
                    for byte in bytes.by_ref() {
                        if (0x40..=0x7e).contains(&byte) {
                            break;
                        }
                    }
                }
            }
            b'\r' | 7 => {}
            _ => plain.push(byte),
        }
    }
    String::from_utf8_lossy(&plain).into_owned()
}

impl GoClient {
    fn start(hub: &Hub, dir: &Path) -> Self {
        Self::start_command(hub, dir, Command::new(common::binary().unwrap()))
    }

    fn start_command(hub: &Hub, dir: &Path, mut command: Command) -> Self {
        let mut child = command
            .args(["-classic", "-dir"])
            .arg(dir)
            .args([
                "-hub",
                &hub.addr(),
                "-user",
                "owner",
                "-name",
                "go-tui",
                "-auto=-1",
            ])
            .env("BCH_SECRETS", "file")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = capture(child.stdout.take().unwrap());
        let stderr = capture(child.stderr.take().unwrap());
        Self {
            child,
            stdout,
            stderr,
        }
    }

    fn input(&mut self, line: &str) {
        if let Err(err) = writeln!(self.child.stdin.as_mut().unwrap(), "{line}") {
            panic!("Go stdin: {err}\n{}", self.recent());
        }
    }

    fn recent(&self) -> String {
        format!(
            "Go stdout:\n{}\nGo stderr:\n{}",
            plain(&self.stdout)
                .lines()
                .filter(|line| !line.split_whitespace().any(is_recovery_code))
                .collect::<Vec<_>>()
                .join("\n"),
            plain(&self.stderr)
        )
    }

    async fn within<T>(&self, description: &str, future: impl Future<Output = T>) -> T {
        timeout(WAIT, future)
            .await
            .unwrap_or_else(|_| panic!("Timed out waiting for {description}\n{}", self.recent()))
    }

    async fn call<T, E: Debug>(
        &self,
        description: &str,
        future: impl Future<Output = Result<T, E>>,
    ) -> T {
        self.within(description, future)
            .await
            .unwrap_or_else(|err| panic!("{description}: {err:?}\n{}", self.recent()))
    }

    async fn until(&self, description: &str, ready: impl Fn() -> bool) {
        self.within(description, async {
            while !ready() {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
    }

    async fn expect(&self, text: &str) {
        self.until(text, || {
            plain(&self.stdout).contains(text) || plain(&self.stderr).contains(text)
        })
        .await;
    }

    async fn event<T>(
        &self,
        events: &mut mpsc::Receiver<Event>,
        description: &str,
        select: impl Fn(Event) -> Option<T>,
    ) -> T {
        self.within(description, async {
            while let Some(event) = events.recv().await {
                if let Event::Error { code, text } = &event {
                    panic!("Rust client: {code}: {text}\n{}", self.recent());
                }
                if let Some(result) = select(event) {
                    return result;
                }
            }
            panic!(
                "Rust session stopped waiting for {description}\n{}",
                self.recent()
            );
        })
        .await
    }

    async fn message(&self, events: &mut mpsc::Receiver<Event>, room: &str, body: &str) -> Message {
        self.event(events, body, |event| match event {
            Event::Message { ch, msg } if ch == room && msg.text == body && !msg.held => Some(msg),
            _ => None,
        })
        .await
    }
}

impl Drop for GoClient {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[tokio::test]
async fn rust_account_export_restores_through_go_terminal() {
    let _guard = HUB_TEST.lock().await;
    let hub = Hub::start(&[]).unwrap();
    let go_dir = tempfile::tempdir().unwrap();
    let source = tempfile::tempdir().unwrap();
    let restored = tempfile::tempdir().unwrap();
    let files = tempfile::tempdir().unwrap();
    let mut go = GoClient::start(&hub, go_dir.path());
    go.expect("password for owner@").await;
    go.input(&hub.password);
    go.expect("connected · owner@").await;
    const USER: &str = "rust-export";
    const PASSWORD: &str = "cross-client-password";
    go.input(&format!("/admin useradd {USER} {PASSWORD}"));
    go.expect("created rust-export").await;

    let (rust, mut events) =
        Client::start_with_store(source.path(), Arc::new(MemoryKeyStore::default()));
    go.call("configure hub", rust.set_hub(hub.addr(), None))
        .await;
    go.call("sign in", rust.sign_in(USER, PASSWORD)).await;
    go.call("send message", rust.send("general", "saved by Rust"))
        .await;
    go.message(&mut events, "general", "saved by Rust").await;
    let attachment = files.path().join("attachment.bin");
    let bytes = vec![7; 128 * 1024];
    std::fs::write(&attachment, &bytes).unwrap();
    go.call("upload attachment", rust.upload("general", &attachment))
        .await;

    let zip = files.path().join("account.zip");
    assert_eq!(
        go.call("export account", rust.export_account(&zip)).await,
        zip
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&zip).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let original = std::fs::read(&zip).unwrap();
    let err = go
        .within("refuse existing destination", rust.export_account(&zip))
        .await
        .unwrap_err();
    assert!(
        matches!(err, bch_core::client::Error::Io(err) if err.kind() == std::io::ErrorKind::AlreadyExists)
    );
    assert_eq!(std::fs::read(&zip).unwrap(), original);
    assert_eq!(std::fs::read_dir(files.path()).unwrap().count(), 2);
    go.call("stop source session", rust.shutdown()).await;

    // Delete the original account over the wire so restore can reuse its name
    // on the same hub, which still has the original export signing key.
    let mut wire = go
        .call("connect original account", Conn::connect(hub.addr(), None))
        .await;
    go.call(
        "log in original account",
        wire.login(&Msg {
            t: "hello".into(),
            v: 3,
            device: "test".into(),
            auth: Some(Auth {
                user: USER.into(),
                pass: PASSWORD.into(),
                ..Default::default()
            }),
            ..Default::default()
        }),
    )
    .await;
    go.call(
        "delete original account",
        wire.send(&Msg {
            t: "cmd".into(),
            rid: "delete".into(),
            name: "deleteaccount".into(),
            args: [("confirm".into(), USER.into())].into(),
            ..Default::default()
        }),
    )
    .await;
    go.within("account deletion reply", async {
        loop {
            let reply = wire.recv().await.unwrap();
            if reply.rid == "delete" {
                assert!(reply.ok, "{}", reply.text);
                break;
            }
        }
    })
    .await;

    go.input(&format!("/admin restore {}", zip.display()));
    go.expect("restored rust-export (user) · 2 messages · 1 files")
        .await;
    let audit = std::fs::read_to_string(hub.dir.join("audit.jsonl")).unwrap();
    assert!(audit.contains("\"detail\":\"verified, 2 messages, 1 files"));
    let (rust, mut events) =
        Client::start_with_store(restored.path(), Arc::new(MemoryKeyStore::default()));
    go.call("configure restored client", rust.set_hub(hub.addr(), None))
        .await;
    go.call(
        "log in with restored password",
        rust.sign_in(USER, PASSWORD),
    )
    .await;
    go.message(&mut events, "general", "saved by Rust").await;
    let message = go.message(&mut events, "general", "attachment.bin").await;
    let saved = go
        .call(
            "download restored attachment",
            rust.download("general", message.id, restored.path()),
        )
        .await;
    assert_eq!(std::fs::read(saved).unwrap(), bytes);
    go.call("stop restored session", rust.shutdown()).await;
}

// The Go terminal uses helper executables on macOS and Linux. Put fakes on
// its PATH so neither client opens the host clipboard.
#[cfg(unix)]
#[tokio::test]
async fn clipboard_sync_between_classic_tui_and_rust() {
    use bch_core::client::{ClientConfig, Clipboard};
    use std::{
        env, fs,
        os::unix::fs::PermissionsExt,
        sync::atomic::{AtomicUsize, Ordering::Relaxed},
    };

    #[derive(Default)]
    struct FakeClipboard {
        text: Mutex<Option<String>>,
        reads: AtomicUsize,
    }
    impl Clipboard for FakeClipboard {
        fn read_text(&self) -> Result<Option<String>, String> {
            self.reads.fetch_add(1, Relaxed);
            Ok(self.text.lock().unwrap().clone())
        }

        fn write_text(&self, text: String) -> Result<(), String> {
            *self.text.lock().unwrap() = Some(text);
            Ok(())
        }
    }

    let _guard = HUB_TEST.lock().await;
    let hub = Hub::start(&["-max-msg", "1"]).unwrap();
    let go_dir = tempfile::tempdir().unwrap();
    let rust_dir = tempfile::tempdir().unwrap();
    let helpers = tempfile::tempdir().unwrap();
    let go_clip = helpers.path().join("clipboard");
    for (name, script) in [
        ("pbpaste", "#!/bin/sh\ncat \"$BCH_TEST_CLIP\"\n"),
        ("wl-paste", "#!/bin/sh\ncat \"$BCH_TEST_CLIP\"\n"),
        ("pbcopy", "#!/bin/sh\ncat > \"$BCH_TEST_CLIP\"\n"),
        ("wl-copy", "#!/bin/sh\ncat > \"$BCH_TEST_CLIP\"\n"),
    ] {
        let path = helpers.path().join(name);
        fs::write(&path, script).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let path = env::join_paths(
        [helpers.path().to_owned()]
            .into_iter()
            .chain(env::split_paths(&env::var_os("PATH").unwrap())),
    )
    .unwrap();
    let mut command = Command::new(common::binary().unwrap());
    command.env("PATH", path).env("BCH_TEST_CLIP", &go_clip);
    let mut go = GoClient::start_command(&hub, go_dir.path(), command);
    go.expect("password for owner@").await;
    go.input(&hub.password);
    go.expect("connected · owner@").await;

    let fake = Arc::new(FakeClipboard::default());
    let (rust, mut events) = Client::start_with_clipboard(
        rust_dir.path(),
        fake.clone(),
        Some(Arc::new(MemoryKeyStore::default())),
    );
    assert!(!rust.config().await.unwrap().clip_sync);
    rust.set_clipboard_sync(true).await.unwrap();
    assert!(ClientConfig::load(rust_dir.path()).unwrap().clip_sync);
    sleep(Duration::from_millis(1650)).await;
    assert_eq!(
        fake.reads.load(Relaxed),
        0,
        "offline sync read the clipboard"
    );
    rust.set_clipboard_sync(false).await.unwrap();
    go.call("configure Rust hub", rust.set_hub(hub.addr(), None))
        .await;
    go.call(
        "sign in as the same user",
        rust.sign_in("owner", &hub.password),
    )
    .await;

    fs::write(&go_clip, "from Go → Rust\n").unwrap();
    go.input("/clip push");
    go.event(&mut events, "pending clipboard", |event| match event {
        Event::Clipboard {
            pending: true,
            status,
        } if status.contains("go-tui sent") => Some(()),
        _ => None,
    })
    .await;
    sleep(Duration::from_millis(1650)).await;
    assert_eq!(
        fake.reads.load(Relaxed),
        0,
        "disabled sync read the clipboard"
    );
    assert!(fake.text.lock().unwrap().is_none());
    rust.pull_clipboard().await.unwrap();
    assert_eq!(
        fake.text.lock().unwrap().as_deref(),
        Some("from Go → Rust\n")
    );

    fake.write_text("é".repeat(513)).unwrap();
    assert!(
        rust.push_clipboard()
            .await
            .unwrap_err()
            .to_string()
            .contains("1024 bytes")
    );
    fake.write_text("manual → Go".into()).unwrap();
    rust.push_clipboard().await.unwrap();
    go.expect("pushed its clipboard").await;
    go.input("/clip pull");
    go.until("Go applied Rust's manual clipboard", || {
        fs::read_to_string(&go_clip).is_ok_and(|text| text == "manual → Go")
    })
    .await;

    rust.set_clipboard_sync(true).await.unwrap();
    go.input("/clip on");
    go.expect("clipboard sync ON").await;
    fake.write_text("automatic → Go".into()).unwrap();
    go.until("Go applied Rust's automatic clipboard", || {
        fs::read_to_string(&go_clip).is_ok_and(|text| text == "automatic → Go")
    })
    .await;

    fs::write(&go_clip, "automatic → Rust").unwrap();
    go.until("Rust applied Go's automatic clipboard", || {
        fake.text.lock().unwrap().as_deref() == Some("automatic → Rust")
    })
    .await;
    let reads = fake.reads.load(Relaxed);
    go.until("Rust polled the received clipboard", || {
        fake.reads.load(Relaxed) > reads
    })
    .await;
    rust.set_clipboard_sync(false).await.unwrap();
    let reads = fake.reads.load(Relaxed);
    sleep(Duration::from_millis(1650)).await;
    assert_eq!(
        fake.reads.load(Relaxed),
        reads,
        "polling continued after disabling sync"
    );
    let mut sent = 0;
    while let Ok(event) = events.try_recv() {
        if matches!(event, Event::Clipboard { status, .. } if status.starts_with("Clipboard sent"))
        {
            sent += 1;
        }
    }
    assert_eq!(
        sent, 2,
        "Rust echoed a received clipboard or resent its own"
    );
    assert!(rust.history("general").await.unwrap().is_empty());
    rust.shutdown().await.unwrap();
}

fn is_recovery_code(word: &str) -> bool {
    word.len() == 69
        && word.split('-').all(|group| {
            group.len() == 4
                && group
                    .bytes()
                    .all(|byte| b"0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(&byte))
        })
}

#[tokio::test]
async fn classic_tui_and_rust_client_interoperate() {
    let _guard = HUB_TEST.lock().await;
    let hub = Hub::start(&[]).unwrap();
    let go_dir = tempfile::tempdir().unwrap();
    let rust_dir = tempfile::tempdir().unwrap();
    let files = tempfile::tempdir().unwrap();
    let mut go = GoClient::start(&hub, go_dir.path());
    // The password scanner can read ahead, so send it before any TUI input.
    go.expect("password for owner@").await;
    go.input(&hub.password);
    go.expect("connected · owner@").await;
    go.input("/admin useradd rust-peer cross-client-password");
    go.expect("created rust-peer").await;
    go.input("/admin set allow_user_channels on");
    go.expect("settings updated").await;

    let (rust, mut events) =
        Client::start_with_store(rust_dir.path(), Arc::new(MemoryKeyStore::default()));
    go.call("configure Rust hub", rust.set_hub(hub.addr(), None))
        .await;
    go.call(
        "sign in Rust peer",
        rust.sign_in("rust-peer", "cross-client-password"),
    )
    .await;

    go.input("/create wire-plain");
    go.expect("created #wire-plain").await;
    go.input("/add rust-peer");
    go.expect("added rust-peer to #wire-plain").await;
    go.event(
        &mut events,
        "Rust plain-room membership",
        |event| match event {
            Event::Channels(channels)
                if channels.iter().any(|ch| ch.name == "wire-plain" && !ch.e2e) =>
            {
                Some(())
            }
            _ => None,
        },
    )
    .await;

    go.input("hello from cooked Go");
    let message = go
        .message(&mut events, "wire-plain", "hello from cooked Go")
        .await;
    assert_eq!(message.from, "owner");
    go.call(
        "send Rust plaintext",
        rust.send("wire-plain", "hello from Rust"),
    )
    .await;
    go.expect("hello from Rust").await;

    let source = files.path().join("go.bin");
    let go_bytes = b"Go bytes\0\xff";
    std::fs::write(&source, go_bytes).unwrap();
    go.input(&format!("/send {}", source.display()));
    let message = go.message(&mut events, "wire-plain", "go.bin").await;
    assert_eq!(message.from, "owner");
    let saved = go
        .call(
            "download Go upload",
            rust.download("wire-plain", message.id, rust_dir.path()),
        )
        .await;
    assert_eq!(std::fs::read(saved).unwrap(), go_bytes);

    go.call("create Rust vault", rust.create_channel("rust-vault", true))
        .await;
    let invite = go
        .call(
            "invite Go to Rust vault",
            rust.invite("rust-vault", Default::default()),
        )
        .await;
    go.input(&format!("/join {invite}"));
    go.expect("joined #rust-vault").await;
    go.expect("channel key received for #rust-vault").await;
    go.call(
        "send Rust ciphertext",
        rust.send("rust-vault", "sealed hello from Rust"),
    )
    .await;
    go.expect("sealed hello from Rust").await;

    for (room, name, bytes, sealed) in [
        (
            "rust-vault",
            "sealed.bin",
            b"sealed Rust bytes\0\xfe".as_slice(),
            true,
        ),
        (
            "wire-plain",
            "rust.bin",
            b"Rust bytes\0\xfd".as_slice(),
            false,
        ),
    ] {
        let source = files.path().join(name);
        std::fs::write(&source, bytes).unwrap();
        let upload = go
            .call("upload Rust file", rust.upload(room, &source))
            .await;
        assert_eq!(upload.name != name, sealed);
        let message = go.message(&mut events, room, name).await;
        assert_eq!(message.fid, upload.fid);
        // For the plain file, switch back so the TUI renders the attachment.
        if !sealed {
            go.input("/c wire-plain");
        }
        go.expect(&format!("#{} 📎 {name}", message.id)).await;
        go.input(&format!("/get {}", message.id));
        let saved = go_dir.path().join("inbox").join(room).join(name);
        go.until(name, || saved.is_file()).await;
        assert_eq!(std::fs::read(saved).unwrap(), bytes);
    }

    go.input("/create go-vault e2e=on");
    go.expect("created #go-vault").await;
    assert!(
        !go.call("inspect Rust keys before joining", rust.key_status())
            .await
            .iter()
            .any(|(room, _)| room == "go-vault")
    );
    go.input("/add rust-peer");
    go.expect("added rust-peer to #go-vault").await;
    go.input("sealed hello from Go");
    let message = go
        .message(&mut events, "go-vault", "sealed hello from Go")
        .await;
    assert_eq!(message.from, "owner");
    assert_eq!(message.epoch, 1);
    assert!(
        go.call("inspect received Go key", rust.key_status())
            .await
            .contains(&("go-vault".into(), 1))
    );
    go.call("shut down Rust session", rust.shutdown()).await;
}

#[tokio::test]
async fn key_backups_restore_in_both_clients_with_the_source_offline() {
    let _guard = HUB_TEST.lock().await;
    let hub = Hub::start(&[]).unwrap();
    let go_source = tempfile::tempdir().unwrap();
    let go_target = tempfile::tempdir().unwrap();
    let rust_dir = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryKeyStore::default());
    let mut go = GoClient::start(&hub, go_source.path());
    go.expect("password for owner@").await;
    go.input(&hub.password);
    go.expect("connected · owner@").await;
    go.input("/create go-backup-vault e2e=on");
    go.expect("created #go-backup-vault").await;
    go.input("message sealed by Go");
    go.expect("message sealed by Go").await;
    go.input("/e2e backup on");
    go.expect("e2e key backup enabled").await;
    let output = plain(&go.stdout);
    let code = output
        .split_once("It is shown once.")
        .and_then(|(_, after)| after.split_whitespace().find(|word| is_recovery_code(word)))
        .expect("Go did not display a grouped recovery code");
    drop(go);

    let (rust, mut events) = Client::start_with_store(rust_dir.path(), store.clone());
    rust.set_hub(hub.addr(), None).await.unwrap();
    rust.sign_in("owner", &hub.password).await.unwrap();
    timeout(WAIT, async {
        loop {
            if let Event::Message { ch, msg } = events.recv().await.unwrap()
                && ch == "go-backup-vault"
                && msg.held
            {
                break;
            }
        }
    })
    .await
    .expect("Rust never received held Go ciphertext");
    assert!(!rust.key_backup_status().await.unwrap().sync_enabled);
    let typed = code
        .to_ascii_lowercase()
        .replace('0', "o")
        .replace('1', "l");
    assert_eq!(rust.key_backup_restore(&typed).await.unwrap(), 1);
    let history = rust.history("go-backup-vault").await.unwrap();
    assert!(
        history
            .iter()
            .any(|msg| !msg.held && msg.text == "message sealed by Go")
    );
    assert!(rust.key_backup_status().await.unwrap().sync_enabled);
    rust.key_backup_disable().await.unwrap();
    let off = rust.key_backup_status().await.unwrap();
    assert!(!off.enabled);
    assert!(
        rust.key_status()
            .await
            .unwrap()
            .contains(&("go-backup-vault".into(), 1))
    );

    let (_, cancelled) = rust.key_backup_enable().await.unwrap();
    drop(cancelled);
    assert!(!rust.key_backup_status().await.unwrap().enabled);
    let (code, upload) = rust.key_backup_enable().await.unwrap();
    upload.await.unwrap();
    rust.shutdown().await.unwrap();
    let (rust, _events) = Client::start_with_store(rust_dir.path(), store);
    timeout(WAIT, async {
        loop {
            match rust.key_backup_status().await {
                Ok(status) => {
                    assert!(status.sync_enabled);
                    break;
                }
                Err(bch_core::client::Error::Disconnected) => {
                    sleep(Duration::from_millis(20)).await
                }
                Err(err) => panic!("backup status after restart: {err}"),
            }
        }
    })
    .await
    .expect("Rust did not reconnect");
    // A new channel after enable and restart exercises event-driven merge writes.
    rust.create_channel("rust-backup-vault", true)
        .await
        .unwrap();
    rust.send("rust-backup-vault", "message sealed by Rust")
        .await
        .unwrap();
    let initial = off.revision + 1;
    timeout(WAIT, async {
        loop {
            if rust.key_backup_status().await.unwrap().revision > initial {
                break;
            }
            sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .expect("Rust did not sync the new channel key");
    rust.shutdown().await.unwrap();

    let mut go = GoClient::start(&hub, go_target.path());
    go.expect("password for owner@").await;
    go.input(&hub.password);
    go.expect("connected · owner@").await;
    go.input("/e2e backup restore");
    go.expect("recovery code:").await;
    go.input(&code);
    go.expect("restored 2 channel key(s)").await;
    go.input("/c rust-backup-vault");
    go.expect("message sealed by Rust").await;
}

#[tokio::test]
async fn peer_rooms_exchange_messages_files_and_archive_history() {
    let _guard = HUB_TEST.lock().await;
    let hub = Hub::start(&[]).unwrap();
    let go_dir = tempfile::tempdir().unwrap();
    let rust_dir = tempfile::tempdir().unwrap();
    let files = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryKeyStore::default());
    let mut go = GoClient::start(&hub, go_dir.path());
    go.expect("password for owner@").await;
    go.input(&hub.password);
    go.expect("connected · owner@").await;
    go.input("/admin useradd rust-peer cross-client-password");
    go.expect("created rust-peer").await;
    go.input("/admin set allow_user_channels on");
    go.expect("settings updated").await;
    let (rust, mut events) = Client::start_with_store(rust_dir.path(), store.clone());
    go.call("configure Rust hub", rust.set_hub(hub.addr(), None))
        .await;
    go.call(
        "sign in Rust peer",
        rust.sign_in("rust-peer", "cross-client-password"),
    )
    .await;
    let rooms = [("peers-plain", false), ("peers-vault", true)];
    let mut downloaded = Vec::new();
    for (room, sealed) in rooms {
        go.call(
            "create peer room",
            rust.create_channel_with_storage(room, sealed, true),
        )
        .await;
        let invite = go
            .call(
                "invite Go to peer room",
                rust.invite(room, Default::default()),
            )
            .await;
        go.input(&format!("/join {invite}"));
        go.expect(&format!("joined #{room}")).await;
        if sealed {
            go.expect(&format!("channel key received for #{room}"))
                .await;
        }
        let text = format!("hello from Go in {room}");
        go.input(&text);
        assert_eq!(
            go.message(&mut events, room, &text).await.epoch,
            i64::from(sealed)
        );
        let text = format!("hello from Rust in {room}");
        go.call("Rust peer message", rust.send(room, &text)).await;
        go.expect(&text).await;

        let go_name = format!("{room}-go.bin");
        let source = files.path().join(&go_name);
        let go_bytes = b"peer Go bytes\0\xff";
        std::fs::write(&source, go_bytes).unwrap();
        go.input(&format!("/send {}", source.display()));
        let offer = go.message(&mut events, room, &go_name).await;
        assert_eq!(offer.from, "owner");
        let saved = go
            .call(
                "Rust fetches Go peer file",
                rust.download(room, offer.id, rust_dir.path()),
            )
            .await;
        assert_eq!(std::fs::read(saved).unwrap(), go_bytes);
        downloaded.push((room, offer.id));

        let rust_name = format!("{room}-rust.bin");
        let source = files.path().join(&rust_name);
        let rust_bytes = b"peer Rust bytes\0\xfe";
        std::fs::write(&source, rust_bytes).unwrap();
        let sent = go
            .call("Rust offers peer file", rust.upload(room, &source))
            .await;
        let offer = go.message(&mut events, room, &rust_name).await;
        assert_eq!(offer.fid, sent.fid);
        assert_eq!(sent.name != rust_name, sealed);
        go.expect(&format!("#{} 📎 {rust_name}", offer.id)).await;
        go.input(&format!("/get {}", offer.id));
        let saved = go_dir.path().join("inbox").join(room).join(rust_name);
        go.until("Go saves Rust peer file", || saved.is_file())
            .await;
        assert_eq!(std::fs::read(saved).unwrap(), rust_bytes);
    }

    go.call("shut down Rust session", rust.shutdown()).await;
    for (room, _) in rooms {
        go.input(&format!("/c {room}"));
        let text = format!("written by Go while Rust is offline in {room}");
        go.input(&text);
        go.expect(&text).await;
    }
    let (rust, mut events) = Client::start_with_store(rust_dir.path(), store.clone());
    for (room, _) in rooms {
        let text = format!("written by Go while Rust is offline in {room}");
        go.within("Rust catches up from Go", async {
            loop {
                if rust
                    .history(room)
                    .await
                    .unwrap()
                    .iter()
                    .any(|msg| msg.text == text && msg.hist && !msg.held)
                {
                    return;
                }
                if let Ok(Event::Error { code, text }) = events.try_recv() {
                    panic!("{code}: {text}");
                }
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
    }
    go.input("/c peers-plain");
    let source = files.path().join("only-go.bin");
    std::fs::write(&source, b"only Go has these bytes").unwrap();
    go.input(&format!("/send {}", source.display()));
    let unavailable = go.message(&mut events, "peers-plain", "only-go.bin").await;
    drop(go);
    timeout(WAIT, async {
        loop {
            if matches!(events.recv().await.unwrap(), Event::Presence { ch, peers, .. }
                if ch == "peers-plain" && !peers.iter().any(|peer| peer == "owner"))
            {
                break;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(
        rust.download("peers-plain", unavailable.id, rust_dir.path())
            .await
            .unwrap_err()
            .to_string(),
        "no online device holds this file"
    );
    for (room, id) in downloaded {
        let saved = timeout(WAIT, rust.download(room, id, rust_dir.path()))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(std::fs::read(saved).unwrap(), b"peer Go bytes\0\xff");
    }
    for (room, _) in rooms {
        let text = format!("written by Rust while Go is offline in {room}");
        rust.send(room, &text).await.unwrap();
        timeout(WAIT, async {
            loop {
                if matches!(events.recv().await.unwrap(), Event::Message { msg, .. } if msg.text == text) { break; }
            }
        }).await.unwrap();
    }
    rust.shutdown().await.unwrap();
    let (_rust, mut events) = Client::start_with_store(rust_dir.path(), store);
    timeout(WAIT, async {
        loop {
            if matches!(
                events.recv().await.unwrap(),
                Event::State {
                    connected: true,
                    ..
                }
            ) {
                break;
            }
        }
    })
    .await
    .unwrap();
    let mut go = GoClient::start(&hub, go_dir.path());
    go.expect("connected · owner@").await;
    for (room, _) in rooms {
        go.input(&format!("/c {room}"));
        go.expect(&format!("written by Rust while Go is offline in {room}"))
            .await;
    }
}

#[tokio::test]
async fn replies_interoperate_between_classic_tui_and_rust() {
    let _guard = HUB_TEST.lock().await;
    let hub = Hub::start(&[]).unwrap();
    let go_dir = tempfile::tempdir().unwrap();
    let rust_dir = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryKeyStore::default());
    let mut go = GoClient::start(&hub, go_dir.path());
    go.expect("password for owner@").await;
    go.input(&hub.password);
    go.expect("connected · owner@").await;
    go.input("/admin useradd rust-peer cross-client-password");
    go.expect("created rust-peer").await;
    go.input("/admin set allow_user_channels on");
    go.expect("settings updated").await;

    let (rust, mut events) = Client::start_with_store(rust_dir.path(), store.clone());
    go.call("configure Rust hub", rust.set_hub(hub.addr(), None))
        .await;
    go.call(
        "sign in Rust peer",
        rust.sign_in("rust-peer", "cross-client-password"),
    )
    .await;
    go.event(
        &mut events,
        "Rust connected with replies cap",
        |event| match event {
            Event::State {
                connected: true,
                replies: true,
                ..
            } => Some(()),
            _ => None,
        },
    )
    .await;

    // 1. Hub-stored plain room: Go -> Rust reply and Rust -> Go reply.
    go.input("/create reply-plain");
    go.expect("created #reply-plain").await;
    go.input("/add rust-peer");
    go.expect("added rust-peer to #reply-plain").await;
    go.event(
        &mut events,
        "Rust reply-plain membership",
        |event| match event {
            Event::Channels(channels) if channels.iter().any(|ch| ch.name == "reply-plain") => {
                Some(())
            }
            _ => None,
        },
    )
    .await;

    go.input("first line from Go");
    let from_go = go
        .message(&mut events, "reply-plain", "first line from Go")
        .await;
    go.call(
        "Rust replies to Go",
        rust.compose_reply("reply-plain".into(), "rust answer".into(), from_go.id),
    )
    .await;
    let rust_reply = go.message(&mut events, "reply-plain", "rust answer").await;
    assert_eq!(rust_reply.re, from_go.id);
    go.expect("> first line from Go").await;
    go.expect("rust answer").await;

    go.call(
        "Rust sends multiline target",
        rust.compose("reply-plain".into(), "rust line one\nrust line two".into()),
    )
    .await;
    let from_rust = go
        .message(&mut events, "reply-plain", "rust line one\nrust line two")
        .await;
    go.expect("rust line one").await;
    go.input(&format!("/reply #{} go answer", from_rust.id));
    let go_reply = go.message(&mut events, "reply-plain", "go answer").await;
    assert_eq!(go_reply.re, from_rust.id);
    assert_eq!(go_reply.from, "owner");

    // 2. Peer-stored e2e room: both directions live + archive catch-up both ways.
    go.call(
        "create peer e2e reply room",
        rust.create_channel_with_storage("reply-vault", true, true),
    )
    .await;
    let invite = go
        .call(
            "invite Go to peer e2e reply room",
            rust.invite("reply-vault", Default::default()),
        )
        .await;
    go.input(&format!("/join {invite}"));
    go.expect("joined #reply-vault").await;
    go.expect("channel key received for #reply-vault").await;

    go.input("vault target from Go");
    let vault_go = go
        .message(&mut events, "reply-vault", "vault target from Go")
        .await;
    assert_eq!(vault_go.epoch, 1);
    go.call(
        "Rust encrypted peer reply",
        rust.compose_reply(
            "reply-vault".into(),
            "vault reply from Rust".into(),
            vault_go.id,
        ),
    )
    .await;
    let vault_rust = go
        .message(&mut events, "reply-vault", "vault reply from Rust")
        .await;
    assert_eq!(vault_rust.re, vault_go.id);
    go.expect("> vault target from Go").await;
    go.expect("vault reply from Rust").await;

    // Go replies while Rust is offline; Rust catches up via histreq/histdata.
    go.call("shut down Rust session", rust.shutdown()).await;
    go.input(&format!(
        "/reply #{} vault offline reply from Go",
        vault_rust.id
    ));
    go.expect("vault offline reply from Go").await;

    let (rust, mut events) = Client::start_with_store(rust_dir.path(), store.clone());
    go.within("Rust catches up signed encrypted reply from Go", async {
        loop {
            if let Some(msg) = rust
                .history("reply-vault")
                .await
                .unwrap()
                .into_iter()
                .find(|msg| msg.text == "vault offline reply from Go" && !msg.held)
            {
                assert_eq!(msg.re, vault_rust.id);
                return;
            }
            if let Ok(Event::Error { code, text }) = events.try_recv() {
                panic!("{code}: {text}");
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await;

    // Rust replies while Go is offline, restarts (serving from archive), and Go catches up.
    drop(go);
    rust.compose_reply(
        "reply-vault".into(),
        "vault offline reply from Rust".into(),
        vault_go.id,
    )
    .await
    .unwrap();
    timeout(WAIT, async {
        loop {
            if matches!(
                events.recv().await.unwrap(),
                Event::Message { ch, msg }
                    if ch == "reply-vault"
                        && msg.text == "vault offline reply from Rust"
                        && msg.re == vault_go.id
            ) {
                break;
            }
        }
    })
    .await
    .unwrap();
    rust.shutdown().await.unwrap();

    let (_rust, mut events) = Client::start_with_store(rust_dir.path(), store);
    timeout(WAIT, async {
        loop {
            if matches!(
                events.recv().await.unwrap(),
                Event::State {
                    connected: true,
                    replies: true,
                    ..
                }
            ) {
                break;
            }
        }
    })
    .await
    .unwrap();
    let mut go = GoClient::start(&hub, go_dir.path());
    go.expect("connected · owner@").await;
    go.input("/c reply-vault");
    go.expect("vault offline reply from Rust").await;
    go.expect("> vault target from Go").await;
}
