mod common;

use bch_core::{
    client::{Client, Event, Message},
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
        let mut child = Command::new(common::binary().unwrap())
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
            plain(&self.stdout),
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
async fn classic_tui_and_rust_client_interoperate() {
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
