//! Desktop session state and the command/event interface to its connection task.
//!
//! Each device uses its own data directory. Routes and replay cursors live in
//! `config.json`. The `private` subdirectory holds the sealed session and keys.
//! Hub-stored history resumes at the saved cursor. Peer-stored history uses
//! signed wire records from the local archive and from online peers.
use crate::{
    archive::{Archive, hub_id},
    conn::{self, Conn},
    e2e::key_fingerprint,
    files,
    http::HubHttp,
    joinlink,
    keys::{KeyRing, key_request},
    peers::{self, History},
    prefs::{PrefsConfig, Profile},
    proto::{Auth, ChanInfo, Msg},
    secrets::{KeyStore, SecretBlob, Secrets},
    storage::atomic_write,
    transport::{self, RouteConfig},
};
use rand::RngExt;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    fs, io,
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    sync::{Mutex, mpsc, oneshot, watch},
    time::{self, Instant},
};

mod account;
mod clipboard;
pub(crate) mod key_backup;
mod peer_storage;

pub use clipboard::Clipboard;
use clipboard::ClipboardSync;
pub use key_backup::KeyBackupStatus;

const MESSAGE_LIMIT: usize = 2000;
const IO_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct ClientConfig {
    #[serde(flatten)]
    pub routes: RouteConfig,
    pub device: String,
    pub desktop_theme: String,
    pub desktop_notifications: bool,
    pub clip_sync: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub desktop_typing: Option<bool>,
    pub profile: PrefsConfig,
    pub user: String,
    pub last_ids: BTreeMap<String, i64>,
    pub channel_uids: BTreeMap<String, String>,
    pub hub_sign_pubs: BTreeMap<String, String>,
}

impl ClientConfig {
    pub fn load(dir: &Path) -> io::Result<Self> {
        match fs::read(dir.join("config.json")) {
            Ok(data) => Ok(serde_json::from_slice(&data)?),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(err) => Err(err),
        }
    }

    pub fn save(&self, dir: &Path) -> io::Result<()> {
        fs::create_dir_all(dir)?;
        atomic_write(&dir.join("config.json"), &serde_json::to_vec_pretty(self)?)
    }
}

#[cfg_attr(test, derive(Default))]
#[derive(Clone, Debug, Serialize)]
pub struct Message {
    pub id: i64,
    #[serde(skip_serializing_if = "crate::proto::is_zero")]
    pub re: i64,
    pub ts: i64,
    pub from: String,
    pub bot: bool,
    pub text: String,
    pub held: bool,
    pub hist: bool,
    pub kind: String,
    pub fid: String,
    pub size: i64,
    pub epoch: i64,
    #[serde(skip_serializing_if = "crate::proto::is_zero")]
    pub seq: i64,
}

#[derive(Debug, Serialize)]
pub struct DeviceFingerprint {
    pub user: String,
    pub device: String,
    pub fingerprint: String,
}

struct FileContext {
    http: HubHttp,
    session: String,
    key: Option<([u8; 32], i64)>,
    message: Option<Message>,
    peer_store: bool,
    offer: Option<Msg>,
    max_file: i64,
    uid: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(tag = "type", content = "data")]
pub enum Event {
    ExtensionLine {
        ch: String,
        text: String,
    },
    State {
        connected: bool,
        path: String,
        fingerprint: String,
        user: String,
        role: String,
        replies: bool,
    },
    Channels(Vec<ChanInfo>),
    Message {
        ch: String,
        msg: Message,
    },
    Presence {
        ch: String,
        peers: Vec<String>,
        bots: Vec<String>,
    },
    Typing {
        ch: String,
        user: String,
    },
    Clipboard {
        pending: bool,
        status: String,
    },
    RemovedMessages {
        ch: String,
        ids: Vec<i64>,
    },
    HistoryGap {
        ch: String,
        text: String,
    },
    Error {
        code: String,
        text: String,
    },
    NeedsSignIn,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Extension(String),
    #[error("{0}")]
    KeyBackup(&'static str),
    #[error("{0}")]
    Clipboard(String),
    #[error("client is stopped")]
    Stopped,
    #[error("client is disconnected")]
    Disconnected,
    #[error("no hub address")]
    NoHub,
    #[error("no such channel")]
    NoChannel,
    #[error("file message is no longer available")]
    NoFile,
    #[error(
        "HUB SIGNING KEY CHANGED — refusing to connect. Pinned {pinned}, received {received}. Ask the hub owner to confirm the change, then reset or replace the signing key in Settings."
    )]
    HubSigningKey { pinned: String, received: String },
    #[error(transparent)]
    File(#[from] files::Error),
    #[error("TLS hub requires a pinned fingerprint")]
    MissingPin,
    #[error("device name cannot be empty")]
    EmptyDevice,
    #[error("sign out before changing the device name")]
    ActiveDevice,
    #[error("hub rejected the request ({code}): {text}")]
    Rejected { code: String, text: String },
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Connection(#[from] conn::Error),
    #[error(transparent)]
    Key(#[from] crate::keys::Error),
    #[error(transparent)]
    Timeout(#[from] time::error::Elapsed),
}

pub struct Client;

#[derive(Clone)]
pub struct ClientHandle {
    commands: mpsc::Sender<Command>,
    backup_retry: Arc<Mutex<bool>>,
}

type Reply<T> = oneshot::Sender<Result<T, Error>>;

enum Command {
    ExtensionList(Reply<Vec<crate::extensions::Entry>>),
    ExtensionRefresh(Reply<()>),
    ExtensionActive(String, Reply<()>),
    Compose(String, String, i64, Reply<()>),
    Authenticate(Auth, Reply<()>),
    SignOut(Reply<()>),
    Setup(RouteConfig, Reply<()>),
    Device(String, Reply<()>),
    Send(Box<Msg>, Reply<()>),
    Request(Box<Msg>, Option<OutgoingFile>, Option<u64>, Reply<Msg>),
    KeepPeerFile(String, Box<Msg>, Vec<u8>, Reply<()>),
    PullFailed(String, Box<Msg>),
    ResetHubKey(Option<String>, Reply<()>),
    KeyStatus(Reply<Vec<(String, i64)>>),
    BackupContext(Reply<key_backup::Context>),
    BackupKeys(u64, Reply<key_backup::Keys>),
    BackupSave(
        u64,
        Option<key_backup::Saved>,
        key_backup::Keys,
        Reply<usize>,
    ),
    BackupSync(Reply<()>),
    Config(Reply<ClientConfig>),
    DesktopPrefs(String, bool, Reply<()>),
    DeviceTyping(bool, Reply<()>),
    ClipboardSync(bool, Reply<()>),
    ClipboardPush(Reply<()>),
    ClipboardPull(Reply<()>),
    ExportContext(Reply<account::Context>),
    File(String, Option<i64>, Reply<FileContext>),
    Fingerprint(Reply<String>),
    History(String, Reply<Vec<Message>>),
    Shutdown(Reply<()>),
}

impl Client {
    /// Start in a Tokio runtime. Drain events concurrently with commands so
    /// replay and other bursts can apply backpressure without stalling the UI.
    pub fn start(data_dir: impl Into<PathBuf>) -> (ClientHandle, mpsc::Receiver<Event>) {
        Self::spawn(data_dir.into(), None, None)
    }

    pub fn start_with_store(
        data_dir: impl Into<PathBuf>,
        store: Arc<dyn KeyStore + Send>,
    ) -> (ClientHandle, mpsc::Receiver<Event>) {
        Self::spawn(data_dir.into(), Some(store), None)
    }

    pub fn start_with_clipboard(
        data_dir: impl Into<PathBuf>,
        clipboard: Arc<dyn Clipboard>,
        store: Option<Arc<dyn KeyStore + Send>>,
    ) -> (ClientHandle, mpsc::Receiver<Event>) {
        Self::spawn(data_dir.into(), store, Some(clipboard))
    }

    fn spawn(
        dir: PathBuf,
        store: Option<Arc<dyn KeyStore + Send>>,
        clipboard: Option<Arc<dyn Clipboard>>,
    ) -> (ClientHandle, mpsc::Receiver<Event>) {
        let (send, commands) = mpsc::channel(32);
        let weak = send.downgrade();
        let (events, receive) = mpsc::channel(256);
        let (backup_signal, mut backup_changed) = watch::channel(());
        let backup_retry = Arc::new(Mutex::new(false));
        let worker_retry = backup_retry.clone();
        let worker_commands = weak.clone();
        let worker_events = events.clone();
        tokio::spawn(async move {
            while backup_changed.changed().await.is_ok() {
                let Some(commands) = worker_commands.upgrade() else {
                    break;
                };
                let client = ClientHandle {
                    commands,
                    backup_retry: worker_retry.clone(),
                };
                let result = {
                    let mut retry = worker_retry.lock().await;
                    let result = client.sync_key_backup().await;
                    *retry = result.is_err();
                    result
                };
                if let Err(err) = result
                    && !matches!(err, Error::Disconnected | Error::Stopped)
                {
                    let _ = worker_events.send(error_event("keybackup", err)).await;
                }
            }
        });
        tokio::spawn(async move {
            match Session::open(
                dir,
                store.as_deref().map(|store| store as &dyn KeyStore),
                events.clone(),
            ) {
                Ok(mut session) => {
                    session.backup_signal = Some(backup_signal);
                    session.clipboard.device = clipboard;
                    session.run(commands, weak).await;
                }
                Err(err) => {
                    let _ = events.send(error_event("storage", err)).await;
                }
            }
        });
        (
            ClientHandle {
                commands: send,
                backup_retry,
            },
            receive,
        )
    }
}

impl ClientHandle {
    pub async fn extension_list(&self) -> Result<Vec<crate::extensions::Entry>, Error> {
        self.call(Command::ExtensionList).await
    }

    pub async fn extension_refresh(&self) -> Result<(), Error> {
        self.call(Command::ExtensionRefresh).await
    }

    pub async fn extension_active(&self, ch: String) -> Result<(), Error> {
        self.call(|reply| Command::ExtensionActive(ch, reply)).await
    }

    pub async fn compose(&self, ch: String, text: String) -> Result<(), Error> {
        self.compose_reply(ch, text, 0).await
    }

    pub async fn compose_reply(&self, ch: String, text: String, re: i64) -> Result<(), Error> {
        self.call(|reply| Command::Compose(ch, text, re, reply))
            .await
    }

    async fn call<T>(&self, command: impl FnOnce(Reply<T>) -> Command) -> Result<T, Error> {
        let (send, receive) = oneshot::channel();
        self.commands
            .send(command(send))
            .await
            .map_err(|_| Error::Stopped)?;
        receive.await.map_err(|_| Error::Stopped)?
    }

    pub async fn sign_in(
        &self,
        user: impl Into<String>,
        pass: impl Into<String>,
    ) -> Result<(), Error> {
        let auth = Auth {
            user: user.into(),
            pass: pass.into(),
            ..Default::default()
        };
        self.call(|reply| Command::Authenticate(auth, reply)).await
    }

    pub async fn sign_up(
        &self,
        code: impl Into<String>,
        user: impl Into<String>,
        pass: impl Into<String>,
    ) -> Result<(), Error> {
        let auth = Auth {
            invite: code.into(),
            user: user.into(),
            pass: pass.into(),
            ..Default::default()
        };
        self.call(|reply| Command::Authenticate(auth, reply)).await
    }

    pub async fn sign_out(&self) -> Result<(), Error> {
        self.call(Command::SignOut).await
    }

    pub async fn send(&self, ch: impl Into<String>, text: impl Into<String>) -> Result<(), Error> {
        self.send_reply(ch, text, 0).await
    }

    pub async fn send_reply(
        &self,
        ch: impl Into<String>,
        text: impl Into<String>,
        re: i64,
    ) -> Result<(), Error> {
        self.submit(Msg {
            t: "msg".into(),
            ch: ch.into(),
            text: text.into(),
            re,
            ..Default::default()
        })
        .await
    }

    pub async fn typing(&self, ch: impl Into<String>) -> Result<(), Error> {
        self.submit(frame("typing", &ch.into())).await
    }

    pub async fn history(&self, ch: impl Into<String>) -> Result<Vec<Message>, Error> {
        self.call(|reply| Command::History(ch.into(), reply)).await
    }

    /// Configure the hub and return the invite code for sign_up.
    pub async fn apply_link(&self, link: &str) -> Result<String, Error> {
        let link = joinlink::parse(link)?;
        let hub = link.addrs.first().cloned().ok_or(Error::NoHub)?;
        self.setup(RouteConfig {
            hub,
            hub_addrs: link.addrs,
            fingerprint: link.fingerprint,
            relay: link.relay,
            ..Default::default()
        })
        .await?;
        Ok(link.code)
    }

    pub async fn set_hub(&self, addr: impl Into<String>, fp: Option<&str>) -> Result<(), Error> {
        self.setup(RouteConfig {
            hub: addr.into().trim().into(),
            fingerprint: fp.unwrap_or_default().trim().into(),
            ..Default::default()
        })
        .await
    }

    async fn setup(&self, routes: RouteConfig) -> Result<(), Error> {
        if routes.hub.is_empty() {
            return Err(Error::NoHub);
        }
        if transport::split_hub(&routes.hub, 7777).2 && routes.fingerprint.is_empty() {
            return Err(Error::MissingPin);
        }
        self.call(|reply| Command::Setup(routes, reply)).await
    }

    pub async fn set_device_name(&self, device: impl Into<String>) -> Result<(), Error> {
        let device = device.into().trim().to_owned();
        if device.is_empty() {
            return Err(Error::EmptyDevice);
        }
        self.call(|reply| Command::Device(device, reply)).await
    }

    /// Create a room. Its successful reply updates the channel list.
    pub async fn create_channel(
        &self,
        name: impl Into<String>,
        encrypted: bool,
    ) -> Result<(), Error> {
        self.create_channel_with_storage(name, encrypted, false)
            .await
    }

    pub async fn create_channel_with_storage(
        &self,
        name: impl Into<String>,
        encrypted: bool,
        peer_storage: bool,
    ) -> Result<(), Error> {
        let mut args = BTreeMap::from([
            ("name".into(), name.into()),
            ("e2e".into(), if encrypted { "on" } else { "off" }.into()),
        ]);
        if peer_storage {
            args.insert("store".into(), "peers".into());
        }
        self.request(Msg {
            t: "cmd".into(),
            name: "create".into(),
            args,
            ..Default::default()
        })
        .await?;
        Ok(())
    }

    pub async fn config(&self) -> Result<ClientConfig, Error> {
        self.call(Command::Config).await
    }

    pub async fn set_desktop_preferences(
        &self,
        theme: String,
        notifications: bool,
    ) -> Result<(), Error> {
        self.call(|reply| Command::DesktopPrefs(theme, notifications, reply))
            .await
    }

    pub async fn set_device_typing(&self, enabled: bool) -> Result<(), Error> {
        self.call(|reply| Command::DeviceTyping(enabled, reply))
            .await
    }

    pub async fn set_clipboard_sync(&self, enabled: bool) -> Result<(), Error> {
        self.call(|reply| Command::ClipboardSync(enabled, reply))
            .await
    }

    pub async fn push_clipboard(&self) -> Result<(), Error> {
        self.call(Command::ClipboardPush).await
    }

    pub async fn pull_clipboard(&self) -> Result<(), Error> {
        self.call(Command::ClipboardPull).await
    }

    pub async fn key_status(&self) -> Result<Vec<(String, i64)>, Error> {
        self.call(Command::KeyStatus).await
    }

    pub async fn open_dm(&self, user: &str) -> Result<String, Error> {
        self.dm("name", user.trim().trim_start_matches('@')).await
    }

    pub async fn redeem_dm_link(&self, link: &str) -> Result<String, Error> {
        let link = joinlink::parse_dm(link)?;
        let fingerprint = self.config().await?.routes.fingerprint;
        if !fingerprint
            .replace(':', "")
            .eq_ignore_ascii_case(&link.fingerprint.replace(':', ""))
        {
            return Err(io::Error::other("that link is for another hub").into());
        }
        self.dm("link", &link.code).await
    }

    async fn dm(&self, key: &str, value: &str) -> Result<String, Error> {
        let reply = self
            .request(Msg {
                name: "dm".into(),
                args: [(key.into(), value.into())].into(),
                ..frame("cmd", "")
            })
            .await?;
        reply
            .channels
            .into_iter()
            .find(|info| info.kind == "dm")
            .map(|info| info.name)
            .ok_or(Error::NoChannel)
    }

    pub async fn account_info(&self) -> Result<Vec<String>, Error> {
        Ok(self
            .request(Msg {
                name: "me".into(),
                ..frame("cmd", "")
            })
            .await?
            .lines)
    }

    pub async fn change_password(&self, old: String, new: String, keep: bool) -> Result<(), Error> {
        let mut args = BTreeMap::from([("old".into(), old), ("new".into(), new)]);
        if keep {
            args.insert("keep".into(), "on".into());
        }
        self.request(Msg {
            name: "passwd".into(),
            args,
            ..frame("cmd", "")
        })
        .await?;
        Ok(())
    }

    pub async fn share_keys(&self, ch: &str, rotate: bool) -> Result<(), Error> {
        if rotate {
            self.request(Msg {
                name: "e2erotate".into(),
                ..frame("cmd", ch)
            })
            .await?;
        }
        self.request_with_prefix(
            Msg {
                name: "e2epeers".into(),
                ..frame("cmd", ch)
            },
            &format!("reshare-e2epeers-{ch}"),
        )
        .await?;
        Ok(())
    }

    async fn request(&self, msg: Msg) -> Result<Msg, Error> {
        let prefix = msg.name.clone();
        self.request_with_prefix(msg, &prefix).await
    }

    async fn request_with_prefix(&self, mut msg: Msg, prefix: &str) -> Result<Msg, Error> {
        msg.rid = format!("{prefix}-{:032x}", rand::rng().random::<u128>());
        time::timeout(
            IO_TIMEOUT,
            self.call(|reply| Command::Request(Box::new(msg), None, None, reply)),
        )
        .await?
    }

    /// Reset the current hub's signing pin, or replace it with a key confirmed by its owner.
    pub async fn reset_hub_signing_key(&self, replacement: Option<String>) -> Result<(), Error> {
        self.call(|reply| Command::ResetHubKey(replacement, reply))
            .await
    }

    pub async fn invite(&self, ch: &str, args: BTreeMap<String, String>) -> Result<String, Error> {
        let res = self
            .request(Msg {
                name: "invite".into(),
                args,
                ..frame("cmd", ch)
            })
            .await?;
        Ok(res.link)
    }

    pub async fn device_fingerprint(&self) -> Result<String, Error> {
        self.call(Command::Fingerprint).await
    }

    pub async fn verify_info(&self, ch: &str, user: &str) -> Result<Vec<DeviceFingerprint>, Error> {
        let res = self
            .request(Msg {
                name: "e2epeers".into(),
                ..frame("cmd", ch)
            })
            .await?;
        Ok(res
            .peers
            .into_iter()
            .filter(|peer| peer.user.eq_ignore_ascii_case(user))
            .map(|peer| DeviceFingerprint {
                fingerprint: key_fingerprint(&peer.r#pub),
                user: peer.user,
                device: peer.device,
            })
            .collect())
    }

    pub async fn upload(&self, ch: &str, path: &Path) -> Result<files::UploadReply, Error> {
        let FileContext {
            http,
            session,
            key,
            peer_store,
            max_file,
            uid,
            ..
        } = self
            .call(|reply| Command::File(ch.into(), None, reply))
            .await?;
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid attachment name")
            })?;
        let meta = tokio::fs::metadata(path).await?;
        if !meta.is_file() {
            return Err(
                io::Error::new(io::ErrorKind::InvalidInput, "choose a regular file").into(),
            );
        }
        if peer_store
            && max_file > 0
            && meta
                .len()
                .saturating_add(if key.is_some() { 28 } else { 0 })
                > max_file as u64
        {
            return Err(io::Error::other("file exceeds the hub's size limit").into());
        }
        let bytes = tokio::fs::read(path).await?;
        if peer_store {
            let (wire_name, bytes, epoch) = if let Some((key, epoch)) = key {
                (
                    crate::e2e::encrypt_name(&key, ch, epoch, name).map_err(files::Error::from)?,
                    crate::e2e::encrypt_file(&key, ch, epoch, &bytes)
                        .map_err(files::Error::from)?,
                    epoch,
                )
            } else {
                (name.to_owned(), bytes, 0)
            };
            let msg = Msg {
                rid: format!("fileoffer-{:032x}", rand::rng().random::<u128>()),
                name: wire_name,
                size: bytes.len() as i64,
                sha256: peers::sha256(&bytes),
                epoch,
                device: http.device,
                ..frame("fileoffer", ch)
            };
            let res = time::timeout(
                IO_TIMEOUT,
                self.call(|reply| {
                    Command::Request(
                        Box::new(msg),
                        Some(OutgoingFile {
                            session,
                            uid,
                            bytes,
                        }),
                        None,
                        reply,
                    )
                }),
            )
            .await??;
            return Ok(files::UploadReply {
                fid: res.fid,
                size: res.size as u64,
                name: res.name,
                sha256: res.sha256,
            });
        }
        Ok(files::upload(
            &http,
            &session,
            ch,
            name,
            &bytes,
            key.as_ref().map(|(key, epoch)| (key, *epoch)),
        )
        .await?)
    }

    /// Download into an existing directory, preserving any file already there.
    pub async fn download(&self, ch: &str, msg_id: i64, dest: &Path) -> Result<PathBuf, Error> {
        let FileContext {
            http,
            session,
            key,
            message,
            offer,
            ..
        } = self
            .call(|reply| Command::File(ch.into(), Some(msg_id), reply))
            .await?;
        let message = message.ok_or(Error::NoFile)?;
        let (bytes, held) = if let Some(offer) = offer {
            let wire = files::download_peer(&http, &session, &offer).await?;
            if let Some((key, epoch)) = key {
                let plain =
                    crate::e2e::decrypt_file(&key, ch, epoch, &wire).map_err(files::Error::from)?;
                (plain, Some((offer, wire)))
            } else {
                (wire.clone(), Some((offer, wire)))
            }
        } else {
            let (_, bytes) = files::download(
                &http,
                &session,
                &message.fid,
                key.as_ref().map(|(key, epoch)| (ch, key, *epoch)),
            )
            .await?;
            (bytes, None)
        };
        let dest = dest.to_path_buf();
        let saved =
            tokio::task::spawn_blocking(move || save_download(&dest, &message.text, &bytes))
                .await
                .map_err(io::Error::other)??;
        if let Some((offer, wire)) = held {
            self.call(|reply| Command::KeepPeerFile(session, Box::new(offer), wire, reply))
                .await?;
        }
        Ok(saved)
    }

    async fn submit(&self, msg: Msg) -> Result<(), Error> {
        self.call(|reply| Command::Send(Box::new(msg), reply)).await
    }

    pub async fn shutdown(&self) -> Result<(), Error> {
        self.call(Command::Shutdown).await
    }
}

#[derive(Default)]
struct Channel {
    messages: VecDeque<(Message, Option<Msg>)>,
    peers: BTreeSet<String>,
    bots: BTreeSet<String>,
    typing: HashMap<String, Instant>,
    last_typing: Option<Instant>,
    requested: BTreeSet<i64>,
    history: History,
    offers: BTreeMap<i64, Msg>,
}

struct Session<'a> {
    extensions: crate::extensions::Host,
    extension_requests: mpsc::Receiver<crate::extensions::Request>,
    active: String,
    dir: PathBuf,
    config: ClientConfig,
    secrets: Secrets<'a>,
    blob: SecretBlob,
    keys: KeyRing,
    events: mpsc::Sender<Event>,
    infos: Vec<ChanInfo>,
    channels: HashMap<String, Channel>,
    role: String,
    typing_enabled: bool,
    typing_supported: bool,
    reply_supported: bool,
    profile: Profile,
    clipboard: ClipboardSync,
    hub_sign_key: Option<[u8; 32]>,
    backup_supported: bool,
    connection_id: u64,
    backup_signal: Option<watch::Sender<()>>,
    archive: Option<Archive>,
    max_file: i64,
    file_pulls: tokio::task::JoinSet<()>,
    command_tx: Option<mpsc::WeakSender<Command>>,
}

struct Pending {
    reply: Reply<Msg>,
    file: Option<Vec<u8>>,
}

struct OutgoingFile {
    session: String,
    uid: String,
    bytes: Vec<u8>,
}

type Login = (Conn, Msg, String, transport::Route);

fn frame(t: &str, ch: &str) -> Msg {
    Msg {
        t: t.into(),
        ch: ch.into(),
        ..Default::default()
    }
}

fn error_event(code: &str, error: impl ToString) -> Event {
    Event::Error {
        code: code.into(),
        text: error.to_string(),
    }
}

fn save_download(dest: &Path, name: &str, bytes: &[u8]) -> io::Result<PathBuf> {
    let name: String = name
        .chars()
        .map(|c| {
            if c.is_control() || "/\\:*?\"<>|".contains(c) {
                '_'
            } else {
                c
            }
        })
        .collect();
    let name = name.trim_matches([' ', '.']);
    let name = if name.is_empty() { "attachment" } else { name };
    let name = Path::new(name);
    let stem = name
        .file_stem()
        .and_then(|part| part.to_str())
        .unwrap_or("attachment");
    let extension = name
        .extension()
        .and_then(|part| part.to_str())
        .map(|part| format!(".{part}"))
        .unwrap_or_default();
    let mut part = tempfile::NamedTempFile::new_in(dest)?;
    part.write_all(bytes)?;
    let mut path = dest.join(name);
    for n in 1.. {
        match part.persist_noclobber(&path) {
            Ok(_) => return Ok(path),
            Err(err) if err.error.kind() == io::ErrorKind::AlreadyExists => {
                part = err.file;
                path = dest.join(format!("{stem} ({n}){extension}"));
            }
            Err(err) => return Err(err.error),
        }
    }
    Err(io::Error::other("no available download filename"))
}

async fn write(conn: &mut Conn, msg: &Msg) -> Result<(), Error> {
    Ok(time::timeout(IO_TIMEOUT, conn.send(msg)).await??)
}

impl<'a> Session<'a> {
    fn file_context(&self, ch: &str, id: Option<i64>) -> Result<FileContext, Error> {
        let info = self
            .infos
            .iter()
            .find(|info| info.name == ch)
            .ok_or(Error::NoChannel)?;
        let message = id
            .map(|id| {
                self.channels
                    .get(ch)
                    .into_iter()
                    .flat_map(|state| &state.messages)
                    .find(|(msg, _)| msg.id == id && msg.kind == "file")
                    .map(|(msg, _)| msg.clone())
                    .ok_or(Error::NoFile)
            })
            .transpose()?;
        let epoch = message.as_ref().map_or(info.epoch, |msg| msg.epoch);
        let offer = id.and_then(|id| self.channels.get(ch)?.offers.get(&id).cloned());
        if let Some(offer) = &offer
            && (info.store != "peers"
                || !Self::current_peer_entry(info, &self.channels[ch].history, offer))
        {
            return Err(Error::NoFile);
        }
        let key = (if id.is_some() { epoch > 0 } else { info.e2e })
            .then(|| {
                self.keys
                    .chan_key(ch, epoch)
                    .copied()
                    .map(|key| (key, epoch))
                    .ok_or_else(|| crate::keys::Error::Missing {
                        channel: ch.into(),
                        epoch,
                    })
            })
            .transpose()?;
        Ok(FileContext {
            http: self.file_http(),
            session: self.blob.session.clone(),
            key,
            message,
            peer_store: info.store == "peers",
            offer,
            max_file: self.max_file,
            uid: info.uid.clone(),
        })
    }

    fn file_http(&self) -> HubHttp {
        let routes = &self.config.routes;
        HubHttp::from_routes(
            transport::candidates_for(routes, transport::Service::File),
            (!routes.fingerprint.is_empty()).then_some(routes.fingerprint.as_str()),
        )
        .with_device(self.config.device.clone())
    }
    fn open(
        dir: PathBuf,
        store: Option<&'a dyn KeyStore>,
        events: mpsc::Sender<Event>,
    ) -> Result<Self, Error> {
        let mut config = ClientConfig::load(&dir)?;
        if config.device.is_empty() {
            config.device = format!("desktop-{:08x}", rand::rng().random::<u32>());
            config.save(&dir)?;
        }
        // Secrets owns the wrap-key metadata in its own config.json.
        let secret_dir = dir.join("private");
        let (secrets, blob) = match store {
            Some(store) => Secrets::with_store(&secret_dir, store)?,
            None => Secrets::open(&secret_dir)?,
        };
        let keys = KeyRing::from_blob(&blob)?;
        let profile = Profile::from_config(config.profile.clone());
        let (requests, extension_requests) = mpsc::channel(32);
        Ok(Self {
            extensions: crate::extensions::Host::new(dir.clone(), requests),
            extension_requests,
            active: String::new(),
            dir,
            config,
            secrets,
            blob,
            keys,
            events,
            infos: Vec::new(),
            channels: HashMap::new(),
            role: String::new(),
            typing_enabled: false,
            typing_supported: false,
            reply_supported: false,
            profile,
            clipboard: ClipboardSync::default(),
            hub_sign_key: None,
            backup_supported: false,
            connection_id: 0,
            backup_signal: None,
            archive: None,
            max_file: 0,
            file_pulls: tokio::task::JoinSet::new(),
            command_tx: None,
        })
    }

    async fn emit(&self, event: Event) {
        let _ = self.events.send(event).await;
    }

    async fn state(&self, connected: bool, path: String) {
        self.emit(Event::State {
            connected,
            path,
            fingerprint: self.config.routes.fingerprint.clone(),
            user: self.config.user.clone(),
            role: self.role.clone(),
            replies: connected && self.reply_supported,
        })
        .await;
    }

    fn save_keys(&mut self) -> Result<(), Error> {
        let before = std::mem::take(&mut self.blob.e2e_keys);
        self.keys.to_blob(&mut self.blob)?;
        self.secrets.save(&self.blob)?;
        if before != self.blob.e2e_keys {
            self.signal_backup();
        }
        Ok(())
    }

    fn signal_backup(&self) {
        if self.blob.key_backup.is_some()
            && let Some(signal) = &self.backup_signal
        {
            signal.send_replace(());
        }
    }

    fn save_config(&self) -> io::Result<()> {
        let mut config = self.config.clone();
        // Replay held messages after restart because their ciphertext lives in memory.
        for (ch, id) in &mut config.last_ids {
            *id = self.resume_id(ch);
        }
        config.save(&self.dir)
    }

    fn resume_id(&self, ch: &str) -> i64 {
        let last = self.config.last_ids.get(ch).copied().unwrap_or_default();
        self.channels
            .get(ch)
            .into_iter()
            .flat_map(|state| &state.messages)
            .filter_map(|(_, held)| held.as_ref())
            .map(|held| held.id.saturating_sub(1).max(0))
            .fold(last, i64::min)
    }

    fn hello(&self, auth: Auth) -> Msg {
        Msg {
            t: "hello".into(),
            v: 3,
            device: self.config.device.clone(),
            r#pub: self.keys.public_key(),
            caps: ["dm", "typing", "relay", "prefs", "peers", "keybackup", "re"]
                .map(str::to_owned)
                .into(),
            auth: Some(auth),
            ..Default::default()
        }
    }

    fn reset_account(&mut self) -> Result<(), Error> {
        let _ = self.extensions.configure("none");
        self.active.clear();
        self.blob = SecretBlob {
            archive_key: std::mem::take(&mut self.blob.archive_key),
            ..Default::default()
        };
        self.keys = KeyRing::new();
        self.config.user.clear();
        self.profile = Profile::new();
        self.config.profile = self.profile.to_config();
        self.config.last_ids.clear();
        self.config.channel_uids.clear();
        self.clear_channels();
        self.save_keys()?;
        self.save_config()?;
        Ok(())
    }

    fn clear_channels(&mut self) {
        self.clipboard.clear_pending();
        self.file_pulls.abort_all();
        self.archive = None;
        self.hub_sign_key = None;
        self.reply_supported = false;
        self.infos.clear();
        self.channels.clear();
        self.role.clear();
    }

    async fn dial(routes: RouteConfig, hello: Msg, extra: Vec<String>) -> Result<Login, Error> {
        let mut candidates = transport::candidates(&routes);
        let fp = (!routes.fingerprint.is_empty()).then_some(routes.fingerprint.as_str());
        if transport::split_hub(&routes.hub, 7777).2 && fp.is_none() {
            return Err(Error::MissingPin);
        }
        if fp.is_some() {
            for addr in extra {
                let route = transport::Route::tcp(addr);
                if !candidates.contains(&route) {
                    candidates.push(route);
                }
            }
        }
        let (stream, path) = time::timeout(IO_TIMEOUT, transport::race(&candidates, fp)).await??;
        let route = stream.route().clone();
        let mut conn = Conn::from_raced(stream);
        match time::timeout(IO_TIMEOUT, conn.login(&hello)).await? {
            Ok(ok) => Ok((conn, ok, path.to_string(), route)),
            Err(conn::Error::LoginRejected(msg)) => Err(Error::Rejected {
                code: msg.code,
                text: msg.text,
            }),
            Err(err) => Err(err.into()),
        }
    }

    async fn run(
        mut self,
        mut commands: mpsc::Receiver<Command>,
        command_tx: mpsc::WeakSender<Command>,
    ) {
        self.command_tx = Some(command_tx);
        let mut conn: Option<Conn> = None;
        let mut pending: HashMap<String, Pending> = HashMap::new();
        let mut auth: Option<(Auth, Reply<()>)> = None;
        let mut dialing = None;
        let mut backoff = 1;
        let mut retry_at = Instant::now();
        let mut clip_at = None;
        for note in &self.secrets.notes {
            self.emit(error_event("storage", note)).await;
        }
        self.state(false, String::new()).await;
        if self.blob.session.is_empty() {
            self.emit(Event::NeedsSignIn).await;
        }
        loop {
            self.clipboard
                .schedule(conn.is_some() && self.config.clip_sync, &mut clip_at);
            if conn.is_none()
                && dialing.is_none()
                && (auth.is_some() || !self.blob.session.is_empty())
            {
                let credentials = auth.as_ref().map_or_else(
                    || Auth {
                        session: self.blob.session.clone(),
                        ..Default::default()
                    },
                    |(credentials, _)| credentials.clone(),
                );
                let hello = self.hello(credentials);
                let routes = self.config.routes.clone();
                let when = retry_at;
                let providers = if routes.fingerprint.trim().is_empty() {
                    Vec::new()
                } else {
                    self.extensions.route_requests(self.extension_hub_addrs())
                };
                dialing = Some(Box::pin(async move {
                    time::sleep_until(when).await;
                    let mut extra = Vec::new();
                    let deadline = Instant::now() + Duration::from_secs(2);
                    for provider in providers {
                        if let Ok(Ok(addrs)) = time::timeout_at(deadline, provider).await {
                            extra.extend(addrs);
                        }
                    }
                    extra.truncate(16);
                    Self::dial(routes, hello, extra).await
                }));
            }
            tokio::select! {
                _ = self.events.closed() => break,
                _ = async { time::sleep_until(clip_at.unwrap()).await }, if clip_at.is_some() => {
                    clip_at = None;
                    let result = self.clipboard.send(conn.as_mut().unwrap(), self.profile.max_msg(), false).await;
                    match result {
                        Ok(Some(event)) => self.emit(event).await,
                        Ok(None) => {}
                        Err(err @ Error::Clipboard(_)) => self.emit(self.clipboard.status(err.to_string())).await,
                        Err(err) => {
                            drop(conn.take());
                            self.disconnected().await;
                            self.emit(error_event("connection", err)).await;
                            retry_at = retry_time(&mut backoff);
                        }
                    }
                }
                Some(request) = self.extension_requests.recv() => {
                    self.handle_extension(conn.as_mut(), request).await;
                }
                command = commands.recv() => match command {
                    None => break,
                    Some(Command::Shutdown(reply)) => {
                        drop(conn.take());
                        self.extensions.shutdown().await;
                        let _ = reply.send(Ok(()));
                        break;
                    }
                    Some(Command::ExtensionList(reply)) => {
                        let _ = reply.send(self.extensions.entries().map_err(Error::Extension));
                    }
                    Some(Command::ExtensionRefresh(reply)) => {
                        let _ = reply.send(self.extensions.refresh().map_err(Error::Extension));
                    }
                    Some(Command::ExtensionActive(ch, reply)) => {
                        self.active = ch;
                        let _ = reply.send(Ok(()));
                    }
                    Some(Command::Compose(ch, text, re, reply)) => {
                        self.active.clone_from(&ch);
                        let channel = self.extension_channel(&ch);
                        let result = if re != 0 {
                            self.send_frame(conn.as_mut(), Msg { text, re, ..frame("msg", &ch) }).await
                        } else {
                            match self.extensions.command(&text, &channel, &self.extension_hub_addrs()) {
                                Ok(true) => Ok(()),
                                Err(err) => Err(Error::Extension(err)),
                                Ok(false) => self.send_frame(conn.as_mut(), Msg { text, ..frame("msg", &ch) }).await,
                            }
                        };
                        if matches!(result, Err(Error::Connection(_) | Error::Timeout(_))) {
                            drop(conn.take());
                            self.disconnected().await;
                            retry_at = retry_time(&mut backoff);
                        }
                        let _ = reply.send(result);
                    }
                    Some(Command::History(ch, reply)) => {
                        let cutoff = self.expire_cutoff(&ch);
                        let messages = self.channels.get(&ch).into_iter().flat_map(|state| &state.messages)
                            .filter(|(msg, _)| cutoff == 0 || msg.ts <= 0 || msg.ts >= cutoff)
                            .map(|(msg, _)| msg.clone()).collect();
                        let _ = reply.send(Ok(messages));
                    }
                    Some(Command::Fingerprint(reply)) => {
                        let _ = reply.send(Ok(key_fingerprint(&self.keys.public_key())));
                    }
                    Some(Command::Config(reply)) => {
                        let _ = reply.send(Ok(self.config.clone()));
                    }
                    Some(Command::DesktopPrefs(theme, notifications, reply)) => {
                        self.config.desktop_theme = theme;
                        self.config.desktop_notifications = notifications;
                        let _ = reply.send(self.save_config().map_err(Error::from));
                    }
                    Some(Command::DeviceTyping(enabled, reply)) => {
                        self.config.desktop_typing = Some(enabled);
                        let _ = reply.send(self.save_config().map_err(Error::from));
                    }
                    Some(Command::ClipboardSync(enabled, reply)) => {
                        let mut config = self.config.clone();
                        config.clip_sync = enabled;
                        let result = config.save(&self.dir).map_err(Error::from);
                        if result.is_ok() {
                            self.config = config;
                        }
                        let _ = reply.send(result);
                    }
                    Some(Command::ClipboardPush(reply)) => {
                        let result = match conn.as_mut() {
                            Some(conn) => self.clipboard.send(conn, self.profile.max_msg(), true).await,
                            None => Err(Error::Disconnected),
                        };
                        if matches!(result, Err(Error::Connection(_) | Error::Timeout(_))) {
                            drop(conn.take());
                            self.disconnected().await;
                            retry_at = retry_time(&mut backoff);
                        }
                        let _ = reply.send(match result {
                            Ok(event) => {
                                if let Some(event) = event { self.emit(event).await; }
                                Ok(())
                            }
                            Err(err) => Err(err),
                        });
                    }
                    Some(Command::ClipboardPull(reply)) => {
                        let result = self.clipboard.pull().await;
                        let _ = reply.send(match result {
                            Ok(event) => { self.emit(event).await; Ok(()) }
                            Err(err) => Err(err),
                        });
                    }
                    Some(Command::KeyStatus(reply)) => {
                        let keys = self.infos.iter().filter(|info| info.e2e)
                            .filter_map(|info| self.keys.latest(&info.name).map(|(epoch, _)| (info.name.clone(), epoch)))
                            .collect();
                        let _ = reply.send(Ok(keys));
                    }
                    Some(Command::BackupContext(reply)) => {
                        let result = if conn.is_some() { self.backup_context() } else { Err(Error::Disconnected) };
                        let _ = reply.send(result);
                    }
                    Some(Command::BackupKeys(link, reply)) => {
                        let result = if conn.is_some() && self.connection_id == link {
                            Ok(self.backup_keys())
                        } else { Err(Error::Disconnected) };
                        let _ = reply.send(result);
                    }
                    Some(Command::BackupSave(link, saved, keys, reply)) => {
                        let result = if conn.is_some() && self.connection_id == link {
                            self.backup_save(saved, keys).await
                        } else { Err(Error::Disconnected) };
                        let _ = reply.send(result);
                    }
                    Some(Command::BackupSync(reply)) => {
                        self.signal_backup();
                        let _ = reply.send(Ok(()));
                    }
                    Some(Command::File(ch, id, reply)) => {
                        let result = if conn.is_some() { self.file_context(&ch, id) } else { Err(Error::Disconnected) };
                        let _ = reply.send(result);
                    }
                    Some(Command::ExportContext(reply)) => {
                        let _ = reply.send(if conn.is_some() {
                            self.export_context()
                        } else {
                            Err(Error::Disconnected)
                        });
                    }
                    Some(Command::KeepPeerFile(session, offer, bytes, reply)) => {
                        let result = if let Some(conn) = conn.as_mut().filter(|_| self.blob.session == session) {
                            self.keep_peer_file(conn, &offer, bytes).await
                        } else {
                            Err(Error::Disconnected)
                        };
                        let _ = reply.send(result);
                    }
                    Some(Command::PullFailed(session, nack)) => {
                        if let Some(conn) = conn.as_mut().filter(|_| self.blob.session == session) {
                            let _ = write(conn, &nack).await;
                        }
                    }
                    Some(Command::ResetHubKey(replacement, reply)) => {
                        let result = self.reset_hub_signing_key(replacement);
                        if result.is_ok() {
                            self.forget_peer_history().await;
                            dialing = None;
                            if conn.take().is_some() {
                                self.disconnected().await;
                            }
                            retry_at = Instant::now();
                            backoff = 1;
                        }
                        let _ = reply.send(result);
                    }
                    Some(Command::Request(msg, file, link, reply)) => {
                        pending.retain(|_, pending| !pending.reply.is_closed());
                        if reply.is_closed() {
                            continue;
                        }
                        if link.is_some_and(|link| link != self.connection_id) {
                            let _ = reply.send(Err(Error::Disconnected));
                            continue;
                        }
                        if let Some(file) = &file
                            && (file.session != self.blob.session
                                || !self.infos.iter().any(|info| info.name == msg.ch && info.uid == file.uid
                                    && info.store == "peers" && (!info.e2e || info.epoch == msg.epoch)))
                        {
                            let _ = reply.send(Err(Error::NoChannel));
                            continue;
                        }
                        let rid = msg.rid.clone();
                        match self.send_frame(conn.as_mut(), *msg).await {
                            Ok(()) => { pending.insert(rid, Pending { reply, file: file.map(|file| file.bytes) }); }
                            Err(err) => {
                                if matches!(err, Error::Connection(_) | Error::Timeout(_)) {
                                    drop(conn.take());
                                    self.disconnected().await;
                                    retry_at = retry_time(&mut backoff);
                                }
                                let _ = reply.send(Err(err));
                            }
                        }
                    }
                    Some(Command::Device(device, reply)) => {
                        let result = if conn.is_some() || auth.is_some() || !self.blob.session.is_empty() {
                            Err(Error::ActiveDevice)
                        } else {
                            self.config.device = device;
                            self.save_config().map_err(Error::from)
                        };
                        let _ = reply.send(result);
                    }
                    Some(Command::Setup(routes, reply)) => {
                        dialing = None;
                        if routes.hub == self.config.routes.hub && routes.fingerprint == self.config.routes.fingerprint {
                            self.config.routes = routes;
                            let _ = reply.send(self.save_config().map_err(Error::from));
                            continue;
                        }
                        drop(conn.take());
                        auth = None;
                        let result = self.reset_account().and_then(|()| {
                            self.config.routes = routes;
                            Ok(self.save_config()?)
                        });
                        self.state(false, String::new()).await;
                        self.emit(Event::Channels(Vec::new())).await;
                        self.emit(Event::NeedsSignIn).await;
                        let _ = reply.send(result);
                    }
                    Some(Command::SignOut(reply)) => {
                        dialing = None;
                        self.extensions.shutdown().await;
                        self.active.clear();
                        let logout = if let Some(mut connected) = conn.take() {
                            write(&mut connected, &Msg { name: "logout".into(), ..frame("cmd", "") }).await
                        } else {
                            Ok(())
                        };
                        auth = None;
                        self.blob.session.clear();
                        self.clear_channels();
                        let result = self.save_keys().and(logout);
                        self.state(false, String::new()).await;
                        self.emit(Event::Channels(Vec::new())).await;
                        self.emit(Event::NeedsSignIn).await;
                        let _ = reply.send(result);
                    }
                    Some(Command::Authenticate(credentials, reply)) => {
                        if self.config.routes.hub.is_empty() {
                            let _ = reply.send(Err(Error::NoHub));
                            continue;
                        }
                        dialing = None;
                        if !self.config.user.is_empty() && !self.config.user.eq_ignore_ascii_case(&credentials.user) {
                            drop(conn.take());
                            if let Err(err) = self.reset_account() {
                                let _ = reply.send(Err(err));
                                continue;
                            }
                            self.state(false, String::new()).await;
                            self.emit(self.clipboard.status(String::new())).await;
                            self.emit(Event::Channels(Vec::new())).await;
                        }
                        if conn.take().is_some() {
                            self.disconnected().await;
                        }
                        auth = Some((credentials, reply));
                        retry_at = Instant::now();
                        backoff = 1;
                    }
                    Some(Command::Send(msg, reply)) => {
                        let result = self.send_frame(conn.as_mut(), *msg).await;
                        if matches!(result, Err(Error::Connection(_) | Error::Timeout(_))) {
                            drop(conn.take());
                            self.disconnected().await;
                            retry_at = retry_time(&mut backoff);
                        }
                        let _ = reply.send(result);
                    }
                },
                result = async {
                    match &mut dialing {
                        Some(attempt) => attempt.await,
                        None => std::future::pending().await,
                    }
                }, if dialing.is_some() => {
                    dialing = None;
                    let result = match result {
                        Ok((mut connected, ok, path, route)) => {
                            backoff = 1;
                            match self.welcome(&mut connected, ok, path, route).await {
                                Ok(()) => { conn = Some(connected); Ok(()) }
                                Err(err) => {
                                    self.disconnected().await;
                                    Err(err)
                                },
                            }
                        }
                        Err(err) => Err(err),
                    };
                    if let Err(err) = &result {
                        match err {
                            Error::Rejected { code, text } => {
                                self.emit(error_event(code, text)).await;
                                if auth.is_none() && code == "auth" {
                                    self.extensions.shutdown().await;
                                    self.blob.session.clear();
                                    if let Err(err) = self.save_keys() {
                                        self.emit(error_event("storage", err)).await;
                                    }
                                    self.emit(Event::NeedsSignIn).await;
                                }
                            }
                            err => self.emit(error_event("connect", err)).await,
                        }
                        retry_at = retry_time(&mut backoff);
                    }
                    if let Some((_, reply)) = auth.take() {
                        let _ = reply.send(result);
                    }
                }
                incoming = async {
                    match &mut conn {
                        Some(conn) => conn.recv().await,
                        None => std::future::pending().await,
                    }
                }, if conn.is_some() => {
                    let result = match (incoming, conn.as_mut()) {
                        (Ok(msg), Some(conn)) if matches!(msg.t.as_str(), "res" | "err") && pending.contains_key(&msg.rid) => {
                            self.command_reply(conn, msg, &mut pending).await
                        }
                        (Ok(msg), Some(conn)) => self.incoming(conn, msg).await,
                        (Err(conn::Error::Json(_)), _) => Ok(()),
                        (Err(err), _) => Err(err.into()),
                        _ => Ok(()),
                    };
                    if let Err(err) = result {
                        let lost = matches!(err, Error::Connection(_) | Error::Timeout(_));
                        self.emit(error_event(if lost { "connection" } else { "client" }, err)).await;
                        if lost {
                            drop(conn.take());
                            self.disconnected().await;
                            retry_at = retry_time(&mut backoff);
                        }
                    }
                }
            }
            if conn.is_none() {
                for (_, pending) in pending.drain() {
                    let _ = pending.reply.send(Err(Error::Disconnected));
                }
            }
        }
    }

    async fn disconnected(&mut self) {
        self.file_pulls.abort_all();
        self.role.clear();
        self.hub_sign_key = None;
        self.reply_supported = false;
        self.state(false, String::new()).await;
        let mut cleared = Vec::new();
        for (ch, state) in &mut self.channels {
            if !state.peers.is_empty() {
                cleared.push(ch.clone());
            }
            state.peers.clear();
            state.bots.clear();
            state.typing.clear();
            state.requested.clear();
            state.last_typing = None;
            state.history.synced = false;
            state.history.request = None;
        }
        for ch in cleared {
            self.emit(Event::Presence {
                ch,
                peers: Vec::new(),
                bots: Vec::new(),
            })
            .await;
        }
    }

    async fn welcome(
        &mut self,
        conn: &mut Conn,
        ok: Msg,
        path: String,
        route: transport::Route,
    ) -> Result<(), Error> {
        self.pin_hub_signing_key(&ok)?;
        self.connection_id = self.connection_id.wrapping_add(1);
        self.backup_supported = ok.caps.iter().any(|cap| cap == "keybackup");
        self.max_file = ok.limits.as_ref().map_or(0, |limits| limits.max_file);
        self.config.routes.learn_route(&ok, &route);
        self.extension_policy(if ok.ext_policy.is_empty() {
            "any"
        } else {
            &ok.ext_policy
        })
        .await;
        if self.config.user != ok.user {
            self.profile = Profile::new();
            self.config.profile = self.profile.to_config();
        }
        self.profile.apply_welcome(&ok);
        if ok.caps.iter().any(|cap| cap == "prefs") {
            write(conn, &self.profile.begin_get("desktop-prefs-get")).await?;
        }
        self.config.user = ok.user;
        if ok.channels.iter().any(|info| info.store == "peers") {
            self.ensure_archive().await;
        }
        self.role = ok.role;
        self.typing_supported = ok.caps.iter().any(|cap| cap == "typing");
        self.typing_enabled = self.typing_supported && !ok.typing_off;
        self.reply_supported = ok.caps.iter().any(|cap| cap == "re");
        if !ok.session.is_empty() {
            self.blob.session = ok.session;
        }
        self.channels
            .retain(|ch, _| ok.channels.iter().any(|info| &info.name == ch));
        self.infos.clear();
        for info in &ok.channels {
            self.update_channel(info.clone());
        }
        self.save_keys()?;
        self.save_config()?;
        for info in &ok.channels {
            self.subscribe(conn, info).await?;
        }
        self.state(true, path).await;
        self.emit(Event::Channels(self.infos.clone())).await;
        self.signal_backup();
        Ok(())
    }

    fn update_channel(&mut self, info: ChanInfo) {
        let uid = self
            .config
            .channel_uids
            .insert(info.name.clone(), info.uid.clone());
        if uid.is_some_and(|uid| uid != info.uid) {
            self.config.last_ids.remove(&info.name);
            self.channels.remove(&info.name);
        }
        self.keys.update_channel(info.clone());
        self.channels.entry(info.name.clone()).or_default();
        if let Some(prior) = self.infos.iter_mut().find(|prior| prior.name == info.name) {
            *prior = info;
        } else {
            self.infos.push(info);
        }
    }

    async fn subscribe(&mut self, conn: &mut Conn, info: &ChanInfo) -> Result<(), Error> {
        let ch = &info.name;
        write(
            conn,
            &Msg {
                since: self.resume_id(ch),
                ..frame("sub", ch)
            },
        )
        .await?;
        write(conn, &frame("who", ch)).await?;
        if info.e2e {
            self.request_key(conn, ch, info.epoch).await?;
            let held: BTreeSet<_> = self.channels[ch]
                .messages
                .iter()
                .filter_map(|(_, held)| held.as_ref().map(|raw| raw.epoch))
                .collect();
            for epoch in held {
                self.request_key(conn, ch, epoch).await?;
            }
        }
        Ok(())
    }

    async fn request_key(&mut self, conn: &mut Conn, ch: &str, epoch: i64) -> Result<(), Error> {
        if epoch > 0
            && self.keys.chan_key(ch, epoch).is_none()
            && let Some(state) = self.channels.get_mut(ch)
            && state.requested.insert(epoch)
        {
            write(conn, &key_request(ch, epoch)).await?;
        }
        Ok(())
    }

    async fn send_frame(&mut self, conn: Option<&mut Conn>, mut msg: Msg) -> Result<(), Error> {
        let conn = conn.ok_or(Error::Disconnected)?;
        if msg.t == "typing" {
            if !self
                .config
                .desktop_typing
                .unwrap_or_else(|| self.profile.effective().typing != "off")
            {
                return Ok(());
            }
            let Some(state) = self.channels.get_mut(&msg.ch) else {
                return Ok(());
            };
            let now = Instant::now();
            if !self.typing_enabled
                || state
                    .last_typing
                    .is_some_and(|last| now.duration_since(last) < Duration::from_secs(3))
            {
                return Ok(());
            }
            state.last_typing = Some(now);
        }
        if msg.t == "msg" {
            if msg.re < 0 {
                return Err(Error::Rejected {
                    code: "badarg".into(),
                    text: "invalid reply target".into(),
                });
            }
            if msg.re != 0 && !self.reply_supported {
                return Err(Error::Rejected {
                    code: "unsupported".into(),
                    text: "this hub does not support replies".into(),
                });
            }
            let name = msg.ch.trim();
            let info = self
                .infos
                .iter()
                .find(|info| {
                    (name.is_empty() && info.default) || info.name.eq_ignore_ascii_case(name)
                })
                .ok_or(Error::NoChannel)?;
            msg.ch.clone_from(&info.name);
            if info.e2e {
                (msg.text, msg.epoch) = self.keys.seal_text(&msg.ch, &msg.text)?;
            }
        }
        write(conn, &msg).await
    }

    async fn command_reply(
        &mut self,
        conn: &mut Conn,
        mut msg: Msg,
        pending: &mut HashMap<String, Pending>,
    ) -> Result<(), Error> {
        let Some(Pending { reply, file }) = pending.remove(&msg.rid) else {
            return self.incoming(conn, msg).await;
        };
        let result = if !msg.ok || msg.t != "res" {
            Err(Error::Rejected {
                code: msg.code,
                text: msg.text,
            })
        } else if let Some(bytes) = file {
            let offer = self
                .channels
                .get(&msg.ch)
                .and_then(|state| state.offers.get(&msg.id))
                .cloned();
            if let Some(offer) = offer.filter(|offer| offer.fid == msg.fid) {
                msg.name.clone_from(&offer.name);
                self.keep_peer_file(conn, &offer, bytes).await.map(|()| msg)
            } else {
                Err(Error::NoFile)
            }
        } else {
            if let Err(err) = self.apply_command_reply(conn, &msg).await {
                let _ = reply.send(Err(io::Error::other(err.to_string()).into()));
                return Err(err);
            }
            Ok(msg)
        };
        let _ = reply.send(result);
        Ok(())
    }

    async fn apply_command_reply(&mut self, conn: &mut Conn, msg: &Msg) -> Result<(), Error> {
        if msg.rid.starts_with("create-") || msg.rid.starts_with("dm-") {
            self.incoming(conn, msg.clone()).await?;
        } else if msg.rid.starts_with("e2erotate-") {
            for update in &msg.channels {
                if let Some(prior) = self.infos.iter().find(|info| info.name == update.name) {
                    let mut info = prior.clone();
                    info.epoch = update.epoch;
                    self.keys.rotate(info.clone());
                    info.epoch = prior.epoch.max(update.epoch);
                    self.update_channel(info);
                }
            }
            self.save_keys()?;
            self.emit(Event::Channels(self.infos.clone())).await;
        } else if msg.rid.starts_with("reshare-e2epeers-")
            && let Some(ch) = msg
                .rid
                .strip_prefix("reshare-e2epeers-")
                .and_then(|tail| tail.rsplit_once('-'))
                .map(|(ch, _)| ch)
            && let Some(info) = self.infos.iter().find(|info| info.name == ch)
            && self.keys.chan_key(ch, info.epoch).is_some()
        {
            for share in self.keys.reshare(
                ch,
                info.epoch,
                &msg.peers,
                (&self.config.user, &self.config.device),
            ) {
                write(conn, &share).await?;
            }
        }
        Ok(())
    }

    fn expire_cutoff(&self, ch: &str) -> i64 {
        let expire = self
            .infos
            .iter()
            .find(|info| info.name == ch)
            .map_or(0, |info| info.expire);
        if expire > 0 {
            (crate::storage::unix_time().as_millis() as i64)
                .saturating_sub(expire.saturating_mul(1000))
        } else {
            0
        }
    }

    async fn release_held_keys(&mut self, ch: &str) -> Result<(), Error> {
        let mut released = Vec::new();
        let mut expired_ids = Vec::new();
        let cutoff = self.expire_cutoff(ch);
        if let Some(state) = self.channels.get_mut(ch) {
            state
                .requested
                .retain(|&epoch| self.keys.chan_key(ch, epoch).is_none());
            state.messages.retain_mut(|(item, held)| {
                if cutoff > 0 && item.ts > 0 && item.ts < cutoff {
                    expired_ids.push(item.id);
                    return false;
                }
                if let Some(raw) = held
                    && let Ok(clear) = display_message(raw, &self.keys)
                    && !clear.held
                {
                    *item = clear.clone();
                    *held = None;
                    released.push(clear);
                }
                true
            });
        }
        if !expired_ids.is_empty() {
            self.emit(Event::RemovedMessages {
                ch: ch.into(),
                ids: expired_ids,
            })
            .await;
        }
        if !released.is_empty() {
            self.save_config()?;
        }
        for msg in released {
            self.extension_message(ch, &msg);
            self.emit(Event::Message { ch: ch.into(), msg }).await;
        }
        Ok(())
    }

    async fn incoming(&mut self, conn: &mut Conn, msg: Msg) -> Result<(), Error> {
        let ch = msg.ch.clone();
        match msg.t.as_str() {
            "clip" => {
                if let Some(event) = self.clipboard.receive(msg, self.config.clip_sync).await {
                    self.emit(event).await;
                }
            }
            "prefs" | "res" if msg.t == "prefs" || msg.rid == "desktop-prefs-get" => {
                let result = if msg.t == "prefs" {
                    self.profile.on_push(&msg)
                } else {
                    self.profile.on_get(&msg)
                };
                match result {
                    Ok(frames) => {
                        self.config.profile = self.profile.to_config();
                        self.save_config()?;
                        for frame in frames {
                            write(conn, &frame).await?;
                        }
                    }
                    Err(err) => self.emit(error_event("prefs", err.to_string())).await,
                }
            }
            "msg" | "file" | "fileoffer" => {
                let info = self.infos.iter().find(|info| info.name == ch);
                let peer = info.is_some_and(|info| info.store == "peers");
                let historical_hub_entry = msg.hist
                    && self
                        .channels
                        .get(&ch)
                        .is_some_and(|state| !state.history.synced)
                    && info.is_some_and(|info| !info.e2e || msg.epoch > 0);
                if peer && (msg.seq != 0 || msg.t == "fileoffer" || !historical_hub_entry) {
                    self.receive_peer_entry(conn, msg, false).await?;
                    self.pump_history(conn, &ch).await?;
                } else if msg.t != "fileoffer" && msg.seq == 0 && msg.sig.is_empty() {
                    self.receive_message(conn, msg).await?;
                }
            }
            "synced" => self.peer_synced(conn, &msg).await?,
            "histreq" => self.serve_history(conn, &msg).await?,
            "histdata" => self.receive_history(conn, msg).await?,
            "peerjoin" => {
                if let Some(state) = self.channels.get_mut(&ch) {
                    let epochs = std::mem::take(&mut state.requested);
                    for epoch in epochs {
                        self.request_key(conn, &ch, epoch).await?;
                    }
                }
                self.retry_history(conn, &ch).await?;
            }
            "filepull" => self.on_file_pull(conn, msg).await?,
            "keyreq" => {
                if self.channels.contains_key(&ch)
                    && let Some(share) = self.keys.on_keyreq(&msg)
                {
                    write(conn, &share).await?;
                }
            }
            "keyshare" if self.infos.iter().any(|info| info.name == ch && info.e2e) => {
                if self.keys.on_keyshare(&msg)? {
                    if let Some(info) = self.infos.iter_mut().find(|info| info.name == ch)
                        && msg.epoch > info.epoch
                    {
                        info.epoch = msg.epoch;
                        self.keys.update_channel(info.clone());
                    }
                    self.save_keys()?;
                    self.emit(Event::Channels(self.infos.clone())).await;
                    self.release_held_keys(&ch).await?;
                }
            }
            "settings" => {
                let mut changed = Vec::new();
                let mut expiring = Vec::new();
                for update in msg.channels {
                    if let Some(info) = self.infos.iter_mut().find(|info| info.name == update.name)
                    {
                        info.topic = update.topic;
                        info.readonly = update.readonly;
                        info.expire = update.expire;
                        if info.expire > 0 {
                            expiring.push(info.name.clone());
                        }
                        if !update.store.is_empty() && info.store != update.store {
                            info.store = update.store;
                            changed.push(info.clone());
                        }
                    }
                }
                self.emit(Event::Channels(self.infos.clone())).await;
                for name in expiring {
                    if let Some(archive) = self.archive.as_mut() {
                        let _ = archive.remove(&name);
                    }
                    let cutoff = self.expire_cutoff(&name);
                    let mut ids = Vec::new();
                    if let Some(state) = self.channels.get_mut(&name) {
                        state.messages.retain(|(entry, _)| {
                            let keep = entry.ts <= 0 || entry.ts >= cutoff;
                            if !keep {
                                ids.push(entry.id);
                            }
                            keep
                        });
                    }
                    if !ids.is_empty() {
                        self.emit(Event::RemovedMessages { ch: name, ids }).await;
                    }
                }
                for info in changed {
                    self.channels
                        .entry(info.name.clone())
                        .or_default()
                        .history
                        .synced = false;
                    if info.store == "peers" {
                        self.ensure_archive().await;
                        self.subscribe(conn, &info).await?;
                    } else {
                        self.emit(Event::HistoryGap {
                            ch: info.name,
                            text: String::new(),
                        })
                        .await;
                    }
                }
            }
            "topic" | "role" => {
                if let Some(info) = self.infos.iter_mut().find(|info| info.name == ch) {
                    if msg.t == "topic" {
                        info.topic = msg.text;
                    } else if msg.from.eq_ignore_ascii_case(&self.config.user) {
                        info.role = msg.role;
                    }
                    self.emit(Event::Channels(self.infos.clone())).await;
                }
            }
            "invited" | "res"
                if msg.t == "invited"
                    || (msg.ok
                        && (msg.rid.starts_with("create-") || msg.rid.starts_with("dm-"))) =>
            {
                let created = msg.rid.starts_with("create-")
                    || (msg.rid.starts_with("dm-")
                        && msg.args.get("created").is_some_and(|value| value == "on"));
                for info in msg.channels {
                    let subscribe = !self.channels.contains_key(&info.name) || created;
                    self.update_channel(info.clone());
                    if info.store == "peers" {
                        self.ensure_archive().await;
                    }
                    if created && info.e2e {
                        self.keys.rotate(info.clone());
                    }
                    self.save_keys()?;
                    if subscribe {
                        self.subscribe(conn, &info).await?;
                    } else if info.e2e {
                        self.request_key(conn, &info.name, info.epoch).await?;
                    }
                }
                self.save_config()?;
                self.emit(Event::Channels(self.infos.clone())).await;
            }
            "who" | "join" | "part" => {
                if let Some(state) = self.channels.get_mut(&ch) {
                    match msg.t.as_str() {
                        "who" => {
                            state.peers = msg.users.into_iter().collect();
                            state.bots = msg
                                .bot_users
                                .into_iter()
                                .filter(|user| state.peers.contains(user))
                                .collect();
                        }
                        "join" => {
                            state.peers.insert(msg.from.clone());
                            if msg.bot {
                                state.bots.insert(msg.from.clone());
                            } else {
                                state.bots.remove(&msg.from);
                            }
                        }
                        _ => {
                            state.peers.remove(&msg.from);
                            state.bots.remove(&msg.from);
                            state.typing.remove(&msg.from);
                        }
                    }
                    let peers = state.peers.iter().cloned().collect();
                    let bots = state.bots.iter().cloned().collect();
                    let retry: Vec<_> =
                        if msg.t == "join" && !msg.from.eq_ignore_ascii_case(&self.config.user) {
                            std::mem::take(&mut state.requested).into_iter().collect()
                        } else {
                            Vec::new()
                        };
                    self.emit(Event::Presence {
                        ch: ch.clone(),
                        peers,
                        bots,
                    })
                    .await;
                    for epoch in retry {
                        self.request_key(conn, &ch, epoch).await?;
                    }
                }
                if msg.t == "join" {
                    self.retry_history(conn, &ch).await?;
                }
            }
            "typing" if self.typing_enabled => {
                if let Some(state) = self.channels.get_mut(&ch) {
                    let now = Instant::now();
                    state.typing.retain(|_, until| *until > now);
                    state
                        .typing
                        .insert(msg.from.clone(), now + Duration::from_secs(5));
                    self.emit(Event::Typing { ch, user: msg.from }).await;
                }
            }
            "policy" => {
                if !msg.ext_policy.is_empty() {
                    self.extension_policy(&msg.ext_policy).await;
                }
                self.typing_enabled = self.typing_supported && !msg.typing_off;
                if !self.typing_enabled {
                    for state in self.channels.values_mut() {
                        state.typing.clear();
                    }
                }
            }
            "removed" | "kicked" | "banned"
                if msg.t == "removed" || msg.from.eq_ignore_ascii_case(&self.config.user) =>
            {
                self.channels.remove(&ch);
                self.infos.retain(|info| info.name != ch);
                self.emit(Event::Channels(self.infos.clone())).await;
            }
            "deleted" | "purged" | "expired" => {
                if self.channels.contains_key(&ch) {
                    self.delete_peer_entries(&msg).await;
                    self.save_config()?;
                    self.pump_history(conn, &ch).await?;
                }
            }
            "err" => self.emit(error_event(&msg.code, msg.text)).await,
            "res" if !msg.ok => self.emit(error_event(&msg.code, msg.text)).await,
            _ => {}
        }
        Ok(())
    }

    async fn extension_policy(&mut self, policy: &str) {
        if let Err(err) = self.extensions.configure(policy) {
            self.emit(error_event("extensions", err)).await;
        }
    }

    fn extension_hub_addrs(&self) -> Vec<String> {
        let routes = &self.config.routes;
        crate::extensions::valid_addresses(
            std::iter::once(transport::split_hub(&routes.hub, 7777).0)
                .chain(routes.hub_addrs.iter().cloned()),
        )
    }

    fn extension_channel(&self, name: &str) -> String {
        if self
            .infos
            .iter()
            .any(|info| info.name == name && info.kind != "dm")
        {
            format!("#{name}")
        } else {
            String::new()
        }
    }

    async fn handle_extension(
        &mut self,
        conn: Option<&mut Conn>,
        request: crate::extensions::Request,
    ) {
        use serde_json::json;
        if !request.live() {
            return;
        }
        let query = &request.query;
        let result = match query.op.as_str() {
            "register_command" => {
                self.extensions.register(request);
                return;
            }
            "send" => {
                if !request.manifest.covers("send", &query.channel, false) {
                    Err((
                        "capability",
                        "send capability does not cover this channel".into(),
                    ))
                } else {
                    let ch = &query.channel[1..];
                    if self.extension_channel(ch).is_empty() {
                        Err(("invalid", "channel unavailable".into()))
                    } else if query.text.is_empty() {
                        Err(("send", "empty message".into()))
                    } else if query.text.len() > self.profile.max_msg() {
                        Err((
                            "send",
                            format!(
                                "message exceeds the hub limit of {} bytes",
                                self.profile.max_msg()
                            ),
                        ))
                    } else {
                        self.send_frame(
                            conn,
                            Msg {
                                text: query.text.clone(),
                                ..frame("msg", ch)
                            },
                        )
                        .await
                        .map(|()| json!({}))
                        .map_err(|err| ("send", err.to_string()))
                    }
                }
            }
            "print" => {
                if query.text.len() > 1024 || !crate::packs::plain(&query.text) {
                    Err((
                        "invalid",
                        "expected a plain text line of at most 1024 bytes".into(),
                    ))
                } else {
                    self.emit(Event::ExtensionLine {
                        ch: self.active.clone(),
                        text: format!("{}: {}", request.manifest.id, query.text),
                    })
                    .await;
                    Ok(json!({}))
                }
            }
            "files" if request.manifest.has("files") => {
                let mut ids: Vec<_> = self
                    .channels
                    .get(&self.active)
                    .filter(|_| !self.extension_channel(&self.active).is_empty())
                    .into_iter()
                    .flat_map(|state| &state.messages)
                    .filter(|(msg, _)| msg.kind == "file" && !msg.held)
                    .map(|(msg, _)| msg.id)
                    .collect();
                ids.sort_unstable();
                Ok(json!({"files": &ids[ids.len().saturating_sub(100)..]}))
            }
            "files" => Err(("capability", "files capability required".into())),
            _ => Err(("capability", "operation is unavailable".into())),
        };
        request.reply(result);
    }

    fn extension_message(&self, ch: &str, msg: &Message) {
        if msg.kind == "msg"
            && !msg.held
            && let Some(info) = self
                .infos
                .iter()
                .find(|info| info.name == ch && info.kind != "dm")
        {
            self.extensions.message(
                &format!("#{ch}"),
                &msg.from,
                &msg.text,
                msg.ts,
                msg.epoch > 0 || info.e2e,
                msg.hist,
            );
        }
    }

    async fn receive_message(&mut self, conn: &mut Conn, raw: Msg) -> Result<(), Error> {
        let ch = raw.ch.clone();
        let cutoff = self.expire_cutoff(&ch);
        if cutoff > 0 && raw.ts > 0 && raw.ts < cutoff {
            if raw.id > 0 {
                let last = self.config.last_ids.entry(ch).or_default();
                *last = (*last).max(raw.id);
            }
            return Ok(());
        }
        let Some(state) = self.channels.get_mut(&ch) else {
            return Ok(());
        };
        if raw.id > 0 && state.messages.iter().any(|(msg, _)| msg.id == raw.id) {
            return Ok(());
        }
        state.typing.remove(&raw.from);
        let msg = display_message(&raw, &self.keys)?;
        let held = msg.held;
        let epoch = raw.epoch;
        let last = self.config.last_ids.entry(ch.clone()).or_default();
        *last = (*last).max(msg.id);
        let pos = state
            .messages
            .partition_point(|(prior, _)| prior.id <= msg.id);
        state
            .messages
            .insert(pos, (msg.clone(), held.then_some(raw)));
        if state.messages.len() > MESSAGE_LIMIT {
            state.messages.pop_front();
        }
        self.save_config()?;
        self.extension_message(&ch, &msg);
        self.emit(Event::Message {
            ch: ch.clone(),
            msg,
        })
        .await;
        if held {
            self.request_key(conn, &ch, epoch).await?;
        }
        Ok(())
    }
}

fn display_message(raw: &Msg, keys: &KeyRing) -> Result<Message, Error> {
    let file = matches!(raw.t.as_str(), "file" | "fileoffer");
    let held = raw.epoch > 0 && keys.chan_key(&raw.ch, raw.epoch).is_none();
    let text = if held {
        String::new()
    } else if raw.epoch == 0 {
        if file {
            raw.name.clone()
        } else {
            raw.text.clone()
        }
    } else if file {
        let key = keys
            .chan_key(&raw.ch, raw.epoch)
            .ok_or_else(|| crate::keys::Error::Missing {
                channel: raw.ch.clone(),
                epoch: raw.epoch,
            })?;
        crate::e2e::decrypt_name(key, &raw.ch, raw.epoch, &raw.name)
            .map_err(crate::keys::Error::from)?
    } else {
        keys.open_text(raw)?
    };
    Ok(Message {
        id: raw.id,
        re: if file { 0 } else { raw.re.max(0) },
        ts: raw.ts,
        from: raw.from.clone(),
        bot: raw.bot,
        text,
        held,
        hist: raw.hist,
        kind: if file { "file".into() } else { raw.t.clone() },
        fid: raw.fid.clone(),
        size: raw.size,
        epoch: raw.epoch,
        seq: raw.seq,
    })
}

fn retry_time(backoff: &mut u64) -> Instant {
    let jitter = rand::rng().random_range(900..=1100);
    let delay = Duration::from_millis((*backoff * jitter).min(30_000));
    *backoff = (*backoff * 2).min(30);
    Instant::now() + delay
}

#[cfg(test)]
mod extension_tests {
    use super::*;
    use crate::{extensions::Candidate, secrets::MemoryKeyStore};

    fn python_available() -> bool {
        std::process::Command::new("python3")
            .arg("--version")
            .output()
            .is_ok_and(|out| out.status.success())
    }

    fn install(root: &Path, id: &str, caps: &[&str], args: &[&str]) {
        let folder = tempfile::tempdir().unwrap();
        let argv: Vec<_> = ["python3", "-u", "extension.py"]
            .into_iter()
            .chain(args.iter().copied())
            .collect();
        std::fs::write(
            folder.path().join("extension.json"),
            serde_json::to_vec(&serde_json::json!({
                "id": id, "name": id, "version": "1.0.0",
                "command": {"default": argv}, "capabilities": caps
            }))
            .unwrap(),
        )
        .unwrap();
        std::fs::write(
            folder.path().join("extension.py"),
            include_bytes!("../../../code/testdata/extension.py"),
        )
        .unwrap();
        Candidate::local(folder.path())
            .unwrap()
            .install(root, false)
            .unwrap();
    }

    async fn until_log(session: &mut Session<'_>, id: &str, needle: &str) -> String {
        time::timeout(Duration::from_secs(8), async {
            loop {
                let entries = session.extensions.entries().unwrap();
                let entry = entries.into_iter().find(|entry| entry.id == id).unwrap();
                if entry.log.contains(needle) { return entry.log; }
                tokio::select! {
                    Some(request) = session.extension_requests.recv() => session.handle_extension(None, request).await,
                    _ = time::sleep(Duration::from_millis(20)) => {}
                }
            }
        }).await.unwrap_or_else(|_| panic!("missing {needle:?} in {id} log"))
    }

    #[tokio::test]
    async fn shared_python_extension_obeys_grants_and_policy() {
        if !python_available() {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        install(
            root.path(),
            "specific",
            &["commands", "read:#a", "send:#a"],
            &[],
        );
        install(root.path(), "wildcard", &["read:*"], &[]);
        install(root.path(), "tampered", &["read:*"], &[]);
        std::fs::write(
            root.path().join("extensions/tampered/extension.py"),
            "changed",
        )
        .unwrap();
        let store = MemoryKeyStore::default();
        let (events, mut event_rx) = mpsc::channel(32);
        let mut session = Session::open(root.path().into(), Some(&store), events).unwrap();
        for (name, e2e, kind) in [
            ("a", false, ""),
            ("b", false, ""),
            ("c", true, ""),
            ("dm", false, "dm"),
        ] {
            session.update_channel(ChanInfo {
                name: name.into(),
                e2e,
                kind: kind.into(),
                ..Default::default()
            });
        }
        session.active = "a".into();
        session.extensions.configure("none").unwrap();
        for entry in session.extensions.entries().unwrap() {
            assert_eq!(entry.status, "Refused by hub policy");
            assert!(entry.log.is_empty());
        }
        session.extensions.configure("any").unwrap();
        let refused = session
            .extensions
            .entries()
            .unwrap()
            .into_iter()
            .find(|entry| entry.id == "tampered")
            .unwrap();
        assert!(refused.status.contains("files differ"));
        until_log(&mut session, "specific", "\"id\": 6").await;
        until_log(&mut session, "wildcard", "started").await;
        assert!(
            matches!(event_rx.try_recv().unwrap(), Event::ExtensionLine { ch, text } if ch == "a" && text == "specific: ready")
        );
        for (ch, text, epoch, hist) in [
            ("a", "allowed-a", 0, false),
            ("a", "replayed-history", 0, true),
            ("b", "b-secret", 0, false),
            ("a", "explicit-e2e", 1, false),
            ("c", "e2e-secret", 1, false),
            ("dm", "dm-secret", 0, false),
            ("a", "barrier", 0, false),
        ] {
            session.extension_message(
                ch,
                &Message {
                    text: text.into(),
                    epoch,
                    hist,
                    kind: "msg".into(),
                    ..Default::default()
                },
            );
        }
        let specific = until_log(&mut session, "specific", "barrier").await;
        let wildcard = until_log(&mut session, "wildcard", "barrier").await;
        assert!(specific.contains("allowed-a") && specific.contains("explicit-e2e"));
        assert!(
            specific.contains("\"error\": \"capability\", \"id\": 1"),
            "{specific}"
        );
        assert!(
            specific.contains("\"error\": \"conflict\", \"id\": 2"),
            "{specific}"
        );
        assert!(
            specific.contains("\"error\": \"conflict\", \"id\": 5"),
            "{specific}"
        );
        assert!(!specific.contains("b-secret"));
        assert!(wildcard.contains("b-secret") && !wildcard.contains("explicit-e2e"));
        for log in [&specific, &wildcard] {
            for hidden in ["replayed-history", "dm-secret", "e2e-secret"] {
                assert!(!log.contains(hidden));
            }
        }
        assert!(
            session
                .extensions
                .command("/custom hello world", "#a", &[])
                .unwrap()
        );
        until_log(&mut session, "specific", "\"args\": \"hello world\"").await;
        session.extensions.configure("none").unwrap();
        assert!(
            !session
                .extensions
                .command("/custom hello world", "#a", &[])
                .unwrap()
        );
        session.extensions.shutdown().await;
    }

    #[tokio::test]
    async fn shared_python_routes_and_restart_limit() {
        if !python_available() {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        install(root.path(), "provider", &["transport"], &["127.0.0.1:7777"]);
        install(root.path(), "oversized", &[], &[]);
        let store = MemoryKeyStore::default();
        let (events, _event_rx) = mpsc::channel(32);
        let mut session = Session::open(root.path().into(), Some(&store), events).unwrap();
        session.extensions.configure("any").unwrap();
        until_log(&mut session, "provider", "started").await;
        let routes = session
            .extensions
            .route_requests(vec!["hub.example.com:7777".into()]);
        assert_eq!(routes.len(), 1);
        for response in routes {
            assert_eq!(
                time::timeout(Duration::from_secs(3), response)
                    .await
                    .unwrap()
                    .unwrap(),
                ["127.0.0.1:7777"]
            );
        }
        time::timeout(Duration::from_secs(8), async {
            loop {
                let entry = session
                    .extensions
                    .entries()
                    .unwrap()
                    .into_iter()
                    .find(|entry| entry.id == "oversized")
                    .unwrap();
                if entry.status == "Failed" {
                    assert_eq!(
                        entry.log.matches("line exceeds 64 KiB").count(),
                        4,
                        "{}",
                        entry.log
                    );
                    break;
                }
                time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        session.extensions.shutdown().await;
    }
}
