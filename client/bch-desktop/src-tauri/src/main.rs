#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use bch_core::{
    client::{Client, ClientConfig, ClientHandle, Clipboard, DeviceFingerprint, Event, Message},
    conn::{Conn, Error as ConnError},
    extensions, joinlink, packs, transport,
};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use tauri::{Emitter, Manager, State};
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_notification::NotificationExt;
use tauri_plugin_opener::OpenerExt;
use tokio::{sync::oneshot, time::timeout};

struct Desktop {
    client: ClientHandle,
    data_dir: PathBuf,
    ready: Mutex<Option<oneshot::Sender<()>>>,
    clipboard: Arc<SystemClipboard>,
    windows: Mutex<Windows>,
    next_window: AtomicUsize,
    notifications: AtomicBool,
    extension_reviews: Mutex<BTreeMap<String, (usize, extensions::Candidate)>>,
    pack_reviews: Mutex<BTreeMap<String, (usize, packs::Candidate)>>,
}

#[derive(Default)]
struct SystemClipboard(Mutex<Option<arboard::Clipboard>>);

impl SystemClipboard {
    fn access<T>(
        &self,
        operation: impl FnOnce(&mut arboard::Clipboard) -> Result<T, arboard::Error>,
    ) -> Result<T, String> {
        let mut clipboard = self.0.lock().map_err(error)?;
        if clipboard.is_none() {
            *clipboard = Some(arboard::Clipboard::new().map_err(error)?);
        }
        operation(clipboard.as_mut().ok_or("Clipboard unavailable")?).map_err(error)
    }
}

impl Clipboard for SystemClipboard {
    fn read_text(&self) -> Result<Option<String>, String> {
        self.access(|clipboard| match clipboard.get_text() {
            Ok(text) => Ok(Some(text)),
            Err(arboard::Error::ContentNotAvailable) => Ok(None),
            Err(err) => Err(err),
        })
    }

    fn write_text(&self, text: String) -> Result<(), String> {
        self.access(|clipboard| clipboard.set_text(text))
    }
}

#[derive(Default)]
struct Windows {
    state: Option<Event>,
    channels: Vec<bch_core::proto::ChanInfo>,
    dms: BTreeMap<String, (String, String)>,
}

#[derive(serde::Serialize)]
struct Startup {
    hub: String,
    channel: Option<String>,
    events: Vec<Event>,
    theme: String,
}

fn error(err: impl std::fmt::Display) -> String {
    err.to_string()
}

#[tauri::command]
fn start_events(
    window: tauri::WebviewWindow,
    state: State<'_, Desktop>,
) -> Result<Startup, String> {
    let config = ClientConfig::load(&state.data_dir).map_err(error)?;
    let windows = state.windows.lock().map_err(error)?;
    let channel = windows.dms.get(window.label()).map(|(ch, _)| ch.clone());
    if window.label() != "main" && channel.is_none() {
        return Err("Direct message window is no longer available".into());
    }
    let events = windows
        .state
        .iter()
        .cloned()
        .chain(std::iter::once(Event::Channels(
            windows
                .channels
                .iter()
                .filter(|info| channel.as_ref().is_none_or(|ch| &info.name == ch))
                .cloned()
                .collect(),
        )))
        .collect();
    if let Some(ready) = state.ready.lock().map_err(error)?.take() {
        let _ = ready.send(());
    }
    Ok(Startup {
        hub: config.routes.hub,
        channel,
        events,
        theme: config.desktop_theme,
    })
}

#[derive(serde::Serialize)]
struct HubPreview {
    address: String,
    fingerprint: String,
}

#[tauri::command]
async fn preview_hub(input: String, is_link: bool) -> Result<HubPreview, String> {
    let (address, mut fingerprint) = if is_link {
        let link = joinlink::parse(&input).map_err(error)?;
        (link.addrs[0].clone(), link.fingerprint)
    } else {
        (input, String::new())
    };
    let (dial_address, _, tls) = transport::split_hub(&address, 7777);
    if tls && fingerprint.is_empty() {
        if is_link {
            return Err("This TLS invite has no fingerprint. Ask for a new invite.".into());
        }
        // Force a certificate mismatch before sending any application data.
        fingerprint = match timeout(
            Duration::from_secs(8),
            Conn::connect(dial_address, Some("probe")),
        )
        .await
        {
            Ok(Err(ConnError::PinMismatch { got, .. })) => got,
            Ok(Err(err)) => return Err(error(err)),
            Err(err) => return Err(error(err)),
            Ok(_) => return Err("Could not read the hub fingerprint".into()),
        };
    }
    Ok(HubPreview {
        address,
        fingerprint,
    })
}

#[tauri::command]
async fn setup_link(state: State<'_, Desktop>, link: String) -> Result<String, String> {
    state.client.apply_link(&link).await.map_err(error)
}

#[tauri::command]
async fn setup_hub(
    state: State<'_, Desktop>,
    addr: String,
    fp: Option<String>,
) -> Result<(), String> {
    state
        .client
        .set_hub(addr, fp.as_deref())
        .await
        .map_err(error)
}

#[tauri::command]
async fn sign_in(state: State<'_, Desktop>, user: String, pass: String) -> Result<(), String> {
    state.client.sign_in(user, pass).await.map_err(error)
}

#[tauri::command]
async fn sign_up(
    state: State<'_, Desktop>,
    code: String,
    user: String,
    pass: String,
) -> Result<(), String> {
    state.client.sign_up(code, user, pass).await.map_err(error)
}

#[tauri::command]
async fn sign_out(state: State<'_, Desktop>) -> Result<(), String> {
    state.client.sign_out().await.map_err(error)
}

#[tauri::command]
async fn send(
    state: State<'_, Desktop>,
    ch: String,
    text: String,
    re: Option<i64>,
) -> Result<(), String> {
    state
        .client
        .compose_reply(ch, text, re.unwrap_or(0))
        .await
        .map_err(error)
}

#[tauri::command]
async fn typing(state: State<'_, Desktop>, ch: String) -> Result<(), String> {
    state.client.typing(ch).await.map_err(error)
}

#[tauri::command]
async fn history(state: State<'_, Desktop>, ch: String) -> Result<Vec<Message>, String> {
    state.client.history(ch).await.map_err(error)
}

#[tauri::command]
async fn create_channel(
    state: State<'_, Desktop>,
    name: String,
    encrypted: bool,
    peer_storage: bool,
) -> Result<(), String> {
    state
        .client
        .create_channel_with_storage(name, encrypted, peer_storage)
        .await
        .map_err(error)
}

#[tauri::command]
async fn reset_hub_signing_key(
    state: State<'_, Desktop>,
    replacement: Option<String>,
) -> Result<(), String> {
    state
        .client
        .reset_hub_signing_key(replacement)
        .await
        .map_err(error)
}

#[tauri::command]
async fn set_device_name(state: State<'_, Desktop>, device: String) -> Result<(), String> {
    state.client.set_device_name(device).await.map_err(error)
}

#[tauri::command]
async fn discover_hubs() -> Result<Vec<String>, String> {
    bch_core::discovery::discover().await.map_err(error)
}

#[tauri::command]
async fn attach(
    app: tauri::AppHandle,
    state: State<'_, Desktop>,
    ch: String,
) -> Result<(), String> {
    let path =
        tauri::async_runtime::spawn_blocking(move || app.dialog().file().blocking_pick_file())
            .await
            .map_err(error)?;
    if let Some(path) = path {
        state
            .client
            .upload(&ch, &path.into_path().map_err(error)?)
            .await
            .map_err(error)?;
    }
    Ok(())
}

#[tauri::command]
async fn upload_files(
    state: State<'_, Desktop>,
    ch: String,
    paths: Vec<PathBuf>,
) -> Result<(), String> {
    let mut failures = Vec::new();
    for path in paths {
        if let Err(err) = state.client.upload(&ch, &path).await {
            failures.push(format!("{}: {err}", path.display()));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("\n"))
    }
}

#[tauri::command]
async fn download_file(
    app: tauri::AppHandle,
    state: State<'_, Desktop>,
    ch: String,
    id: i64,
) -> Result<(), String> {
    let dir = app.path().download_dir().map_err(error)?;
    let path = state.client.download(&ch, id, &dir).await.map_err(error)?;
    app.opener().reveal_item_in_dir(&path).map_err(|err| {
        format!(
            "Saved to {}. Could not reveal the file: {err}",
            path.display()
        )
    })
}

#[tauri::command]
async fn invite_people(
    state: State<'_, Desktop>,
    ch: String,
    args: BTreeMap<String, String>,
) -> Result<String, String> {
    state.client.invite(&ch, args).await.map_err(error)
}

#[tauri::command]
async fn device_fingerprint(state: State<'_, Desktop>) -> Result<String, String> {
    state.client.device_fingerprint().await.map_err(error)
}

#[tauri::command]
fn copy_invite(state: State<'_, Desktop>, link: String) -> Result<(), String> {
    state.clipboard.write_text(link)
}

#[tauri::command]
async fn verify_device(
    state: State<'_, Desktop>,
    ch: String,
    user: String,
) -> Result<Vec<DeviceFingerprint>, String> {
    state.client.verify_info(&ch, &user).await.map_err(error)
}

#[tauri::command]
async fn open_dm(state: State<'_, Desktop>, target: String) -> Result<String, String> {
    if target
        .trim_start_matches([' ', '<', '"', '\''])
        .to_ascii_lowercase()
        .starts_with("bch://")
    {
        state.client.redeem_dm_link(&target).await.map_err(error)
    } else {
        state.client.open_dm(&target).await.map_err(error)
    }
}

#[tauri::command]
async fn pop_out(
    app: tauri::AppHandle,
    state: State<'_, Desktop>,
    ch: String,
    title: String,
) -> Result<(), String> {
    let label = {
        let mut windows = state.windows.lock().map_err(error)?;
        if let Some(window) = windows
            .dms
            .iter()
            .find(|(_, (name, _))| name == &ch)
            .and_then(|(label, _)| app.get_webview_window(label))
        {
            drop(windows);
            return window.set_focus().map_err(error);
        }
        let uid = windows
            .channels
            .iter()
            .find(|info| info.name == ch && info.kind == "dm")
            .ok_or("No such direct message")?
            .uid
            .clone();
        let label = format!("dm-{}", state.next_window.fetch_add(1, Ordering::Relaxed));
        windows.dms.insert(label.clone(), (ch, uid));
        label
    };
    let result =
        tauri::WebviewWindowBuilder::new(&app, &label, tauri::WebviewUrl::App("index.html".into()))
            .title(title)
            .inner_size(520., 560.)
            .min_inner_size(360., 360.)
            .build();
    match result {
        Ok(window) => {
            let label = label.clone();
            window.on_window_event(move |event| {
                if matches!(event, tauri::WindowEvent::Destroyed)
                    && let Ok(mut windows) = app.state::<Desktop>().windows.lock()
                {
                    windows.dms.remove(&label);
                }
            });
            Ok(())
        }
        Err(err) => {
            state.windows.lock().map_err(error)?.dms.remove(&label);
            Err(error(err))
        }
    }
}

#[derive(serde::Serialize)]
struct SettingsInfo {
    device: String,
    theme: String,
    notifications: bool,
    clip_sync: bool,
    data_folder: PathBuf,
    secrets_backend: String,
}

#[tauri::command]
async fn settings_info(state: State<'_, Desktop>) -> Result<SettingsInfo, String> {
    let config = state.client.config().await.map_err(error)?;
    let backend = std::fs::read(state.data_dir.join("private/config.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .and_then(|meta| meta["secrets"].as_str().map(str::to_owned));
    Ok(SettingsInfo {
        device: config.device,
        theme: config.desktop_theme,
        notifications: config.desktop_notifications,
        clip_sync: config.clip_sync,
        data_folder: state.data_dir.clone(),
        secrets_backend: backend.unwrap_or_else(|| "Unavailable".into()),
    })
}

#[tauri::command]
async fn set_clipboard_sync(state: State<'_, Desktop>, enabled: bool) -> Result<(), String> {
    state
        .client
        .set_clipboard_sync(enabled)
        .await
        .map_err(error)
}

#[tauri::command]
async fn push_clipboard(state: State<'_, Desktop>) -> Result<(), String> {
    state.client.push_clipboard().await.map_err(error)
}

#[tauri::command]
async fn pull_clipboard(state: State<'_, Desktop>) -> Result<(), String> {
    state.client.pull_clipboard().await.map_err(error)
}

async fn pack_entries(dir: PathBuf) -> Result<Vec<packs::Entry>, String> {
    tauri::async_runtime::spawn_blocking(move || packs::list(&dir))
        .await
        .map_err(error)?
}

#[tauri::command]
async fn list_packs(state: State<'_, Desktop>) -> Result<Vec<packs::Entry>, String> {
    pack_entries(state.data_dir.clone()).await
}

#[derive(serde::Serialize)]
struct ExtensionReview {
    ticket: usize,
    manifest: extensions::Manifest,
    commit: String,
    argv: Vec<String>,
    added: Vec<String>,
    removed: Vec<String>,
}

#[tauri::command]
async fn review_extension(
    window: tauri::WebviewWindow,
    state: State<'_, Desktop>,
    git: Option<String>,
    update: Option<String>,
) -> Result<Option<ExtensionReview>, String> {
    let dir = state.data_dir.clone();
    let app = window.app_handle().clone();
    let candidate = tauri::async_runtime::spawn_blocking(move || match (git, update) {
        (Some(source), None) => extensions::Candidate::git(&source).map(Some),
        (None, Some(id)) => extensions::Candidate::update(&dir, &id).map(Some),
        (None, None) => app
            .dialog()
            .file()
            .blocking_pick_folder()
            .map(|path| extensions::Candidate::local(&path.into_path().map_err(error)?))
            .transpose(),
        _ => Err("Choose one extension source".into()),
    })
    .await
    .map_err(error)??;
    let Some(candidate) = candidate else {
        return Ok(None);
    };
    let ticket = state.next_window.fetch_add(1, Ordering::Relaxed);
    let review = ExtensionReview {
        ticket,
        manifest: candidate.manifest.clone(),
        commit: candidate.pin.commit.clone(),
        argv: candidate.manifest.argv().to_vec(),
        added: candidate.added.clone(),
        removed: candidate.removed.clone(),
    };
    state
        .extension_reviews
        .lock()
        .map_err(error)?
        .insert(window.label().into(), (ticket, candidate));
    Ok(Some(review))
}

#[tauri::command]
async fn finish_extension_review(
    window: tauri::WebviewWindow,
    state: State<'_, Desktop>,
    ticket: usize,
    install: bool,
    confirm_added: bool,
) -> Result<(), String> {
    let candidate = {
        let mut reviews = state.extension_reviews.lock().map_err(error)?;
        if !reviews
            .get(window.label())
            .is_some_and(|(current, _)| *current == ticket)
        {
            return Err("Extension review expired".into());
        }
        reviews
            .remove(window.label())
            .expect("review checked under lock")
            .1
    };
    if install {
        let dir = state.data_dir.clone();
        tauri::async_runtime::spawn_blocking(move || candidate.install(&dir, confirm_added))
            .await
            .map_err(error)??;
        state.client.extension_refresh().await.map_err(error)?;
    }
    Ok(())
}

#[tauri::command]
async fn list_extensions(state: State<'_, Desktop>) -> Result<Vec<extensions::Entry>, String> {
    state.client.extension_list().await.map_err(error)
}

#[tauri::command]
async fn change_extension(
    state: State<'_, Desktop>,
    id: String,
    disabled: Option<bool>,
) -> Result<(), String> {
    let dir = state.data_dir.clone();
    tauri::async_runtime::spawn_blocking(move || extensions::change_state(&dir, &id, disabled))
        .await
        .map_err(error)??;
    state.client.extension_refresh().await.map_err(error)
}

#[tauri::command]
async fn extension_active(state: State<'_, Desktop>, ch: String) -> Result<(), String> {
    state.client.extension_active(ch).await.map_err(error)
}

#[derive(serde::Serialize)]
struct PackReview {
    ticket: usize,
    manifest: packs::Manifest,
    commit: String,
}

#[tauri::command]
async fn review_pack(
    window: tauri::WebviewWindow,
    state: State<'_, Desktop>,
    git: Option<String>,
    update: Option<String>,
) -> Result<Option<PackReview>, String> {
    let dir = state.data_dir.clone();
    let app = window.app_handle().clone();
    let candidate = tauri::async_runtime::spawn_blocking(move || match (git, update) {
        (Some(source), None) => packs::Candidate::git(&source).map(Some),
        (None, Some(id)) => packs::Candidate::update(&dir, &id).map(Some),
        (None, None) => app
            .dialog()
            .file()
            .blocking_pick_folder()
            .map(|path| packs::Candidate::local(&path.into_path().map_err(error)?))
            .transpose(),
        _ => Err("Choose one pack source".into()),
    })
    .await
    .map_err(error)??;
    let Some(candidate) = candidate else {
        return Ok(None);
    };
    let ticket = state.next_window.fetch_add(1, Ordering::Relaxed);
    let review = PackReview {
        ticket,
        manifest: candidate.pack.manifest.clone(),
        commit: candidate.pin.commit.clone(),
    };
    state
        .pack_reviews
        .lock()
        .map_err(error)?
        .insert(window.label().into(), (ticket, candidate));
    Ok(Some(review))
}

#[tauri::command]
async fn finish_pack_review(
    window: tauri::WebviewWindow,
    state: State<'_, Desktop>,
    ticket: usize,
    install: bool,
) -> Result<(), String> {
    let candidate = {
        let mut reviews = state.pack_reviews.lock().map_err(error)?;
        if !reviews
            .get(window.label())
            .is_some_and(|(current, _)| *current == ticket)
        {
            return Err("Pack review expired".into());
        }
        reviews
            .remove(window.label())
            .expect("review checked under lock")
            .1
    };
    if install {
        let dir = state.data_dir.clone();
        tauri::async_runtime::spawn_blocking(move || candidate.install(&dir))
            .await
            .map_err(error)??;
        window
            .app_handle()
            .emit("desktop://packs", ())
            .map_err(error)?;
    }
    Ok(())
}

#[tauri::command]
async fn remove_pack(
    app: tauri::AppHandle,
    state: State<'_, Desktop>,
    id: String,
) -> Result<(), String> {
    let dir = state.data_dir.clone();
    tauri::async_runtime::spawn_blocking(move || packs::remove(&dir, &id))
        .await
        .map_err(error)??;
    app.emit("desktop://packs", ()).map_err(error)
}

#[tauri::command]
async fn apply_pack_preset(state: State<'_, Desktop>, id: String) -> Result<(), String> {
    let typing = pack_entries(state.data_dir.clone())
        .await?
        .into_iter()
        .find(|entry| entry.id == id)
        .and_then(|entry| entry.content)
        .and_then(|content| content.preset.get("typing").cloned())
        .ok_or("Pack has no desktop preset settings")?;
    state
        .client
        .set_device_typing(typing == "on")
        .await
        .map_err(error)
}

#[tauri::command]
async fn save_preferences(
    app: tauri::AppHandle,
    state: State<'_, Desktop>,
    theme: String,
    notifications: bool,
) -> Result<(), String> {
    let builtin = |value: &str| matches!(value, "system" | "light" | "dark");
    if !builtin(&theme) {
        let (base, id) = theme.split_once(':').ok_or("Unknown appearance")?;
        if !builtin(base)
            || !pack_entries(state.data_dir.clone())
                .await?
                .iter()
                .any(|entry| {
                    entry.id == id && entry.content.as_ref().is_some_and(|p| p.theme.is_some())
                })
        {
            return Err("Unknown appearance".into());
        }
    }
    state
        .client
        .set_desktop_preferences(theme.clone(), notifications)
        .await
        .map_err(error)?;
    state.notifications.store(notifications, Ordering::Relaxed);
    app.emit("desktop://theme", theme).map_err(error)
}

#[tauri::command]
async fn account_info(state: State<'_, Desktop>) -> Result<Vec<String>, String> {
    state.client.account_info().await.map_err(error)
}

#[tauri::command]
async fn export_account(
    window: tauri::WebviewWindow,
    state: State<'_, Desktop>,
) -> Result<Option<String>, String> {
    let app = window.app_handle().clone();
    let path = tauri::async_runtime::spawn_blocking(move || {
        app.dialog()
            .file()
            .set_file_name("backchannel-account.zip")
            .add_filter("ZIP archive", &["zip"])
            .blocking_save_file()
    })
    .await
    .map_err(error)?;
    let Some(path) = path else {
        return Ok(None);
    };
    let path = path.into_path().map_err(error)?;
    let saved = state.client.export_account(&path).await.map_err(error)?;
    Ok(Some(saved.to_string_lossy().into_owned()))
}

#[tauri::command]
async fn change_password(
    state: State<'_, Desktop>,
    old: String,
    new: String,
    keep: bool,
) -> Result<(), String> {
    state
        .client
        .change_password(old, new, keep)
        .await
        .map_err(error)
}

#[tauri::command]
async fn key_status(state: State<'_, Desktop>) -> Result<Vec<(String, i64)>, String> {
    state.client.key_status().await.map_err(error)
}

#[tauri::command]
async fn key_backup_status(
    state: State<'_, Desktop>,
) -> Result<bch_core::client::KeyBackupStatus, String> {
    state.client.key_backup_status().await.map_err(error)
}

#[tauri::command]
async fn key_backup_enable(
    state: State<'_, Desktop>,
    recovery: tauri::ipc::Channel<String>,
) -> Result<(), String> {
    let (code, upload) = state.client.key_backup_enable().await.map_err(error)?;
    recovery
        .send(code)
        .map_err(|_| "could not display the recovery code".to_owned())?;
    upload.await.map_err(error)
}

#[tauri::command]
async fn key_backup_restore(state: State<'_, Desktop>, code: String) -> Result<usize, String> {
    state.client.key_backup_restore(&code).await.map_err(error)
}

#[tauri::command]
async fn key_backup_disable(state: State<'_, Desktop>) -> Result<(), String> {
    state.client.key_backup_disable().await.map_err(error)
}

#[tauri::command]
fn copy_recovery_code(state: State<'_, Desktop>, code: String) -> Result<(), String> {
    state
        .clipboard
        .write_text(code)
        .map_err(|_| "Could not copy the recovery code".into())
}

#[tauri::command]
async fn share_keys(state: State<'_, Desktop>, ch: String, rotate: bool) -> Result<(), String> {
    state.client.share_keys(&ch, rotate).await.map_err(error)
}

#[tauri::command]
fn open_data_folder(app: tauri::AppHandle, state: State<'_, Desktop>) -> Result<(), String> {
    app.opener()
        .open_path(state.data_dir.to_string_lossy(), None::<&str>)
        .map_err(error)
}

fn deliver(app: &tauri::AppHandle, event: Event) {
    let desktop = app.state::<Desktop>();
    let Ok(mut windows) = desktop.windows.lock() else {
        return;
    };
    match &event {
        Event::State { .. } => windows.state = Some(event.clone()),
        Event::Channels(channels) => windows.channels.clone_from(channels),
        Event::NeedsSignIn => windows.channels.clear(),
        _ => {}
    }
    let _ = app.emit_to("main", "hub://event", &event);
    let mut close = Vec::new();
    for (label, (channel, uid)) in &windows.dms {
        let outgoing = match &event {
            Event::Channels(channels) => {
                let matching: Vec<_> = channels
                    .iter()
                    .filter(|info| &info.name == channel && &info.uid == uid)
                    .cloned()
                    .collect();
                if matching.is_empty() {
                    close.push(label.clone());
                }
                Some(Event::Channels(matching))
            }
            Event::NeedsSignIn => {
                close.push(label.clone());
                Some(event.clone())
            }
            Event::State { .. } => Some(event.clone()),
            Event::ExtensionLine { ch, .. }
            | Event::Message { ch, .. }
            | Event::Presence { ch, .. }
            | Event::Typing { ch, .. }
            | Event::RemovedMessages { ch, .. }
            | Event::HistoryGap { ch, .. }
                if ch == channel =>
            {
                Some(event.clone())
            }
            _ => None,
        };
        if let Some(outgoing) = outgoing {
            let _ = app.emit_to(label, "hub://event", outgoing);
        }
    }
    let notify = desktop.notifications.load(Ordering::Relaxed)
        && matches!(&event, Event::Message { msg, .. } if !msg.hist && !msg.held
            && matches!(&windows.state, Some(Event::State { user, .. }) if user != &msg.from));
    drop(windows);
    for label in close {
        if let Some(window) = app.get_webview_window(&label) {
            let _ = window.close();
        }
    }
    if notify
        && app
            .webview_windows()
            .values()
            .all(|window| !window.is_focused().unwrap_or(true))
        && let Event::Message { msg, .. } = event
    {
        let _ = app
            .notification()
            .builder()
            .title("backchannel")
            .body(format!("New message from {}", msg.from))
            .show();
    }
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_notification::init())
        .setup(|app| {
            let data_dir = app.path().app_data_dir()?;
            let clipboard = Arc::new(SystemClipboard::default());
            let (client, mut events) = tauri::async_runtime::block_on(async {
                Client::start_with_clipboard(data_dir.clone(), clipboard.clone(), None)
            });
            let (ready, subscribed) = oneshot::channel();
            let config = ClientConfig::load(&data_dir).unwrap_or_default();
            app.manage(Desktop {
                client,
                data_dir,
                ready: Mutex::new(Some(ready)),
                clipboard,
                windows: Mutex::new(Windows::default()),
                next_window: AtomicUsize::new(0),
                notifications: AtomicBool::new(config.desktop_notifications),
                extension_reviews: Mutex::new(BTreeMap::new()),
                pack_reviews: Mutex::new(BTreeMap::new()),
            });
            let app = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                if subscribed.await.is_ok() {
                    while let Some(event) = events.recv().await {
                        deliver(&app, event);
                    }
                }
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            start_events,
            preview_hub,
            setup_link,
            setup_hub,
            sign_in,
            sign_up,
            sign_out,
            send,
            typing,
            history,
            create_channel,
            reset_hub_signing_key,
            set_device_name,
            discover_hubs,
            attach,
            upload_files,
            download_file,
            invite_people,
            device_fingerprint,
            copy_invite,
            verify_device,
            open_dm,
            pop_out,
            settings_info,
            set_clipboard_sync,
            push_clipboard,
            pull_clipboard,
            save_preferences,
            list_extensions,
            change_extension,
            review_extension,
            finish_extension_review,
            extension_active,
            list_packs,
            review_pack,
            finish_pack_review,
            remove_pack,
            apply_pack_preset,
            account_info,
            export_account,
            change_password,
            key_status,
            key_backup_status,
            key_backup_enable,
            key_backup_restore,
            key_backup_disable,
            copy_recovery_code,
            share_keys,
            open_data_folder
        ])
        .build(tauri::generate_context!())
        .expect("could not initialize backchannel")
        .run(|app, event| {
            if let tauri::RunEvent::Exit = event {
                let state = app.state::<Desktop>();
                tauri::async_runtime::block_on(async {
                    let _ = timeout(Duration::from_secs(2), state.client.shutdown()).await;
                });
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use bch_core::client::Event;
    use serde_json::{json, to_value};

    #[test]
    fn hub_event_matches_the_frontend_wire_contract() {
        let sample = Message {
            id: 1,
            re: 0,
            ts: 2,
            from: "sam".into(),
            bot: true,
            text: "hello".into(),
            held: false,
            hist: true,
            kind: "msg".into(),
            fid: String::new(),
            size: 0,
            epoch: 0,
            seq: 0,
        };
        let reply = Message {
            id: 2,
            re: 1,
            ..sample.clone()
        };
        let cases = [
            (
                Event::State {
                    connected: true,
                    path: "direct".into(),
                    fingerprint: "fp".into(),
                    user: "sam".into(),
                    role: "owner".into(),
                    replies: true,
                },
                json!({"type":"State","data":{"connected":true,"path":"direct","fingerprint":"fp","user":"sam","role":"owner","replies":true}}),
            ),
            (
                Event::Channels(vec![bch_core::proto::ChanInfo {
                    name: "general".into(),
                    ..Default::default()
                }]),
                json!({"type":"Channels","data":[{"name":"general"}]}),
            ),
            (
                Event::Message {
                    ch: "general".into(),
                    msg: sample,
                },
                json!({"type":"Message","data":{"ch":"general","msg":{"id":1,"ts":2,"from":"sam","bot":true,"text":"hello","held":false,"hist":true,"kind":"msg","fid":"","size":0,"epoch":0}}}),
            ),
            (
                Event::Message {
                    ch: "general".into(),
                    msg: reply,
                },
                json!({"type":"Message","data":{"ch":"general","msg":{"id":2,"re":1,"ts":2,"from":"sam","bot":true,"text":"hello","held":false,"hist":true,"kind":"msg","fid":"","size":0,"epoch":0}}}),
            ),
            (
                Event::Presence {
                    ch: "general".into(),
                    peers: vec!["sam".into()],
                    bots: vec!["sam".into()],
                },
                json!({"type":"Presence","data":{"ch":"general","peers":["sam"],"bots":["sam"]}}),
            ),
            (
                Event::Typing {
                    ch: "general".into(),
                    user: "sam".into(),
                },
                json!({"type":"Typing","data":{"ch":"general","user":"sam"}}),
            ),
            (
                Event::Clipboard {
                    pending: true,
                    status: "laptop sent a clipboard (42 bytes)".into(),
                },
                json!({"type":"Clipboard","data":{"pending":true,"status":"laptop sent a clipboard (42 bytes)"}}),
            ),
            (
                Event::Error {
                    code: "auth".into(),
                    text: "Sign in".into(),
                },
                json!({"type":"Error","data":{"code":"auth","text":"Sign in"}}),
            ),
            (Event::NeedsSignIn, json!({"type":"NeedsSignIn"})),
        ];
        let types = include_str!("../../src/hub.ts");
        for (event, expected) in cases {
            assert_eq!(to_value(event).unwrap(), expected);
            assert!(types.contains(&format!("type: {}", expected["type"])));
        }
    }
}
