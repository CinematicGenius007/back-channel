use super::{KIND, Manifest, Pin, Result, error, name_ok, packs, verify};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, VecDeque},
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    process::Command,
    sync::{Notify, mpsc, oneshot},
    task::JoinHandle,
    time::{self, Instant},
};

const LINE: usize = 64 << 10;
type Log = Arc<Mutex<VecDeque<u8>>>;
type Out = mpsc::Sender<Value>;

#[derive(Default, Deserialize)]
#[serde(default)]
pub(crate) struct Query {
    pub id: i64,
    pub op: String,
    pub name: String,
    pub help: String,
    pub channel: String,
    pub text: String,
    addrs: Vec<String>,
}

pub(crate) struct Request {
    pub manifest: Arc<Manifest>,
    pub query: Query,
    pub out: Out,
    pub alive: Arc<AtomicBool>,
    worker_alive: Arc<AtomicBool>,
    cancel: Arc<Notify>,
    log: Log,
}

impl Request {
    pub fn reply(&self, result: std::result::Result<Value, (&str, String)>) {
        let frame = match result {
            Ok(mut answer) => {
                answer["id"] = json!(self.query.id);
                answer["ok"] = json!(true);
                answer
            }
            Err((code, message)) => {
                if code == "capability" {
                    append_log(&self.log, format!("{code}: {message}\n").as_bytes());
                }
                json!({"id":self.query.id,"error":code,"message":message})
            }
        };
        if self.out.try_send(frame).is_err() {
            self.cancel.notify_one();
        }
    }

    pub fn live(&self) -> bool {
        self.worker_alive.load(Ordering::Acquire)
            && self.alive.load(Ordering::Acquire)
            && !self.out.is_closed()
    }
}

struct Alive(Arc<AtomicBool>);
impl Drop for Alive {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

type RouteRequest = (Vec<String>, oneshot::Sender<Vec<String>>);

#[derive(Default)]
struct Running {
    out: Option<Out>,
    routes: Option<mpsc::Sender<RouteRequest>>,
}

struct Worker {
    pin: Pin,
    manifest: Arc<Manifest>,
    task: JoinHandle<()>,
    running: Arc<Mutex<Running>>,
    log: Log,
    alive: Arc<AtomicBool>,
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::Release);
        self.task.abort();
    }
}

#[derive(Serialize)]
pub struct Entry {
    pub id: String,
    pub pin: Pin,
    pub status: String,
    pub log: String,
}

pub(crate) struct Host {
    dir: PathBuf,
    policy: String,
    workers: BTreeMap<String, Worker>,
    commands: BTreeMap<String, Request>,
    requests: mpsc::Sender<Request>,
}

impl Host {
    pub fn new(dir: PathBuf, requests: mpsc::Sender<Request>) -> Self {
        Self {
            dir,
            policy: String::new(),
            workers: BTreeMap::new(),
            commands: BTreeMap::new(),
            requests,
        }
    }

    fn permits(policy: &str, id: &str) -> bool {
        policy == "any" || (policy != "none" && policy.split(',').any(|entry| entry == id))
    }

    pub async fn shutdown(&mut self) {
        for worker in self.workers.values() {
            worker.alive.store(false, Ordering::Release);
            worker.task.abort();
        }
        for (_, mut worker) in std::mem::take(&mut self.workers) {
            let _ = (&mut worker.task).await;
        }
        self.commands.clear();
        self.policy.clear();
    }

    pub fn configure(&mut self, policy: &str) -> Result<()> {
        self.policy = policy.into();
        self.refresh()
    }

    pub fn refresh(&mut self) -> Result<()> {
        let pins = packs::install_lock(&self.dir, KIND);
        self.workers.retain(|id, worker| {
            pins.as_ref()
                .ok()
                .and_then(|pins| pins.get(id))
                .is_some_and(|pin| {
                    !pin.disabled
                        && *pin == worker.pin
                        && Self::permits(&self.policy, id)
                        && verify(&self.dir, id, pin).is_ok()
                })
        });
        self.commands.retain(|_, request| request.live());
        for (id, pin) in pins? {
            if pin.disabled || !Self::permits(&self.policy, &id) || self.workers.contains_key(&id) {
                continue;
            }
            let Ok(manifest) = verify(&self.dir, &id, &pin) else {
                continue;
            };
            if manifest.argv().is_empty() {
                continue;
            }
            let manifest = Arc::new(manifest);
            let running = Arc::new(Mutex::new(Running::default()));
            let log = Log::default();
            let alive = Arc::new(AtomicBool::new(true));
            let task = tokio::spawn(supervise(
                self.dir.clone(),
                pin.clone(),
                manifest.clone(),
                running.clone(),
                log.clone(),
                self.requests.clone(),
                alive.clone(),
            ));
            self.workers.insert(
                id,
                Worker {
                    pin,
                    manifest,
                    task,
                    running,
                    log,
                    alive,
                },
            );
        }
        Ok(())
    }

    pub fn entries(&self) -> Result<Vec<Entry>> {
        Ok(packs::install_lock(&self.dir, KIND)?
            .into_iter()
            .map(|(id, pin)| {
                let worker = self.workers.get(&id);
                let status = if pin.disabled {
                    "Disabled".into()
                } else if self.policy.is_empty() {
                    "Waiting for hub policy".into()
                } else if !Self::permits(&self.policy, &id) {
                    "Refused by hub policy".into()
                } else {
                    match verify(&self.dir, &id, &pin) {
                        Err(err) => format!("Refused: {err}"),
                        Ok(m) if m.argv().is_empty() => "No command for this platform".into(),
                        Ok(_) => match worker {
                            Some(worker) if worker.task.is_finished() => "Failed".into(),
                            Some(worker) if worker.running.lock().unwrap().out.is_some() => {
                                "Running".into()
                            }
                            _ => "Starting".into(),
                        },
                    }
                };
                let log = worker.map_or_else(String::new, |worker| {
                    let bytes: Vec<_> = worker.log.lock().unwrap().iter().copied().collect();
                    String::from_utf8_lossy(&bytes).into_owned()
                });
                Entry {
                    id,
                    pin,
                    status,
                    log,
                }
            })
            .collect())
    }

    pub fn register(&mut self, request: Request) {
        const BUILTINS: &str = "q quit exit help h c ch switch go n next p prev manage theme mouse channels list ls create join dm leave delete topic members m who w invite invites revoke add kick ban unban bans mute unmute role transfer del rm purge settings login register passwd sessions logout admin a useradd me send s f get g open o watch paste pa copy y clip e2e verify unverify notify typing clear find archive export pack snippet ext";
        self.commands.retain(|_, request| request.live());
        let Query { name, help, .. } = &request.query;
        if !request.manifest.has("commands") {
            request.reply(Err(("capability", "commands capability required".into())));
        } else if !name_ok(name, 40)
            || !name.as_bytes()[0].is_ascii_lowercase()
            || help.len() > 200
            || (!help.is_empty() && !packs::plain(help))
            || BUILTINS.split_whitespace().any(|builtin| builtin == name)
            || self.commands.contains_key(name)
        {
            request.reply(Err((
                "conflict",
                "invalid or unavailable command name".into(),
            )));
        } else if self.commands.len() >= 128 {
            request.reply(Err(("limit", "command limit reached".into())));
        } else {
            request.reply(Ok(json!({})));
            self.commands.insert(name.clone(), request);
        }
    }

    pub fn command(&self, text: &str, channel: &str, addrs: &[String]) -> Result<bool> {
        let Some(text) = text.strip_prefix('/') else {
            return Ok(false);
        };
        let (name, args) = text.split_once(char::is_whitespace).unwrap_or((text, ""));
        let Some(request) = self.commands.get(name).filter(|entry| entry.live()) else {
            return Ok(false);
        };
        let mut frame =
            json!({"type":"command","name":name,"args":args.trim_start(),"channel":channel});
        if request.manifest.has("transport") {
            frame["hub_addrs"] = json!(addrs);
        }
        request.out.try_send(frame).map_err(error)?;
        Ok(true)
    }

    pub fn message(
        &self,
        channel: &str,
        from: &str,
        text: &str,
        ts: i64,
        encrypted: bool,
        hist: bool,
    ) {
        if hist {
            return;
        }
        for worker in self.workers.values() {
            if worker.manifest.covers("read", channel, encrypted)
                && let Some(out) = &worker.running.lock().unwrap().out
            {
                let _ = out.try_send(
                    json!({"type":"msg","channel":channel,"from":from,"text":text,"ts":ts}),
                );
            }
        }
    }

    pub fn route_requests(&self, addrs: Vec<String>) -> Vec<oneshot::Receiver<Vec<String>>> {
        self.workers
            .values()
            .filter_map(|worker| {
                let running = worker.running.lock().unwrap();
                let (tx, rx) = oneshot::channel();
                running
                    .routes
                    .as_ref()?
                    .try_send((addrs.clone(), tx))
                    .ok()?;
                Some(rx)
            })
            .collect()
    }
}

pub(crate) fn valid_addresses(addrs: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut valid = Vec::new();
    for addr in addrs {
        let Some((host, port)) = addr.rsplit_once(':') else {
            continue;
        };
        let host_ok = if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
        {
            !inner.is_empty()
        } else {
            !host.contains([':', '[', ']'])
        };
        if addr.len() <= 300
            && host_ok
            && packs::plain(host)
            && !host.contains([' ', '/', '\\', '@', '?', '#'])
            && port.parse::<u16>().is_ok_and(|p| p != 0)
            && !valid.contains(&addr)
        {
            valid.push(addr);
            if valid.len() == 8 {
                break;
            }
        }
    }
    valid
}

fn append_log(log: &Log, bytes: &[u8]) {
    let mut log = log.lock().unwrap();
    log.extend(bytes);
    let remove = log.len().saturating_sub(8192);
    log.drain(..remove);
}

async fn supervise(
    dir: PathBuf,
    pin: Pin,
    manifest: Arc<Manifest>,
    running: Arc<Mutex<Running>>,
    log: Log,
    requests: mpsc::Sender<Request>,
    alive: Arc<AtomicBool>,
) {
    let mut bucket = (10.0_f64, Instant::now());
    for attempt in 0..=3 {
        let verified = tokio::task::spawn_blocking({
            let dir = dir.clone();
            let pin = pin.clone();
            move || {
                if packs::install_lock(&dir, KIND)?.get(&pin.id) != Some(&pin) {
                    return Err("extension lock changed before start".into());
                }
                verify(&dir, &pin.id, &pin)
            }
        })
        .await;
        match verified {
            Ok(Ok(_)) => {}
            Ok(Err(err)) => {
                append_log(&log, format!("Extension refused: {err}\n").as_bytes());
                break;
            }
            Err(_) => break,
        }
        let result = execute(
            &dir,
            manifest.clone(),
            &running,
            &log,
            &requests,
            &alive,
            &mut bucket,
        )
        .await;
        *running.lock().unwrap() = Running::default();
        if let Err(err) = result {
            append_log(&log, format!("{err}\n").as_bytes());
        }
        if attempt < 3 {
            time::sleep(Duration::from_millis(250 << attempt)).await;
        }
    }
}

async fn line(
    reader: &mut BufReader<tokio::process::ChildStdout>,
    bytes: &mut Vec<u8>,
) -> Result<Option<Vec<u8>>> {
    loop {
        let contents = reader.fill_buf().await.map_err(error)?;
        if contents.is_empty() {
            return Ok((!bytes.is_empty()).then(|| std::mem::take(bytes)));
        }
        let end = contents.iter().position(|&b| b == b'\n');
        let len = end.unwrap_or(contents.len());
        if bytes.len() + len > LINE {
            return Err("extension stdout line exceeds 64 KiB".into());
        }
        bytes.extend_from_slice(&contents[..len]);
        reader.consume(len + usize::from(end.is_some()));
        if end.is_some() {
            return Ok(Some(std::mem::take(bytes)));
        }
    }
}

// Resolve a bare executable before changing the child's working directory.
fn executable(program: &str) -> Result<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let names = executable_names(program);
    for directory in std::env::split_paths(&path).filter(|dir| dir.is_absolute()) {
        for name in &names {
            let path = directory.join(name);
            if let Ok(info) = path.metadata() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if info.permissions().mode() & 0o111 == 0 {
                        continue;
                    }
                }
                if info.is_file() {
                    return Ok(path);
                }
            }
        }
    }
    Err(format!("executable {program:?} was not found on PATH"))
}

fn executable_names(program: &str) -> Vec<String> {
    #[cfg(windows)]
    {
        let ext = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into());
        let extensions: Vec<_> = ext.split(';').filter(|e| e.starts_with('.')).collect();
        if extensions.iter().any(|e| {
            program
                .to_ascii_lowercase()
                .ends_with(&e.to_ascii_lowercase())
        }) {
            return vec![program.into()];
        }
        return extensions.iter().map(|e| format!("{program}{e}")).collect();
    }
    #[cfg(not(windows))]
    vec![program.into()]
}

async fn execute(
    dir: &Path,
    manifest: Arc<Manifest>,
    running: &Mutex<Running>,
    log: &Log,
    requests: &mpsc::Sender<Request>,
    alive: &Arc<AtomicBool>,
    bucket: &mut (f64, Instant),
) -> Result<()> {
    let root = dir
        .join(KIND)
        .join(&manifest.id)
        .canonicalize()
        .map_err(error)?;
    let argv = manifest.argv();
    let program = if argv[0].contains('/') {
        root.join(&argv[0])
    } else {
        executable(&argv[0])?
    };
    let mut command = Command::new(program);
    command
        .args(&argv[1..])
        .current_dir(root)
        .env_clear()
        .env("BCH_EXTENSION_ID", &manifest.id)
        .kill_on_drop(true)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for key in ["PATH", "HOME"].into_iter().chain(
        if cfg!(windows) {
            &["SystemRoot", "USERPROFILE", "TEMP", "TMP", "PATHEXT"][..]
        } else {
            &[]
        }
        .iter()
        .copied(),
    ) {
        command.env(key, std::env::var_os(key).unwrap_or_default());
    }
    let mut child = command.spawn().map_err(error)?;
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut stderr = child.stderr.take().unwrap();
    let mut chunk = [0; 4096];
    let (out, mut output) = mpsc::channel::<Value>(32);
    let (routes, mut route_rx) = mpsc::channel::<RouteRequest>(1);
    let _ = out.try_send(
        json!({"type":"hello","protocol":1,"id":manifest.id,"caps":manifest.capabilities}),
    );
    *running.lock().unwrap() = Running {
        out: Some(out.clone()),
        routes: manifest.has("transport").then_some(routes),
    };
    let cancel = Arc::new(Notify::new());
    let run = Alive(Arc::new(AtomicBool::new(true)));
    let mut pending = None::<(Instant, oneshot::Sender<Vec<String>>)>;
    let mut bytes = Vec::new();
    let read = async {
        loop {
            let deadline = pending.as_ref().map(|(at, _)| *at);
            tokio::select! {
                result = line(&mut stdout, &mut bytes) => {
                    let Some(bytes) = result? else { return Err("extension stdout closed".into()) };
                    let query: Query = match serde_json::from_slice(&bytes) {
                        Ok(query) => query,
                        Err(_) => {
                            out.try_send(json!({"id":0,"error":"invalid","message":"expected a JSON request"})).map_err(error)?;
                            continue;
                        }
                    };
                    let now = Instant::now();
                    bucket.0 = (bucket.0 + now.duration_since(bucket.1).as_secs_f64() * 5.0).min(10.0);
                    bucket.1 = now;
                    let request = Request { manifest: manifest.clone(), query, out: out.clone(), alive: run.0.clone(), worker_alive: alive.clone(), cancel: cancel.clone(), log: log.clone() };
                    if bucket.0 < 1.0 {
                        request.reply(Err(("limit", "request rate exceeded".into())));
                        continue;
                    }
                    bucket.0 -= 1.0;
                    if request.query.op == "routes" {
                        if !manifest.has("transport") {
                            request.reply(Err(("capability", "transport capability required".into())));
                        } else if let Some((_, response)) = pending.take() {
                            let _ = response.send(valid_addresses(request.query.addrs));
                        } else {
                            request.reply(Err(("invalid", "no routes request pending".into())));
                        }
                    } else if alive.load(Ordering::Acquire) && let Err(mpsc::error::TrySendError::Full(request)) = requests.try_send(request) {
                        request.reply(Err(("limit", "client is busy".into())));
                    }
                }
                Some((addrs, response)) = route_rx.recv(), if pending.is_none() => {
                    out.try_send(json!({"type":"routes","hub_addrs":addrs})).map_err(error)?;
                    pending = Some((Instant::now() + Duration::from_secs(2), response));
                }
                _ = async { time::sleep_until(deadline.unwrap()).await }, if deadline.is_some() => {
                    return Err("extension route request timed out".into());
                }
            }
        }
    };
    let write = async {
        while let Some(frame) = output.recv().await {
            let mut bytes = serde_json::to_vec(&frame).map_err(error)?;
            if bytes.len() > LINE {
                continue;
            }
            bytes.push(b'\n');
            stdin.write_all(&bytes).await.map_err(error)?;
        }
        Ok(())
    };
    let drain = async {
        loop {
            let len = stderr.read(&mut chunk).await.map_err(error)?;
            if len == 0 {
                return std::future::pending::<Result<()>>().await;
            }
            append_log(log, &chunk[..len]);
        }
    };
    tokio::select! {
        _ = cancel.notified() => Err("extension output queue is full".into()),
        res = read => res,
        res = write => res,
        res = drain => res,
        status = child.wait() => Err(format!("extension exited: {}", status.map_err(error)?)),
    }
}
