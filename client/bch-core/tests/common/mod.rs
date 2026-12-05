use std::{
    env, fs,
    io::{self, BufRead, BufReader},
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        OnceLock,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

fn temp_dir() -> io::Result<PathBuf> {
    loop {
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let dir = env::temp_dir().join(format!("bch-test-{}-{id}", std::process::id()));
        match fs::create_dir(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
}

pub fn go_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../code")
}

fn binary() -> Result<PathBuf, String> {
    static BUILT: OnceLock<Result<PathBuf, String>> = OnceLock::new();
    if let Some(path) = env::var_os("BCH_BIN") {
        return fs::canonicalize(path).map_err(|err| format!("BCH_BIN: {err}"));
    }
    BUILT
        .get_or_init(|| {
            let dir = temp_dir().map_err(|err| err.to_string())?;
            let bin = dir.join(format!("bch{}", env::consts::EXE_SUFFIX));
            let status = Command::new("go")
                .args(["build", "-o"])
                .arg(&bin)
                .arg(".")
                .current_dir(go_dir())
                .status()
                .map_err(|err| format!("go build: {err}"))?;
            if !status.success() {
                return Err(format!("go build: {status}"));
            }
            Ok(bin)
        })
        .clone()
}

pub struct Hub {
    child: Option<Child>,
    pub dir: PathBuf,
    pub port: u16,
    pub password: String,
    pub fingerprint: Option<String>,
}

impl Drop for Hub {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl Hub {
    pub fn addr(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }

    pub fn start(extra: &[&str]) -> Result<Self, String> {
        let binary = binary()?;
        let mut last = String::new();
        for _ in 0..20 {
            match Self::attempt(&binary, extra) {
                Ok(hub) => return Ok(hub),
                Err(err) => last = err,
            }
        }
        Err(format!("hub startup failed after 20 attempts: {last}"))
    }

    fn attempt(binary: &Path, extra: &[&str]) -> Result<Self, String> {
        let first = TcpListener::bind(("127.0.0.1", 0)).map_err(|err| err.to_string())?;
        let port = first.local_addr().map_err(|err| err.to_string())?.port();
        let next = port.checked_add(1).ok_or("no adjacent port")?;
        let second = TcpListener::bind(("127.0.0.1", next)).map_err(|err| err.to_string())?;
        let mut hub = Self {
            child: None,
            dir: temp_dir().map_err(|err| err.to_string())?,
            port,
            password: String::new(),
            fingerprint: None,
        };
        drop((first, second));
        let child = hub.child.insert(
            Command::new(binary)
                .args(["serve", "-dir"])
                .arg(&hub.dir)
                .args([
                    "-port",
                    &port.to_string(),
                    "-conn-rate",
                    "6000",
                    "-upload-rate",
                    "6000",
                    "-msg-rate",
                    "1000",
                ])
                .args(extra)
                .stdout(Stdio::piped())
                .spawn()
                .map_err(|err| err.to_string())?,
        );
        let stdout = child.stdout.take().ok_or("missing hub stdout")?;
        let (send, recv) = mpsc::channel();
        thread::spawn(move || {
            let mut password = None;
            let mut fingerprint = None;
            let mut sender = Some(send);
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if sender.is_none() {
                    continue;
                }
                if line.contains("owner account created")
                    && let Some((_, value)) = line.split_once("password: ")
                {
                    password = Some(value.trim().to_owned());
                }
                if let Some((_, value)) = line.split_once("fingerprint: ") {
                    fingerprint = Some(value.trim().to_owned());
                }
                if line.contains("connect with:")
                    && let Some(send) = sender.take()
                {
                    let _ = send.send((password.take(), fingerprint.take()));
                }
            }
        });
        let (password, fingerprint) = recv
            .recv_timeout(Duration::from_secs(10))
            .map_err(|err| format!("waiting for hub banner: {err}"))?;
        if let Some(status) = child.try_wait().map_err(|err| err.to_string())? {
            return Err(format!("hub exited: {status}"));
        }
        hub.password = password.ok_or("missing owner password in hub banner")?;
        hub.fingerprint = fingerprint;
        Ok(hub)
    }
}
