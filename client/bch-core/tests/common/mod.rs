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

pub fn binary() -> Result<PathBuf, String> {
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
    #[allow(dead_code)]
    pub fingerprint: Option<String>,
    #[allow(dead_code)]
    pub relay_id: Option<String>,
}

#[allow(dead_code)]
pub struct InitializedRelay {
    pub dir: PathBuf,
    pub relay_id: String,
    pub secret: String,
    cleanup_on_drop: bool,
}

impl Drop for InitializedRelay {
    fn drop(&mut self) {
        if self.cleanup_on_drop {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}

#[allow(dead_code)]
impl InitializedRelay {
    pub fn start(mut self, extra: &[&str]) -> Result<Hub, String> {
        self.cleanup_on_drop = false;
        let dir = std::mem::take(&mut self.dir);
        let relay_id = std::mem::take(&mut self.relay_id);
        match Hub::start_in_dir(dir.clone(), Some(relay_id), extra) {
            Ok(hub) => Ok(hub),
            Err(err) => {
                let _ = fs::remove_dir_all(&dir);
                Err(err)
            }
        }
    }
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

#[allow(dead_code)]
impl Hub {
    pub fn addr(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }

    pub fn relay_url(&self, base: &str) -> Option<String> {
        self.relay_id
            .as_ref()
            .map(|id| format!("{}/h/{id}", base.trim_end_matches('/')))
    }

    /// Run `bch relay init -dir <dir>` in a fresh hub directory and return the hub id and secret.
    pub fn init_relay() -> Result<InitializedRelay, String> {
        let binary = binary()?;
        let dir = temp_dir().map_err(|err| err.to_string())?;
        let mut init = InitializedRelay {
            dir,
            relay_id: String::new(),
            secret: String::new(),
            cleanup_on_drop: true,
        };
        let output = Command::new(&binary)
            .args(["relay", "init", "-dir"])
            .arg(&init.dir)
            .output()
            .map_err(|err| format!("bch relay init: {err}"))?;
        if !output.status.success() {
            return Err(format!(
                "bch relay init failed ({}): {}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        let printed_id = stdout
            .lines()
            .find_map(|line| line.split_once("hub id:"))
            .map(|(_, v)| v.trim().to_owned())
            .ok_or_else(|| format!("missing hub id in relay init output: {stdout}"))?;
        let file_id = fs::read_to_string(init.dir.join("relay.id"))
            .map_err(|err| format!("read relay.id: {err}"))?
            .trim()
            .to_owned();
        if printed_id != file_id {
            return Err(format!(
                "relay.id ({file_id}) did not match printed hub id ({printed_id})"
            ));
        }
        let secret = fs::read_to_string(init.dir.join("relay.secret"))
            .map_err(|err| format!("read relay.secret: {err}"))?
            .trim()
            .to_owned();
        init.relay_id = file_id;
        init.secret = secret;
        Ok(init)
    }

    pub fn start(extra: &[&str]) -> Result<Self, String> {
        let binary = binary()?;
        let mut last = String::new();
        for _ in 0..20 {
            let dir = temp_dir().map_err(|err| err.to_string())?;
            match Self::attempt(&binary, dir, None, extra) {
                Ok(hub) => return Ok(hub),
                Err(err) => last = err,
            }
        }
        Err(format!("hub startup failed after 20 attempts: {last}"))
    }

    pub fn start_in_dir(
        dir: PathBuf,
        relay_id: Option<String>,
        extra: &[&str],
    ) -> Result<Self, String> {
        let binary = binary()?;
        let mut last = String::new();
        for _ in 0..20 {
            for stale in ["state.json", "cert.pem", "key.pem", "audit.log"] {
                let _ = fs::remove_file(dir.join(stale));
            }
            match Self::attempt_non_owning(&binary, &dir, relay_id.clone(), extra) {
                Ok(hub) => return Ok(hub),
                Err(err) => last = err,
            }
        }
        Err(format!("hub startup failed after 20 attempts: {last}"))
    }

    fn attempt(
        binary: &Path,
        dir: PathBuf,
        relay_id: Option<String>,
        extra: &[&str],
    ) -> Result<Self, String> {
        match Self::attempt_non_owning(binary, &dir, relay_id, extra) {
            Ok(hub) => Ok(hub),
            Err(err) => {
                let _ = fs::remove_dir_all(&dir);
                Err(err)
            }
        }
    }

    fn attempt_non_owning(
        binary: &Path,
        dir: &Path,
        relay_id: Option<String>,
        extra: &[&str],
    ) -> Result<Self, String> {
        let first = TcpListener::bind(("127.0.0.1", 0)).map_err(|err| err.to_string())?;
        let port = first.local_addr().map_err(|err| err.to_string())?.port();
        let next = port.checked_add(1).ok_or("no adjacent port")?;
        let second = TcpListener::bind(("127.0.0.1", next)).map_err(|err| err.to_string())?;
        drop((first, second));
        let mut child = Command::new(binary)
            .args(["serve", "-dir"])
            .arg(dir)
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
            .map_err(|err| err.to_string())?;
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
        let (password, fingerprint) = match recv.recv_timeout(Duration::from_secs(10)) {
            Ok(pair) => pair,
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("waiting for hub banner: {err}"));
            }
        };
        if let Some(status) = child.try_wait().map_err(|err| err.to_string())? {
            return Err(format!("hub exited: {status}"));
        }
        let Some(password) = password else {
            let _ = child.kill();
            let _ = child.wait();
            return Err("missing owner password in hub banner".into());
        };
        Ok(Self {
            child: Some(child),
            dir: dir.to_path_buf(),
            port,
            password,
            fingerprint,
            relay_id,
        })
    }
}
