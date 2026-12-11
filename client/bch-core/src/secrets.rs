//! Sealed device state. Open one store per desktop data directory.
use crate::storage::{atomic_write, open, remove_if_present, seal, unix_time};
use rand::RngExt;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    fs, io,
    path::{Path, PathBuf},
    sync::Mutex,
};

pub trait KeyStore: Sync {
    fn get(&self, id: &str) -> io::Result<Option<[u8; 32]>>;
    fn set(&self, id: &str, key: &[u8; 32]) -> io::Result<()>;
    fn delete(&self, id: &str) -> io::Result<()>;
}

pub struct OsKeyStore;

fn entry(id: &str) -> io::Result<keyring::Entry> {
    keyring::Entry::new("backchannel", &format!("secrets-{id}")).map_err(io::Error::other)
}

fn decode_key(encoded: &str) -> io::Result<[u8; 32]> {
    let mut key = [0; 32];
    hex::decode_to_slice(encoded.trim(), &mut key)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid hex key"))?;
    Ok(key)
}

impl KeyStore for OsKeyStore {
    fn get(&self, id: &str) -> io::Result<Option<[u8; 32]>> {
        match entry(id)?.get_password() {
            Ok(value) => decode_key(&value).map(Some),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(err) => Err(io::Error::other(err)),
        }
    }

    fn set(&self, id: &str, key: &[u8; 32]) -> io::Result<()> {
        entry(id)?
            .set_password(&hex::encode(key))
            .map_err(io::Error::other)
    }

    fn delete(&self, id: &str) -> io::Result<()> {
        match entry(id)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(err) => Err(io::Error::other(err)),
        }
    }
}

pub struct FileKeyStore(PathBuf);

impl FileKeyStore {
    pub fn new(dir: &Path) -> Self {
        Self(dir.join("secrets.key"))
    }

    pub fn warning(&self) -> String {
        format!(
            "The wrap key is in {}. Anyone who can read that file and secrets.bin can recover this device's secrets.",
            self.0.display()
        )
    }
}

impl KeyStore for FileKeyStore {
    fn get(&self, _: &str) -> io::Result<Option<[u8; 32]>> {
        match fs::read_to_string(&self.0) {
            Ok(value) => decode_key(&value).map(Some),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err),
        }
    }

    fn set(&self, _: &str, key: &[u8; 32]) -> io::Result<()> {
        atomic_write(&self.0, format!("{}\n", hex::encode(key)).as_bytes())
    }

    fn delete(&self, _: &str) -> io::Result<()> {
        remove_if_present(fs::remove_file(&self.0))
    }
}

#[derive(Default)]
pub struct MemoryKeyStore(Mutex<HashMap<String, [u8; 32]>>);

impl KeyStore for MemoryKeyStore {
    fn get(&self, id: &str) -> io::Result<Option<[u8; 32]>> {
        Ok(self
            .0
            .lock()
            .map_err(|_| io::Error::other("key store lock poisoned"))?
            .get(id)
            .copied())
    }

    fn set(&self, id: &str, key: &[u8; 32]) -> io::Result<()> {
        self.0
            .lock()
            .map_err(|_| io::Error::other("key store lock poisoned"))?
            .insert(id.into(), *key);
        Ok(())
    }

    fn delete(&self, id: &str) -> io::Result<()> {
        self.0
            .lock()
            .map_err(|_| io::Error::other("key store lock poisoned"))?
            .remove(id);
        Ok(())
    }
}

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SecretBlob {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub session: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub token: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub e2e_priv: String,
    #[serde(skip_serializing_if = "HashMap::is_empty")]
    pub e2e_keys: HashMap<String, BTreeMap<i64, String>>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub archive_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_backup: Option<crate::client::key_backup::Saved>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl SecretBlob {
    /// Save the blob before using a newly generated key to write archive records.
    pub fn archive_key_or_create(&mut self) -> io::Result<[u8; 32]> {
        if self.archive_key.is_empty() {
            let key: [u8; 32] = rand::rng().random();
            self.archive_key = hex::encode(key);
            return Ok(key);
        }
        decode_key(&self.archive_key)
    }
}

const HEADER: &[u8] = b"bchs1";

#[derive(Serialize, Deserialize)]
struct Config {
    secrets: String,
    secrets_id: String,
}

pub struct Secrets<'a> {
    dir: PathBuf,
    injected: Option<&'a dyn KeyStore>,
    key: Option<([u8; 32], Config)>,
    pub notes: Vec<String>,
}

impl<'a> Secrets<'a> {
    pub fn open(dir: &Path) -> io::Result<(Self, SecretBlob)> {
        Self::load(dir, None)
    }

    pub fn with_store(dir: &Path, store: &'a dyn KeyStore) -> io::Result<(Self, SecretBlob)> {
        Self::load(dir, Some(store))
    }

    fn load(dir: &Path, injected: Option<&'a dyn KeyStore>) -> io::Result<(Self, SecretBlob)> {
        let mut state = Self {
            dir: dir.into(),
            injected,
            key: None,
            notes: Vec::new(),
        };
        let path = dir.join("secrets.bin");
        let data = match fs::read(&path) {
            Ok(data) => data,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Ok((state, SecretBlob::default()));
            }
            Err(err) => return Err(err),
        };
        let config = match fs::read(dir.join("config.json")) {
            Ok(bytes) => serde_json::from_slice(&bytes).ok(),
            Err(err) if err.kind() == io::ErrorKind::NotFound => None,
            Err(err) => return Err(err),
        };
        if let Some(config) = config {
            let key = match state.get_key(&config) {
                Ok(key) => key,
                Err(err) if err.kind() == io::ErrorKind::InvalidData => None,
                Err(err) => return Err(err),
            };
            if let Some(key) = key
                && let Some(body) = data.strip_prefix(HEADER)
                && let Ok(plain) = open(&key, &aad(&config), body)
                && let Ok(blob) = serde_json::from_slice(&plain)
            {
                if config.secrets == "file" {
                    state.notes.push(FileKeyStore::new(dir).warning());
                }
                state.key = Some((key, config));
                return Ok((state, blob));
            }
        }
        let mut time = unix_time().as_secs();
        let mut aside = dir.join(format!("secrets.bin.unreadable-{time}"));
        while aside.try_exists()? {
            time += 1;
            aside = dir.join(format!("secrets.bin.unreadable-{time}"));
        }
        fs::rename(path, &aside)?;
        state.notes.push(format!(
            "Could not open device secrets. The file was moved to {}. Log in again.",
            aside.display()
        ));
        Ok((state, SecretBlob::default()))
    }

    fn get_key(&self, config: &Config) -> io::Result<Option<[u8; 32]>> {
        match (config.secrets.as_str(), self.injected) {
            ("injected", Some(store)) => store.get(&config.secrets_id),
            ("file", None) => FileKeyStore::new(&self.dir).get(&config.secrets_id),
            ("keyring", None) => OsKeyStore.get(&config.secrets_id),
            _ => Ok(None),
        }
    }

    pub fn save(&mut self, blob: &SecretBlob) -> io::Result<()> {
        fs::create_dir_all(&self.dir)?;
        if self.key.is_none() {
            let (key, config) = self.new_key()?;
            atomic_write(&self.dir.join("config.json"), &serde_json::to_vec(&config)?)?;
            self.key = Some((key, config));
        }
        let (key, config) = self
            .key
            .as_ref()
            .ok_or_else(|| io::Error::other("missing wrap key"))?;
        let mut data = HEADER.to_vec();
        data.extend(seal(key, &aad(config), &serde_json::to_vec(blob)?)?);
        atomic_write(&self.dir.join("secrets.bin"), &data)
    }

    fn new_key(&mut self) -> io::Result<([u8; 32], Config)> {
        let key = rand::rng().random();
        let id = hex::encode(rand::rng().random::<[u8; 8]>());
        let backend = if let Some(store) = self.injected {
            store.set(&id, &key)?;
            "injected"
        } else {
            let choice = std::env::var("BCH_SECRETS").ok();
            let use_file = match choice.as_deref() {
                Some("keyring") => {
                    OsKeyStore.set(&id, &key)?;
                    false
                }
                Some("file") => true,
                _ => OsKeyStore.set(&id, &key).is_err(),
            };
            if use_file {
                let file = FileKeyStore::new(&self.dir);
                file.set(&id, &key)?;
                self.notes.push(file.warning());
                "file"
            } else {
                "keyring"
            }
        };
        Ok((
            key,
            Config {
                secrets: backend.into(),
                secrets_id: id,
            },
        ))
    }
}

fn aad(config: &Config) -> Vec<u8> {
    format!("backchannel secrets v1|{}", config.secrets_id).into_bytes()
}
