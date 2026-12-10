use super::{ClientHandle, Command, Error, Event, IO_TIMEOUT, Msg, Session, frame};
use crate::storage;
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};
use rand::RngExt;
use ring::pbkdf2;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, num::NonZeroU32};
use tokio::time;

const VERSION: u32 = 1;
const MAX_BLOB: usize = 256 << 10;
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const ROUNDS: NonZeroU32 = NonZeroU32::new(600_000).unwrap();
pub(super) type Keys = BTreeMap<String, BTreeMap<i64, [u8; 32]>>;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Saved {
    hub: String,
    account: String,
    key: [u8; 32],
    revision: i64,
}

#[derive(Serialize)]
pub struct KeyBackupStatus {
    pub enabled: bool,
    pub sync_enabled: bool,
    pub revision: i64,
    pub updated: i64,
    pub size: usize,
}

pub(super) struct Context {
    link: u64,
    hub: String,
    user: String,
    saved: Option<Saved>,
}

struct Remote {
    account: String,
    revision: i64,
    exists: bool,
    updated: i64,
    blob: String,
}

type WireKeys = BTreeMap<String, BTreeMap<String, String>>;

#[derive(Serialize, Deserialize)]
struct Payload {
    v: u32,
    rev: i64,
    keys: Option<WireKeys>,
}

fn checksum(entropy: &[u8]) -> [u8; 3] {
    let mut hash = Sha256::new();
    hash.update(b"bch-keybackup-phrase-v1\0");
    hash.update(entropy);
    hash.finalize()[..3].try_into().unwrap()
}

pub(super) fn generate() -> (String, String) {
    let entropy: [u8; 32] = rand::rng().random();
    let raw = [entropy.as_slice(), &checksum(&entropy)].concat();
    let mut canonical = String::with_capacity(56);
    for chunk in raw.as_chunks::<5>().0 {
        let mut bytes = [0; 8];
        bytes[3..].copy_from_slice(chunk);
        let bits = u64::from_be_bytes(bytes);
        for shift in (0..8).rev() {
            canonical.push(ALPHABET[((bits >> (5 * shift)) & 31) as usize] as char);
        }
    }
    let mut display = String::with_capacity(69);
    for start in (0..56).step_by(4) {
        if start > 0 {
            display.push('-');
        }
        display.push_str(&canonical[start..start + 4]);
    }
    (display, canonical)
}

pub(super) fn parse(code: &str) -> Result<String, Error> {
    let mut canonical = String::with_capacity(56);
    let mut values = Vec::with_capacity(56);
    for byte in code.bytes() {
        let byte = match byte.to_ascii_uppercase() {
            b' ' | b'\t' | b'\r' | b'\n' | b'-' => continue,
            b'O' => b'0',
            b'I' | b'L' => b'1',
            byte => byte,
        };
        let value = ALPHABET
            .iter()
            .position(|&c| c == byte)
            .ok_or(Error::KeyBackup(
                "recovery code contains an invalid character",
            ))?;
        values.push(value as u64);
        canonical.push(byte as char);
    }
    if values.len() != 56 {
        return Err(Error::KeyBackup(
            "recovery code must be 56 characters (14 groups of 4)",
        ));
    }
    let mut raw = Vec::with_capacity(35);
    for chunk in values.as_chunks::<8>().0 {
        let bits = chunk.iter().fold(0, |bits, value| (bits << 5) | value);
        raw.extend_from_slice(&bits.to_be_bytes()[3..]);
    }
    if raw[32..] != checksum(&raw[..32]) {
        return Err(Error::KeyBackup(
            "recovery code checksum failed — check for a typo",
        ));
    }
    Ok(canonical)
}

impl Context {
    fn bind(&self, out: &mut Vec<u8>, account: &str) {
        for field in [&self.hub, account, &self.user] {
            out.extend_from_slice(&(field.len() as u32).to_be_bytes());
            out.extend_from_slice(field.as_bytes());
        }
    }

    async fn derive(&self, account: &str, canonical: String) -> Result<[u8; 32], Error> {
        let mut binding = b"bch-keybackup-salt-v1\0".to_vec();
        self.bind(&mut binding, account);
        let salt = Sha256::digest(binding);
        tokio::task::spawn_blocking(move || {
            let mut key = [0; 32];
            pbkdf2::derive(
                pbkdf2::PBKDF2_HMAC_SHA256,
                ROUNDS,
                &salt,
                canonical.as_bytes(),
                &mut key,
            );
            key
        })
        .await
        .map_err(|_| Error::KeyBackup("could not derive the key backup encryption key"))
    }

    fn aad(&self, account: &str, revision: i64) -> Vec<u8> {
        let mut aad = b"bch-keybackup-aad-v1\0".to_vec();
        aad.extend_from_slice(&VERSION.to_be_bytes());
        self.bind(&mut aad, account);
        aad.extend_from_slice(&revision.to_be_bytes());
        aad
    }

    fn saved_for(&self, remote: &Remote) -> Option<&Saved> {
        self.saved
            .as_ref()
            .filter(|saved| saved.hub == self.hub && saved.account == remote.account)
    }

    fn saved(&self, remote: &Remote, key: [u8; 32], revision: i64) -> Saved {
        Saved {
            hub: self.hub.clone(),
            account: remote.account.clone(),
            key,
            revision,
        }
    }
}

fn valid_slot(slot: &str) -> bool {
    slot.split_once('|')
        .is_some_and(|(name, uid)| !name.is_empty() && !uid.is_empty() && !uid.contains('|'))
}

impl Remote {
    fn open(&self, context: &Context, key: &[u8; 32]) -> Result<Keys, Error> {
        let invalid = || Error::KeyBackup("wrong recovery code or invalid key backup");
        let body = STANDARD.decode(&self.blob).map_err(|_| invalid())?;
        let plain = storage::open(key, &context.aad(&self.account, self.revision), &body)
            .map_err(|_| invalid())?;
        let payload: Payload = serde_json::from_slice(&plain).map_err(|_| invalid())?;
        if payload.rev != self.revision || payload.v != VERSION {
            return Err(invalid());
        }
        let mut keys = Keys::new();
        for (slot, epochs) in payload.keys.unwrap_or_default() {
            if !valid_slot(&slot) {
                return Err(invalid());
            }
            let mut decoded = BTreeMap::new();
            for (epoch, encoded) in epochs {
                let number = epoch.parse::<i64>().map_err(|_| invalid())?;
                if number <= 0 || number.to_string() != epoch {
                    return Err(invalid());
                }
                let mut key = [0; 32];
                if STANDARD_NO_PAD.decode_slice(&encoded, &mut key).ok() != Some(32) {
                    return Err(invalid());
                }
                decoded.insert(number, key);
            }
            if !decoded.is_empty() {
                keys.insert(slot, decoded);
            }
        }
        Ok(keys)
    }

    fn next_revision(&self) -> Result<i64, Error> {
        if self.revision >= i64::MAX - 1 {
            return Err(Error::KeyBackup("invalid key backup revision"));
        }
        Ok(self.revision + 1)
    }

    fn seal(&self, context: &Context, key: &[u8; 32], keys: Keys) -> Result<String, Error> {
        let rev = self.next_revision()?;
        let keys = keys
            .into_iter()
            .map(|(slot, epochs)| {
                (
                    slot,
                    epochs
                        .into_iter()
                        .map(|(epoch, key)| (epoch.to_string(), STANDARD_NO_PAD.encode(key)))
                        .collect(),
                )
            })
            .collect();
        let plain = serde_json::to_vec(&Payload {
            v: VERSION,
            rev,
            keys: Some(keys),
        })?;
        if (plain.len() + 28).div_ceil(3) * 4 > MAX_BLOB {
            return Err(Error::KeyBackup(
                "key backup exceeds the 256 KiB blob limit",
            ));
        }
        Ok(STANDARD.encode(storage::seal(
            key,
            &context.aad(&self.account, rev),
            &plain,
        )?))
    }
}

impl ClientHandle {
    async fn backup_context(&self) -> Result<Context, Error> {
        self.call(Command::BackupContext).await
    }

    async fn backup_request(
        &self,
        context: &Context,
        op: &str,
        set: Option<(i64, String)>,
    ) -> Result<Msg, Error> {
        let mut msg = Msg {
            name: "keybackup".into(),
            rid: format!("keybackup-{:032x}", rand::rng().random::<u128>()),
            args: BTreeMap::from([("op".into(), op.into())]),
            ..frame("cmd", "")
        };
        if let Some((expected, blob)) = set {
            msg.args.insert("v".into(), VERSION.to_string());
            msg.args.insert("expected_rev".into(), expected.to_string());
            msg.text = blob;
        }
        // The hub response is untrusted. Only surface a fixed error, and keep the
        // conflict code for compare-and-swap retries.
        match time::timeout(
            IO_TIMEOUT,
            self.call(|reply| Command::Request(Box::new(msg), None, Some(context.link), reply)),
        )
        .await?
        {
            Err(Error::Rejected { code, .. }) if code == "conflict" => Err(Error::Rejected {
                code,
                text: "key backup changed on another device".into(),
            }),
            Err(Error::Rejected { code, .. }) if code == "ratelimit" => {
                Err(Error::KeyBackup("key backup rate limited"))
            }
            Err(Error::Rejected { code, .. }) if code == "limit" => Err(Error::KeyBackup(
                "key backup exceeds the account's storage quota",
            )),
            Err(Error::Rejected { .. }) => {
                Err(Error::KeyBackup("the hub rejected the key backup request"))
            }
            result => result,
        }
    }

    async fn backup_get(&self, context: &Context) -> Result<Remote, Error> {
        let res = self.backup_request(context, "get", None).await?;
        let arg = |key| res.args.get(key).map_or("", String::as_str);
        let invalid = || Error::KeyBackup("invalid key backup reply");
        let revision = arg("rev").parse::<i64>().map_err(|_| invalid())?;
        let exists = arg("exists").parse::<bool>().map_err(|_| invalid())?;
        let account = arg("account_id");
        if revision < 0
            || !account.parse::<i64>().is_ok_and(|id| id > 0)
            || (exists
                && (arg("v") != VERSION.to_string() || revision == 0 || res.text.len() > MAX_BLOB))
        {
            return Err(invalid());
        }
        Ok(Remote {
            account: account.into(),
            revision,
            exists,
            updated: arg("updated").parse().unwrap_or_default(),
            blob: res.text,
        })
    }

    async fn backup_set(
        &self,
        context: &Context,
        remote: &Remote,
        key: &[u8; 32],
        keys: Keys,
    ) -> Result<i64, Error> {
        let revision = remote.next_revision()?;
        let blob = remote.seal(context, key, keys)?;
        let res = self
            .backup_request(context, "set", Some((remote.revision, blob)))
            .await?;
        if res.args.get("rev") != Some(&revision.to_string()) {
            return Err(Error::KeyBackup("invalid key backup revision in reply"));
        }
        Ok(revision)
    }

    async fn backup_keys(&self, context: &Context) -> Result<Keys, Error> {
        self.call(|reply| Command::BackupKeys(context.link, reply))
            .await
    }

    async fn backup_save(
        &self,
        context: &Context,
        saved: Option<Saved>,
        keys: Keys,
    ) -> Result<usize, Error> {
        self.call(|reply| Command::BackupSave(context.link, saved, keys, reply))
            .await
    }

    pub async fn key_backup_status(&self) -> Result<KeyBackupStatus, Error> {
        let retry = self.backup_retry.lock().await;
        let context = self.backup_context().await?;
        let remote = self.backup_get(&context).await?;
        if *retry && remote.exists && context.saved_for(&remote).is_some() {
            self.call(Command::BackupSync).await?;
        }
        Ok(KeyBackupStatus {
            enabled: remote.exists,
            sync_enabled: remote.exists
                && context
                    .saved_for(&remote)
                    .is_some_and(|saved| remote.revision >= saved.revision),
            revision: remote.revision,
            updated: remote.updated,
            size: remote.blob.len(),
        })
    }

    /// Return the recovery code before the upload. Show it to the user, then await
    /// the returned future to enable backup, or drop it to cancel.
    /// Other backup operations wait until this future completes or is dropped.
    pub async fn key_backup_enable(
        &self,
    ) -> Result<(String, impl Future<Output = Result<(), Error>> + Send + '_), Error> {
        let guard = self.backup_retry.lock().await;
        let context = self.backup_context().await?;
        let remote = self.backup_get(&context).await?;
        if remote.exists {
            return Err(Error::KeyBackup(
                "backup is already on — restore it to enable sync on this device",
            ));
        }
        let (display, canonical) = generate();
        let upload = async move {
            let _guard = guard;
            let key = context.derive(&remote.account, canonical).await?;
            let keys = self.backup_keys(&context).await?;
            let revision = self.backup_set(&context, &remote, &key, keys).await?;
            self.backup_save(
                &context,
                Some(context.saved(&remote, key, revision)),
                Keys::new(),
            )
            .await?;
            self.call(Command::BackupSync).await?;
            Ok(())
        };
        Ok((display, upload))
    }

    pub async fn key_backup_restore(&self, recovery_code: &str) -> Result<usize, Error> {
        let canonical = parse(recovery_code)?;
        let _guard = self.backup_retry.lock().await;
        let context = self.backup_context().await?;
        let remote = self.backup_get(&context).await?;
        if !remote.exists {
            return Err(Error::KeyBackup(
                "no e2e key backup is stored for this account",
            ));
        }
        let key = context.derive(&remote.account, canonical).await?;
        let keys = remote.open(&context, &key)?;
        check_revision(&context, &remote)?;
        let count = self
            .backup_save(
                &context,
                Some(context.saved(&remote, key, remote.revision)),
                keys,
            )
            .await?;
        self.call(Command::BackupSync).await?;
        Ok(count)
    }

    pub async fn key_backup_disable(&self) -> Result<(), Error> {
        let mut retry = self.backup_retry.lock().await;
        let context = self.backup_context().await?;
        self.backup_request(&context, "delete", None).await?;
        self.backup_save(&context, None, Keys::new()).await?;
        *retry = false;
        Ok(())
    }

    pub(super) async fn sync_key_backup(&self) -> Result<(), Error> {
        let Ok(context) = self.backup_context().await else {
            return Ok(());
        };
        let Some(saved) = context
            .saved
            .as_ref()
            .filter(|saved| saved.hub == context.hub)
        else {
            return Ok(());
        };
        let mut seen = saved.revision;
        for attempt in 0..=5 {
            let remote = self.backup_get(&context).await?;
            if saved.account != remote.account {
                return Ok(());
            }
            if remote.revision < seen {
                return Err(Error::KeyBackup(
                    "the hub sent an older key backup revision",
                ));
            }
            seen = remote.revision;
            if !remote.exists {
                self.backup_save(&context, None, Keys::new()).await?;
                return Ok(());
            }
            let incoming = remote.open(&context, &saved.key)?;
            let mut merged = incoming.clone();
            let mut changed = false;
            for (slot, epochs) in self.backup_keys(&context).await? {
                let target = merged.entry(slot).or_default();
                for (epoch, key) in epochs {
                    if let std::collections::btree_map::Entry::Vacant(entry) = target.entry(epoch) {
                        entry.insert(key);
                        changed = true;
                    }
                }
            }
            self.backup_save(
                &context,
                Some(context.saved(&remote, saved.key, remote.revision)),
                incoming,
            )
            .await?;
            if !changed {
                return Ok(());
            }
            match self.backup_set(&context, &remote, &saved.key, merged).await {
                Ok(revision) => {
                    self.backup_save(
                        &context,
                        Some(context.saved(&remote, saved.key, revision)),
                        Keys::new(),
                    )
                    .await?;
                    return Ok(());
                }
                Err(Error::Rejected { code, .. }) if code == "conflict" && attempt < 5 => {}
                Err(err) => return Err(err),
            }
        }
        unreachable!()
    }
}

fn check_revision(context: &Context, remote: &Remote) -> Result<(), Error> {
    if context
        .saved_for(remote)
        .is_some_and(|saved| remote.revision < saved.revision)
    {
        return Err(Error::KeyBackup(
            "the hub sent an older key backup revision",
        ));
    }
    Ok(())
}

impl Session<'_> {
    pub(super) fn backup_context(&self) -> Result<Context, Error> {
        if self.role == "guest" {
            return Err(Error::KeyBackup(
                "guests can't use e2e key backup — ask for an account",
            ));
        }
        let key = self
            .hub_sign_key
            .filter(|_| self.backup_supported)
            .ok_or(Error::KeyBackup("this hub doesn't support e2e key backup"))?;
        Ok(Context {
            link: self.connection_id,
            hub: STANDARD_NO_PAD.encode(key),
            user: self.config.user.trim().to_lowercase(),
            saved: self.blob.key_backup.clone(),
        })
    }

    pub(super) fn backup_keys(&self) -> Keys {
        self.infos
            .iter()
            .filter(|info| info.e2e && !info.uid.is_empty())
            .filter_map(|info| {
                let slot = format!("{}|{}", info.name, info.uid);
                let epochs = self.keys.bound_keys(&slot)?;
                let epochs = epochs
                    .iter()
                    .filter(|&(&epoch, _)| epoch > 0)
                    .map(|(&epoch, &key)| (epoch, key))
                    .collect::<BTreeMap<_, _>>();
                (valid_slot(&slot) && !epochs.is_empty()).then_some((slot, epochs))
            })
            .collect()
    }

    pub(super) async fn backup_save(
        &mut self,
        saved: Option<Saved>,
        incoming: Keys,
    ) -> Result<usize, Error> {
        let mut keys = self.keys.clone();
        let added = keys.import_bound_keys(incoming);
        if added == 0 && self.blob.key_backup == saved {
            return Ok(0);
        }
        let mut blob = self.blob.clone();
        blob.key_backup = saved;
        keys.to_blob(&mut blob)?;
        self.secrets.save(&blob)?;
        self.blob = blob;
        self.keys = keys;
        if added > 0 {
            let rooms = self
                .infos
                .iter()
                .filter(|info| info.e2e)
                .map(|info| info.name.clone())
                .collect::<Vec<_>>();
            for room in rooms {
                self.release_held_keys(&room).await?;
            }
            self.emit(Event::Channels(self.infos.clone())).await;
        }
        Ok(added)
    }
}
