use crate::{
    e2e,
    proto::{ChanInfo, Msg, Peer},
    secrets::SecretBlob,
};
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use rand::RngExt;
use std::collections::{BTreeMap, HashMap, HashSet};
use x25519_dalek::StaticSecret;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Crypto(#[from] e2e::Error),
    #[error("missing key for {channel} at epoch {epoch}")]
    Missing { channel: String, epoch: i64 },
    #[error("invalid persisted device or channel key")]
    PersistedKey,
}

#[derive(Clone)]
pub struct KeyRing {
    identity: StaticSecret,
    channels: HashMap<String, ChanInfo>,
    keys: HashMap<String, BTreeMap<i64, [u8; 32]>>,
    requested: HashSet<(String, i64)>,
}

impl Default for KeyRing {
    fn default() -> Self {
        Self::new()
    }
}

impl KeyRing {
    pub fn from_blob(blob: &SecretBlob) -> Result<Self, Error> {
        let decode = |encoded: &str| -> Result<[u8; 32], Error> {
            let mut key = [0; 32];
            if STANDARD_NO_PAD.decode_slice(encoded, &mut key).ok() != Some(32) {
                return Err(Error::PersistedKey);
            }
            Ok(key)
        };
        let mut ring = Self::new();
        if !blob.e2e_priv.is_empty() {
            ring.identity = StaticSecret::from(decode(&blob.e2e_priv)?);
        }
        for (slot, epochs) in &blob.e2e_keys {
            for (&epoch, key) in epochs {
                ring.keys
                    .entry(slot.clone())
                    .or_default()
                    .insert(epoch, decode(key)?);
            }
        }
        if let Some(channels) = blob.extra.get("keyring_channels") {
            let channels: Vec<ChanInfo> =
                serde_json::from_value(channels.clone()).map_err(|_| Error::PersistedKey)?;
            for channel in channels {
                ring.update_channel(channel);
            }
        }
        Ok(ring)
    }

    pub fn to_blob(&self, blob: &mut SecretBlob) -> serde_json::Result<()> {
        let channels = self
            .channels
            .values()
            .filter(|info| info.e2e || !info.uid.is_empty())
            .map(|info| ChanInfo {
                name: info.name.clone(),
                uid: info.uid.clone(),
                epoch: info.epoch,
                e2e: info.e2e,
                ..Default::default()
            })
            .collect::<Vec<_>>();
        blob.extra
            .insert("keyring_channels".into(), serde_json::to_value(channels)?);
        blob.e2e_priv = STANDARD_NO_PAD.encode(self.identity.to_bytes());
        blob.e2e_keys = self
            .keys
            .iter()
            .map(|(slot, epochs)| {
                (
                    slot.clone(),
                    epochs
                        .iter()
                        .map(|(&epoch, key)| (epoch, STANDARD_NO_PAD.encode(key)))
                        .collect(),
                )
            })
            .collect();
        Ok(())
    }

    pub fn new() -> Self {
        Self {
            identity: e2e::gen_device_key(),
            channels: HashMap::new(),
            keys: HashMap::new(),
            requested: HashSet::new(),
        }
    }

    pub fn public_key(&self) -> String {
        e2e::pub_from_priv(&self.identity)
    }

    pub fn update_channel(&mut self, mut info: ChanInfo) {
        if let Some(prior) = self.channels.get(&info.name)
            && prior.uid == info.uid
        {
            info.epoch = info.epoch.max(prior.epoch);
        }
        self.channels.insert(info.name.clone(), info);
    }

    fn slot(&self, ch: &str) -> String {
        match self.channels.get(ch) {
            Some(info) if !info.uid.is_empty() => format!("{ch}|{}", info.uid),
            _ => ch.to_owned(),
        }
    }

    pub fn chan_key(&self, ch: &str, epoch: i64) -> Option<&[u8; 32]> {
        self.keys.get(&self.slot(ch))?.get(&epoch)
    }

    pub(crate) fn bound_keys(&self, slot: &str) -> Option<&BTreeMap<i64, [u8; 32]>> {
        self.keys.get(slot)
    }

    pub(crate) fn import_bound_keys(
        &mut self,
        incoming: impl IntoIterator<Item = (String, BTreeMap<i64, [u8; 32]>)>,
    ) -> usize {
        let mut added = 0;
        for (slot, epochs) in incoming {
            let local = self.keys.entry(slot.clone()).or_default();
            for (epoch, key) in epochs {
                if let std::collections::btree_map::Entry::Vacant(entry) = local.entry(epoch) {
                    entry.insert(key);
                    self.requested.remove(&(slot.clone(), epoch));
                    added += 1;
                }
            }
        }
        added
    }

    pub fn store(&mut self, ch: &str, epoch: i64, key: [u8; 32]) {
        let slot = self.slot(ch);
        self.requested.remove(&(slot.clone(), epoch));
        self.keys.entry(slot).or_default().insert(epoch, key);
    }

    pub fn latest(&self, ch: &str) -> Option<(i64, &[u8; 32])> {
        self.keys
            .get(&self.slot(ch))?
            .last_key_value()
            .map(|(&epoch, key)| (epoch, key))
    }

    pub fn maybe_request_key(&mut self, ch: &str) -> Option<Msg> {
        let channel = self.channels.get(ch)?;
        let epoch = channel.epoch;
        if !channel.e2e
            || epoch <= 0
            || self.chan_key(ch, epoch).is_some()
            || !self.requested.insert((self.slot(ch), epoch))
        {
            return None;
        }
        Some(key_request(ch, epoch))
    }

    pub fn on_keyreq(&self, msg: &Msg) -> Option<Msg> {
        if msg.t != "keyreq" || !self.channels.get(&msg.ch).is_some_and(|ch| ch.e2e) {
            return None;
        }
        self.share(
            &msg.ch,
            msg.epoch,
            &msg.from_user,
            &msg.from_dev,
            &msg.from_pub,
        )
    }

    fn share(&self, ch: &str, epoch: i64, user: &str, device: &str, public: &str) -> Option<Msg> {
        let key = self.chan_key(ch, epoch)?;
        let wrapped = e2e::wrap_channel_key(&self.identity, public, ch, epoch, key).ok()?;
        Some(Msg {
            t: "keyshare".into(),
            ch: ch.into(),
            epoch,
            to_user: user.into(),
            to_device: device.into(),
            from_pub: self.public_key(),
            wrapped,
            ..Default::default()
        })
    }

    pub fn on_keyshare(&mut self, msg: &Msg) -> Result<bool, Error> {
        if msg.t != "keyshare"
            || msg.epoch <= 0
            || msg.from_pub.is_empty()
            || self.chan_key(&msg.ch, msg.epoch).is_some()
        {
            return Ok(false);
        }
        let key = e2e::unwrap_channel_key(
            &self.identity,
            &msg.from_pub,
            &msg.ch,
            msg.epoch,
            &msg.wrapped,
        )?
        .try_into()
        .map_err(|_| e2e::Error::KeyLength)?;
        self.store(&msg.ch, msg.epoch, key);
        if let Some(channel) = self.channels.get_mut(&msg.ch) {
            channel.epoch = channel.epoch.max(msg.epoch);
        }
        Ok(true)
    }

    pub fn seal_text(&self, ch: &str, plaintext: &str) -> Result<(String, i64), Error> {
        let epoch = self.channels.get(ch).map_or_else(
            || self.latest(ch).map_or(0, |(epoch, _)| epoch),
            |info| info.epoch,
        );
        let key = self.required_key(ch, epoch)?;
        Ok((e2e::encrypt_text(key, ch, epoch, plaintext)?, epoch))
    }

    pub fn open_text(&self, msg: &Msg) -> Result<String, Error> {
        let key = self.required_key(&msg.ch, msg.epoch)?;
        Ok(e2e::decrypt_text(key, &msg.ch, msg.epoch, &msg.text)?)
    }

    fn required_key(&self, ch: &str, epoch: i64) -> Result<&[u8; 32], Error> {
        self.chan_key(ch, epoch).ok_or_else(|| Error::Missing {
            channel: ch.into(),
            epoch,
        })
    }

    /// Initialize a created channel or install a key after the hub confirms rotation.
    /// Use the epoch in the command reply, which is authoritative for concurrent rotations.
    pub fn rotate(&mut self, mut channel: ChanInfo) -> (i64, [u8; 32]) {
        let epoch = channel.epoch;
        let ch = channel.name.clone();
        // e2erotate returns partial channel info without a UID.
        if channel.uid.is_empty()
            && let Some(prior) = self.channels.get(&ch)
        {
            channel = prior.clone();
            channel.epoch = epoch;
        }
        self.update_channel(channel);
        if let Some(key) = self.chan_key(&ch, epoch) {
            return (epoch, *key);
        }
        let key = rand::rng().random();
        self.store(&ch, epoch, key);
        (epoch, key)
    }

    /// Build shares from a successful e2epeers reply.
    pub fn reshare(&self, ch: &str, epoch: i64, peers: &[Peer], me: (&str, &str)) -> Vec<Msg> {
        peers
            .iter()
            .filter(|peer| (peer.user.as_str(), peer.device.as_str()) != me)
            .filter_map(|peer| self.share(ch, epoch, &peer.user, &peer.device, &peer.r#pub))
            .collect()
    }
}

pub fn key_request(ch: &str, epoch: i64) -> Msg {
    Msg {
        t: "keyreq".into(),
        ch: ch.into(),
        epoch,
        ..Default::default()
    }
}

pub fn rotate_request(ch: &str, rid: &str) -> Msg {
    command("e2erotate", ch, rid)
}

pub fn peers_request(ch: &str, rid: &str) -> Msg {
    command("e2epeers", ch, rid)
}

fn command(name: &str, ch: &str, rid: &str) -> Msg {
    Msg {
        t: "cmd".into(),
        name: name.into(),
        ch: ch.into(),
        rid: rid.into(),
        ..Default::default()
    }
}
