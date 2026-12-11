//! Local archives using the Go client's month files, index and tombstones.
use crate::{
    proto::Msg,
    storage::{atomic_write, open, private_options, remove_if_present, seal, unix_time},
};
use chrono::{DateTime, Datelike, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs,
    io::{self, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

const RECORD_MAX: usize = 64 << 20;
const DAY_MS: i64 = 86_400_000;

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ChannelIndex {
    pub name: String,
    pub kind: String,
    pub e2e: bool,
    pub uid: String,
    pub last_id: i64,
    pub months: BTreeMap<String, MonthIndex>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct MonthIndex {
    pub count: usize,
    pub max_id: i64,
    pub size: u64,
}

struct Scan {
    messages: Vec<Msg>,
    good: usize,
    damaged: bool,
}

#[derive(Default)]
struct Channel {
    index: ChannelIndex,
    ids: HashSet<i64>,
    dead: HashSet<i64>,
}

/// Keep one writer per hub directory. All mutations require exclusive access.
pub struct Archive {
    root: PathBuf,
    key: [u8; 32],
    channels: HashMap<String, Channel>,
}

pub fn hub_id(fingerprint: &str, address: &str) -> String {
    let hex: String = fingerprint
        .to_ascii_lowercase()
        .chars()
        .filter(char::is_ascii_hexdigit)
        .take(16)
        .collect();
    if hex.len() == 16 {
        hex
    } else {
        format!(
            "addr-{}",
            hex::encode(&Sha256::digest(address.to_lowercase())[..6])
        )
    }
}

fn dir_name(name: &str) -> io::Result<String> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"@+_.-".contains(&b))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid archive channel name",
        ));
    }
    let reserved = matches!(name, "con" | "prn" | "aux" | "nul")
        || (name.len() == 4
            && (name.starts_with("com") || name.starts_with("lpt"))
            && name.as_bytes()[3].is_ascii_digit());
    Ok(if reserved || name.ends_with('.') {
        format!("{name}%")
    } else {
        name.into()
    })
}

fn now_ms() -> i64 {
    unix_time().as_millis() as i64
}

fn month_of(ts: i64) -> io::Result<String> {
    let time = DateTime::<Utc>::from_timestamp_millis(if ts > 0 { ts } else { now_ms() })
        .filter(|time| (0..=9999).contains(&time.year()))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "archive timestamp out of range",
            )
        })?;
    Ok(time.format("%Y-%m").to_string())
}

fn month_start(month: &str) -> Option<NaiveDate> {
    if month.len() != 7
        || month.as_bytes()[4] != b'-'
        || !month
            .bytes()
            .enumerate()
            .all(|(i, b)| i == 4 || b.is_ascii_digit())
    {
        return None;
    }
    NaiveDate::parse_from_str(&format!("{month}-01"), "%Y-%m-%d").ok()
}

fn cutoff(keep: &str, now: i64) -> i64 {
    match keep {
        "30d" => now.saturating_sub(30 * DAY_MS),
        "90d" => now.saturating_sub(90 * DAY_MS),
        _ => 0,
    }
}

fn aad(channel: &str, offset: usize) -> Vec<u8> {
    let mut bytes = channel.as_bytes().to_vec();
    bytes.extend((offset as u64).to_be_bytes());
    bytes
}

fn damaged() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "archive record failed authentication or decoding",
    )
}

impl Archive {
    /// Open a hub under the data directory, checking the shared archive key marker.
    pub fn open(dir: &Path, fingerprint: &str, address: &str, key: [u8; 32]) -> io::Result<Self> {
        let base = dir.join("archive");
        fs::create_dir_all(&base)?;
        let marker = base.join("key.id");
        let id = hex::encode(&Sha256::digest(key)[..8]);
        match fs::read_to_string(&marker) {
            Ok(value) if value.trim() != id => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "archive belongs to a different key",
                ));
            }
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                atomic_write(&marker, format!("{id}\n").as_bytes())?
            }
            Err(err) => return Err(err),
        }
        let root = base.join(hub_id(fingerprint, address));
        fs::create_dir_all(&root)?;
        Ok(Self {
            root,
            key,
            channels: HashMap::new(),
        })
    }

    fn scan(&self, name: &str, path: &Path) -> io::Result<Scan> {
        let data = match fs::read(path) {
            Ok(data) => data,
            Err(err) if err.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(err) => return Err(err),
        };
        let mut scan = Scan {
            messages: Vec::new(),
            good: 0,
            damaged: false,
        };
        while let Some((length, rest)) = data[scan.good..].split_first_chunk::<4>() {
            let length = u32::from_be_bytes(*length) as usize;
            if !(28..=RECORD_MAX).contains(&length) {
                scan.damaged = true;
                break;
            }
            let Some(body) = rest.get(..length) else {
                break;
            };
            let message = open(&self.key, &aad(name, scan.good), body)
                .and_then(|plain| Ok(serde_json::from_slice(&plain)?));
            match message {
                Ok(message) => scan.messages.push(message),
                Err(_) => {
                    scan.damaged = true;
                    break;
                }
            }
            scan.good += 4 + length;
        }
        Ok(scan)
    }

    fn record(&self, name: &str, offset: usize, msg: &Msg) -> io::Result<Vec<u8>> {
        let plain = serde_json::to_vec(msg)?;
        if plain.len() > RECORD_MAX - 28 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "archive record too large",
            ));
        }
        let body = seal(&self.key, &aad(name, offset), &plain)?;
        let mut record = (body.len() as u32).to_be_bytes().to_vec();
        record.extend(body);
        Ok(record)
    }

    fn append(&self, name: &str, path: &Path, msg: &Msg, expected: Option<u64>) -> io::Result<u64> {
        let size = match fs::metadata(path) {
            Ok(meta) => meta.len(),
            Err(err) if err.kind() == io::ErrorKind::NotFound => 0,
            Err(err) => return Err(err),
        };
        let good = if Some(size) == expected {
            usize::try_from(size).map_err(io::Error::other)?
        } else {
            let scan = self.scan(name, path)?;
            if scan.damaged {
                return Err(damaged());
            }
            scan.good
        };
        let record = self.record(name, good, msg)?;
        let mut file = private_options()
            .create(true)
            .write(true)
            .truncate(false)
            .open(path)?;
        if size != good as u64 {
            file.set_len(good as u64)?;
        }
        file.seek(SeekFrom::Start(good as u64))?;
        file.write_all(&record)?;
        file.sync_all()?;
        Ok((good + record.len()) as u64)
    }

    fn read_index(dir: &Path) -> io::Result<ChannelIndex> {
        match fs::read(dir.join("index.json")) {
            Ok(data) => Ok(serde_json::from_slice(&data).unwrap_or_default()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(ChannelIndex::default()),
            Err(err) => Err(err),
        }
    }

    fn load(&mut self, name: &str, dir: &Path) -> io::Result<()> {
        if self.channels.contains_key(name) {
            return Ok(());
        }
        let mut index = Self::read_index(dir)?;
        index.name = name.into();
        let mut months = BTreeMap::new();
        let mut ids = HashSet::new();
        let dead = self
            .scan(name, &dir.join("deleted.bcha"))?
            .messages
            .into_iter()
            .flat_map(|msg| msg.ids)
            .collect();
        if dir.try_exists()? {
            for entry in fs::read_dir(dir)? {
                let entry = entry?;
                let file_name = entry.file_name();
                let Some(month) = file_name
                    .to_str()
                    .and_then(|name| name.strip_suffix(".bcha"))
                    .filter(|month| month_start(month).is_some())
                else {
                    continue;
                };
                let scan = self.scan(name, &entry.path())?;
                ids.extend(scan.messages.iter().map(|msg| msg.id));
                // A size mismatch forces append to rescan before repairing a tail.
                let size = scan.good as u64;
                months.insert(
                    month.to_owned(),
                    MonthIndex {
                        count: scan.messages.len(),
                        max_id: scan.messages.iter().map(|msg| msg.id).max().unwrap_or(0),
                        size,
                    },
                );
            }
        }
        index.last_id = months.values().map(|month| month.max_id).max().unwrap_or(0);
        index.months = months;
        self.channels
            .insert(name.into(), Channel { index, ids, dead });
        Ok(())
    }

    fn channel(&mut self, name: &str) -> io::Result<(&mut Channel, PathBuf)> {
        let name = name.to_ascii_lowercase();
        let dir = self.root.join(dir_name(&name)?);
        self.load(&name, &dir)?;
        let channel = self
            .channels
            .get_mut(&name)
            .ok_or_else(|| io::Error::other("archive channel was not loaded"))?;
        Ok((channel, dir))
    }

    fn save_index(dir: &Path, index: &ChannelIndex) -> io::Result<()> {
        atomic_write(&dir.join("index.json"), &serde_json::to_vec(index)?)
    }

    pub fn bind(&mut self, name: &str, uid: &str) -> io::Result<()> {
        if uid.is_empty() {
            return Ok(());
        }
        let (channel, _) = self.channel(name)?;
        if !channel.index.uid.is_empty() && channel.index.uid != uid {
            self.remove(name)?;
        }
        let (channel, dir) = self.channel(name)?;
        if channel.index.uid != uid {
            fs::create_dir_all(&dir)?;
            let mut index = channel.index.clone();
            index.uid = uid.into();
            Self::save_index(&dir, &index)?;
            channel.index = index;
        }
        Ok(())
    }

    /// Store a message or file announcement. Signed peer entries retain their wire fields.
    pub fn add(&mut self, name: &str, kind: &str, e2e: bool, msg: &Msg) -> io::Result<bool> {
        if msg.id <= 0 || !matches!(msg.t.as_str(), "msg" | "file" | "fileoffer") {
            return Ok(false);
        }
        let month = month_of(msg.ts)?;
        let (channel, dir) = self.channel(name)?;
        if channel.ids.contains(&msg.id) || channel.dead.contains(&msg.id) {
            return Ok(false);
        }
        let mut index = channel.index.clone();
        let expected = index.months.get(&month).map(|month| month.size);
        let path = dir.join(format!("{month}.bcha"));
        let frame = Msg {
            t: msg.t.clone(),
            ch: name.into(),
            id: msg.id,
            ts: msg.ts,
            from: msg.from.clone(),
            device: msg.device.clone(),
            seq: msg.seq,
            sig: msg.sig.clone(),
            bot: msg.bot,
            epoch: if msg.t == "msg" && msg.sig.is_empty() {
                0
            } else {
                msg.epoch
            },
            ..if msg.t == "msg" {
                Msg {
                    re: msg.re.max(0),
                    text: if e2e && msg.seq > 0 {
                        String::new()
                    } else {
                        msg.text.clone()
                    },
                    wire_text: if e2e && msg.seq > 0 {
                        msg.text.clone()
                    } else {
                        String::new()
                    },
                    ..Default::default()
                }
            } else {
                Msg {
                    name: if e2e && msg.t == "fileoffer" {
                        String::new()
                    } else {
                        msg.name.clone()
                    },
                    wire_name: if e2e && msg.t == "fileoffer" {
                        msg.name.clone()
                    } else {
                        String::new()
                    },
                    size: msg.size,
                    fid: msg.fid.clone(),
                    sha256: msg.sha256.clone(),
                    ..Default::default()
                }
            }
        };
        fs::create_dir_all(&dir)?;
        let size = match self.append(&index.name, &path, &frame, expected) {
            Ok(size) => size,
            Err(err) => {
                self.channels.remove(&index.name);
                return Err(err);
            }
        };
        let entry = index.months.entry(month).or_default();
        entry.size = size;
        entry.count += 1;
        entry.max_id = entry.max_id.max(msg.id);
        index.last_id = index.last_id.max(msg.id);
        index.kind = kind.into();
        index.e2e = e2e;
        let (channel, _) = self.channel(name)?;
        channel.ids.insert(msg.id);
        channel.index = index;
        Self::save_index(&dir, &channel.index)?;
        Ok(true)
    }

    pub fn tombstone(&mut self, name: &str, ids: &[i64]) -> io::Result<()> {
        let (channel, dir) = self.channel(name)?;
        if !dir.try_exists()? {
            return Ok(());
        }
        let mut fresh = HashSet::new();
        let ids: Vec<_> = ids
            .iter()
            .copied()
            .filter(|id| !channel.dead.contains(id) && fresh.insert(*id))
            .collect();
        if ids.is_empty() {
            return Ok(());
        }
        let name = channel.index.name.clone();
        let msg = Msg {
            t: "deleted".into(),
            ids,
            ..Default::default()
        };
        if let Err(err) = self.append(&name, &dir.join("deleted.bcha"), &msg, None) {
            self.channels.remove(&name);
            return Err(err);
        }
        self.channel(&name)?.0.dead.extend(fresh);
        Ok(())
    }

    pub fn remove(&mut self, name: &str) -> io::Result<()> {
        let name = name.to_ascii_lowercase();
        let dir = self.root.join(dir_name(&name)?);
        self.channels.remove(&name);
        remove_if_present(fs::remove_dir_all(dir))
    }

    pub fn last_id(&mut self, name: &str) -> io::Result<i64> {
        Ok(self.channel(name)?.0.index.last_id)
    }

    pub fn list(&mut self) -> io::Result<Vec<ChannelIndex>> {
        let mut result = Vec::new();
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let dir_name = entry.file_name();
            let Some(dir_name) = dir_name.to_str() else {
                continue;
            };
            let name = dir_name.strip_suffix('%').unwrap_or(dir_name);
            if self::dir_name(name).ok().as_deref() != Some(dir_name) {
                continue;
            }
            result.push(self.channel(name)?.0.index.clone());
        }
        result.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(result)
    }

    /// Read the authenticated prefix of each month, with a damage flag for the caller.
    pub fn read(&mut self, name: &str) -> io::Result<(Vec<Msg>, bool)> {
        let (channel, dir) = self.channel(name)?;
        let index = channel.index.clone();
        let deleted = self.scan(&index.name, &dir.join("deleted.bcha"))?;
        let dead: HashSet<_> = deleted
            .messages
            .into_iter()
            .flat_map(|msg| msg.ids)
            .collect();
        let mut damaged = deleted.damaged;
        let mut messages = Vec::new();
        for month in index.months.keys() {
            let mut scan = self.scan(&index.name, &dir.join(format!("{month}.bcha")))?;
            damaged |= scan.damaged;
            scan.messages.retain(|msg| !dead.contains(&msg.id));
            scan.messages.sort_by_key(|msg| msg.id);
            messages.extend(scan.messages);
        }
        Ok((messages, damaged))
    }

    pub fn sweep(&mut self, name: &str, keep: &str, now: i64) -> io::Result<()> {
        if keep == "off" {
            return self.remove(name);
        }
        let (channel, dir) = self.channel(name)?;
        let index = channel.index.clone();
        let name = index.name.clone();
        // Any partial sweep is picked up by the next access.
        self.channels.remove(&name);
        let deleted_path = dir.join("deleted.bcha");
        let deleted = self.scan(&name, &deleted_path)?;
        let dead: HashSet<_> = deleted
            .messages
            .into_iter()
            .flat_map(|msg| msg.ids)
            .collect();
        let mut damaged = deleted.damaged;
        let cutoff = cutoff(keep, now);
        for month in index.months.keys() {
            let path = dir.join(format!("{month}.bcha"));
            let end = month_start(month)
                .and_then(|date| date.checked_add_months(chrono::Months::new(1)))
                .and_then(|date| date.and_hms_opt(0, 0, 0))
                .map(|end| end.and_utc().timestamp_millis());
            let scan = self.scan(&name, &path)?;
            if scan.damaged {
                damaged = true;
                continue;
            }
            if cutoff > 0 && end.is_some_and(|end| end <= cutoff) {
                remove_if_present(fs::remove_file(&path))?;
            } else if scan.messages.iter().any(|msg| dead.contains(&msg.id)) {
                let mut buffer = Vec::new();
                for msg in scan.messages.iter().filter(|msg| !dead.contains(&msg.id)) {
                    buffer.extend(self.record(&name, buffer.len(), msg)?);
                }
                if buffer.is_empty() {
                    remove_if_present(fs::remove_file(&path))?;
                } else {
                    atomic_write(&path, &buffer)?;
                }
            } else if fs::metadata(&path)?.len() > scan.good as u64 {
                let file = private_options().write(true).open(&path)?;
                file.set_len(scan.good as u64)?;
                file.sync_all()?;
            }
        }
        if !damaged {
            remove_if_present(fs::remove_file(deleted_path))?;
        }
        let (channel, dir) = self.channel(&name)?;
        if channel.index.months.is_empty() && !damaged {
            self.remove(&name)
        } else {
            Self::save_index(&dir, &channel.index)
        }
    }
}
