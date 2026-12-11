//! Tier 1 data packs and the Go-compatible installation lock.
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs::{self, File},
    io::{self, Read, Write},
    path::{Component, Path},
    process::Command,
};

use serde::{Deserialize, Serialize, de};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

type Result<T> = std::result::Result<T, String>;
type Strings = BTreeMap<String, String>;
const FILE_LIMIT: usize = 256 << 10;
const PACK_LIMIT: usize = 2 << 20;
const BUILTINS: &str = "q quit exit help h c ch switch go n next p prev manage theme mouse channels list ls create join dm leave delete topic members m who w invite invites revoke add kick ban unban bans mute unmute role transfer del rm purge settings login register passwd sessions logout admin a useradd me send s f get g open o watch paste pa copy y clip e2e verify unverify notify typing clear find archive export pack snippet ext";

fn err(error: impl std::fmt::Display) -> String {
    error.to_string()
}

// Keep original map keys for payload validation. Go matches manifest and lock
// struct fields case-insensitively, and rejects duplicate keys in every object.
struct Json(Value);

impl<'de> Deserialize<'de> for Json {
    fn deserialize<D: de::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct Visitor;
        impl<'de> de::Visitor<'de> for Visitor {
            type Value = Json;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("pack JSON")
            }
            fn visit_unit<E: de::Error>(self) -> std::result::Result<Json, E> {
                Ok(Json(Value::Null))
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> std::result::Result<Json, E> {
                Ok(Json(v.into()))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Json, E> {
                Ok(Json(v.into()))
            }
            fn visit_seq<A: de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Json, A::Error> {
                let mut values = Vec::new();
                while let Some(Json(value)) = seq.next_element()? {
                    values.push(value);
                }
                Ok(Json(Value::Array(values)))
            }
            fn visit_map<A: de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Json, A::Error> {
                let mut keys = BTreeSet::new();
                let mut values = Map::new();
                while let Some((key, Json(value))) = map.next_entry::<String, Json>()? {
                    if !keys.insert(key.to_lowercase()) {
                        return Err(de::Error::custom(format!("duplicate JSON key {key:?}")));
                    }
                    values.insert(key, value);
                }
                Ok(Json(Value::Object(values)))
            }
        }
        d.deserialize_any(Visitor)
    }
}

pub(crate) fn json(bytes: &[u8]) -> Result<Value> {
    fn depth(value: &Value, level: usize) -> bool {
        level <= 16
            && match value {
                Value::Array(items) => items.iter().all(|item| depth(item, level + 1)),
                Value::Object(items) => items.values().all(|item| depth(item, level + 1)),
                _ => true,
            }
    }
    let Json(value) = serde_json::from_slice(&replace_unpaired_surrogates(bytes)).map_err(err)?;
    if !depth(&value, 0) {
        return Err("JSON nested too deeply".into());
    }
    Ok(value)
}

// Go's JSON decoder replaces a lone UTF-16 surrogate with U+FFFD.
fn replace_unpaired_surrogates(bytes: &[u8]) -> Cow<'_, [u8]> {
    fn escape(bytes: &[u8], index: usize) -> Option<u16> {
        let code = bytes.get(index..index + 6)?.strip_prefix(b"\\u")?;
        if !code.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        u16::from_str_radix(std::str::from_utf8(code).ok()?, 16).ok()
    }
    let mut normalized = Cow::Borrowed(bytes);
    let mut index = 0;
    while let Some(offset) = bytes[index..].iter().position(|b| *b == b'\\') {
        index += offset;
        match escape(bytes, index) {
            Some(0xd800..=0xdbff) if matches!(escape(bytes, index + 6), Some(0xdc00..=0xdfff)) => {
                index += 12;
            }
            Some(0xd800..=0xdfff) => {
                normalized.to_mut()[index..index + 6].copy_from_slice(b"\\ufffd");
                index += 6;
            }
            Some(_) => index += 6,
            None => index = (index + 2).min(bytes.len()),
        }
    }
    normalized
}

pub(crate) fn fields(value: Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .filter(|(_, v)| !v.is_null())
                .map(|(k, v)| (k.to_lowercase(), v))
                .collect(),
        ),
        other => other,
    }
}

pub(crate) fn id(value: &str) -> bool {
    (1..=40).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub(crate) fn plain(value: &str) -> bool {
    !value.trim().is_empty()
        && !value.chars().any(|c| {
            c.is_control()
                || matches!(c as u32,
        0xad | 0x600..=0x605 | 0x61c | 0x6dd | 0x70f | 0x890..=0x891 | 0x8e2 |
        0x180e | 0x200b..=0x200f | 0x202a..=0x202e | 0x2060..=0x2064 |
        0x2066..=0x206f | 0xfeff | 0xfff9..=0xfffb | 0x110bd | 0x110cd |
        0x13430..=0x1343f | 0x1bca0..=0x1bca3 | 0x1d173..=0x1d17a |
        0xe0001 | 0xe0020..=0xe007f)
        })
}

fn numeric(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

pub(crate) fn version(s: &str) -> bool {
    fn identifiers(s: &str, pre: bool) -> bool {
        s.split('.').all(|p| {
            !p.is_empty()
                && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !(pre && numeric(p) && p.len() > 1 && p.starts_with('0'))
        })
    }
    let (base, build) = s.split_once('+').unwrap_or((s, ""));
    let (core, pre) = base.split_once('-').unwrap_or((base, ""));
    core.split('.').count() == 3
        && core
            .split('.')
            .all(|p| numeric(p) && (p.len() == 1 || !p.starts_with('0')))
        && (!base.contains('-') || identifiers(pre, true))
        && (!s.contains('+') || identifiers(build, false))
}

pub(crate) fn path_ok(name: &str) -> bool {
    name.split('/').all(|part| {
        let component = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-');
        let reserved = part
            .split('.')
            .next()
            .unwrap_or_default()
            .to_ascii_uppercase();
        let device = matches!(reserved.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            || (reserved.len() == 4
                && (reserved.starts_with("COM") || reserved.starts_with("LPT"))
                && matches!(reserved.as_bytes()[3], b'1'..=b'9'));
        part.bytes().next().is_some_and(component)
            && !part.ends_with('.')
            && part.bytes().all(|b| component(b) || b == b'.')
            && !(cfg!(windows) && device)
    })
}

// Match os.Root's relative-link rules, including the limit on link chains.
fn resolve(root: &Path, name: &str) -> Result<std::path::PathBuf> {
    let mut path = root.to_path_buf();
    let mut pending: VecDeque<_> = Path::new(name).iter().map(ToOwned::to_owned).collect();
    let mut links = 0;
    while let Some(part) = pending.pop_front() {
        if part == "." {
            continue;
        }
        if part == ".." {
            if path == root {
                return Err(format!("{name:?} points outside the pack"));
            }
            path.pop();
            continue;
        }
        path.push(part);
        let metadata = fs::symlink_metadata(&path).map_err(err)?;
        if metadata.is_symlink() {
            links += 1;
            let target = fs::read_link(&path).map_err(err)?;
            if links > 8
                || target
                    .components()
                    .any(|c| matches!(c, Component::Prefix(_) | Component::RootDir))
            {
                return Err(format!("invalid symbolic link in {name:?}"));
            }
            path.pop();
            for part in target.iter().rev() {
                pending.push_front(part.to_owned());
            }
        } else if !pending.is_empty() && !metadata.is_dir() {
            return Err(format!("expected a directory in {name:?}"));
        }
    }
    let path = path.canonicalize().map_err(err)?;
    if !path.starts_with(root) {
        return Err(format!("{name:?} points outside the pack"));
    }
    Ok(path)
}

fn read(root: &Path, name: &str) -> Result<Vec<u8>> {
    let path = resolve(root, name)?;
    let info = fs::metadata(&path).map_err(err)?;
    if !info.is_file() || info.len() > FILE_LIMIT as u64 {
        return Err(format!(
            "{name:?} must be a regular file of at most 256 KiB"
        ));
    }
    let file = File::open(&path).map_err(err)?;
    if !file.metadata().map_err(err)?.is_file() || resolve(root, name)? != path {
        return Err(format!("{name:?} changed while opening"));
    }
    let mut bytes = Vec::new();
    file.take((FILE_LIMIT + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(err)?;
    if bytes.len() > FILE_LIMIT {
        return Err(format!("{name:?} exceeds 256 KiB"));
    }
    Ok(bytes)
}

#[derive(Default, Deserialize, Serialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct Manifest {
    pub id: String,
    pub version: String,
    pub name: String,
    #[serde(skip_serializing)]
    kind: String,
    pub kinds: Option<Vec<String>>,
    pub files: Vec<String>,
}

#[derive(Default, Serialize)]
pub struct Content {
    pub theme: Option<Map<String, Value>>,
    pub snippets: Strings,
    pub preset: Strings,
}

pub struct Pack {
    pub manifest: Manifest,
    pub content: Content,
    bytes: BTreeMap<String, Vec<u8>>,
}

impl Pack {
    pub fn load(dir: &Path) -> Result<Self> {
        let root = dir.canonicalize().map_err(err)?;
        let manifest_bytes = read(&root, "pack.json")?;
        let value = json(&manifest_bytes)?;
        if !value.is_object() {
            return Err("expected a pack.json object".into());
        }
        let mut manifest: Manifest = serde_json::from_value(fields(value)).map_err(err)?;
        if !id(&manifest.id) || !plain(&manifest.name) || manifest.name.len() > 80 {
            return Err("invalid pack id or name".into());
        }
        if !version(&manifest.version) {
            return Err("invalid semantic version".into());
        }
        if !manifest.kind.is_empty() && manifest.kinds.is_none() {
            manifest.kinds = Some(vec![std::mem::take(&mut manifest.kind)]);
        }
        let kinds = manifest
            .kinds
            .as_ref()
            .filter(|k| !k.is_empty() && manifest.kind.is_empty())
            .ok_or("specify kind or kinds")?;
        let mut total = manifest_bytes.len();
        let mut bytes = BTreeMap::from([("pack.json".into(), manifest_bytes)]);
        let mut paths = BTreeSet::from(["pack.json".to_string()]);
        for name in &manifest.files {
            if !path_ok(name) || !paths.insert(name.to_ascii_lowercase()) {
                return Err(format!("invalid or duplicate pack path {name:?}"));
            }
            let data = read(&root, name)?;
            total += data.len();
            if total > PACK_LIMIT {
                return Err("pack exceeds 2 MiB".into());
            }
            bytes.insert(name.clone(), data);
        }
        let mut used = BTreeSet::from(["pack.json".to_string()]);
        let mut content = Content::default();
        for kind in kinds {
            let name = format!("{kind}.json");
            let data = bytes
                .get(&name)
                .filter(|_| used.insert(name.clone()))
                .ok_or_else(|| format!("missing or duplicate {name}"))?;
            let value = json(data).map_err(|e| format!("{name}: {e}"))?;
            if kind == "theme" {
                content.theme = Some(theme(&manifest.id, value)?);
                continue;
            }
            let values: BTreeMap<String, Option<String>> =
                serde_json::from_value(value).map_err(err)?;
            if !matches!(kind.as_str(), "aliases" | "snippets" | "preset" | "sounds") {
                return Err(format!("unknown pack kind {kind:?}"));
            }
            for (key, value) in values {
                let value = value.unwrap_or_default();
                if !id(&key) || !plain(&value) {
                    return Err(format!("invalid {kind} name or value for {key:?}"));
                }
                match kind.as_str() {
                    "aliases" => {
                        let target = value.split(' ').next().unwrap_or_default();
                        if numeric(&key)
                            || BUILTINS.split_whitespace().any(|word| word == key)
                            || !matches!(
                                target,
                                "/channels" | "/c" | "/who" | "/members" | "/find" | "/snippet"
                            )
                        {
                            return Err(format!("invalid alias {key:?}"));
                        }
                    }
                    "snippets" => {
                        content.snippets.insert(key, value);
                    }
                    "preset" => {
                        if !matches!(key.as_str(), "mouse" | "typing")
                            || !matches!(value.as_str(), "on" | "off")
                        {
                            return Err(format!("unsupported preset value for {key:?}"));
                        }
                        content.preset.insert(key, value);
                    }
                    "sounds" => {
                        let ext = value
                            .rsplit_once('.')
                            .map(|(_, ext)| ext.to_ascii_lowercase());
                        if !bytes.contains_key(&value)
                            || !matches!(ext.as_deref(), Some("wav" | "ogg" | "mp3"))
                        {
                            return Err(format!("sound {key:?} must name a listed audio file"));
                        }
                        used.insert(value);
                    }
                    _ => unreachable!(),
                }
            }
        }
        if let Some(unused) = bytes.keys().find(|name| !used.contains(*name)) {
            return Err(format!("unused pack file {unused:?}"));
        }
        Ok(Self {
            manifest,
            content,
            bytes,
        })
    }

    fn hashes(&self) -> Strings {
        hashes(&self.bytes)
    }
}

pub(crate) fn hashes(bytes: &BTreeMap<String, Vec<u8>>) -> Strings {
    bytes
        .iter()
        .map(|(name, data)| (name.clone(), hex::encode(Sha256::digest(data))))
        .collect()
}

fn theme(id: &str, value: Value) -> Result<Map<String, Value>> {
    fn color(value: &Value) -> bool {
        value.as_str().is_some_and(|s| {
            s.len() == 7
                && s.starts_with('#')
                && s.as_bytes()[1..].iter().all(u8::is_ascii_hexdigit)
        })
    }
    if matches!(
        id,
        "reset"
            | "site-dark"
            | "site-light"
            | "phosphor"
            | "amber"
            | "telex"
            | "blueprint"
            | "terminal"
            | "terminal-colours"
    ) {
        return Err(format!("reserved theme id {id:?}"));
    }
    let Value::Object(tokens) = value else {
        return Err("expected a theme object".into());
    };
    for (key, value) in &tokens {
        let valid = match key.as_str() {
            "nicks" => value
                .as_array()
                .is_some_and(|v| v.len() == 8 && v.iter().all(color)),
            "bg" | "panel" | "ink" | "copy" | "muted" | "rule" | "sig" | "sigText" | "sigInk"
            | "warn" | "danger" => color(value),
            _ => false,
        };
        if !valid {
            return Err(format!("invalid theme token {key:?}"));
        }
    }
    Ok(tokens)
}

#[derive(Clone, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Pin {
    pub id: String,
    pub version: String,
    pub source: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub commit: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub disabled: bool,
    pub(crate) sha256: Strings,
}

fn lock(dir: &Path) -> Result<BTreeMap<String, Pin>> {
    install_lock(dir, "packs")
}

pub(crate) fn install_lock(dir: &Path, kind: &str) -> Result<BTreeMap<String, Pin>> {
    let bytes = match fs::read(dir.join(format!("{kind}.lock"))) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(err(e)),
    };
    let Value::Object(map) = json(&bytes)? else {
        return Err(format!("expected a {kind}.lock object"));
    };
    map.into_iter()
        .map(|(id, value)| {
            let pin = match value {
                Value::Null => Pin::default(),
                Value::Object(_) => serde_json::from_value(fields(value)).map_err(err)?,
                _ => return Err(format!("expected a {kind}.lock entry object")),
            };
            Ok((id, pin))
        })
        .collect()
}

#[derive(Serialize)]
pub struct Entry {
    pub id: String,
    pub pin: Pin,
    pub manifest: Option<Manifest>,
    pub content: Option<Content>,
    pub error: Option<String>,
}

pub fn list(dir: &Path) -> Result<Vec<Entry>> {
    Ok(lock(dir)?
        .into_iter()
        .map(|(key, pin)| {
            let loaded = (|| {
                if !id(&key) || key != pin.id {
                    return Err("invalid locked id".into());
                }
                let pack = Pack::load(&dir.join("packs").join(&key))?;
                if pack.manifest.id != key
                    || pack.manifest.version != pin.version
                    || pack.hashes() != pin.sha256
                {
                    return Err("files differ from packs.lock".into());
                }
                Ok(pack)
            })();
            let (manifest, content, error) = match loaded {
                Ok(pack) => (Some(pack.manifest), Some(pack.content), None),
                Err(e) => (None, None, Some(e)),
            };
            Entry {
                id: key,
                pin,
                manifest,
                content,
                error,
            }
        })
        .collect())
}

pub struct Candidate {
    pub pack: Pack,
    pub pin: Pin,
    previous: Option<Pin>,
}

impl Candidate {
    fn new(pack: Pack, source: String, commit: String, previous: Option<Pin>) -> Self {
        let pin = Pin {
            id: pack.manifest.id.clone(),
            version: pack.manifest.version.clone(),
            source,
            commit,
            disabled: previous.as_ref().is_some_and(|p| p.disabled),
            sha256: pack.hashes(),
        };
        Self {
            pack,
            pin,
            previous,
        }
    }

    pub fn local(path: &Path) -> Result<Self> {
        Ok(Self::new(
            Pack::load(path)?,
            "local".into(),
            String::new(),
            None,
        ))
    }

    pub fn git(source: &str) -> Result<Self> {
        let (source, remote, reference) = git_source(source)?;
        let (pack, commit) = fetch(&remote, reference)?;
        Ok(Self::new(pack, source.into(), commit, None))
    }

    pub fn update(dir: &Path, key: &str) -> Result<Self> {
        let previous = lock(dir)?.remove(key).ok_or("pack is not installed")?;
        if previous.source == "local" {
            return Err("local packs have no update source; remove and add again".into());
        }
        let mut candidate = Self::git(&previous.source)?;
        if candidate.pin.id != key {
            return Err("updated pack has a different id".into());
        }
        candidate.pin.disabled = previous.disabled;
        candidate.previous = Some(previous);
        Ok(candidate)
    }

    pub fn install(&self, dir: &Path) -> Result<()> {
        change(dir, &self.pin.id, Some(self))
    }
}

pub(crate) fn git_source(source: &str) -> Result<(&str, String, &str)> {
    let source = source.strip_prefix("https://").unwrap_or(source);
    let (repo, reference) = source
        .strip_prefix("github.com/")
        .and_then(|s| s.split_once('@'))
        .ok_or("expected github.com/owner/repo@COMMIT_OR_TAG")?;
    let component = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let valid_repo = repo.split_once('/').is_some_and(|(owner, name)| {
        !owner.is_empty()
            && owner.bytes().all(|b| component(b) || b == b'-')
            && name.bytes().next().is_some_and(component)
            && name
                .bytes()
                .all(|b| component(b) || matches!(b, b'.' | b'-'))
    });
    if !valid_repo || !plain(reference) {
        return Err("invalid GitHub repository or ref".into());
    }
    Ok((source, format!("https://github.com/{repo}"), reference))
}

fn fetch(remote: &str, reference: &str) -> Result<(Pack, String)> {
    fetch_with(remote, reference, Pack::load)
}

pub(crate) fn fetch_with<T>(
    remote: &str,
    reference: &str,
    load: impl FnOnce(&Path) -> Result<T>,
) -> Result<(T, String)> {
    let full_commit = |s: &str| s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit());
    let tmp = tempfile::tempdir().map_err(err)?;
    let git = |args: &[&str]| -> Result<String> {
        let null = if cfg!(windows) { "NUL" } else { "/dev/null" };
        let mut cmd = Command::new("git");
        cmd.current_dir(tmp.path())
            .env_clear()
            .envs(std::env::vars_os().filter(|(key, _)| {
                !key.to_string_lossy()
                    .to_ascii_uppercase()
                    .starts_with("GIT_")
            }))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", null)
            .env("GIT_TERMINAL_PROMPT", "0")
            .args([
                "-c",
                &format!("core.hooksPath={null}"),
                "-c",
                "http.followRedirects=false",
            ])
            .args(args);
        let out = cmd.output().map_err(err)?;
        if !out.status.success() {
            return Err(format!(
                "git {}: {}",
                args[0],
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().into())
    };
    git(&["init", "--quiet", "--template="])?;
    let wanted = if full_commit(reference) {
        reference.into()
    } else {
        let tag = format!("refs/tags/{reference}");
        git(&["check-ref-format", &tag])?;
        tag
    };
    git(&[
        "fetch",
        "--quiet",
        "--depth=1",
        "--no-tags",
        "--no-recurse-submodules",
        "--",
        remote,
        &wanted,
    ])?;
    let commit = git(&["rev-parse", "--verify", "FETCH_HEAD^{commit}"])?;
    if !full_commit(&commit) || (full_commit(reference) && !reference.eq_ignore_ascii_case(&commit))
    {
        return Err("Git resolved an unexpected commit".into());
    }
    git(&[
        "checkout",
        "--quiet",
        "--detach",
        "--no-recurse-submodules",
        &commit,
    ])?;
    Ok((load(tmp.path())?, commit))
}

pub fn remove(dir: &Path, key: &str) -> Result<()> {
    change(dir, key, None)
}

fn change(dir: &Path, key: &str, candidate: Option<&Candidate>) -> Result<()> {
    change_install(
        dir,
        "packs",
        key,
        candidate.map(|c| (&c.pack.bytes, &c.pin, c.previous.as_ref())),
        None,
    )
}

type InstallReview<'a> = (&'a BTreeMap<String, Vec<u8>>, &'a Pin, Option<&'a Pin>);

pub(crate) fn change_install(
    dir: &Path,
    kind: &str,
    key: &str,
    candidate: Option<InstallReview<'_>>,
    disabled: Option<bool>,
) -> Result<()> {
    if !id(key) {
        return Err("invalid installed id".into());
    }
    let installs = dir.join(kind);
    fs::create_dir_all(&installs).map_err(err)?;
    let guard = dir.join(format!(".{kind}-changing"));
    fs::create_dir(&guard).map_err(|e| format!("cannot lock {kind}: {e}"))?;
    let result = change_locked(dir, kind, &installs, key, candidate, disabled);
    fs::remove_dir(guard).map_err(err)?;
    result
}

fn change_locked(
    dir: &Path,
    kind: &str,
    installs: &Path,
    key: &str,
    candidate: Option<InstallReview<'_>>,
    disabled: Option<bool>,
) -> Result<()> {
    let mut pins = install_lock(dir, kind)?;
    let work = tempfile::Builder::new()
        .prefix(".change-")
        .tempdir_in(installs)
        .map_err(err)?;
    let staging = work.path().join("new");
    let backup = work.path().join("old");
    let destination = installs.join(key);
    if let Some((bytes, pin, previous)) = candidate {
        if pins.get(key) != previous {
            return Err("installation already exists or changed during review".into());
        }
        for (name, bytes) in bytes {
            let path = staging.join(name);
            fs::create_dir_all(path.parent().expect("staged path")).map_err(err)?;
            let mut options = crate::storage::private_options();
            #[cfg(unix)]
            if kind == "extensions" {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o700);
            }
            options
                .write(true)
                .create_new(true)
                .open(path)
                .and_then(|mut file| file.write_all(bytes))
                .map_err(err)?;
        }
        pins.insert(key.into(), pin.clone());
    } else if let Some(disabled) = disabled {
        pins.get_mut(key)
            .ok_or("extension is not installed")?
            .disabled = disabled;
    } else if pins.remove(key).is_none() {
        return Err(format!("{key:?} is not installed in {kind}"));
    }
    let mut data = serde_json::to_vec_pretty(&pins).map_err(err)?;
    data.push(b'\n');
    let moved = if disabled.is_some() {
        false
    } else {
        match fs::rename(&destination, &backup) {
            Ok(()) => true,
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            Err(e) => return Err(err(e)),
        }
    };
    let mut published = false;
    let result = (|| {
        if candidate.is_some() {
            fs::rename(&staging, &destination).map_err(err)?;
            published = true;
        }
        let mut file = tempfile::NamedTempFile::new_in(dir).map_err(err)?;
        file.write_all(&data)
            .and_then(|()| file.as_file().sync_all())
            .map_err(err)?;
        file.persist(dir.join(format!("{kind}.lock")))
            .map_err(err)?;
        Ok(())
    })();
    if let Err(error) = result {
        let restore = (|| -> io::Result<()> {
            if published {
                fs::rename(&destination, &staging)?;
            }
            if moved {
                fs::rename(&backup, &destination)?;
            }
            Ok(())
        })();
        if let Err(e) = restore {
            return Err(format!(
                "{error}; rollback failed: {e}; work retained at {}",
                work.keep().display()
            ));
        }
        return Err(error);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Deserialize)]
    struct Case {
        name: String,
        accepted: bool,
        files: Strings,
        #[serde(default)]
        sizes: BTreeMap<String, usize>,
    }

    fn cases() -> Vec<Case> {
        serde_json::from_str(include_str!("../../../code/testdata/packs/cases.json")).unwrap()
    }

    impl Case {
        fn folder(&self) -> tempfile::TempDir {
            let dir = tempfile::tempdir().unwrap();
            for (name, content) in &self.files {
                let path = dir.path().join(name);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, content).unwrap();
            }
            for (name, size) in &self.sizes {
                fs::write(dir.path().join(name), vec![0; *size]).unwrap();
            }
            dir
        }
    }

    #[test]
    fn matches_shared_go_cases() {
        for case in cases() {
            let dir = case.folder();
            let result = Pack::load(dir.path());
            assert_eq!(
                result.is_ok(),
                case.accepted,
                "{}: {:?}",
                case.name,
                result.err()
            );
        }
    }

    #[test]
    fn installs_reviewed_bytes_and_verifies_lock() {
        let dir = tempfile::tempdir().unwrap();
        let source = cases()[0].folder();
        let candidate = Candidate::local(source.path()).unwrap();
        fs::write(source.path().join("theme.json"), "{}").unwrap();
        assert!(list(dir.path()).unwrap().is_empty());
        candidate.install(dir.path()).unwrap();
        assert!(candidate.install(dir.path()).is_err());
        let entries = list(dir.path()).unwrap();
        let entry = &entries[0];
        assert_eq!(entry.pin.source, "local");
        assert!(entry.error.is_none());
        assert_eq!(
            entry.content.as_ref().unwrap().theme.as_ref().unwrap()["bg"],
            "#AABBCC"
        );
        let raw = fs::read(dir.path().join("packs.lock")).unwrap();
        let lock: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(
            lock["sample"]["sha256"]["pack.json"],
            candidate.pin.sha256["pack.json"]
        );
        assert!(lock["sample"].get("commit").is_none());
        assert!(Candidate::update(dir.path(), "sample").is_err());
        fs::write(dir.path().join("packs/sample/theme.json"), "{}").unwrap();
        let entries = list(dir.path()).unwrap();
        assert!(entries[0].content.is_none());
        assert_eq!(
            entries[0].error.as_deref(),
            Some("files differ from packs.lock")
        );
        remove(dir.path(), "sample").unwrap();
        assert!(list(dir.path()).unwrap().is_empty());
        assert!(!dir.path().join("packs/sample").exists());
    }

    #[test]
    fn fetches_tags_and_commits_and_rejects_branches() {
        let source = cases()[0].folder();
        let git = |args: &[&str]| {
            let output = Command::new("git")
                .current_dir(source.path())
                .args([
                    "-c",
                    "user.name=Pack Test",
                    "-c",
                    "user.email=test@example.invalid",
                    "-c",
                    "commit.gpgSign=false",
                    "-c",
                    "tag.gpgSign=false",
                ])
                .args(args)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8(output.stdout).unwrap().trim().to_owned()
        };
        git(&["init", "--quiet", "--template="]);
        git(&["add", "."]);
        git(&["commit", "--quiet", "-m", "pack"]);
        git(&["tag", "-a", "release", "-m", "release"]);
        git(&["branch", "branch-only"]);
        let commit = git(&["rev-parse", "HEAD"]);
        let local = source.path().to_str().unwrap();
        assert_eq!(fetch(local, "release").unwrap().1, commit);
        assert_eq!(fetch(local, &commit).unwrap().1, commit);
        assert!(fetch(local, "branch-only").is_err());
        assert!(fetch(local, "--upload-pack=other").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn only_follows_links_inside_pack() {
        use std::os::unix::fs::symlink;

        let source = cases()[0].folder();
        let audio = source.path().join("audio/Q.OGG");
        let inside = source.path().join("clip");
        fs::rename(&audio, &inside).unwrap();
        symlink("../clip", &audio).unwrap();
        assert!(Pack::load(source.path()).is_ok());

        fs::remove_file(&audio).unwrap();
        symlink(&inside, &audio).unwrap();
        assert!(Pack::load(source.path()).is_err());

        fs::remove_file(&audio).unwrap();
        symlink("../../outside", &audio).unwrap();
        assert!(Pack::load(source.path()).is_err());
    }
}
