//! Local process extensions and their reviewed installation snapshots.
use crate::packs::{self, Pin};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Read,
    path::Path,
};

mod host;
pub use host::Entry;
pub(crate) use host::{Host, Request, valid_addresses};

type Result<T> = std::result::Result<T, String>;
type Files = BTreeMap<String, Vec<u8>>;
const KIND: &str = "extensions";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub id: String,
    pub name: String,
    pub version: String,
    pub command: BTreeMap<String, Vec<String>>,
    pub capabilities: Vec<String>,
}

pub(crate) fn name_ok(name: &str, max: usize) -> bool {
    !name.is_empty()
        && name.len() <= max
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

fn channel_ok(channel: &str) -> bool {
    channel
        .strip_prefix('#')
        .is_some_and(|name| name_ok(name, 32))
}

fn capability_ok(cap: &str) -> bool {
    matches!(cap, "commands" | "files" | "transport" | "ui:panel")
        || cap.split_once(':').is_some_and(|(op, target)| {
            matches!(op, "read" | "send") && (target == "*" || channel_ok(target))
        })
}

impl Manifest {
    pub fn argv(&self) -> &[String] {
        let os = if cfg!(target_os = "macos") {
            "darwin"
        } else {
            std::env::consts::OS
        };
        self.command
            .get(os)
            .or_else(|| self.command.get("default"))
            .map_or(&[], Vec::as_slice)
    }

    fn validate(&self) -> Result<()> {
        if !packs::id(&self.id)
            || !packs::plain(&self.name)
            || self.name.len() > 120
            || !packs::version(&self.version)
        {
            return Err("invalid extension id, name or version".into());
        }
        if self.command.is_empty()
            || self.command.iter().any(|(os, argv)| {
                !matches!(os.as_str(), "darwin" | "linux" | "windows" | "default")
                    || argv.is_empty()
                    || argv.len() > 64
                    || !packs::path_ok(argv[0].strip_prefix("./").unwrap_or(&argv[0]))
                    || argv.iter().any(|arg| !arg.is_empty() && !packs::plain(arg))
            })
        {
            return Err("invalid extension command".into());
        }
        let mut seen = BTreeSet::new();
        for cap in &self.capabilities {
            if !capability_ok(cap) || !seen.insert(cap) {
                return Err(format!("invalid or duplicate capability {cap:?}"));
            }
        }
        Ok(())
    }

    pub(crate) fn has(&self, cap: &str) -> bool {
        self.capabilities.iter().any(|item| item == cap)
    }

    pub(crate) fn covers(&self, op: &str, channel: &str, encrypted: bool) -> bool {
        channel_ok(channel)
            && (self.has(&format!("{op}:{channel}"))
                || (!encrypted && self.has(&format!("{op}:*"))))
    }
}

fn error(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn load(root: &Path, installed: bool) -> Result<(Manifest, Files)> {
    fn walk(
        root: &Path,
        dir: &Path,
        files: &mut Files,
        total: &mut usize,
        installed: bool,
    ) -> Result<()> {
        for entry in fs::read_dir(dir).map_err(error)? {
            let entry = entry.map_err(error)?;
            let path = entry.path();
            let relative = path.strip_prefix(root).map_err(error)?;
            let name = relative
                .to_str()
                .ok_or("extension path is not UTF-8")?
                .replace(std::path::MAIN_SEPARATOR, "/");
            let ty = entry.file_type().map_err(error)?;
            if name == ".git" && (installed || ty.is_dir()) {
                if installed {
                    return Err("unexpected Git metadata".into());
                }
                continue;
            }
            if name.contains(['\\', ':'])
                || !relative
                    .components()
                    .all(|part| matches!(part, std::path::Component::Normal(_)))
            {
                return Err(format!("invalid path {name:?}"));
            }
            if ty.is_dir() {
                walk(root, &path, files, total, installed)?;
                continue;
            }
            if !ty.is_file() {
                return Err(format!("expected a regular file: {name:?}"));
            }
            let max = if name == "extension.json" {
                64 << 10
            } else {
                32 << 20
            };
            let mut bytes = Vec::new();
            fs::File::open(path)
                .map_err(error)?
                .take(max + 1)
                .read_to_end(&mut bytes)
                .map_err(error)?;
            *total += bytes.len();
            if bytes.len() as u64 > max || *total > 64 << 20 || files.len() >= 2048 {
                return Err("extension exceeds installation limits".into());
            }
            files.insert(name, bytes);
        }
        Ok(())
    }
    if installed && !fs::symlink_metadata(root).map_err(error)?.is_dir() {
        return Err("expected an installed directory".into());
    }
    let mut files = BTreeMap::new();
    walk(root, root, &mut files, &mut 0, installed)?;
    let manifest: Manifest = serde_json::from_value(packs::fields(packs::json(
        files
            .get("extension.json")
            .ok_or("missing extension.json")?,
    )?))
    .map_err(error)?;
    manifest.validate()?;
    Ok((manifest, files))
}

pub(crate) fn verify(dir: &Path, key: &str, pin: &Pin) -> Result<Manifest> {
    if !packs::id(key) || pin.id != key {
        return Err("invalid locked id".into());
    }
    let (manifest, files) = load(&dir.join(KIND).join(key), true)?;
    if manifest.id != key || manifest.version != pin.version || packs::hashes(&files) != pin.sha256
    {
        return Err("files differ from extensions.lock".into());
    }
    Ok(manifest)
}

pub struct Candidate {
    pub manifest: Manifest,
    pub pin: Pin,
    pub added: Vec<String>,
    pub removed: Vec<String>,
    files: Files,
    previous: Option<Pin>,
}

impl Candidate {
    fn new((manifest, files): (Manifest, Files), source: String, commit: String) -> Self {
        let pin = Pin {
            id: manifest.id.clone(),
            version: manifest.version.clone(),
            source,
            commit,
            disabled: false,
            sha256: packs::hashes(&files),
        };
        Self {
            manifest,
            files,
            pin,
            previous: None,
            added: Vec::new(),
            removed: Vec::new(),
        }
    }

    pub fn local(path: &Path) -> Result<Self> {
        let path = path.canonicalize().map_err(error)?;
        let source = path.to_str().ok_or("source path is not UTF-8")?.to_owned();
        Ok(Self::new(load(&path, false)?, source, String::new()))
    }

    pub fn git(source: &str) -> Result<Self> {
        let (source, remote, reference) = packs::git_source(source)?;
        let (payload, commit) = packs::fetch_with(&remote, reference, |dir| load(dir, false))?;
        Ok(Self::new(payload, source.into(), commit))
    }

    pub fn update(dir: &Path, key: &str) -> Result<Self> {
        let pin = packs::install_lock(dir, KIND)?
            .remove(key)
            .ok_or("extension is not installed")?;
        let prior = verify(dir, key, &pin)?;
        let mut next = if Path::new(&pin.source).is_absolute() {
            Self::local(Path::new(&pin.source))?
        } else {
            Self::git(&pin.source)?
        };
        if next.pin.id != key {
            return Err("updated extension has a different id".into());
        }
        next.added = next
            .manifest
            .capabilities
            .iter()
            .filter(|cap| !prior.has(cap))
            .cloned()
            .collect();
        next.removed = prior
            .capabilities
            .into_iter()
            .filter(|cap| !next.manifest.has(cap))
            .collect();
        next.pin.disabled = pin.disabled;
        next.previous = Some(pin);
        Ok(next)
    }

    pub fn install(&self, dir: &Path, confirm_added: bool) -> Result<()> {
        if !self.added.is_empty() && !confirm_added {
            return Err("confirm the new capabilities before updating".into());
        }
        packs::change_install(
            dir,
            KIND,
            &self.pin.id,
            Some((&self.files, &self.pin, self.previous.as_ref())),
            None,
        )
    }
}

pub fn change_state(dir: &Path, key: &str, disabled: Option<bool>) -> Result<()> {
    packs::change_install(dir, KIND, key, None, disabled)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn update_reviews_capability_changes_and_preserves_disabled_state() {
        let root = tempfile::tempdir().unwrap();
        let source = tempfile::tempdir().unwrap();
        let path = source.path().join("extension.json");
        let mut manifest = Manifest {
            id: "sample".into(),
            name: "Sample".into(),
            version: "1.0.0".into(),
            command: BTreeMap::from([("default".into(), vec!["./run".into()])]),
            capabilities: vec!["read:#a".into()],
        };
        fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        fs::write(source.path().join("run"), "first").unwrap();
        Candidate::local(source.path())
            .unwrap()
            .install(root.path(), false)
            .unwrap();
        change_state(root.path(), "sample", Some(true)).unwrap();

        manifest.capabilities = vec!["send:#a".into()];
        fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        fs::write(source.path().join("run"), "reviewed").unwrap();
        let review = Candidate::update(root.path(), "sample").unwrap();
        assert_eq!(review.added, ["send:#a"]);
        assert_eq!(review.removed, ["read:#a"]);
        assert!(review.install(root.path(), false).is_err());
        fs::write(source.path().join("run"), "unreviewed").unwrap();
        review.install(root.path(), true).unwrap();
        assert!(review.install(root.path(), true).is_err());
        let pin = packs::install_lock(root.path(), KIND)
            .unwrap()
            .remove("sample")
            .unwrap();
        assert!(pin.disabled);
        assert_eq!(
            verify(root.path(), "sample", &pin).unwrap().capabilities,
            ["send:#a"]
        );
        assert_eq!(
            fs::read(root.path().join("extensions/sample/run")).unwrap(),
            b"reviewed"
        );
        change_state(root.path(), "sample", None).unwrap();
        assert!(!root.path().join("extensions/sample").exists());
    }
}
