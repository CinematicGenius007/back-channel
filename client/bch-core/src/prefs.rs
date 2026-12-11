//! Account profile sync, part splitting/reassembly, device overrides, and plain JSON config state.
use crate::proto::Msg;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// Capability name listed in `hello.caps` to receive `prefs` push frames.
pub const CAP_PREFS: &str = "prefs";

/// Maximum assembled profile size accepted by the hub (16 MiB).
pub const MAX_PREFS_BYTES: usize = 16 << 20;

/// Maximum number of parts accepted by the hub for one profile upload.
pub const MAX_PREFS_PARTS: usize = 4096;

/// Default maximum message text size in bytes (`64 KiB`) before hub limits arrive.
pub const DEFAULT_MAX_MSG_BYTES: usize = 64 << 10;

/// Preference keys read by the client, in Go's canonical listing order.
pub const PREF_KEYS: [&str; 5] = ["theme", "notify", "watch", "mouse", "typing"];

const UTF8_MAX: usize = 4;

/// JSON object mapping preference keys to arbitrary JSON values.
pub type PrefsMap = BTreeMap<String, Value>;

/// Reported by [`PartBuf::add`] when a part arrives out of order or has invalid `part`/`parts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("prefs part out of order")]
pub struct BadPart;

/// Errors returned while applying incoming `prefs` command replies or push frames.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("unexpected prefs frame type: {0}")]
    UnexpectedFrame(String),
    #[error("prefs hub error ({code}): {text}")]
    Hub { code: String, text: String },
    #[error("prefs part out of order")]
    BadPart,
    #[error("prefs must be a JSON object")]
    NotAnObject,
}

/// Cut `s` into pieces of at most `n` bytes (`>= 4`), never splitting inside a UTF-8 sequence.
///
/// Matches Go's `splitText` byte for byte.
pub fn split_text(mut s: &str, n: usize) -> Vec<String> {
    let max = n.max(UTF8_MAX);
    let mut out = Vec::new();
    while s.len() > max {
        let mut cut = max;
        while cut > 0 && !s.is_char_boundary(cut) {
            cut -= 1;
        }
        if cut == 0 {
            cut = max;
        }
        out.push(s[..cut].to_owned());
        s = &s[cut..];
    }
    out.push(s.to_owned());
    out
}

/// Return `base` carrying `text`, or, when `text` exceeds `max` bytes, one copy of `base` per
/// piece with `args.part = "1".."n"` and `args.parts = "n"`.
///
/// Matches Go's `partFrames` byte for byte.
pub fn part_frames(base: &Msg, text: &str, max: usize) -> Vec<Msg> {
    let pieces = split_text(text, max);
    if pieces.len() == 1 {
        let mut msg = base.clone();
        msg.text = text.to_owned();
        return vec![msg];
    }
    let total = pieces.len().to_string();
    pieces
        .into_iter()
        .enumerate()
        .map(|(idx, piece)| {
            let mut msg = base.clone();
            msg.text = piece;
            msg.args.insert("part".into(), (idx + 1).to_string());
            msg.args.insert("parts".into(), total.clone());
            msg
        })
        .collect()
}

/// Reassembles a split text across frames.
///
/// Matches Go's `partBuf` rules: a frame without a non-empty `args["parts"]` is complete on its
/// own; `part == 1` starts (or restarts) collection; any out-of-order or malformed part discards
/// buffered state and returns [`BadPart`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PartBuf {
    parts: usize,
    got: Vec<String>,
    size: usize,
}

impl PartBuf {
    pub fn new() -> Self {
        Self::default()
    }

    /// Bytes buffered so far in the current partial transfer.
    pub fn size(&self) -> usize {
        self.size
    }

    /// Whether a multi-part sequence is currently partially buffered.
    pub fn is_in_progress(&self) -> bool {
        !self.got.is_empty()
    }

    /// Discard any buffered parts.
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    /// Add one frame's `text` and `args`.
    ///
    /// Returns `Ok(Some(whole))` when complete, `Ok(None)` while waiting for later parts, or
    /// `Err(BadPart)` (after clearing buffered parts) on malformed or out-of-order parts.
    pub fn add(
        &mut self,
        text: &str,
        args: &BTreeMap<String, String>,
    ) -> Result<Option<String>, BadPart> {
        let (part, parts) = match args.get("parts").map(String::as_str) {
            Some(parts_str) if !parts_str.is_empty() => {
                let part_str = args.get("part").map_or("", String::as_str);
                let Ok(part) = part_str.parse::<isize>() else {
                    self.reset();
                    return Err(BadPart);
                };
                let Ok(parts) = parts_str.parse::<isize>() else {
                    self.reset();
                    return Err(BadPart);
                };
                if parts < 1 || part < 1 || part > parts {
                    self.reset();
                    return Err(BadPart);
                }
                (part as usize, parts as usize)
            }
            _ => (1, 1),
        };
        if part == 1 {
            *self = Self {
                parts,
                got: Vec::new(),
                size: 0,
            };
        } else if parts != self.parts || part != self.got.len() + 1 {
            self.reset();
            return Err(BadPart);
        }
        self.got.push(text.to_owned());
        self.size += text.len();
        if part < parts {
            return Ok(None);
        }
        let whole = self.got.join("");
        self.reset();
        Ok(Some(whole))
    }

    /// Convenience wrapper around [`Self::add`] for a wire [`Msg`].
    pub fn add_msg(&mut self, msg: &Msg) -> Result<Option<String>, BadPart> {
        self.add(&msg.text, &msg.args)
    }
}

/// Structural JSON equality matching Go's `jsonEqual` (whitespace- and key-order-insensitive).
pub fn json_equal(a: &Value, b: &Value) -> bool {
    a == b
}

/// Merge unsynced device preferences and an optional pending imported profile onto `acct`.
///
/// Matches Go's `firstSync`:
/// - Each key in `unsynced` present in `device` moves to `new_acct` (and is removed from
///   `new_device`, setting `changed = true`) if `new_acct` does not have that key.
/// - If `new_acct` already has an equal JSON value for that key, the override is dropped from
///   `new_device` without marking `changed`.
/// - If `new_acct` has a different value, the value stays in `new_device` as a local override.
/// - Every entry in `pending` overwrites `new_acct` and sets `changed = true`.
pub fn first_sync(
    acct: &PrefsMap,
    device: &PrefsMap,
    unsynced: &[String],
    pending: Option<&PrefsMap>,
) -> (PrefsMap, PrefsMap, bool) {
    let mut new_acct = acct.clone();
    let mut new_device = device.clone();
    let mut changed = false;

    for key in unsynced {
        let Some(dv) = new_device.get(key).cloned() else {
            continue;
        };
        match new_acct.get(key) {
            None => {
                new_acct.insert(key.clone(), dv);
                new_device.remove(key);
                changed = true;
            }
            Some(av) if json_equal(av, &dv) => {
                new_device.remove(key);
            }
            Some(_) => {}
        }
    }

    if let Some(pend) = pending {
        for (key, val) in pend {
            new_acct.insert(key.clone(), val.clone());
            changed = true;
        }
    }

    (new_acct, new_device, changed)
}

/// Build a `cmd prefs` `op=get` frame with the given `rid`.
pub fn get_request(rid: &str) -> Msg {
    let mut args = BTreeMap::new();
    args.insert("op".into(), "get".into());
    Msg {
        t: "cmd".into(),
        rid: rid.into(),
        name: "prefs".into(),
        args,
        ..Default::default()
    }
}

/// Effective resolved settings for the client keys in [`PREF_KEYS`], matching Go's `resolvePrefs`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EffectivePrefs {
    pub theme: String,
    pub notify: String,
    pub watch: Vec<String>,
    pub mouse: String,
    pub typing: String,
}

fn deserialize_prefs_map<'de, D>(deserializer: D) -> Result<PrefsMap, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Option::<Value>::deserialize(deserializer)?;
    Ok(match val {
        Some(Value::Object(map)) => map.into_iter().collect(),
        _ => PrefsMap::new(),
    })
}

fn deserialize_opt_prefs_map<'de, D>(deserializer: D) -> Result<Option<PrefsMap>, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Option::<Value>::deserialize(deserializer)?;
    Ok(match val {
        Some(Value::Object(map)) => Some(map.into_iter().collect()),
        _ => None,
    })
}

fn default_max_msg() -> usize {
    DEFAULT_MAX_MSG_BYTES
}

/// Plain-JSON representation of the device's persisted preference state for `config.json`.
///
/// Field names match Go's `Config` (`device`, `device_unsynced`, `prefs_cache`, `prefs_pending`).
/// Holds no secrets.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PrefsConfig {
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub device: PrefsMap,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub device_unsynced: Vec<String>,
    #[serde(
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "deserialize_prefs_map"
    )]
    pub prefs_cache: PrefsMap,
    #[serde(
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_prefs_map"
    )]
    pub prefs_pending: Option<PrefsMap>,
}

/// Pure, I/O-free state machine holding account prefs, device overrides, and unsynced keys.
///
/// Serializes directly to and from plain JSON using Go's `config.json` field names (`device`,
/// `device_unsynced`, `prefs_cache`, `prefs_pending`). Holds no secrets.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Profile {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    device: PrefsMap,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    device_unsynced: Vec<String>,
    #[serde(
        rename = "prefs_cache",
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "deserialize_prefs_map"
    )]
    account: PrefsMap,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_prefs_map"
    )]
    prefs_pending: Option<PrefsMap>,

    #[serde(skip)]
    get_in: PartBuf,
    #[serde(skip)]
    push_in: PartBuf,
    #[serde(skip)]
    get_in_flight: bool,
    #[serde(skip)]
    synced: bool,
    #[serde(skip)]
    pending_edits: Vec<(String, Option<Value>)>,
    #[serde(skip)]
    next_rid: u64,
    #[serde(skip, default = "default_max_msg")]
    max_msg: usize,
}

impl Default for Profile {
    fn default() -> Self {
        Self::new()
    }
}

impl PartialEq for Profile {
    fn eq(&self, other: &Self) -> bool {
        self.device == other.device
            && self.device_unsynced == other.device_unsynced
            && self.account == other.account
            && self.prefs_pending == other.prefs_pending
    }
}

impl Eq for Profile {}

impl From<PrefsConfig> for Profile {
    fn from(cfg: PrefsConfig) -> Self {
        Self {
            device: cfg.device,
            device_unsynced: cfg.device_unsynced,
            account: cfg.prefs_cache,
            prefs_pending: cfg.prefs_pending,
            get_in: PartBuf::new(),
            push_in: PartBuf::new(),
            get_in_flight: false,
            synced: false,
            pending_edits: Vec::new(),
            next_rid: 0,
            max_msg: DEFAULT_MAX_MSG_BYTES,
        }
    }
}

impl From<&Profile> for PrefsConfig {
    fn from(profile: &Profile) -> Self {
        Self {
            device: profile.device.clone(),
            device_unsynced: profile.device_unsynced.clone(),
            prefs_cache: profile.account.clone(),
            prefs_pending: profile.prefs_pending.clone(),
        }
    }
}

impl Profile {
    pub fn new() -> Self {
        Self {
            device: PrefsMap::new(),
            device_unsynced: Vec::new(),
            account: PrefsMap::new(),
            prefs_pending: None,
            get_in: PartBuf::new(),
            push_in: PartBuf::new(),
            get_in_flight: false,
            synced: false,
            pending_edits: Vec::new(),
            next_rid: 0,
            max_msg: DEFAULT_MAX_MSG_BYTES,
        }
    }

    pub fn from_config(cfg: PrefsConfig) -> Self {
        Self::from(cfg)
    }

    pub fn to_config(&self) -> PrefsConfig {
        PrefsConfig::from(self)
    }

    /// Serialize the device side (`device`, `device_unsynced`, `prefs_cache`, `prefs_pending`)
    /// to plain JSON suitable for `config.json`.
    pub fn to_config_json(&self) -> serde_json::Result<String> {
        serde_json::to_string_pretty(&self.to_config())
    }

    /// Deserialize the device side from plain `config.json` text (unknown top-level keys ignored).
    pub fn from_config_json(json: &str) -> serde_json::Result<Self> {
        let cfg: PrefsConfig = serde_json::from_str(json)?;
        Ok(Self::from(cfg))
    }

    /// Merge this profile's plain-JSON fields into an existing `config.json` object in place,
    /// leaving unrelated keys (such as `secrets` and `secrets_id`) untouched.
    pub fn write_to_config_map(&self, config: &mut serde_json::Map<String, Value>) {
        const KEYS: [&str; 4] = ["device", "device_unsynced", "prefs_cache", "prefs_pending"];
        for key in KEYS {
            config.remove(key);
        }
        if let Ok(Value::Object(serialized)) = serde_json::to_value(self.to_config()) {
            for (k, v) in serialized {
                config.insert(k, v);
            }
        }
    }

    /// Cached account profile object (all keys, including unknown ones).
    pub fn account(&self) -> &PrefsMap {
        &self.account
    }

    /// Device-local overrides (`device` in `config.json`).
    pub fn device(&self) -> &PrefsMap {
        &self.device
    }

    /// Keys written on this device before the first sync with the account.
    pub fn unsynced(&self) -> &[String] {
        &self.device_unsynced
    }

    /// Imported profile queued to merge onto the account on the next sync.
    pub fn pending(&self) -> Option<&PrefsMap> {
        self.prefs_pending.as_ref()
    }

    /// Queue or clear an imported profile to upload on the next sync.
    pub fn set_pending(&mut self, pending: Option<PrefsMap>) {
        self.prefs_pending = pending.filter(|m| !m.is_empty());
    }

    /// Maximum bytes per `text` piece used when splitting outgoing `set` frames.
    pub fn max_msg(&self) -> usize {
        self.max_msg
    }

    /// Set the hub's maximum message size in bytes (clamped to `>= 4` on split).
    pub fn set_max_msg(&mut self, max_msg: usize) {
        self.max_msg = max_msg.max(UTF8_MAX);
    }

    /// Update `max_msg` from a hub login `ok` frame if `limits.max_msg > 0`.
    pub fn apply_welcome(&mut self, ok: &Msg) {
        if let Some(limits) = &ok.limits
            && limits.max_msg > 0
            && let Ok(max) = usize::try_from(limits.max_msg)
        {
            self.set_max_msg(max);
        }
    }

    /// Prepare for an initial connection sync and return the `cmd prefs` `op=get` frame.
    ///
    /// Account edits made via [`Self::set`] before [`Self::on_get`] completes are held and merged
    /// on top of the fetched profile, matching Go's `fetchPrefs` / `prefsEdits` flow.
    pub fn begin_get(&mut self, rid: &str) -> Msg {
        self.get_in.reset();
        self.push_in.reset();
        self.get_in_flight = true;
        self.synced = false;
        get_request(rid)
    }

    /// Whether [`Self::on_get`] has completed assembling and applying the account profile.
    pub fn is_synced(&self) -> bool {
        self.synced
    }

    /// Whether a multi-part `get` reply is currently mid-reassembly.
    pub fn get_in_progress(&self) -> bool {
        self.get_in.is_in_progress()
    }

    /// Whether a multi-part `prefs` push is currently mid-reassembly.
    pub fn push_in_progress(&self) -> bool {
        self.push_in.is_in_progress()
    }

    /// Look up `key`: device override wins over account profile.
    pub fn resolve(&self, key: &str) -> Option<&Value> {
        self.device.get(key).or_else(|| self.account.get(key))
    }

    /// Compute the effective typed client preferences (`PREF_KEYS`), matching Go's `resolvePrefs`.
    pub fn effective(&self) -> EffectivePrefs {
        let str_of = |key: &str| match self.resolve(key) {
            Some(Value::String(s)) => s.as_str(),
            _ => "",
        };
        let theme = str_of("theme").to_owned();
        let notify = match str_of("notify") {
            v @ ("desktop" | "off") => v.to_owned(),
            _ => String::new(),
        };
        let mouse = if str_of("mouse") == "off" {
            "off".to_owned()
        } else {
            String::new()
        };
        let typing = if str_of("typing") == "off" {
            "off".to_owned()
        } else {
            String::new()
        };
        let watch = self
            .resolve("watch")
            .and_then(|v| serde_json::from_value::<Vec<String>>(v.clone()).ok())
            .unwrap_or_default();
        EffectivePrefs {
            theme,
            notify,
            watch,
            mouse,
            typing,
        }
    }

    /// Record a preference chosen on this device before syncing with the account
    /// (Go's `setUnsyncedPref`). On [`Self::on_get`], [`first_sync`] offers it to the account.
    pub fn set_unsynced(&mut self, key: &str, value: Option<Value>) {
        let is_some = value.is_some();
        self.set_device_pref(key, value);
        if is_some {
            self.device_unsynced.push(key.to_owned());
        }
    }

    /// Set (`Some(value)`) or clear (`None`) `key` on either this device (`device == true`) or
    /// the account (`device == false`), returning the wire frames to send to the hub.
    ///
    /// Device overrides stay local and always return an empty `Vec`. Account changes preserve all
    /// other keys (including unknown ones) untouched and return one or more `cmd prefs` `op=set`
    /// frames split to `max_msg` bytes (or empty if a `begin_get` fetch is currently in flight,
    /// in which case the edit is sent once `on_get` finishes).
    pub fn set(&mut self, key: &str, value: Option<Value>, device: bool) -> Vec<Msg> {
        if device {
            self.set_device_pref(key, value);
            return Vec::new();
        }
        match &value {
            Some(val) => {
                self.account.insert(key.to_owned(), val.clone());
            }
            None => {
                self.account.remove(key);
            }
        }
        if self.get_in_flight {
            self.pending_edits.push((key.to_owned(), value));
            return Vec::new();
        }
        self.build_set_frames()
    }

    /// Apply a `res` frame from `cmd prefs` `op=get` (single-part or multi-part).
    ///
    /// Returns an empty `Vec` while waiting for further parts or when no upload is needed after
    /// [`first_sync`], or the `cmd prefs` `op=set` frame(s) to upload merged changes.
    pub fn on_get(&mut self, msg: &Msg) -> Result<Vec<Msg>, Error> {
        if msg.t != "res" {
            return Err(Error::UnexpectedFrame(msg.t.clone()));
        }
        if !msg.ok {
            self.get_in.reset();
            self.get_in_flight = false;
            return Err(Error::Hub {
                code: msg.code.clone(),
                text: msg.text.clone(),
            });
        }
        let whole = match self.get_in.add(&msg.text, &msg.args) {
            Ok(Some(whole)) => whole,
            Ok(None) => return Ok(Vec::new()),
            Err(BadPart) => {
                self.get_in_flight = false;
                return Err(Error::BadPart);
            }
        };
        self.get_in_flight = false;
        let hub_acct = if whole.is_empty() {
            PrefsMap::new()
        } else {
            parse_object(&whole)?
        };
        let (mut acct, device, mut changed) = first_sync(
            &hub_acct,
            &self.device,
            &self.device_unsynced,
            self.prefs_pending.as_ref(),
        );
        for (key, val) in std::mem::take(&mut self.pending_edits) {
            match val {
                Some(v) => {
                    acct.insert(key, v);
                }
                None => {
                    acct.remove(&key);
                }
            }
            changed = true;
        }
        self.account = acct;
        self.device = device;
        self.device_unsynced.clear();
        self.prefs_pending = None;
        self.synced = true;
        if changed {
            Ok(self.build_set_frames())
        } else {
            Ok(Vec::new())
        }
    }

    /// Apply an incoming `prefs` push frame from the hub (single-part or multi-part), returning
    /// any frames to send (always empty for push notifications).
    pub fn on_push(&mut self, msg: &Msg) -> Result<Vec<Msg>, Error> {
        if msg.t != "prefs" {
            return Err(Error::UnexpectedFrame(msg.t.clone()));
        }
        let whole = match self.push_in.add(&msg.text, &msg.args) {
            Ok(Some(whole)) => whole,
            Ok(None) => return Ok(Vec::new()),
            Err(BadPart) => return Err(Error::BadPart),
        };
        let acct = parse_object(&whole)?;
        self.account = acct;
        Ok(Vec::new())
    }

    fn set_device_pref(&mut self, key: &str, value: Option<Value>) {
        match value {
            Some(val) => {
                self.device.insert(key.to_owned(), val);
            }
            None => {
                self.device.remove(key);
            }
        }
        self.device_unsynced.retain(|k| k != key);
    }

    fn build_set_frames(&mut self) -> Vec<Msg> {
        let text = serde_json::to_string(&self.account).unwrap_or_else(|_| "{}".into());
        let mut args = BTreeMap::new();
        args.insert("op".into(), "set".into());
        let base = Msg {
            t: "cmd".into(),
            name: "prefs".into(),
            args,
            ..Default::default()
        };
        let mut frames = part_frames(&base, &text, self.max_msg);
        for frame in &mut frames {
            self.next_rid += 1;
            frame.rid = format!("c{}", self.next_rid);
        }
        frames
    }
}

fn parse_object(text: &str) -> Result<PrefsMap, Error> {
    match serde_json::from_str::<Value>(text) {
        Ok(Value::Object(map)) => Ok(map.into_iter().collect()),
        _ => Err(Error::NotAnObject),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn args_of(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn split_text_never_breaks_utf8_runes() {
        let sample = "aä€😀".repeat(50);
        for n in 1..25 {
            let max = n.max(UTF8_MAX);
            let parts = split_text(&sample, n);
            assert_eq!(parts.join(""), sample, "n={n}");
            for part in &parts {
                assert!(part.len() <= max, "n={n} len={}", part.len());
                assert!(!part.contains('\u{FFFD}'), "n={n} replacement char");
            }
        }
    }

    #[test]
    fn part_frames_single_vs_multipart_args() {
        let mut base_args = BTreeMap::new();
        base_args.insert("op".into(), "set".into());
        let base = Msg {
            t: "cmd".into(),
            name: "prefs".into(),
            args: base_args,
            ..Default::default()
        };

        let single = part_frames(&base, r#"{"theme":"amber"}"#, 64);
        assert_eq!(single.len(), 1);
        assert_eq!(single[0].text, r#"{"theme":"amber"}"#);
        assert!(!single[0].args.contains_key("part"));
        assert!(!single[0].args.contains_key("parts"));
        assert_eq!(single[0].args.get("op").map(String::as_str), Some("set"));

        let multi = part_frames(&base, r#"{"theme":"amber","watch":["ops"]}"#, 10);
        assert!(multi.len() >= 4);
        let mut buf = PartBuf::new();
        let mut got = None;
        for (idx, frame) in multi.iter().enumerate() {
            assert_eq!(frame.args.get("op").map(String::as_str), Some("set"));
            assert_eq!(
                frame.args.get("part").map(String::as_str),
                Some((idx + 1).to_string().as_str())
            );
            assert_eq!(
                frame.args.get("parts").map(String::as_str),
                Some(multi.len().to_string().as_str())
            );
            got = buf.add_msg(frame).unwrap();
        }
        assert_eq!(got.as_deref(), Some(r#"{"theme":"amber","watch":["ops"]}"#));
        assert_eq!(buf.size(), 0);
    }

    #[test]
    fn part_buf_rejects_missing_and_duplicate_parts() {
        let mut buf = PartBuf::new();
        assert_eq!(
            buf.add("b", &args_of(&[("part", "2"), ("parts", "3")])),
            Err(BadPart)
        );
        assert!(!buf.is_in_progress());

        assert_eq!(
            buf.add("a", &args_of(&[("part", "1"), ("parts", "3")])),
            Ok(None)
        );
        assert_eq!(
            buf.add("c", &args_of(&[("part", "3"), ("parts", "3")])),
            Err(BadPart)
        );
        assert_eq!(buf.size(), 0);

        assert_eq!(
            buf.add("a", &args_of(&[("part", "1"), ("parts", "3")])),
            Ok(None)
        );
        assert_eq!(
            buf.add("b", &args_of(&[("part", "2"), ("parts", "3")])),
            Ok(None)
        );
        assert_eq!(
            buf.add("b", &args_of(&[("part", "2"), ("parts", "3")])),
            Err(BadPart)
        );
        assert!(!buf.is_in_progress());

        // Restarting from part 1 replaces partial state, matching Go.
        assert_eq!(
            buf.add("stale-", &args_of(&[("part", "1"), ("parts", "2")])),
            Ok(None)
        );
        assert_eq!(
            buf.add("fresh-", &args_of(&[("part", "1"), ("parts", "2")])),
            Ok(None)
        );
        assert_eq!(
            buf.add("done", &args_of(&[("part", "2"), ("parts", "2")])),
            Ok(Some("fresh-done".into()))
        );
    }

    #[test]
    fn first_sync_and_profile_preserve_unknown_keys_and_overrides() {
        let mut prof = Profile::new();
        prof.set_unsynced("theme", Some(json!("amber")));
        prof.set_unsynced("notify", Some(json!("desktop")));
        prof.set_unsynced("mouse", Some(json!("off")));
        assert_eq!(prof.effective().theme, "amber");

        let req = prof.begin_get("g1");
        assert_eq!(req.t, "cmd");
        assert_eq!(req.name, "prefs");
        assert_eq!(req.args.get("op").map(String::as_str), Some("get"));

        // Queued edit while get is in flight.
        assert!(prof.set("watch", Some(json!(["ops"])), false).is_empty());

        let res = Msg {
            t: "res".into(),
            rid: "g1".into(),
            ok: true,
            text: r#"{"theme":"telex","notify":"desktop","future":{"v":2,"arr":[1,true]}}"#.into(),
            ..Default::default()
        };
        let out = prof.on_get(&res).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].name, "prefs");
        assert_eq!(out[0].args.get("op").map(String::as_str), Some("set"));

        // theme differed -> kept as device override; notify matched -> dropped from device;
        // mouse was absent -> moved to account; watch queued -> applied to account; future kept!
        assert_eq!(prof.resolve("theme"), Some(&json!("amber")));
        assert_eq!(prof.account().get("theme"), Some(&json!("telex")));
        assert!(!prof.device().contains_key("notify"));
        assert_eq!(prof.account().get("mouse"), Some(&json!("off")));
        assert_eq!(prof.account().get("watch"), Some(&json!(["ops"])));
        assert_eq!(
            prof.account().get("future"),
            Some(&json!({"v": 2, "arr": [1, true]}))
        );
        assert!(prof.unsynced().is_empty());

        // Clearing device override reveals account theme.
        assert!(prof.set("theme", None, true).is_empty());
        assert_eq!(prof.resolve("theme"), Some(&json!("telex")));
    }

    #[test]
    fn config_json_round_trip_uses_go_field_names_and_keeps_default_max_msg() {
        let mut prof = Profile::new();
        let _ = prof.on_get(&Msg {
            t: "res".into(),
            rid: "g1".into(),
            ok: true,
            text: r#"{"notify":"desktop","future":{"k":"v"}}"#.into(),
            ..Default::default()
        });
        prof.set("theme", Some(json!("amber")), true);
        prof.set_unsynced("typing", Some(json!("off")));

        let json_text = prof.to_config_json().unwrap();
        let parsed: Value = serde_json::from_str(&json_text).unwrap();
        assert_eq!(parsed["device"]["theme"], json!("amber"));
        assert_eq!(parsed["device"]["typing"], json!("off"));
        assert_eq!(parsed["device_unsynced"], json!(["typing"]));
        assert_eq!(parsed["prefs_cache"]["notify"], json!("desktop"));
        assert_eq!(parsed["prefs_cache"]["future"], json!({"k": "v"}));
        for forbidden in ["session", "token", "e2e_priv", "e2e_keys", "archive_key"] {
            assert!(parsed.get(forbidden).is_none());
        }

        let mut restored: Profile = serde_json::from_str(&json_text).unwrap();
        assert_eq!(restored, prof);
        assert_eq!(restored.max_msg(), DEFAULT_MAX_MSG_BYTES);
        let frames = restored.set("mouse", Some(json!("off")), false);
        assert_eq!(frames.len(), 1);
    }
}
