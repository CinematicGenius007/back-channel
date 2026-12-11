use crate::{e2e, proto::Msg};
use ring::signature::{ED25519, UnparsedPublicKey};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) fn public_key(encoded: &str) -> Option<[u8; 32]> {
    e2e::decode_key(encoded).ok()?.try_into().ok()
}

pub(crate) fn lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn string(out: &mut Vec<u8>, value: &str) {
    out.extend_from_slice(&(value.len() as u32).to_be_bytes());
    out.extend_from_slice(value.as_bytes());
}

fn payload(uid: &str, msg: &Msg) -> Vec<u8> {
    let mut out = b"bch-msg-sig-v1\0".to_vec();
    string(&mut out, uid);
    out.extend_from_slice(&msg.seq.to_be_bytes());
    out.extend_from_slice(&msg.id.to_be_bytes());
    out.extend_from_slice(&msg.ts.to_be_bytes());
    string(&mut out, &msg.t);
    string(&mut out, &msg.from);
    out.push(u8::from(msg.bot));
    out.extend_from_slice(&(msg.epoch as u32).to_be_bytes());
    if msg.t == "fileoffer" {
        string(&mut out, &msg.fid);
        string(&mut out, &msg.name);
        out.extend_from_slice(&msg.size.to_be_bytes());
        string(&mut out, &msg.sha256);
    } else {
        out.extend_from_slice(&Sha256::digest(msg.text.as_bytes()));
        if msg.re != 0 {
            out.extend_from_slice(&(msg.re as u64).to_be_bytes());
        }
    }
    out
}

pub(crate) fn verify(key: Option<[u8; 32]>, uid: &str, msg: &Msg) -> bool {
    let Some(key) = key else { return false };
    if uid.is_empty()
        || msg.seq <= 0
        || msg.seq == i64::MAX
        || msg.id <= 0
        || msg.ts <= 0
        || u32::try_from(msg.epoch).is_err()
        || match msg.t.as_str() {
            "msg" => msg.re < 0 || msg.re >= msg.id,
            "fileoffer" => {
                msg.re != 0
                    || !lower_hex(&msg.fid, 16)
                    || msg.name.is_empty()
                    || msg.size < 0
                    || !lower_hex(&msg.sha256, 64)
            }
            _ => true,
        }
    {
        return false;
    }
    e2e::decode_key(&msg.sig).is_ok_and(|sig| {
        UnparsedPublicKey::new(&ED25519, key)
            .verify(&payload(uid, msg), &sig)
            .is_ok()
    })
}

#[derive(Default)]
pub(crate) struct History {
    pub synced: bool,
    pub floor: i64,
    pub latest: i64,
    pub dead_ids: BTreeSet<i64>,
    pub dead_seqs: BTreeSet<i64>,
    pub known: BTreeSet<i64>,
    pub wire: BTreeMap<i64, Msg>,
    pub request: Option<(String, i64, i64)>,
    pub tried_through: i64,
    pub retry_on_done: bool,
    pub warned: bool,
    pub gap: i64,
}

impl History {
    pub fn record(&mut self, msg: Msg) {
        self.latest = self.latest.max(msg.seq);
        self.known.insert(msg.seq);
        self.wire.insert(msg.seq, msg);
        if self.wire.len() > 500 {
            self.wire.pop_first();
        }
    }

    pub fn missing(&self) -> Option<(i64, i64)> {
        let mut start = self.floor.max(self.tried_through).saturating_add(1);
        if start > self.latest {
            return None;
        }
        let known = self.known.range(start..=self.latest);
        let dead = self.dead_seqs.range(start..=self.latest);
        for seq in known.chain(dead).copied().collect::<BTreeSet<_>>() {
            if seq > start {
                return Some((start - 1, seq));
            }
            start += 1;
        }
        (start <= self.latest).then(|| (start - 1, self.latest + 1))
    }

    pub fn gap_count(&self) -> i64 {
        if self.floor >= self.latest {
            return 0;
        }
        let count = self
            .known
            .range((self.floor + 1)..=self.latest)
            .chain(self.dead_seqs.range((self.floor + 1)..=self.latest))
            .copied()
            .collect::<BTreeSet<_>>()
            .len() as i64;
        self.latest - self.floor - count
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_signature_vectors() {
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../../code/testdata/peers-sig-vectors.json"
        ))
        .unwrap();
        let key = public_key(vectors["hub_pub"].as_str().unwrap());
        for case in vectors["cases"].as_array().unwrap() {
            let uid = case["uid"].as_str().unwrap();
            let mut fields = case.clone();
            fields["t"] = case["kind"].clone();
            if case.get("file_name").is_some() {
                fields["name"] = case["file_name"].clone();
            }
            let msg: Msg = serde_json::from_value(fields).unwrap();
            assert_eq!(
                hex::encode(payload(uid, &msg)),
                case["payload_hex"].as_str().unwrap()
            );
            assert!(verify(key, uid, &msg));
            assert!(!verify(key, "another-channel", &msg));
            if msg.re != 0 {
                let mut stripped = msg.clone();
                stripped.re = 0;
                assert!(!verify(key, uid, &stripped));
            }
            for mut tampered in [
                {
                    let mut m = msg.clone();
                    m.from.push('x');
                    m
                },
                {
                    let mut m = msg.clone();
                    m.re += 1;
                    m
                },
                {
                    let mut m = msg.clone();
                    m.re = -1;
                    m
                },
                {
                    let mut m = msg.clone();
                    m.re = m.id;
                    m
                },
            ] {
                assert!(!verify(key, uid, &tampered));
                if tampered.t == "fileoffer" {
                    tampered.re = 1;
                    assert!(!verify(key, uid, &tampered));
                }
            }
        }
        assert!(
            vectors["cases"]
                .as_array()
                .unwrap()
                .iter()
                .any(|case| case["name"].as_str() == Some("reply"))
        );
    }
}
