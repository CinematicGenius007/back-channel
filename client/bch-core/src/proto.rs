use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub(crate) fn is_zero(v: &i64) -> bool {
    *v == 0
}
fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Msg {
    pub t: String,
    #[serde(skip_serializing_if = "is_false")]
    pub bot: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub bot_users: Vec<String>,
    #[serde(skip_serializing_if = "is_zero")]
    pub v: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub rid: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub ch: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub cid: i64,
    #[serde(skip_serializing_if = "is_zero")]
    pub id: i64,
    #[serde(skip_serializing_if = "is_zero")]
    pub re: i64,
    #[serde(skip_serializing_if = "is_zero")]
    pub seq: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub sig: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub seqs: Vec<i64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fids: Vec<String>,
    #[serde(skip_serializing_if = "is_zero")]
    pub after: i64,
    #[serde(skip_serializing_if = "is_zero")]
    pub before: i64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub msgs: Vec<Msg>,
    #[serde(skip_serializing_if = "is_false")]
    pub done: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub hub_pub: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub ts: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub from: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub by: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub text: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub wire_text: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub wire_name: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub size: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub fid: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub sha256: String,
    #[serde(skip_serializing_if = "is_false")]
    pub hist: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ids: Vec<i64>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub token: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub since: i64,
    #[serde(skip_serializing_if = "is_zero")]
    pub last: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub device: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth: Option<Auth>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub r#pub: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub user: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub role: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub session: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub channels: Vec<ChanInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limits: Option<LimitInfo>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<String>,
    #[serde(skip_serializing_if = "is_zero")]
    pub until: i64,
    #[serde(skip_serializing_if = "is_zero")]
    pub epoch: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub to_user: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub to_device: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub from_user: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub from_dev: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub from_pub: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub wrapped: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<Peer>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub code: String,
    #[serde(skip_serializing_if = "is_false")]
    pub ok: bool,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub args: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub lines: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub link: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub addrs: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub ext_policy: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub relay: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub caps: Vec<String>,
    #[serde(skip_serializing_if = "is_false")]
    pub typing_off: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Peer {
    pub user: String,
    #[serde(skip_serializing_if = "is_false")]
    pub bot: bool,
    pub device: String,
    pub r#pub: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Auth {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub session: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub user: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub pass: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub invite: String,
    #[serde(skip_serializing_if = "is_false")]
    pub register: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ChanInfo {
    pub name: String,
    #[serde(skip_serializing_if = "is_false")]
    pub bot: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub topic: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub role: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub unread: i64,
    #[serde(skip_serializing_if = "is_zero")]
    pub last: i64,
    #[serde(skip_serializing_if = "is_false")]
    pub readonly: bool,
    #[serde(skip_serializing_if = "is_zero")]
    pub members: i64,
    #[serde(skip_serializing_if = "is_false")]
    pub default: bool,
    #[serde(skip_serializing_if = "is_zero")]
    pub expire: i64,
    #[serde(skip_serializing_if = "is_false")]
    pub e2e: bool,
    #[serde(skip_serializing_if = "is_zero")]
    pub epoch: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub kind: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub uid: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub store: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub seq: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LimitInfo {
    pub max_msg: i64,
    pub max_file: i64,
    #[serde(skip_serializing_if = "is_zero")]
    pub quota_left: i64,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn frames_round_trip() {
        for frame in [
            r#"{"t":"hello","v":3,"auth":{"user":"a","pass":"b"},"caps":["dm","re"]}"#,
            r#"{"t":"msg","id":42,"ch":"general","text":"hi"}"#,
            r#"{"t":"msg","id":43,"re":42,"ch":"general","text":"reply"}"#,
        ] {
            let value: serde_json::Value = serde_json::from_str(frame).unwrap();
            let msg: Msg = serde_json::from_value(value.clone()).unwrap();
            assert_eq!(serde_json::to_value(msg).unwrap(), value);
        }
        assert_eq!(
            serde_json::to_string(&Msg {
                t: "ping".into(),
                ..Default::default()
            })
            .unwrap(),
            r#"{"t":"ping"}"#
        );
    }
}
