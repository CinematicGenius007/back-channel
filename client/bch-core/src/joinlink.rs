//! Parse the invite links emitted by the hub.
use std::io;

#[derive(Clone, PartialEq, Eq)]
pub struct JoinLink {
    pub code: String,
    pub fingerprint: String,
    pub addrs: Vec<String>,
    pub relay: String,
}

fn invalid(text: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, text)
}

fn decode(value: &str) -> Option<String> {
    let mut input = value.bytes();
    let mut bytes = Vec::new();
    while let Some(byte) = input.next() {
        bytes.push(match byte {
            b'+' => b' ',
            b'%' => {
                let hi = char::from(input.next()?).to_digit(16)?;
                let lo = char::from(input.next()?).to_digit(16)?;
                (hi * 16 + lo) as u8
            }
            _ => byte,
        });
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

pub fn parse(input: &str) -> io::Result<JoinLink> {
    parse_kind(input, false)
}

pub fn parse_dm(input: &str) -> io::Result<JoinLink> {
    parse_kind(input, true)
}

fn parse_kind(input: &str, want_dm: bool) -> io::Result<JoinLink> {
    let bad = || invalid("not an invite link (expected bch://join?...)");
    // A link has no white space. Both TUIs wrap a long one, so a copy of it can carry
    // line breaks and indentation.
    let input: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    let input = input.trim_matches(['\'', '"', '<', '>']);
    if input.bytes().any(|byte| byte.is_ascii_control()) {
        return Err(bad());
    }
    let (scheme, rest) = input.split_once("://").ok_or_else(bad)?;
    let rest = rest.split('#').next().ok_or_else(bad)?;
    let (authority, query) = rest.split_once('?').ok_or_else(bad)?;
    let (host, path) = authority.split_once('/').unwrap_or((authority, ""));
    decode(path).ok_or_else(bad)?;
    let host = host.rsplit('@').next().ok_or_else(bad)?;
    let dm = host.eq_ignore_ascii_case("dm");
    if !scheme.eq_ignore_ascii_case("bch") || (!dm && !host.eq_ignore_ascii_case("join")) {
        return Err(bad());
    }
    let mut params = std::collections::BTreeMap::<String, Vec<String>>::new();
    for pair in query.split('&').filter(|pair| !pair.contains(';')) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if let (Some(key), Some(value)) = (decode(key), decode(value)) {
            params.entry(key).or_default().push(value.trim().into());
        }
    }
    let first = |key: &str| {
        params
            .get(key)
            .and_then(|v| v.first())
            .cloned()
            .unwrap_or_default()
    };
    let code = first("c");
    let fingerprint = first("fp");
    let relay = first("r");
    let addrs: Vec<_> = params
        .get("a")
        .into_iter()
        .flatten()
        .filter(|a| !a.is_empty())
        .cloned()
        .collect();
    let kind = if dm { "DM" } else { "invite" };
    if code.is_empty() {
        return Err(invalid(&format!("the {kind} link has no code (c=)")));
    }
    if addrs.is_empty() {
        return Err(invalid(&format!("the {kind} link has no hub address (a=)")));
    }
    let relay = if relay.is_empty() {
        relay
    } else {
        if fingerprint.is_empty() {
            return Err(invalid(&format!(
                "the {kind} link names a relay but no hub fingerprint (fp=); refusing it"
            )));
        }
        crate::transport::relay_hub_url(&relay).map_err(|err| {
            invalid(&format!(
                "the {kind} link has a bad relay address (r=): {err}"
            ))
        })?
    };
    if dm != want_dm {
        return Err(invalid(if dm {
            "this is a DM link: open bch, then type /dm LINK"
        } else {
            "this is an invite link: use setup to join"
        }));
    }
    Ok(JoinLink {
        code,
        fingerprint,
        addrs,
        relay,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invite_links() {
        let link = parse(" <BCH://JOIN?c=+AB%2BCD+&fp= AA &a=%5B::1%5D:7777&a=&a=host:7777&r=wss://relay.test/h/0123456789abcdef&extra=x> ").unwrap();
        assert_eq!(link.code, "AB+CD");
        assert_eq!(link.fingerprint, "AA");
        assert_eq!(link.addrs, ["[::1]:7777", "host:7777"]);
        assert_eq!(link.relay, "wss://relay.test/h/0123456789abcdef");
        let wrapped =
            parse("bch://join?c=x&fp=AA:B\n        B&a=127.\r\n      0.0.1:7777").unwrap();
        assert_eq!(wrapped.fingerprint, "AA:BB");
        assert_eq!(wrapped.addrs, ["127.0.0.1:7777"]);
        for bad in [
            "https://join?c=x&a=host",
            "bch://dm?c=x&a=host",
            "bch://join?c=%zz&a=host",
            "bch://join?c=x",
            "bch://join/%zz?c=x&a=host",
            "bch://join?c=x&a=host&r=wss://relay.test/h/0123456789abcdef",
            "bch://join?c=x&a=host&fp=aa&r=bad",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }
}
