mod common;

use bch_core::conn::Conn;
use common::Hub;
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use std::{collections::BTreeMap, fs, path::Path, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    time::{Instant, timeout_at},
};

type Check<T = ()> = Result<T, Box<dyn std::error::Error>>;
type Vars = BTreeMap<String, String>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Script {
    name: String,
    #[serde(rename = "ref", default)]
    _reference: String,
    steps: Vec<Step>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Step {
    open: String,
    close: String,
    send: String,
    expect: String,
    none: String,
    #[serde(deserialize_with = "present_json")]
    frame: Option<Value>,
    raw: String,
    same: Vec<String>,
    save: Vars,
    ms: i64,
    http: Option<Http>,
    note: String,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Http {
    method: String,
    path: String,
    auth: String,
    body: String,
    status: u16,
    #[serde(deserialize_with = "present_json")]
    json: Option<Value>,
    equal: Option<String>,
}

fn present_json<'de, D: Deserializer<'de>>(input: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(input).map(Some)
}

fn valid_var(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

fn substitute_str(mut input: &str, vars: &Vars) -> Check<String> {
    let mut output = String::new();
    while let Some((before, after)) = input.split_once("${") {
        output.push_str(before);
        if let Some((name, rest)) = after.split_once('}')
            && valid_var(name)
        {
            output.push_str(
                vars.get(name)
                    .ok_or_else(|| format!("${{{name}}} is not set"))?,
            );
            input = rest;
        } else {
            output.push_str("${");
            input = after;
        }
    }
    output.push_str(input);
    Ok(output)
}

fn substitute(value: &mut Value, vars: &Vars) -> Check {
    match value {
        Value::String(s) => {
            if let Some(name) = s.strip_prefix("#{").and_then(|s| s.strip_suffix('}'))
                && valid_var(name)
            {
                *value = serde_json::from_str(
                    vars.get(name)
                        .ok_or_else(|| format!("${{{name}}} is not set"))?,
                )?;
            } else {
                *s = substitute_str(s, vars)?;
            }
        }
        Value::Object(map) => {
            for entry in map.values_mut() {
                substitute(entry, vars)?;
            }
        }
        Value::Array(items) => {
            for entry in items {
                substitute(entry, vars)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn matches(want: &Value, got: &Value) -> bool {
    match (want, got) {
        (Value::String(s), _) if s == "*" => true,
        (Value::Object(want), Value::Object(got)) => want.iter().all(|(key, value)| {
            if value == "!" {
                !got.contains_key(key)
            } else {
                got.get(key).is_some_and(|entry| matches(value, entry))
            }
        }),
        (Value::Array(want), Value::Array(got)) => want
            .iter()
            .all(|item| got.iter().any(|entry| matches(item, entry))),
        (Value::Number(want), Value::Number(got)) => want.as_f64() == got.as_f64(),
        _ => want == got,
    }
}

fn save(paths: &Vars, vars: &mut Vars, got: &Value) -> Check {
    for (name, path) in paths {
        let value = path
            .split('.')
            .try_fold(got, |value, part| match value {
                Value::Array(items) => items.get(part.parse::<usize>().ok()?),
                Value::Object(items) => items.get(part),
                _ => None,
            })
            .filter(|value| !value.is_null())
            .ok_or_else(|| format!("save {name}: no {path}"))?;
        let value = match value {
            Value::String(text) => text.clone(),
            Value::Number(number) => number.as_f64().ok_or("number out of range")?.to_string(),
            _ => serde_json::to_string(value)?,
        };
        vars.insert(name.clone(), value);
    }
    Ok(())
}

struct Run {
    address: String,
    vars: Vars,
    conns: BTreeMap<String, Conn>,
    raws: BTreeMap<String, Vec<u8>>,
}

impl Run {
    async fn step(&mut self, step: &Step) -> Check {
        if !step.open.is_empty() {
            self.conns
                .insert(step.open.clone(), Conn::connect(&self.address, None).await?);
        } else if !step.close.is_empty() {
            self.conns.remove(&step.close).ok_or("unknown connection")?;
        } else if !step.send.is_empty() {
            let frame = self.pattern(&step.frame)?;
            self.conns
                .get_mut(&step.send)
                .ok_or("unknown connection")?
                .send_raw(&serde_json::to_vec(&frame)?)
                .await?;
        } else if !step.expect.is_empty() {
            self.read(step, &step.expect, false).await?;
        } else if !step.none.is_empty() {
            self.read(step, &step.none, true).await?;
        } else if let [first, second] = step.same.as_slice() {
            let a = self.raws.get(first);
            let b = self.raws.get(second);
            if a.is_none() || a != b {
                let show = |line: Option<&Vec<u8>>| {
                    line.map(|v| String::from_utf8_lossy(v).into_owned())
                        .unwrap_or_default()
                };
                return Err(
                    format!("{first} and {second} differ:\n{}\n{}", show(a), show(b)).into(),
                );
            }
        } else if let Some(http) = &step.http {
            self.http(http, &step.save).await?;
        } else {
            return Err("empty step".into());
        }
        Ok(())
    }

    fn pattern(&self, input: &Option<Value>) -> Check<Value> {
        let mut value = input.clone().ok_or("missing JSON frame")?;
        substitute(&mut value, &self.vars)?;
        Ok(value)
    }

    async fn read(&mut self, step: &Step, name: &str, none: bool) -> Check {
        let want = self.pattern(&step.frame)?;
        let conn = self.conns.get_mut(name).ok_or("unknown connection")?;
        let duration = if none {
            Duration::from_millis(if step.ms == 0 {
                300
            } else {
                step.ms.max(0) as u64
            })
        } else {
            Duration::from_secs(5)
        };
        let deadline = Instant::now() + duration;
        let mut seen = Vec::new();
        while Instant::now() < deadline {
            let Ok(Ok(line)) = timeout_at(deadline, conn.recv_line()).await else {
                break;
            };
            seen.push(String::from_utf8_lossy(&line).into_owned());
            let got = serde_json::from_slice(&line).unwrap_or(Value::Null);
            if matches(&want, &got) {
                if none {
                    return Err(format!(
                        "unexpected matching frame on {name:?}; saw:\n{}",
                        seen.join("\n")
                    )
                    .into());
                }
                if !step.raw.is_empty() {
                    self.raws.insert(step.raw.clone(), line);
                }
                return save(&step.save, &mut self.vars, &got)
                    .map_err(|err| format!("{err}; saw:\n{}", seen.join("\n")).into());
            }
        }
        if none {
            return Ok(());
        }
        Err(format!(
            "no frame matching {want} on {name:?}; saw:\n{}",
            seen.join("\n")
        )
        .into())
    }

    async fn http(&mut self, http: &Http, paths: &Vars) -> Check {
        let host = self.vars.get("http").ok_or("missing HTTP address")?;
        let path = substitute_str(&http.path, &self.vars)?;
        let body = substitute_str(&http.body, &self.vars)?;
        let method = if http.method.is_empty() {
            "GET"
        } else {
            &http.method
        };
        let mut request = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Length: {}\r\n",
            body.len()
        );
        if !http.auth.is_empty() {
            let auth = substitute_str(&http.auth, &self.vars)?;
            request.push_str(&format!("Authorization: Bearer {auth}\r\n"));
        }
        request.push_str("\r\n");
        request.push_str(&body);
        let mut stream = TcpStream::connect(host).await?;
        stream.write_all(request.as_bytes()).await?;
        let mut stream = BufReader::new(stream);
        let mut line = String::new();
        stream.read_line(&mut line).await?;
        let status: u16 = line
            .split_whitespace()
            .nth(1)
            .ok_or("missing HTTP status")?
            .parse()?;
        let mut length = None;
        let mut chunked = false;
        loop {
            line.clear();
            if stream.read_line(&mut line).await? == 0 {
                return Err("incomplete HTTP headers".into());
            }
            if line == "\r\n" {
                break;
            }
            let (name, value) = line.split_once(':').ok_or("malformed HTTP header")?;
            if name.eq_ignore_ascii_case("content-length") {
                length = Some(value.trim().parse()?);
            }
            if name.eq_ignore_ascii_case("transfer-encoding") {
                chunked = value.trim().eq_ignore_ascii_case("chunked");
            }
        }
        let mut body = Vec::new();
        if method != "HEAD" && !matches!(status, 100..=199 | 204 | 304) {
            if chunked {
                loop {
                    line.clear();
                    stream.read_line(&mut line).await?;
                    let size = usize::from_str_radix(
                        line.trim().split(';').next().ok_or("missing chunk size")?,
                        16,
                    )?;
                    if size == 0 {
                        break;
                    }
                    let start = body.len();
                    body.resize(start + size, 0);
                    stream.read_exact(&mut body[start..]).await?;
                    let mut ending = [0; 2];
                    stream.read_exact(&mut ending).await?;
                    if ending != *b"\r\n" {
                        return Err("missing HTTP chunk terminator".into());
                    }
                }
            } else if let Some(length) = length {
                body.resize(length, 0);
                stream.read_exact(&mut body).await?;
            } else {
                stream.read_to_end(&mut body).await?;
            }
        }
        let shown = String::from_utf8_lossy(&body);
        if status != http.status {
            return Err(format!("HTTP {status}, want {}: {shown}", http.status).into());
        }
        if let Some(equal) = &http.equal {
            let want = substitute_str(equal, &self.vars)?;
            if body != want.as_bytes() {
                return Err(format!("body {shown:?}, want {want:?}").into());
            }
        }
        if http.json.is_some() || !paths.is_empty() {
            let got = serde_json::from_slice(&body)
                .map_err(|err| format!("reply is not JSON: {err}: {shown}"))?;
            if http.json.is_some() {
                let want = self.pattern(&http.json)?;
                if !matches(&want, &got) {
                    return Err(format!("reply {shown} does not match {want}").into());
                }
            }
            save(paths, &mut self.vars, &got)?;
        }
        Ok(())
    }
}

async fn run_script(path: &Path) -> Check {
    let script: Script = serde_json::from_slice(&fs::read(path)?)?;
    let hub = Hub::start(&[])?;
    let mut run = Run {
        address: hub.addr(),
        vars: BTreeMap::from([
            ("owner_pass".into(), hub.password.clone()),
            ("http".into(), format!("127.0.0.1:{}", hub.port + 1)),
        ]),
        conns: BTreeMap::new(),
        raws: BTreeMap::new(),
    };
    for (index, step) in script.steps.iter().enumerate() {
        run.step(step).await.map_err(|err| {
            let note = if step.note.is_empty() {
                String::new()
            } else {
                format!(" ({})", step.note)
            };
            format!("{}: step {}{note}: {err}", script.name, index + 1)
        })?;
    }
    Ok(())
}

#[tokio::test]
async fn hub_conformance() {
    let mut scripts: Vec<_> = fs::read_dir(common::go_dir().join("conformance"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect();
    scripts.sort();
    assert!(!scripts.is_empty(), "no conformance scripts");
    let mut failures = Vec::new();
    for path in scripts {
        match run_script(&path).await {
            Ok(()) => eprintln!("passed {}", path.display()),
            Err(err) => failures.push(format!("{}: {err}", path.display())),
        }
    }
    assert!(
        failures.is_empty(),
        "conformance failures:\n{}",
        failures.join("\n")
    );
}
