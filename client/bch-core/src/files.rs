use crate::{
    conn, e2e,
    http::{HubHttp, Response},
};
use serde::Deserialize;
use std::fmt::Write;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Transport(#[from] conn::Error),
    #[error(transparent)]
    Crypto(#[from] e2e::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("hub returned HTTP {status}: {}", String::from_utf8_lossy(.body))]
    Status { status: u16, body: Vec<u8> },
    #[error("missing or invalid {0} in file response")]
    Header(&'static str),
    #[error("no online device holds this file")]
    NoHolder,
    #[error("peer file SHA-256 differs from the signed offer")]
    Digest,
}

pub(crate) async fn download_peer(
    http: &HubHttp,
    session: &str,
    offer: &crate::proto::Msg,
) -> Result<Vec<u8>, Error> {
    let path = format!("/f/{}?device={}", escape(&offer.fid), escape(&http.device));
    let response = http
        .request_with_size("GET", &path, session, None, Some(offer.size as u64))
        .await?;
    if response.status == 503 {
        return Err(Error::NoHolder);
    }
    let bytes = success(response)?.body;
    if crate::peers::sha256(&bytes) != offer.sha256 {
        return Err(Error::Digest);
    }
    Ok(bytes)
}

#[derive(Debug, Deserialize)]
pub struct UploadReply {
    pub fid: String,
    pub size: u64,
    pub name: String,
    pub sha256: String,
}

fn escape(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn success(response: Response) -> Result<Response, Error> {
    if !(200..300).contains(&response.status) {
        return Err(Error::Status {
            status: response.status,
            body: response.body,
        });
    }
    Ok(response)
}

pub async fn upload(
    http: &HubHttp,
    session: &str,
    channel: &str,
    file_name: &str,
    bytes: &[u8],
    encryption: Option<(&[u8; 32], i64)>,
) -> Result<UploadReply, Error> {
    let (name, sealed, epoch) = if let Some((key, epoch)) = encryption {
        (
            e2e::encrypt_name(key, channel, epoch, file_name)?,
            Some(e2e::encrypt_file(key, channel, epoch, bytes)?),
            format!("&epoch={epoch}"),
        )
    } else {
        (file_name.to_owned(), None, String::new())
    };
    let device = escape(&http.device);
    let path = format!(
        "/up?name={}&ch={}&from={device}&device={device}{epoch}",
        escape(&name),
        escape(channel)
    );
    let response = success(
        http.request(
            "PUT",
            &path,
            session,
            Some(sealed.as_deref().unwrap_or(bytes)),
        )
        .await?,
    )?;
    Ok(serde_json::from_slice(&response.body)?)
}

/// Encrypted downloads need the channel name and epoch from the file frame for AAD.
pub async fn download(
    http: &HubHttp,
    session: &str,
    fid: &str,
    encryption: Option<(&str, &[u8; 32], i64)>,
) -> Result<(String, Vec<u8>), Error> {
    let response = success(
        http.request("GET", &format!("/f/{}", escape(fid)), session, None)
            .await?,
    )?;
    if !response.headers.contains_key("content-length")
        || response.headers.contains_key("transfer-encoding")
    {
        return Err(Error::Header("Content-Length"));
    }
    let name = response
        .headers
        .get("content-disposition")
        .and_then(|value| value.strip_prefix("attachment; filename=\""))
        .and_then(|value| value.strip_suffix('"'))
        .ok_or(Error::Header("Content-Disposition"))?;
    if let Some((channel, key, epoch)) = encryption {
        Ok((
            e2e::decrypt_name(key, channel, epoch, name)?,
            e2e::decrypt_file(key, channel, epoch, &response.body)?,
        ))
    } else {
        Ok((name.to_owned(), response.body))
    }
}
