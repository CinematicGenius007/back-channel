use super::{ClientHandle, Command, Error, HubHttp, IO_TIMEOUT, Msg, Session, frame};
use rand::RngExt;
use std::{
    fs::File,
    io::{self, BufReader},
    path::{Path, PathBuf},
    time::Duration,
};

pub(super) struct Context {
    http: HubHttp,
    session: String,
    connection_id: u64,
    max_file: i64,
}

impl Session<'_> {
    pub(super) fn export_context(&self) -> Result<Context, Error> {
        if self.role == "guest" {
            return Err(io::Error::other("guests have no account to export").into());
        }
        Ok(Context {
            http: self.file_http(),
            session: self.blob.session.clone(),
            connection_id: self.connection_id,
            max_file: self.max_file,
        })
    }
}

impl ClientHandle {
    /// Save the hub's signed export to a new ZIP file at `dest`, using the
    /// restore limit advertised at sign-in. The ZIP contains the password hash.
    pub async fn export_account(&self, dest: &Path) -> Result<PathBuf, Error> {
        let context = self.call(Command::ExportContext).await?;
        if dest.file_name().is_none() {
            return Err(
                io::Error::new(io::ErrorKind::InvalidInput, "choose an export filename").into(),
            );
        }
        let dir = dest
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let part = tempfile::NamedTempFile::new_in(dir)?;
        let cmd = Msg {
            rid: format!("export-{:032x}", rand::rng().random::<u128>()),
            name: "export".into(),
            ..frame("cmd", "")
        };
        let reply = tokio::time::timeout(
            Duration::from_secs(600),
            self.call(|reply| {
                Command::Request(Box::new(cmd), None, Some(context.connection_id), reply)
            }),
        )
        .await??;
        let (token, size) = export_offer(&reply, context.max_file)?;
        let mut output = tokio::fs::File::from_std(part.reopen()?);
        context
            .http
            .download_to(
                &format!("/export/{token}"),
                &context.session,
                size,
                &mut output,
                IO_TIMEOUT,
            )
            .await?;
        output.sync_all().await?;
        drop(output);
        let part = tokio::task::spawn_blocking(move || {
            check_zip(part.reopen()?)?;
            Ok::<_, io::Error>(part)
        })
        .await
        .map_err(io::Error::other)??;
        part.persist_noclobber(dest).map_err(|err| err.error)?;
        Ok(dest.to_path_buf())
    }
}

fn export_offer(reply: &Msg, max_file: i64) -> io::Result<(&str, u64)> {
    let token = reply
        .args
        .get("token")
        .filter(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid export ticket"))?;
    let size = reply
        .args
        .get("size")
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&n| n > 0)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid export size"))?;
    let limit = u64::try_from(max_file)
        .ok()
        .and_then(|n| n.checked_mul(4))
        .filter(|&n| n > 0)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "hub did not advertise a valid file size limit",
            )
        })?;
    if size > limit {
        return Err(io::Error::other(format!(
            "export exceeds the hub's restore limit of {limit} bytes"
        )));
    }
    Ok((token, size))
}

fn check_zip(file: File) -> io::Result<()> {
    let mut zip = zip::ZipArchive::new(BufReader::new(file)).map_err(io::Error::other)?;
    for name in ["account.json", "messages.jsonl", "files.json", "signature"] {
        if !zip.file_names_raw().any(|entry| entry == name.as_bytes()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("export ZIP is missing {name}"),
            ));
        }
    }
    if zip.has_duplicate_names() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "export ZIP has duplicate entries",
        ));
    }
    for i in 0..zip.len() {
        let mut entry = zip.by_index(i).map_err(io::Error::other)?;
        let size = io::copy(&mut entry, &mut io::sink())?;
        if size != entry.size() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "export ZIP entry size mismatch",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Seek, SeekFrom, Write};
    use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

    #[test]
    fn export_offer_checks_restore_limit() {
        let mut reply = Msg::default();
        reply.args.insert("token".into(), "a".repeat(32));
        reply.args.insert("size".into(), "5".into());
        assert!(export_offer(&reply, 1).is_err());
        reply.args.insert("size".into(), "4".into());
        assert_eq!(export_offer(&reply, 1).unwrap().1, 4);
    }

    #[test]
    fn checks_zip_entry_crc() {
        let part = tempfile::NamedTempFile::new().unwrap();
        let mut writer = ZipWriter::new(part.reopen().unwrap());
        for name in ["account.json", "messages.jsonl", "files.json", "signature"] {
            writer
                .start_file(
                    name,
                    SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
                )
                .unwrap();
            writer.write_all(b"payload").unwrap();
        }
        let mut file = writer.finish().unwrap();
        check_zip(part.reopen().unwrap()).unwrap();
        let first_body = zip::ZipArchive::new(part.reopen().unwrap())
            .unwrap()
            .by_index(0)
            .unwrap()
            .data_start()
            .unwrap();
        file.seek(SeekFrom::Start(first_body)).unwrap();
        file.write_all(b"x").unwrap();
        assert!(check_zip(part.reopen().unwrap()).is_err());
    }
}
