use super::{Error, Event, frame, write};
use crate::{conn::Conn, proto::Msg};
use sha2::{Digest, Sha256};
use std::{sync::Arc, time::Duration};
use tokio::time::Instant;

const POLL_INTERVAL: Duration = if cfg!(windows) {
    Duration::from_millis(500)
} else {
    Duration::from_millis(1500)
};

/// Platform clipboard access. Called on a blocking worker, with operations
/// serialized by the session. Return None when there is no readable text.
pub trait Clipboard: Send + Sync + 'static {
    fn read_text(&self) -> Result<Option<String>, String>;
    fn write_text(&self, text: String) -> Result<(), String>;
}

#[derive(Default)]
pub(super) struct ClipboardSync {
    pub(super) device: Option<Arc<dyn Clipboard>>,
    last: Option<([u8; 32], bool)>, // content digest, applied from another device
    warned: Option<[u8; 32]>,
    pending: Option<String>,
}

impl ClipboardSync {
    pub(super) fn schedule(&self, active: bool, deadline: &mut Option<Instant>) {
        if active && self.device.is_some() {
            deadline.get_or_insert_with(|| Instant::now() + POLL_INTERVAL);
        } else {
            *deadline = None;
        }
    }

    pub(super) fn clear_pending(&mut self) {
        self.pending = None;
    }

    pub(super) fn status(&self, status: String) -> Event {
        Event::Clipboard {
            pending: self.pending.is_some(),
            status,
        }
    }

    async fn read(&self) -> Result<Option<String>, Error> {
        let device = self
            .device
            .clone()
            .ok_or(Error::Clipboard("Clipboard unavailable".into()))?;
        tokio::task::spawn_blocking(move || device.read_text())
            .await
            .map_err(|_| Error::Clipboard("Clipboard unavailable".into()))?
            .map_err(Error::Clipboard)
    }

    async fn apply(&mut self, mut text: String) -> Result<(), Error> {
        let device = self
            .device
            .clone()
            .ok_or(Error::Clipboard("Clipboard unavailable".into()))?;
        // CF_UNICODETEXT ends at the first NUL. Track the bytes the watcher
        // will read back, including for frames sent by a non-Windows device.
        if cfg!(windows)
            && let Some(end) = text.find('\0')
        {
            text.truncate(end);
        }
        let digest = Sha256::digest(&text).into();
        tokio::task::spawn_blocking(move || device.write_text(text))
            .await
            .map_err(|_| Error::Clipboard("Clipboard unavailable".into()))?
            .map_err(Error::Clipboard)?;
        self.last = Some((digest, true));
        Ok(())
    }

    pub(super) async fn receive(&mut self, msg: Msg, enabled: bool) -> Option<Event> {
        if self.device.is_none() || msg.hist || msg.text.is_empty() {
            return None;
        }
        let size = msg.text.len();
        let status = if enabled {
            match self.apply(msg.text).await {
                Ok(()) => format!("Clipboard received from {} ({size} bytes)", msg.from),
                Err(_) => format!("Clipboard from {} could not be applied", msg.from),
            }
        } else {
            self.pending = Some(msg.text);
            format!(
                "{} sent a clipboard ({size} bytes). Pull to apply it.",
                msg.from
            )
        };
        Some(self.status(status))
    }

    pub(super) async fn pull(&mut self) -> Result<Event, Error> {
        let text = self
            .pending
            .clone()
            .ok_or(Error::Clipboard("No clipboard received yet".into()))?;
        let size = text.len();
        self.apply(text).await?;
        Ok(self.status(format!("Clipboard applied ({size} bytes)")))
    }

    async fn outgoing(
        &mut self,
        max: usize,
        manual: bool,
    ) -> Result<Option<(Msg, [u8; 32])>, Error> {
        let text = match self.read().await {
            Ok(Some(text)) if !text.is_empty() => text,
            Ok(_) if manual => {
                return Err(Error::Clipboard("Clipboard has no shareable text".into()));
            }
            Err(err) if manual => return Err(err),
            _ => return Ok(None),
        };
        // The desktop can copy its recovery code to the system clipboard.
        // Skip both the displayed and ungrouped forms, including after restart.
        let trimmed = text.trim();
        if (56..=69).contains(&trimmed.len()) && super::key_backup::parse(trimmed).is_ok() {
            return if manual {
                Err(Error::Clipboard("Recovery codes cannot be synced".into()))
            } else {
                Ok(None)
            };
        }
        let digest = Sha256::digest(&text).into();
        if self
            .last
            .is_some_and(|(last, remote)| last == digest && (remote || !manual))
        {
            return Ok(None);
        }
        if text.len() > max {
            if manual || self.warned != Some(digest) {
                self.warned = Some(digest);
                return Err(Error::Clipboard(format!(
                    "Clipboard has {} bytes. The hub limit is {max} bytes.",
                    text.len()
                )));
            }
            return Ok(None);
        }
        self.warned = None;
        Ok(Some((
            Msg {
                text,
                ..frame("clip", "")
            },
            digest,
        )))
    }

    pub(super) async fn send(
        &mut self,
        conn: &mut Conn,
        max: usize,
        manual: bool,
    ) -> Result<Option<Event>, Error> {
        let Some((msg, digest)) = self.outgoing(max, manual).await? else {
            return Ok(manual.then(|| self.status("Clipboard came from another device".into())));
        };
        write(conn, &msg).await?;
        self.last = Some((digest, false));
        Ok(Some(self.status(format!(
            "Clipboard sent ({} bytes)",
            msg.text.len()
        ))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Fake(Mutex<Option<String>>);

    impl Clipboard for Fake {
        fn read_text(&self) -> Result<Option<String>, String> {
            Ok(self.0.lock().unwrap().clone())
        }

        fn write_text(&self, text: String) -> Result<(), String> {
            *self.0.lock().unwrap() = Some(text);
            Ok(())
        }
    }

    #[tokio::test]
    async fn clipboard_filters_and_suppresses_received_text() {
        let fake = Arc::new(Fake::default());
        let mut sync = ClipboardSync {
            device: Some(fake.clone()),
            ..Default::default()
        };
        assert!(sync.outgoing(4, false).await.unwrap().is_none());
        fake.write_text(String::new()).unwrap();
        assert!(sync.outgoing(4, false).await.unwrap().is_none());
        fake.write_text("é界".into()).unwrap();
        assert!(sync.outgoing(4, false).await.is_err());
        assert!(sync.outgoing(4, false).await.unwrap().is_none());
        assert_eq!(
            sync.outgoing(5, false).await.unwrap().unwrap().0.text,
            "é界"
        );

        let received = Msg {
            text: "remote".into(),
            ..frame("clip", "")
        };
        assert!(
            sync.receive(
                Msg {
                    hist: true,
                    ..received.clone()
                },
                true
            )
            .await
            .is_none()
        );
        assert!(matches!(
            sync.receive(received.clone(), false).await,
            Some(Event::Clipboard { pending: true, .. })
        ));
        assert_eq!(fake.read_text().unwrap().as_deref(), Some("é界"));
        sync.pull().await.unwrap();
        assert_eq!(fake.read_text().unwrap().as_deref(), Some("remote"));
        assert!(sync.outgoing(10, false).await.unwrap().is_none());
        assert!(sync.outgoing(10, true).await.unwrap().is_none());

        sync.clear_pending();
        assert!(sync.pull().await.is_err());
        sync.receive(
            Msg {
                text: "live".into(),
                ..received
            },
            true,
        )
        .await;
        assert_eq!(fake.read_text().unwrap().as_deref(), Some("live"));
        assert!(sync.outgoing(10, false).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn clipboard_excludes_recovery_codes() {
        let fake = Arc::new(Fake::default());
        let mut sync = ClipboardSync {
            device: Some(fake.clone()),
            ..Default::default()
        };
        let (display, canonical) = super::super::key_backup::generate();
        for code in [display, canonical] {
            fake.write_text(code).unwrap();
            assert!(sync.outgoing(1024, false).await.unwrap().is_none());
            assert!(sync.outgoing(1024, true).await.is_err());
        }
    }
}
