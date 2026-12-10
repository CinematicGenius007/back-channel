use super::*;
use tokio::io::AsyncReadExt;

impl Session<'_> {
    fn signing_hub_id(&self) -> String {
        let routes = &self.config.routes;
        hub_id(
            &routes.fingerprint,
            &transport::split_hub(&routes.hub, 7777).0,
        )
    }

    pub(super) fn pin_hub_signing_key(&mut self, ok: &Msg) -> Result<(), Error> {
        let id = self.signing_hub_id();
        if let Some(pinned) = self.config.hub_sign_pubs.get(&id)
            && pinned != &ok.hub_pub
        {
            return Err(Error::HubSigningKey {
                pinned: pinned.clone(),
                received: ok.hub_pub.clone(),
            });
        }
        self.hub_sign_key = if ok.hub_pub.is_empty()
            && !ok.caps.iter().any(|cap| cap == "peers")
            && !ok.channels.iter().any(|info| info.store == "peers")
        {
            None
        } else {
            let key = peers::public_key(&ok.hub_pub)
                .ok_or_else(|| io::Error::other("hub sent an invalid signing key"))?;
            if !self.config.hub_sign_pubs.contains_key(&id) {
                self.reset_hub_signing_key(Some(ok.hub_pub.clone()))?;
            }
            Some(key)
        };
        Ok(())
    }

    pub(super) fn reset_hub_signing_key(
        &mut self,
        replacement: Option<String>,
    ) -> Result<(), Error> {
        let id = self.signing_hub_id();
        let old = if let Some(key) = replacement {
            peers::public_key(&key)
                .ok_or_else(|| io::Error::other("invalid Ed25519 public key"))?;
            self.config.hub_sign_pubs.insert(id.clone(), key)
        } else {
            self.config.hub_sign_pubs.remove(&id)
        };
        if let Err(err) = self.save_config() {
            self.config.hub_sign_pubs.remove(&id);
            self.config.hub_sign_pubs.extend(old.map(|key| (id, key)));
            return Err(err.into());
        }
        Ok(())
    }

    pub(super) async fn forget_peer_history(&mut self) {
        let mut removed = Vec::new();
        for (ch, state) in &mut self.channels {
            let mut ids = Vec::new();
            state.messages.retain(|(msg, _)| {
                if msg.seq > 0 {
                    ids.push(msg.id);
                }
                msg.seq == 0
            });
            if !ids.is_empty() || state.history.gap != 0 {
                removed.push((ch.clone(), ids));
            }
            state.history = History::default();
            state.offers.clear();
        }
        for (ch, ids) in removed {
            self.emit(Event::RemovedMessages {
                ch: ch.clone(),
                ids,
            })
            .await;
            self.emit(Event::HistoryGap {
                ch,
                text: String::new(),
            })
            .await;
        }
    }

    pub(super) async fn ensure_archive(&mut self) {
        if self.archive.is_some() {
            return;
        }
        let result = (|| -> Result<Archive, Error> {
            let key = self.blob.archive_key_or_create()?;
            self.save_keys()?;
            let account = self
                .dir
                .join("accounts")
                .join(peers::sha256(self.config.user.as_bytes()));
            let routes = &self.config.routes;
            Ok(Archive::open(
                &account,
                &routes.fingerprint,
                &transport::split_hub(&routes.hub, 7777).0,
                key,
            )?)
        })();
        match result {
            Ok(archive) => self.archive = Some(archive),
            Err(err) => self.emit(error_event("storage", err)).await,
        }
    }

    fn peer_info(&self, ch: &str) -> Option<&ChanInfo> {
        self.infos
            .iter()
            .find(|info| info.name == ch && info.store == "peers")
    }

    pub(super) fn current_peer_entry(info: &ChanInfo, history: &History, msg: &Msg) -> bool {
        msg.seq > history.floor
            && !history.dead_seqs.contains(&msg.seq)
            && !history.dead_ids.contains(&msg.id)
            && (info.expire <= 0
                || msg.ts
                    >= crate::storage::unix_time().as_millis() as i64
                        - info.expire.saturating_mul(1000))
    }

    fn acceptable_peer_body(info: &ChanInfo, msg: &Msg) -> bool {
        if info.e2e {
            msg.epoch > 0
                && if msg.t == "fileoffer" {
                    msg.size >= 28 && crate::e2e::is_sealed(&msg.name.replace('_', "/"))
                } else {
                    crate::e2e::is_sealed(&msg.text)
                }
        } else {
            msg.epoch == 0
        }
    }

    fn archived_peer_entry(info: &ChanInfo, mut msg: Msg) -> Option<Msg> {
        if info.e2e {
            if msg.t == "fileoffer" {
                msg.name = std::mem::take(&mut msg.wire_name);
                if msg.name.is_empty() {
                    return None;
                }
            } else {
                msg.text = std::mem::take(&mut msg.wire_text);
                if msg.text.is_empty() {
                    return None;
                }
            }
        }
        Some(msg)
    }

    pub(super) async fn receive_peer_entry(
        &mut self,
        conn: &mut Conn,
        msg: Msg,
        archived: bool,
    ) -> Result<bool, Error> {
        let ch = msg.ch.clone();
        let Some(info) = self.peer_info(&ch).cloned() else {
            return Ok(false);
        };
        if !peers::verify(self.hub_sign_key, &info.uid, &msg)
            || !Self::acceptable_peer_body(&info, &msg)
        {
            let state = self.channels.entry(ch.clone()).or_default();
            if !state.history.warned {
                state.history.warned = true;
                let notice = if msg.hist {
                    "dropped tampered history from a peer in"
                } else {
                    "dropped message with invalid hub signature in"
                };
                self.emit(error_event("signature", format!("{notice} #{ch}")))
                    .await;
            }
            return Ok(false);
        }
        let state = self.channels.entry(ch.clone()).or_default();
        if !Self::current_peer_entry(&info, &state.history, &msg) {
            return Ok(false);
        }
        let fresh = !state.history.known.contains(&msg.seq);
        if msg.t == "fileoffer" {
            state.offers.insert(msg.id, msg.clone());
            if state.offers.len() > MESSAGE_LIMIT {
                state.offers.pop_first();
            }
        }
        if fresh {
            state.history.record(msg.clone());
            if !archived
                && info.expire == 0
                && let Some(archive) = self.archive.as_mut()
            {
                let saved = archive
                    .bind(&ch, &info.uid)
                    .and_then(|()| archive.add(&ch, &info.kind, info.e2e, &msg));
                if let Err(err) = saved {
                    self.emit(error_event("storage", err)).await;
                }
            }
        }
        match self.receive_message(conn, msg).await {
            Err(err @ Error::Key(_)) => self.emit(error_event("crypto", err)).await,
            result => result?,
        }
        Ok(fresh)
    }

    pub(super) async fn peer_synced(&mut self, conn: &mut Conn, sync: &Msg) -> Result<(), Error> {
        let ch = &sync.ch;
        let Some(info) = self.peer_info(ch).cloned() else {
            return Ok(());
        };
        let Some(state) = self.channels.get_mut(ch) else {
            return Ok(());
        };
        state.history.synced = true;
        state.history.floor = state.history.floor.max(sync.after.min(i64::MAX - 1));
        state.history.latest = state.history.latest.max(sync.seq.min(i64::MAX - 1));
        state.history.request = None;
        state.history.tried_through = 0;
        state.history.retry_on_done = false;

        let mut local = state.history.wire.values().cloned().collect::<Vec<_>>();
        if let Some(archive) = self.archive.as_mut() {
            match archive.bind(ch, &info.uid).and_then(|()| archive.read(ch)) {
                Ok((messages, damaged)) => {
                    local.extend(
                        messages
                            .into_iter()
                            .filter_map(|msg| Self::archived_peer_entry(&info, msg)),
                    );
                    if damaged {
                        self.emit(error_event("storage", "damaged local archive"))
                            .await;
                    }
                }
                Err(err) => self.emit(error_event("storage", err)).await,
            }
        }
        local.sort_by_key(|msg| msg.seq);
        local.dedup_by_key(|msg| (msg.seq, msg.id));
        let floor = self.channels[ch].history.floor;
        let cutoff = if info.expire > 0 {
            (crate::storage::unix_time().as_millis() as i64)
                .saturating_sub(info.expire.saturating_mul(1000))
        } else {
            0
        };
        let expired = |seq, ts| seq > 0 && (seq <= floor || ts < cutoff);
        let ids = local
            .iter()
            .filter(|msg| expired(msg.seq, msg.ts))
            .map(|msg| msg.id)
            .chain(
                self.channels[ch]
                    .messages
                    .iter()
                    .filter(|(msg, _)| expired(msg.seq, msg.ts))
                    .map(|(msg, _)| msg.id),
            )
            .collect();
        self.delete_peer_entries(&Msg {
            ids,
            ..frame("expired", ch)
        })
        .await;
        for mut msg in local.into_iter().filter(|msg| msg.seq > 0) {
            msg.ch.clone_from(ch);
            msg.hist = true;
            self.receive_peer_entry(conn, msg, true).await?;
        }
        self.announce_peer_files(conn, &info).await?;
        self.pump_history(conn, ch).await
    }

    pub(super) async fn retry_history(&mut self, conn: &mut Conn, ch: &str) -> Result<(), Error> {
        if let Some(state) = self.channels.get_mut(ch)
            && state.history.synced
        {
            state.history.tried_through = 0;
            state.history.retry_on_done = state.history.request.is_some();
            self.pump_history(conn, ch).await?;
        }
        Ok(())
    }

    pub(super) async fn pump_history(&mut self, conn: &mut Conn, ch: &str) -> Result<(), Error> {
        if self.hub_sign_key.is_none() || self.peer_info(ch).is_none() {
            return Ok(());
        }
        let Some(state) = self.channels.get_mut(ch) else {
            return Ok(());
        };
        let history = &mut state.history;
        if !history.synced || history.request.is_some() {
            return Ok(());
        }
        if let Some((after, before)) = history.missing() {
            let rid = format!("hist-{:032x}", rand::rng().random::<u128>());
            write(
                conn,
                &Msg {
                    rid: rid.clone(),
                    after,
                    before,
                    ..frame("histreq", ch)
                },
            )
            .await?;
            history.request = Some((rid, after, before));
        } else {
            let gap = history.gap_count();
            if gap != history.gap {
                history.gap = gap;
                let text = match gap {
                    0 => String::new(),
                    1 => "1 message is not on any online device".into(),
                    n => format!("{n} messages are not on any online device"),
                };
                self.emit(Event::HistoryGap {
                    ch: ch.into(),
                    text,
                })
                .await;
            }
        }
        Ok(())
    }

    pub(super) async fn receive_history(
        &mut self,
        conn: &mut Conn,
        mut data: Msg,
    ) -> Result<(), Error> {
        let ch = data.ch;
        if self.peer_info(&ch).is_none() {
            return Ok(());
        }
        let Some(state) = self.channels.get_mut(&ch) else {
            return Ok(());
        };
        if !state
            .history
            .request
            .as_ref()
            .is_some_and(|(rid, _, _)| *rid == data.rid)
        {
            return Ok(());
        }
        let (_, after, before) = state.history.request.take().expect("matched request");
        // The hub may have advanced the replay floor during the request.
        if data.after > after {
            state.history.floor = state.history.floor.max(data.after.min(i64::MAX - 1));
        }
        let mut progress = false;
        data.msgs.sort_by_key(|msg| (msg.seq, msg.id));
        if !data.done {
            for mut msg in data
                .msgs
                .into_iter()
                .filter(|msg| msg.seq > after && msg.seq < before)
            {
                msg.ch.clone_from(&ch);
                msg.hist = true;
                progress |= self.receive_peer_entry(conn, msg, false).await?;
            }
        }
        let history = &mut self.channels.get_mut(&ch).expect("peer channel").history;
        if !progress && !history.retry_on_done {
            history.tried_through = before - 1;
        }
        history.retry_on_done = false;
        self.pump_history(conn, &ch).await
    }

    pub(super) async fn serve_history(&mut self, conn: &mut Conn, req: &Msg) -> Result<(), Error> {
        let ch = &req.ch;
        let Some(info) = self.peer_info(ch).cloned() else {
            return Ok(());
        };
        let Some(state) = self.channels.get(ch) else {
            return Ok(());
        };
        if !state.history.synced {
            return Ok(());
        }
        let mut batch = BTreeMap::new();
        let archive = self
            .archive
            .as_mut()
            .and_then(|archive| archive.read(ch).ok());
        for msg in archive
            .into_iter()
            .flat_map(|(messages, _)| messages)
            .filter_map(|msg| Self::archived_peer_entry(&info, msg))
            .chain(state.history.wire.values().cloned())
        {
            if msg.seq > req.after
                && (req.before == 0 || msg.seq < req.before)
                && Self::current_peer_entry(&info, &state.history, &msg)
                && peers::verify(self.hub_sign_key, &info.uid, &msg)
                && Self::acceptable_peer_body(&info, &msg)
            {
                batch.insert(
                    msg.seq,
                    Msg {
                        t: msg.t,
                        id: msg.id,
                        re: msg.re,
                        seq: msg.seq,
                        ts: msg.ts,
                        from: msg.from,
                        bot: msg.bot,
                        epoch: msg.epoch,
                        text: msg.text,
                        name: msg.name,
                        fid: msg.fid,
                        size: msg.size,
                        sha256: msg.sha256,
                        sig: msg.sig,
                        ..Default::default()
                    },
                );
            }
        }
        let mut reply = Msg {
            rid: req.rid.clone(),
            to_user: req.from_user.clone(),
            to_device: req.from_dev.clone(),
            ..frame("histdata", ch)
        };
        let mut size = serde_json::to_vec(&reply)?.len() + 12;
        for msg in batch.into_values().take(50) {
            let need = serde_json::to_vec(&msg)?.len() + 1;
            let limit = if reply.msgs.is_empty() {
                (48 * 1024).max(self.profile.max_msg().saturating_add(4096))
            } else {
                48 * 1024
            };
            if size + need > limit {
                if reply.msgs.is_empty() {
                    continue;
                }
                break;
            }
            size += need;
            reply.msgs.push(msg);
        }
        write(conn, &reply).await
    }

    pub(super) async fn delete_peer_entries(&mut self, msg: &Msg) {
        let ch = &msg.ch;
        let Some(state) = self.channels.get_mut(ch) else {
            return;
        };
        let mut ids: BTreeSet<_> = msg.ids.iter().copied().filter(|id| *id > 0).collect();
        ids.extend((msg.id > 0).then_some(msg.id));
        if ids.is_empty() && msg.seq <= 0 && msg.seqs.is_empty() {
            return;
        }
        state.history.dead_ids.extend(ids.iter().copied());
        state
            .history
            .dead_seqs
            .extend(msg.seqs.iter().copied().filter(|seq| *seq > 0));
        state
            .history
            .dead_seqs
            .extend((msg.seq > 0).then_some(msg.seq));
        let dead_seqs = &mut state.history.dead_seqs;
        for (entry, _) in &state.messages {
            if ids.contains(&entry.id) && entry.seq > 0 {
                dead_seqs.insert(entry.seq);
            }
            if dead_seqs.contains(&entry.seq) {
                ids.insert(entry.id);
            }
        }
        state.messages.retain(|(entry, _)| !ids.contains(&entry.id));
        state.history.wire.retain(|seq, entry| {
            if ids.contains(&entry.id) {
                dead_seqs.insert(*seq);
            }
            !dead_seqs.contains(seq)
        });
        let mut files = Vec::new();
        state.offers.retain(|id, entry| {
            let keep = !ids.contains(id) && !dead_seqs.contains(&entry.seq);
            if !keep {
                files.push(entry.fid.clone());
            }
            keep
        });
        let info = self.infos.iter().find(|info| &info.name == ch).cloned();
        if let (Some(archive), Some(info)) = (self.archive.as_mut(), &info)
            && (info.store == "peers" || !dead_seqs.is_empty())
        {
            let result = (|| -> io::Result<()> {
                archive.bind(ch, &info.uid)?;
                for entry in archive.read(ch)?.0 {
                    if ids.contains(&entry.id) || dead_seqs.contains(&entry.seq) {
                        ids.insert(entry.id);
                        if entry.seq > 0 {
                            dead_seqs.insert(entry.seq);
                        }
                        if entry.t == "fileoffer" {
                            files.push(entry.fid);
                        }
                    }
                }
                archive.tombstone(ch, &ids.iter().copied().collect::<Vec<_>>())?;
                archive.sweep(
                    ch,
                    "forever",
                    crate::storage::unix_time().as_millis() as i64,
                )
            })();
            if let Err(err) = result {
                self.emit(error_event("storage", err)).await;
            }
        }
        if let Some(info) = info {
            for fid in files {
                if let Some(path) = self.peer_path(&info, &fid) {
                    let _ = tokio::fs::remove_file(path).await;
                }
            }
        }
        if !ids.is_empty() {
            self.emit(Event::RemovedMessages {
                ch: ch.clone(),
                ids: ids.into_iter().collect(),
            })
            .await;
        }
    }

    fn peer_path(&self, info: &ChanInfo, fid: &str) -> Option<PathBuf> {
        peers::lower_hex(fid, 16).then(|| {
            self.dir
                .join("private")
                .join("peer-files")
                .join(self.signing_hub_id())
                .join(peers::sha256(self.config.user.as_bytes()))
                .join(peers::sha256(info.uid.as_bytes()))
                .join(fid)
        })
    }

    pub(super) async fn keep_peer_file(
        &self,
        conn: &mut Conn,
        offer: &Msg,
        bytes: Vec<u8>,
    ) -> Result<(), Error> {
        let ch = &offer.ch;
        let info = self.peer_info(ch).ok_or(Error::NoChannel)?;
        let state = self.channels.get(ch).ok_or(Error::NoChannel)?;
        if !Self::current_peer_entry(info, &state.history, offer)
            || !peers::verify(self.hub_sign_key, &info.uid, offer)
            || bytes.len() as i64 != offer.size
            || peers::sha256(&bytes) != offer.sha256
        {
            return Err(Error::NoFile);
        }
        let path = self.peer_path(info, &offer.fid).ok_or(Error::NoFile)?;
        tokio::task::spawn_blocking(move || {
            fs::create_dir_all(path.parent().expect("peer cache parent"))?;
            atomic_write(&path, &bytes)
        })
        .await
        .map_err(io::Error::other)??;
        write(
            conn,
            &Msg {
                fid: offer.fid.clone(),
                ..frame("filehave", ch)
            },
        )
        .await
    }

    async fn announce_peer_files(&self, conn: &mut Conn, info: &ChanInfo) -> Result<(), Error> {
        let state = &self.channels[&info.name];
        let mut fids = Vec::new();
        for offer in state.offers.values() {
            if Self::current_peer_entry(info, &state.history, offer)
                && let Some(path) = self.peer_path(info, &offer.fid)
                && tokio::fs::symlink_metadata(path)
                    .await
                    .is_ok_and(|meta| meta.is_file() && meta.len() == offer.size as u64)
            {
                fids.push(offer.fid.clone());
            }
        }
        for chunk in fids.chunks(256) {
            write(
                conn,
                &Msg {
                    fids: chunk.to_vec(),
                    ..frame("filehave", &info.name)
                },
            )
            .await?;
        }
        Ok(())
    }

    pub(super) async fn on_file_pull(&mut self, conn: &mut Conn, pull: Msg) -> Result<(), Error> {
        if !peers::lower_hex(&pull.rid, 32) || !peers::lower_hex(&pull.fid, 16) {
            return Ok(());
        }
        let mut nack = Msg {
            rid: pull.rid.clone(),
            fid: pull.fid.clone(),
            ..frame("filenack", &pull.ch)
        };
        let local = self.peer_info(&pull.ch).and_then(|info| {
            let state = self.channels.get(&pull.ch)?;
            let offer = state.offers.values().find(|offer| offer.fid == pull.fid)?;
            (state.history.synced
                && Self::current_peer_entry(info, &state.history, offer)
                && offer.size == pull.size
                && offer.sha256 == pull.sha256
                && peers::verify(self.hub_sign_key, &info.uid, offer))
            .then(|| self.peer_path(info, &offer.fid))
            .flatten()
        });
        let Some(path) = local else {
            return write(conn, &nack).await;
        };
        while self.file_pulls.try_join_next().is_some() {}
        if self.file_pulls.len() >= 2 {
            nack.code = "busy".into();
            return write(conn, &nack).await;
        }
        let http = self.file_http();
        let session = self.blob.session.clone();
        let commands = self.command_tx.clone();
        self.file_pulls.spawn(async move {
            // The whole upload runs under this, so allow for a slow link (64 KiB/s). The
            // hub drops a transfer that stops moving.
            let limit = IO_TIMEOUT + time::Duration::from_secs(pull.size.max(0) as u64 >> 16);
            let sent = time::timeout(limit, async {
                if !tokio::fs::symlink_metadata(&path)
                    .await
                    .is_ok_and(|meta| meta.is_file() && meta.len() == pull.size as u64)
                {
                    return false;
                }
                let Ok(file) = tokio::fs::File::open(&path).await else {
                    return false;
                };
                let mut bytes = Vec::new();
                if file
                    .take(pull.size as u64 + 1)
                    .read_to_end(&mut bytes)
                    .await
                    .is_err()
                    || bytes.len() as i64 != pull.size
                    || peers::sha256(&bytes) != pull.sha256
                {
                    return false;
                }
                http.request("PUT", &format!("/pf/{}", pull.rid), &session, Some(&bytes))
                    .await
                    .is_ok_and(|response| response.status == 200)
            })
            .await
            .unwrap_or(false);
            if !sent && let Some(commands) = commands.and_then(|commands| commands.upgrade()) {
                let _ = commands
                    .send(Command::PullFailed(session, Box::new(nack)))
                    .await;
            }
        });
        Ok(())
    }
}
