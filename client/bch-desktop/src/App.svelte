<script lang="ts">
  import { onMount, tick } from "svelte";
  import { invoke } from "@tauri-apps/api/core";
  import { listen } from "@tauri-apps/api/event";
  import { getCurrentWebview } from "@tauri-apps/api/webview";
  import { getCurrentWindow, LogicalSize } from "@tauri-apps/api/window";
  import { hub, mergeMessages, receive } from "./hub";
  import type { Channel, HubEvent, Message } from "./hub";

  type Preview = { address: string; fingerprint: string };
  type Device = { user: string; device: string; fingerprint: string };
  const tabs = ["People", "Files", "Info"] as const;
  const mac = /Mac/.test(navigator.platform);
  const dayFormat = new Intl.DateTimeFormat(undefined, { dateStyle: "medium" });
  const timeFormat = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit" });

  let configured = $state<string | null>(null);
  let step = $state(1);
  let input = $state("");
  let preview = $state<Preview>();
  let invite = $state("");
  let register = $state(false);
  let username = $state("");
  let password = $state("");
  let busy = $state(false);
  let error = $state("");
  let selected = $state("");
  let jump = $state("");
  let drafts = $state<Record<string, string>>({});
  let sending = $state(false);
  let sheet = $state<"room" | "invite" | "verify">();
  let sheetRoom = $state("");
  let tab = $state<(typeof tabs)[number]>("People");
  let roomName = $state("");
  let encrypted = $state(false);
  let inviteLink = $state("");
  let inviteRole = $state("member");
  let inviteUses = $state("1");
  let inviteHours = $state("72");
  let allowSignup = $state(true);
  let copied = $state(false);
  let peerName = $state("");
  let devices = $state<Device[]>();
  let fingerprint = $state("");
  let lan = $state<string[]>([]);
  let inviteMode = $state(false);
  let dragging = $state(false);
  let transferring = $state(false);
  let lastTyping = -Infinity;
  let scroll = $state<HTMLElement>();
  let startupFailed = $state(false);

  const active = $derived($hub.channels.find((room) => room.name === selected)
    ?? $hub.channels.find((room) => room.default) ?? $hub.channels[0]);
  const sessionUser = $derived($hub.state.user);
  const channelUid = $derived(active?.uid);
  const channel = $derived(active?.name ?? "");
  const draftKey = $derived(JSON.stringify([channel, channelUid]));
  const draft = $derived(drafts[draftKey] ?? "");
  const messages = $derived($hub.messages.get(channel) ?? []);
  const roomFiles = $derived(messages.filter(({ kind }) => kind === "file").reverse());
  const peers = $derived($hub.presence.get(channel) ?? []);
  const typers = $derived([...($hub.typing.get(channel) ?? [])]);
  const account = $derived(Boolean(configured) && $hub.needsSignIn);
  const main = $derived(Boolean(configured) && !account && ($hub.state.connected || $hub.channels.length > 0));
  const hubName = $derived((configured || preview?.address || "").replace(/^tls:\/\//, ""));
  const canSend = $derived(Boolean(active && $hub.state.connected && !active.readonly));
  const isLink = $derived(inviteMode || /^['"<>]*bch:\/\//i.test(input.trim()));
  const findingHub = $derived(configured === "" && step === 1 && !startupFailed);
  const canInvite = $derived(Boolean(active && active.kind !== "dm" && $hub.state.connected &&
    (["mod", "admin", "owner"].includes(active.role ?? "") || ["admin", "owner"].includes($hub.state.role))));

  let resize = Promise.resolve();
  $effect(() => {
    const expanded = main;
    resize = resize.then(async () => {
      const window = getCurrentWindow();
      await window.setMinSize(new LogicalSize(expanded ? 760 : 520, 520));
      await window.setSize(new LogicalSize(expanded ? 1280 : 560, expanded ? 820 : 600));
      await window.center();
    }).catch((err) => { error = String(err); });
  });

  $effect(() => {
    if (!findingHub) return;
    let cancelled = false;
    lan = [];
    void invoke<string[]>("discover_hubs").then((addresses) => {
      if (!cancelled) lan = addresses;
    }).catch(() => {});
    return () => { cancelled = true; };
  });

  $effect(() => {
    if (!sessionUser || !main) return;
    let cancelled = false;
    fingerprint = "";
    void invoke<string>("device_fingerprint").then((value) => {
      if (!cancelled) fingerprint = value;
    }).catch((err) => { if (!cancelled) error = String(err); });
    return () => { cancelled = true; };
  });

  function focusInput(node: HTMLInputElement) { node.focus(); }
  function modal(node: HTMLDialogElement) { node.showModal(); }

  onMount(() => {
    let stopped = false;
    const subscription = listen<HubEvent>("hub://event", ({ payload }) => receive(payload));
    const drop = getCurrentWebview().onDragDropEvent(({ payload }) => {
      if (payload.type === "leave") {
        dragging = false;
        return;
      }
      const { x, y } = payload.position;
      const target = document.elementFromPoint(x / devicePixelRatio, y / devicePixelRatio);
      const overMessages = Boolean(canSend && !transferring && !sheet && scroll?.contains(target));
      dragging = overMessages && payload.type !== "drop";
      if (overMessages && payload.type === "drop") {
        void transfer("upload_files", { ch: channel, paths: payload.paths });
      }
    });
    void drop.catch((err) => { error = String(err); });
    void subscription.then(async () => {
      if (!stopped) configured = await invoke<string>("start_events");
    }).catch((err) => {
      startupFailed = true;
      error = String(err);
    });
    return () => {
      stopped = true;
      void subscription.then((unlisten) => unlisten(), () => {});
      void drop.then((unlisten) => unlisten(), () => {});
    };
  });

  $effect(() => {
    const name = channel;
    const uid = channelUid;
    const user = sessionUser;
    if (!name) return;
    let cancelled = false;
    void invoke<Message[]>("history", { ch: name }).then((history) => {
      if (cancelled) return;
      hub.update((model) => {
        if (model.state.user === user && model.channels.some((item) => item.name === name && item.uid === uid)) {
          model.messages.set(name, mergeMessages(history, model.messages.get(name) ?? []));
        }
        return model;
      });
    }).catch((err) => { if (!cancelled) error = String(err); });
    return () => { cancelled = true; };
  });

  $effect.pre(() => {
    const name = channel;
    const count = messages.length;
    if (!scroll || !name || !count) return;
    const element = scroll;
    if (element.dataset.channel !== name || element.scrollHeight - element.scrollTop - element.clientHeight < 80) {
      void tick().then(() => { element.scrollTop = element.scrollHeight; });
    }
  });

  async function perform(action: () => Promise<void>) {
    if (busy) return;
    busy = true;
    error = "";
    hub.update((model) => ({ ...model, error: "" }));
    try { await action(); }
    catch (err) { error = String(err); }
    finally { busy = false; }
  }

  function findHub(event: SubmitEvent) {
    event.preventDefault();
    void perform(async () => {
      preview = await invoke<Preview>("preview_hub", { input: input.trim(), isLink });
      step = 2;
    });
  }

  function trustHub() {
    const candidate = preview;
    if (!candidate) return;
    void perform(async () => {
      if (isLink) {
        invite = await invoke<string>("setup_link", { link: input.trim() });
      } else {
        await invoke("setup_hub", { addr: candidate.address, fp: candidate.fingerprint || null });
      }
      configured = candidate.address;
      register = Boolean(invite);
      step = 3;
    });
  }

  function authenticate(event: SubmitEvent) {
    event.preventDefault();
    void perform(async () => {
      await invoke(register ? "sign_up" : "sign_in", {
        user: username.trim(), pass: password, ...(register ? { code: invite } : {}),
      });
      password = "";
      invite = "";
      input = "";
      register = false;
      step = 1;
    });
  }

  function roomLabel(room: Channel) {
    if (room.kind !== "dm") return `#${room.name}`;
    return room.name.replace(/^@/, "").split("+").find((name) =>
      name.toLowerCase() !== $hub.state.user.toLowerCase()) ?? room.name;
  }

  function visible(room: Channel) {
    return roomLabel(room).toLowerCase().includes(jump.trim().toLowerCase());
  }

  async function send() {
    const key = draftKey;
    const text = draft;
    if (!canSend || !text.trim() || sending) return;
    sending = true;
    error = "";
    try {
      await invoke("send", { ch: channel, text });
      if (drafts[key] === text) delete drafts[key];
    } catch (err) {
      error = String(err);
    } finally {
      sending = false;
    }
  }

  function composerKey(event: KeyboardEvent) {
    if (event.isComposing || !canSend) return;
    if (event.key === "Enter" && !event.shiftKey) {
      event.preventDefault();
      void send();
    } else if ((event.key.length === 1 && !event.ctrlKey && !event.metaKey || event.key === "Backspace" || event.key === "Enter")
      && performance.now() - lastTyping >= 3000) {
      lastTyping = performance.now();
      void invoke("typing", { ch: channel }).catch(() => {});
    }
  }

  function createRoom(event: SubmitEvent) {
    event.preventDefault();
    void perform(async () => {
      const name = roomName.trim().toLowerCase();
      await invoke("create_channel", { name, encrypted });
      selected = name;
      sheet = undefined;
    });
  }

  function openSheet(kind: NonNullable<typeof sheet>, peer = "") {
    sheetRoom = channel;
    error = "";
    roomName = "";
    encrypted = false;
    inviteLink = "";
    inviteRole = "member";
    inviteUses = "1";
    inviteHours = "72";
    allowSignup = true;
    copied = false;
    peerName = peer;
    devices = undefined;
    sheet = kind;
    if (peer) lookupPeer();
  }

  function lookupPeer(event?: SubmitEvent) {
    event?.preventDefault();
    void perform(async () => {
      devices = await invoke<Device[]>("verify_device", { ch: sheetRoom, user: peerName.trim() });
    });
  }

  function createInvite(event: SubmitEvent) {
    event.preventDefault();
    void perform(async () => {
      inviteLink = await invoke<string>("invite_people", {
        ch: sheetRoom,
        args: { role: inviteRole, uses: inviteUses, hours: inviteHours, ...(allowSignup ? {} : { signup: "off" }) },
      });
      copied = false;
    });
  }

  async function copyInvite() {
    try {
      await invoke("copy_invite", { link: inviteLink });
      copied = true;
    } catch (err) { error = String(err); }
  }

  async function transfer(command: string, args: Record<string, unknown>) {
    if (transferring) return;
    transferring = true;
    error = "";
    try { await invoke(command, args); }
    catch (err) { error = String(err); }
    finally { transferring = false; }
  }

  function fileSize(size: number) {
    if (size < 1024) return `${size} B`;
    if (size < 1024 ** 2) return `${(size / 1024).toFixed(1)} KB`;
    return `${(size / 1024 ** 2).toFixed(1)} MB`;
  }
</script>

{#snippet fileCard(msg: Message, inPanel: boolean)}
  <div class="file-card" class:panel-file={inPanel}>
    <span class="file-icon" aria-hidden="true">{msg.held ? "E2E" : (msg.text.includes(".") ? msg.text.split(".").at(-1) || "File" : "File").slice(0, 4).toUpperCase()}</span>
    <div class="file-details">
      <b>{msg.held ? "Encrypted attachment" : msg.text}</b>
      <small>{fileSize(msg.size)} · {msg.from}{msg.ts ? ` · ${timeFormat.format(msg.ts)}` : ""}
        {#if msg.held} · waiting for epoch {msg.epoch} key{/if}
      </small>
    </div>
    <button class="pill" disabled={msg.held || transferring || !$hub.state.connected} onclick={() => void transfer("download_file", { ch: channel, id: msg.id })}>Download</button>
  </div>
{/snippet}

{#if mac}
  <div class="titlebar" data-tauri-drag-region>
    <strong data-tauri-drag-region>{main ? "backchannel" : "Welcome to backchannel"}</strong>
    {#if main && active}<span data-tauri-drag-region>— {roomLabel(active)} on {hubName}</span>{/if}
  </div>
{/if}

{#if main}
  <div class="workspace">
    <aside class="sidebar" aria-label="Channels">
      <header class="hub">
        <span class="hub-icon">{hubName.slice(0, 2)}</span>
        <div><strong>{hubName}</strong><small><i class:online={$hub.state.connected}></i> {$hub.state.fingerprint ? "TLS 1.3 · pinned" : "Direct hub"}</small></div>
      </header>
      <div class="jump"><input aria-label="Jump to a room or buddy" placeholder="Jump to…" bind:value={jump} /></div>
      <nav>
        <div class="section-label">Rooms <button type="button" title="New room" aria-label="New room" onclick={() => openSheet("room")} disabled={!$hub.state.connected}>+</button></div>
        {#each $hub.channels.filter((room) => room.kind !== "dm" && visible(room)) as room (room.name)}
          <button class="room" class:current={channel === room.name} aria-current={channel === room.name ? "page" : undefined} onclick={() => selected = room.name}>
            <span class="room-mark">#</span>{room.name}
            {#if room.e2e}<span class="room-lock" role="img" aria-label="Encrypted"></span>{/if}
          </button>
        {/each}
        <div class="section-label buddies">Buddies</div>
        {#each $hub.channels.filter((room) => room.kind === "dm" && visible(room)) as room (room.name)}
          <button class="room" class:current={channel === room.name} aria-current={channel === room.name ? "page" : undefined} onclick={() => selected = room.name}>
            <i class:online={$hub.presence.get(room.name)?.includes(roomLabel(room))}></i>{roomLabel(room)}
          </button>
        {/each}
      </nav>
      <footer class="you">
        <span class="avatar">{($hub.state.user || "?")[0]}</span>
        <div><strong>{$hub.state.user}</strong><small>{$hub.state.role}</small></div>
        <button class="pill" disabled={busy} onclick={() => void perform(async () => { await invoke("sign_out"); drafts = {}; selected = ""; })}>Sign out</button>
      </footer>
    </aside>
    <main class="room-view">
      <header class="room-header">
        {#if active}
          <div><strong>{roomLabel(active)}</strong>
            {#if active.e2e}<span class="badge">e2e · epoch {active.epoch ?? 0}</span>{/if}
            {#if active.topic}<small>{active.topic}</small>{/if}
          </div>
          <div class="header-actions">
            <button class="pill" onclick={() => tab = "Files"}>Files</button>
            {#if active.e2e}<button class="pill" disabled={!$hub.state.connected} onclick={() => openSheet("verify")}>Verify</button>{/if}
          </div>
        {:else}<strong>No rooms yet</strong>{/if}
      </header>
      <section class="messages" class:dragging aria-label="Messages" bind:this={scroll} data-channel={channel}>
        {#each messages as msg, index}
          {@const day = msg.ts ? dayFormat.format(msg.ts) : ""}
          {@const previous = index > 0 && messages[index - 1].ts ? dayFormat.format(messages[index - 1].ts) : ""}
          {#if day && day !== previous}<div class="day">{day}</div>{/if}
          {#if !msg.from || msg.kind === "system"}
            <p class="system">{msg.text}</p>
          {:else}
            <article class="message">
              <time datetime={msg.ts ? new Date(msg.ts).toISOString() : undefined}>{msg.ts ? timeFormat.format(msg.ts) : ""}</time>
              <div><strong class:own={msg.from === $hub.state.user}>{msg.from}</strong>
                {#if msg.kind === "file"}{@render fileCard(msg, false)}
                {:else if msg.held}<p class="muted">waiting for key</p>
                {:else}<p>{msg.text}</p>{/if}
              </div>
            </article>
          {/if}
        {/each}
      </section>
      <div class="composer-area">
        <div class="typing" aria-live="polite">{#if typers.length}{typers.join(", ")} {typers.length === 1 ? "is" : "are"} typing…{/if}</div>
        {#if error || $hub.error}<p class="error" role="alert">{error || $hub.error}</p>{/if}
        <div class="composer">
          <textarea aria-label="Message" placeholder={active ? `Message ${roomLabel(active)}${active.e2e ? " · encrypted" : ""}` : "Select a room"} bind:value={() => draft, (text) => drafts[draftKey] = text} onkeydown={composerKey} disabled={!canSend}></textarea>
          <div class="composer-actions"><button class="link attach" disabled={!canSend || transferring} onclick={() => void transfer("attach", { ch: channel })}>{transferring ? "Transferring…" : "Attach"}</button><span>↵ send · ⇧↵ newline</span><button class="primary" disabled={!canSend || sending || !draft.trim()} onclick={send}>Send</button></div>
        </div>
      </div>
    </main>
    <aside class="people" aria-label="People and room security">
      <header><div class="tabs">{#each tabs as item}<button aria-current={tab === item ? "page" : undefined} onclick={() => tab = item}>{item}</button>{/each}</div></header>
      {#if tab === "Files"}
        <section class="room-files">
          <div class="section-label">In this room · {roomFiles.length}<span>Newest</span></div>
          {#each roomFiles as msg (msg.id)}
            {@render fileCard(msg, true)}
          {:else}<p class="muted">No files in room history</p>{/each}
        </section>
      {:else if tab === "Info" && active}
        <section class="security room-info">
          <h3>{roomLabel(active)}</h3>
          <p>{active.topic || "No topic"}</p>
          <div class="section-label">For you</div>
          <div>Your role <code>{active.role || $hub.state.role}</code></div>
          {#if active.e2e}<p>Your device fingerprint <code class="device-fingerprint">{fingerprint}</code></p>{/if}
          <div class="section-label">Room settings</div>
          <div>Kind <code>{active.kind === "dm" ? "Direct message" : "Room"}</code></div>
          <div>Encryption <code>{active.e2e ? "AES-256-GCM" : "Hub-readable"}</code></div>
          {#if active.e2e}<div>Key epoch <code>{active.epoch ?? 0}</code></div>{/if}
          <div>Self-destruct <code>{active.expire ? `${active.expire}s` : "off"}</code></div>
          {#if canInvite}<div>Invite link <button class="pill" onclick={() => openSheet("invite")}>Create…</button></div>{/if}
        </section>
      {:else if tab === "People"}
      <section class="people-list">
        <div class="section-label">Here now · {peers.length}{#if canInvite}<button aria-label="Invite people" title="Invite people" onclick={() => openSheet("invite")}>+</button>{/if}</div>
        {#each peers as peer (peer)}
          <div class="person"><span class="avatar">{peer[0]}</span><strong>{peer}</strong>{#if peer === $hub.state.user}<code>{active?.role || $hub.state.role}</code>{:else if active?.e2e}<button class="link" onclick={() => openSheet("verify", peer)}>Verify</button>{/if}</div>
        {/each}
      </section>
      {#if active}
        <section class="security">
          <div class="section-label">Room security</div>
          <div>Encryption <code>{active.e2e ? "AES-256-GCM" : "Hub-readable"}</code></div>
          {#if active.e2e}<div>Key epoch <code>{active.epoch ?? 0}</code></div>{/if}
          <div>Self-destruct <code>{active.expire ? `${active.expire}s` : "off"}</code></div>
        </section>
      {/if}
      {/if}
    </aside>
  </div>
  <footer class="status"><span><i class:online={$hub.state.connected}></i> {$hub.state.connected ? "connected" : "disconnected"}</span>
    {#if $hub.state.path}<span>{$hub.state.path}</span>{/if}
    {#if $hub.state.fingerprint}<span class="fingerprint" title={$hub.state.fingerprint}>sha256 {$hub.state.fingerprint} pinned</span>{/if}
  </footer>
  {#if sheet}
    <dialog class="sheet" use:modal aria-labelledby="sheet-title" oncancel={(event) => { event.preventDefault(); if (!busy) sheet = undefined; }}>
      {#if sheet === "room"}
        <h2 id="sheet-title">Make a room on {hubName}</h2>
        <p>You become its owner.</p>
        <form onsubmit={createRoom}>
          <label>Name<input bind:value={roomName} use:focusInput placeholder="incident-0412" required maxlength="32" /><small>1–32 characters using letters, digits, dashes or underscores.</small></label>
          <label class="sheet-row"><span>End-to-end encrypted<small>Encryption is set when the room is created.</small></span><input type="checkbox" bind:checked={encrypted} /></label>
          <div class="sheet-actions"><button type="button" class="pill" disabled={busy} onclick={() => sheet = undefined}>Cancel</button><button class="primary" disabled={busy || !roomName.trim()}>Create room</button></div>
        </form>
      {:else if sheet === "invite"}
        <h2 id="sheet-title">Invite someone to #{sheetRoom}</h2>
        <p>Anyone holding the link can join until it runs out.</p>
        <form onsubmit={createInvite}>
          <div class="sheet-options">
            <label class="sheet-row">Joins as <select bind:value={inviteRole}><option value="readonly">Read-only</option><option value="member">Member</option><option value="mod">Mod</option></select></label>
            <label class="sheet-row">Can be used <select bind:value={inviteUses}><option value="1">Once</option><option value="5">5 times</option><option value="inf">No limit</option></select></label>
            <label class="sheet-row">Expires after <select bind:value={inviteHours}><option value="1">1 hour</option><option value="24">1 day</option><option value="72">3 days</option></select></label>
            <label class="sheet-row">Let them create an account <input type="checkbox" bind:checked={allowSignup} /></label>
          </div>
          {#if inviteLink}<label>Invite link <span class="invite-result"><input value={inviteLink} readonly /><button type="button" class="pill" onclick={copyInvite}>{copied ? "Copied" : "Copy"}</button></span></label>{/if}
          <div class="sheet-actions"><button type="button" class="pill" disabled={busy} onclick={() => sheet = undefined}>{inviteLink ? "Done" : "Cancel"}</button><button class="primary" disabled={busy}>{inviteLink ? "New link" : "Create invite"}</button></div>
        </form>
      {:else}
        <h2 id="sheet-title">Verify a device</h2>
        <p>Ask the other person to open <code>/verify {sessionUser}</code>. Compare fingerprints in person or over a call.</p>
        <form onsubmit={lookupPeer}>
          <label>Member <span class="invite-result"><input bind:value={peerName} required /><button class="pill" disabled={busy || !peerName.trim()}>Look up</button></span></label>
        </form>
        <div class="verify-grid">
          <div><div class="section-label">This device</div><code>{fingerprint}</code></div>
          <div><div class="section-label">Peer devices</div>
            {#each devices ?? [] as device}
              <small>{device.user} · {device.device}</small><code>{device.fingerprint}</code>
            {:else}{#if devices}<p>No matching device online in this room.</p>{/if}{/each}
          </div>
        </div>
        <div class="sheet-actions"><button class="primary" disabled={busy} onclick={() => sheet = undefined}>Done</button></div>
      {/if}
      {#if error || $hub.error}<p class="error" role="alert">{error || $hub.error}</p>{/if}
    </dialog>
  {/if}
{:else}
  <main class="onboarding">
    <section class="setup">
      {#if startupFailed || configured === null || (configured && !account && step !== 3)}
        <h1>backchannel</h1>
        {#if !startupFailed}<p>{configured ? `Connecting to ${hubName}…` : "Starting…"}</p>{/if}
      {:else}
        {#if !account || step === 3}
          <ol class="steps" aria-label="Setup progress">
            {#each ["Hub", "Trust", "Account"] as name, index}
              <li class:here={step === index + 1}>{step > index + 1 ? "✓" : index + 1} {name}</li>
            {/each}
          </ol>
        {/if}
        {#if account || step === 3}
          <h1>{register ? "Create your account" : "Sign in"}</h1>
          <p>{hubName}</p>
          <form onsubmit={authenticate}>
            <label>Username <input bind:value={username} autocomplete="username" required /></label>
            <label>Password <input type="password" bind:value={password} autocomplete={register ? "new-password" : "current-password"} required /></label>
            <div class="setup-actions">
              {#if invite}<button type="button" class="link" disabled={busy} onclick={() => register = !register}>{register ? "Sign in instead" : "Use invite to sign up"}</button>{/if}
              <button class="primary" disabled={busy}>{register ? "Create account" : "Sign in"}</button>
            </div>
          </form>
        {:else if step === 2 && preview}
          <h1>Is this really {hubName}?</h1>
          {#if preview.fingerprint}
            <p>Compare this fingerprint with the one from your hub operator before trusting it.</p>
            <div class="certificate"><div class="section-label">Hub certificate fingerprint · SHA-256</div><code>{preview.fingerprint}</code>
              <p>Once trusted, this fingerprint is pinned for future connections.</p>
            </div>
          {:else}
            <p>This hub uses a plain connection. There is no certificate fingerprint to compare.</p>
          {/if}
          <div class="setup-actions"><button class="link" disabled={busy} onclick={() => { step = 1; error = ""; }}>Back</button>
            <button class="primary" disabled={busy} onclick={trustHub}>{preview.fingerprint ? "They match · Trust" : "Continue with plain connection"}</button></div>
        {:else}
          <h1>Where is your hub?</h1>
          <p>A hub is the machine everyone’s messages pass through.</p>
          {#if !inviteMode && lan.length}
            <div class="lan-hubs" aria-label="Hubs on your network">
              {#each lan as address}
                <button type="button" aria-pressed={input === address} onclick={() => input = address}>{address.replace(/^tls:\/\//, "")}<small>{address.startsWith("tls://") ? "TLS" : "Plain connection"}</small></button>
              {/each}
            </div>
          {/if}
          <form class="find-hub" onsubmit={findHub}>
            {#key inviteMode}
              <label>{inviteMode ? "Invite link" : "Or type an address"} <input use:focusInput bind:value={input} placeholder={inviteMode ? "bch://join?…" : "chat.example.net:7777"} spellcheck="false" required /></label>
            {/key}
            <div class="setup-actions"><button type="button" class="link" onclick={() => { inviteMode = !inviteMode; input = ""; }}>{inviteMode ? "Enter an address instead" : "I have an invite link"}</button><button class="primary" disabled={busy || !input.trim()}>Continue</button></div>
          </form>
        {/if}
      {/if}
      {#if error || $hub.error}<p class="error" role="alert">{error || $hub.error}</p>{/if}
    </section>
  </main>
{/if}
