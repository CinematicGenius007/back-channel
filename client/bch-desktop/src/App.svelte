<script lang="ts">
  import { onMount, tick } from "svelte";
  import { invoke } from "@tauri-apps/api/core";
  import { listen } from "@tauri-apps/api/event";
  import { hub, mergeMessages, receive } from "./hub";
  import type { Channel, HubEvent, Message } from "./hub";

  type Preview = { address: string; fingerprint: string };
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
  let creating = $state(false);
  let roomName = $state("");
  let encrypted = $state(false);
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
  const peers = $derived($hub.presence.get(channel) ?? []);
  const typers = $derived([...($hub.typing.get(channel) ?? [])]);
  const account = $derived(Boolean(configured) && $hub.needsSignIn);
  const main = $derived(Boolean(configured) && !account && ($hub.state.connected || $hub.channels.length > 0));
  const hubName = $derived((configured || preview?.address || "").replace(/^tls:\/\//, ""));
  const canSend = $derived(Boolean(active && $hub.state.connected && !active.readonly));
  const isLink = $derived(/^['"<>]*bch:\/\//i.test(input.trim()));

  onMount(() => {
    let stopped = false;
    const subscription = listen<HubEvent>("hub://event", ({ payload }) => receive(payload));
    void subscription.then(async () => {
      if (!stopped) configured = await invoke<string>("start_events");
    }).catch((err) => {
      startupFailed = true;
      error = String(err);
    });
    return () => {
      stopped = true;
      void subscription.then((unlisten) => unlisten(), () => {});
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
      await invoke("create_channel", { name: roomName.trim(), encrypted });
      creating = false;
      roomName = "";
    });
  }
</script>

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
        <div class="section-label">Rooms <button type="button" title="New room" aria-label="New room" onclick={() => creating = !creating} disabled={!$hub.state.connected}>+</button></div>
        {#if creating}
          <form class="new-room" onsubmit={createRoom}>
            <input aria-label="Room name" placeholder="Room name" bind:value={roomName} required />
            <label><input type="checkbox" bind:checked={encrypted} /> End-to-end encryption</label>
            <button class="pill" disabled={busy}>Create</button>
          </form>
        {/if}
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
        {:else}<strong>No rooms yet</strong>{/if}
      </header>
      <section class="messages" aria-label="Messages" bind:this={scroll} data-channel={channel}>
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
                {#if msg.held}<p class="muted">waiting for key</p>
                {:else if msg.kind === "file"}<p class="file">{msg.text}</p>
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
          <div class="composer-actions"><span>↵ send · ⇧↵ newline</span><button class="primary" disabled={!canSend || sending || !draft.trim()} onclick={send}>Send</button></div>
        </div>
      </div>
    </main>
    <aside class="people" aria-label="People and room security">
      <header><div class="tabs"><button aria-current="page">People</button><button disabled>Files</button><button disabled>Info</button></div></header>
      <section class="people-list">
        <div class="section-label">Here now · {peers.length}</div>
        {#each peers as peer (peer)}
          <div class="person"><span class="avatar">{peer[0]}</span><strong>{peer}</strong>{#if peer === $hub.state.user}<code>{active?.role || $hub.state.role}</code>{/if}</div>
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
    </aside>
  </div>
  <footer class="status"><span><i class:online={$hub.state.connected}></i> {$hub.state.connected ? "connected" : "disconnected"}</span>
    {#if $hub.state.path}<span>{$hub.state.path}</span>{/if}
    {#if $hub.state.fingerprint}<span class="fingerprint" title={$hub.state.fingerprint}>sha256 {$hub.state.fingerprint} pinned</span>{/if}
  </footer>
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
          <h1>Find a hub</h1>
          <p>Paste an invite link or enter your hub’s address.</p>
          <form onsubmit={findHub}>
            <label>Invite link or address <input bind:value={input} placeholder="bch://join?… or tls://home.lan:7777" spellcheck="false" required /></label>
            <div class="setup-actions"><button class="primary" disabled={busy || !input.trim()}>Continue</button></div>
          </form>
        {/if}
      {/if}
      {#if error || $hub.error}<p class="error" role="alert">{error || $hub.error}</p>{/if}
    </section>
  </main>
{/if}
