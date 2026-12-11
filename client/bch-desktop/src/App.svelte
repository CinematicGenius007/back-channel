<script lang="ts">
  import Sidebar from "./lib/Sidebar.svelte";
  import MessageList from "./lib/MessageList.svelte";
  import { packs, loadPacks, applyAppearance } from "./packs";
  import Composer from "./lib/Composer.svelte";
  import RightPanel from "./lib/RightPanel.svelte";
  import Setup from "./lib/Setup.svelte";
  import Sheet from "./lib/Sheet.svelte";
  import Settings from "./lib/Settings.svelte";
  import { onMount, tick } from "svelte";
  import { invoke } from "@tauri-apps/api/core";
  import { listen } from "@tauri-apps/api/event";
  import { getCurrentWebview } from "@tauri-apps/api/webview";
  import { getCurrentWindow, LogicalSize } from "@tauri-apps/api/window";
  import { hub, mergeMessages, receive } from "./hub";
  import type { Channel, HubEvent, Message } from "./hub";

  type Preview = { address: string; fingerprint: string };
  const tabs = ["People", "Files", "Info"] as const;
  const mac = /Mac/.test(navigator.platform);
  const timeFormat = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit" });

  let configured = $state<string | null>(null);
  let settings = $state(false);
  let switching = $state(false);
  let popChannel = $state("");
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
  let drafts = $state<Record<string, string>>({});
  let replyTarget = $state<{ channel: string; uid?: string; id: number } | null>(null);
  let sending = $state(false);
  let sheet = $state<{ kind: "room" | "invite" | "verify" | "dm"; room: string; peer: string }>();
  let tab = $state<(typeof tabs)[number]>("People");
  let fingerprint = $state("");
  let lan = $state<string[]>([]);
  let inviteMode = $state(false);
  let dragging = $state(false);
  let transferring = $state(false);
  let lastTyping = -Infinity;
  let scroll = $state<HTMLElement>();
  let composer = $state<{ focus: () => void }>();
  let now = $state(Date.now());
  let startupFailed = $state(false);

  const active = $derived(popChannel ? $hub.channels.find((room) => room.name === popChannel) :
    ($hub.channels.find((room) => room.name === selected) ?? $hub.channels.find((room) => room.default) ?? $hub.channels[0]));
  const sessionUser = $derived($hub.state.user);
  const channelUid = $derived(active?.uid);
  const channel = $derived(active?.name ?? "");
  const draftKey = $derived(JSON.stringify([channel, channelUid]));
  const draft = $derived(drafts[draftKey] ?? "");
  const messages = $derived($hub.messages.get(channel) ?? []);
  const visibleMessages = $derived.by(() => {
    const expire = active?.expire ?? 0;
    if (!expire) return messages;
    const cutoff = Math.max(now, Date.now()) - expire * 1000;
    return messages.filter((msg) => !(msg.ts > 0 && msg.ts < cutoff));
  });
  const roomFiles = $derived(visibleMessages.filter(({ kind }) => kind === "file").reverse());
  const peers = $derived($hub.presence.get(channel) ?? []);
  const typers = $derived([...($hub.typing.get(channel) ?? [])]);
  const account = $derived(!switching && Boolean(configured) && $hub.needsSignIn);
  const main = $derived(!switching && Boolean(configured) && !account && ($hub.state.connected || $hub.channels.length > 0));
  const hubName = $derived((configured || preview?.address || "").replace(/^tls:\/\//, ""));
  const canSend = $derived(Boolean(active && $hub.state.connected && !active.readonly));
  const canReply = $derived(canSend && $hub.state.replies);
  const replyTo = $derived.by(() => {
    if (!canReply || !replyTarget || replyTarget.channel !== channel || replyTarget.uid !== channelUid) return undefined;
    return visibleMessages.find((msg) => msg.id === replyTarget!.id && msg.kind === "msg" && !msg.held);
  });
  const isLink = $derived(inviteMode || /^['"<>]*bch:\/\//i.test(input.trim()));
  const findingHub = $derived((configured === "" || switching) && step === 1 && !startupFailed);
  const canInvite = $derived(Boolean(active && active.kind !== "dm" && $hub.state.connected &&
    (["mod", "admin", "owner"].includes(active.role ?? "") || ["admin", "owner"].includes($hub.state.role))));

  let resize = Promise.resolve();
  $effect(() => {
    const expanded = main || settings;
    if (getCurrentWindow().label !== "main") return;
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

  $effect(() => {
    if (main) void invoke("extension_active", { ch: channel }).catch((err) => { error = String(err); });
  });

  onMount(() => {
    let stopped = false;
    const packSubscription = listen("desktop://packs", () => void loadPacks());
    void packSubscription.then(() => loadPacks(), (err) => { error = String(err); });
    const themeSubscription = listen<string>("desktop://theme", ({ payload }) => applyTheme(payload));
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
      if (stopped) return;
      const startup = await invoke<{ hub: string; channel: string | null; events: HubEvent[]; theme: string }>("start_events");
      if (stopped) return;
      popChannel = startup.channel ?? "";
      configured = startup.hub;
      if (popChannel) startup.events.forEach(receive);
      applyTheme(startup.theme);
    }).catch((err) => {
      startupFailed = true;
      error = String(err);
    });
    return () => {
      stopped = true;
      void subscription.then((unlisten) => unlisten(), () => {});
      void packSubscription.then((unlisten) => unlisten(), () => {});
      void themeSubscription.then((unlisten) => unlisten(), () => {});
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

  $effect(() => {
    void channel;
    void channelUid;
    replyTarget = null;
  });

  $effect(() => {
    const expire = active?.expire ?? 0;
    if (!expire) return;
    const current = Math.max(now, Date.now());
    let next = Infinity;
    for (const msg of visibleMessages) {
      if (msg.ts > 0) {
        const at = msg.ts + expire * 1000;
        if (at < next) next = at;
      }
    }
    if (!Number.isFinite(next)) return;
    const delay = Math.min(Math.max(next - current + 50, 50), 2_147_483_647);
    const timer = setTimeout(() => { now = Date.now(); }, delay);
    return () => clearTimeout(timer);
  });

  $effect.pre(() => {
    const name = channel;
    const count = visibleMessages.length;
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
      if (switching) { drafts = {}; selected = ""; }
      switching = false;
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


  function startReply(msg: Message) {
    if (!canReply || msg.kind !== "msg" || msg.id <= 0 || msg.held) return;
    replyTarget = { channel, uid: channelUid, id: msg.id };
    composer?.focus();
  }

  async function send() {
    const key = draftKey;
    const text = draft;
    const re = replyTo?.id ?? 0;
    if (!canSend || !text.trim() || sending) return;
    sending = true;
    error = "";
    try {
      await invoke("send", { ch: channel, text, ...(re ? { re } : {}) });
      if (drafts[key] === text) delete drafts[key];
      if (re && replyTarget?.id === re) replyTarget = null;
    } catch (err) {
      error = String(err);
    } finally {
      sending = false;
    }
  }

  function composerKey(event: KeyboardEvent) {
    if (event.isComposing || !canSend) return;
    if (event.key === "Escape" && replyTo) {
      event.preventDefault();
      replyTarget = null;
      return;
    }
    if (event.key === "Enter" && !event.shiftKey) {
      event.preventDefault();
      void send();
    } else if ((event.key.length === 1 && !event.ctrlKey && !event.metaKey || event.key === "Backspace" || event.key === "Enter")
      && performance.now() - lastTyping >= 3000) {
      lastTyping = performance.now();
      void invoke("typing", { ch: channel }).catch(() => {});
    }
  }

  function openSheet(kind: NonNullable<typeof sheet>["kind"], peer = "") {
    error = "";
    sheet = { kind, room: channel, peer };
  }

  async function transfer(command: string, args: Record<string, unknown>) {
    if (transferring) return;
    transferring = true;
    error = "";
    try { await invoke(command, args); }
    catch (err) { error = String(err); }
    finally { transferring = false; }
  }

  let appearance = $state("system");
  function applyTheme(theme: string) { appearance = theme || "system"; }
  $effect(() => applyAppearance(appearance, $packs));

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

{#if mac && !popChannel}
  <div class="titlebar" data-tauri-drag-region>
    <strong data-tauri-drag-region>{main ? "backchannel" : "Welcome to backchannel"}</strong>
    {#if main && active}<span data-tauri-drag-region>— {roomLabel(active)} on {hubName}</span>{/if}
  </div>
{/if}

{#if settings}
  <Settings {hubName} {fingerprint} close={() => settings = false}
    switchHub={() => { settings = false; switching = true; step = 1; input = ""; preview = undefined; invite = ""; }}
    signOut={async () => { await invoke("sign_out"); drafts = {}; selected = ""; settings = false; }} />
{:else if main}
  <div class="workspace" class:popout={popChannel}>
    {#if !popChannel}<Sidebar {hubName} {channel} {roomLabel} select={(name) => selected = name} newRoom={() => openSheet("room")} newDm={() => openSheet("dm")} settings={() => settings = true} />{/if}
    <main class="room-view">
      <header class="room-header">
        {#if active}
          {#if popChannel}<span class="avatar">{roomLabel(active)[0]}</span>{/if}
          <div><strong>{roomLabel(active)}</strong>
            {#if active.e2e}<span class="badge">e2e · epoch {active.epoch ?? 0}</span>{/if}
            {#if active.topic}<small>{active.topic}</small>{:else if popChannel}<small>{peers.includes(roomLabel(active)) ? "Online" : "Offline"}</small>{/if}
          </div>
          <div class="header-actions">
            {#if !popChannel}
              <button class="pill" onclick={() => tab = "Files"}>Files</button>
              {#if active.kind === "dm"}<button class="pill" onclick={() => void perform(() => invoke("pop_out", { ch: channel, title: roomLabel(active!) }))}>Pop out</button>{/if}
            {/if}
            {#if active.e2e}<button class="pill" disabled={!$hub.state.connected} onclick={() => openSheet("verify")}>Verify</button>{/if}
          </div>
        {:else}<strong>No rooms yet</strong>{/if}
      </header>
    <MessageList messages={visibleMessages} {channel} {dragging} {canReply} reply={startReply} {fileCard} bind:scroll />
    <Composer bind:this={composer} {typers} {error} gap={$hub.historyGaps.get(channel) ?? ""} {replyTo} cancelReply={() => replyTarget = null} {draft} setDraft={(text) => drafts[draftKey] = text} {canSend} {transferring} {sending} placeholder={active ? `Message ${roomLabel(active)}${active.e2e ? " · encrypted" : ""}` : "Select a room"} {composerKey} {send} attach={() => void transfer("attach", { ch: channel })} />
    </main>
    {#if !popChannel}<RightPanel {tab} setTab={(item) => tab = item} {active} {roomLabel} {roomFiles} {peers} {fingerprint} {canInvite} {openSheet} {fileCard} />{/if}
  </div>
  {#if !popChannel}<footer class="status"><span><i class:online={$hub.state.connected}></i> {$hub.state.connected ? "connected" : "disconnected"}</span>
    {#if $hub.state.path}<span>{$hub.state.path}</span>{/if}
    {#if $hub.state.fingerprint}<span class="fingerprint" title={$hub.state.fingerprint}>sha256 {$hub.state.fingerprint} pinned</span>{/if}
  </footer>{/if}
  {#if sheet}
    <Sheet sheet={sheet.kind} sheetRoom={sheet.room} initialPeer={sheet.peer} {hubName} {sessionUser} {fingerprint}
      select={(name) => selected = name} close={() => sheet = undefined} />
  {/if}
{:else}
  <Setup {startupFailed} {switching} {configured} {account} {step} bind:input {preview} {invite} bind:register bind:username bind:password {busy} {error} {lan} bind:inviteMode {hubName} {authenticate} {trustHub} {findHub} back={() => { step = 1; error = ""; }} cancelSwitch={() => { switching = false; step = 1; }} onSettings={() => settings = true} />
{/if}
