<script lang="ts">
  import { invoke } from "@tauri-apps/api/core";
  import Extensions from "./Extensions.svelte";
  import Packs from "./Packs.svelte";
  import { packs } from "../packs";
  import { hub } from "../hub";

  const sections = ["General", "Account", "Hubs", "Appearance", "Packs", "Extensions", "Notifications", "Clipboard", "Devices & keys", "Advanced"] as const;
  type Section = (typeof sections)[number];
  type Info = { device: string; theme: string; notifications: boolean; data_folder: string; secrets_backend: string };

  let { hubName, fingerprint, close, switchHub, signOut }: {
    hubName: string; fingerprint: string; close: () => void; switchHub: () => void; signOut: () => Promise<void>;
  } = $props();
  let section = $state<Section>("General");
  let info = $state<Info>();
  let account = $state<string[]>([]);
  let keys = $state<[string, number][]>([]);
  let device = $state("");
  let theme = $state("system");
  const baseTheme = $derived(theme.split(":")[0]);
  const selectedTheme = $derived(theme.includes(":") && !$packs.some((p) => p.id === theme.split(":")[1] && p.content?.theme) ? baseTheme : theme);
  let notifications = $state(false);
  let busy = $state(false);
  let error = $state("");
  let status = $state("");
  let oldPassword = $state("");
  let newPassword = $state("");
  let repeat = $state("");
  let keep = $state(false);
  let signingKey = $state("");

  $effect(() => {
    let active = true;
    void invoke<Info>("settings_info").then((result) => {
      if (!active) return;
      info = result;
      device = result.device;
      theme = result.theme || "system";
      notifications = result.notifications;
    }).catch((err) => { if (active) error = String(err); });
    return () => { active = false; };
  });

  $effect(() => {
    const page = section;
    const connected = $hub.state.connected;
    let active = true;
    if (page === "Account" && connected) {
      void invoke<string[]>("account_info").then((result) => {
        if (active) account = result;
      }).catch((err) => { if (active) error = String(err); });
    } else if (page === "Devices & keys" && $hub.channels.length) {
      void invoke<[string, number][]>("key_status").then((result) => {
        if (active) keys = result;
      }).catch((err) => { if (active) error = String(err); });
    }
    return () => { active = false; };
  });

  async function run(action: () => Promise<void>, message = "") {
    if (busy) return;
    busy = true;
    error = "";
    status = "";
    try { await action(); status = message; }
    catch (err) { error = String(err); }
    finally { busy = false; }
  }

  function save(nextTheme: string, nextNotifications: boolean) {
    void run(async () => {
      await invoke("save_preferences", { theme: nextTheme, notifications: nextNotifications });
      theme = nextTheme;
      notifications = nextNotifications;
    });
  }

  function changePassword(event: SubmitEvent) {
    event.preventDefault();
    if (newPassword !== repeat) { error = "New passwords do not match"; return; }
    void run(async () => {
      await invoke("change_password", { old: oldPassword, new: newPassword, keep });
      oldPassword = newPassword = repeat = "";
    }, "Password changed");
  }

  function shareKeys(ch: string, rotate: boolean) {
    if (rotate && !window.confirm(`Rotate the key for ${ch}?`)) return;
    void run(async () => {
      await invoke("share_keys", { ch, rotate });
      keys = await invoke("key_status");
    }, rotate ? "New key shared with online devices" : "Key shared with online devices");
  }
</script>

<div class="settings-screen">
  <nav aria-label="Settings sections">
    <h2>Settings</h2>
    {#each sections as item}
      <button class="room" class:current={section === item} aria-current={section === item ? "page" : undefined}
        onclick={() => { section = item; error = status = ""; }}>{item}</button>
    {/each}
  </nav>
  <main class="settings-content">
    <header><h1>{section}</h1><button class="pill" onclick={close}>Done</button></header>
    {#if section === "General"}
      <form onsubmit={(event) => { event.preventDefault(); void run(() => invoke("set_device_name", { device }), "Device name saved"); }}>
        <label>Device name <input bind:value={device} disabled={busy || !info || !$hub.needsSignIn && Boolean($hub.state.user)} required /></label>
        {#if !$hub.needsSignIn && $hub.state.user}<small>Sign out to change the device name.</small>{/if}
        <button class="primary" disabled={busy || !info || !$hub.needsSignIn && Boolean($hub.state.user) || !device.trim()}>Save</button>
      </form>
    {:else if section === "Account"}
      {#if $hub.state.connected}
        <div class="account-info">{#each account as line}<div>{line}</div>{/each}</div>
        <form onsubmit={changePassword}>
          <h3>Change password</h3>
          <label>Current password <input type="password" bind:value={oldPassword} autocomplete="current-password" required /></label>
          <label>New password <input type="password" bind:value={newPassword} autocomplete="new-password" minlength="10" required /></label>
          <label>Repeat new password <input type="password" bind:value={repeat} autocomplete="new-password" minlength="10" required /></label>
          <label><input type="checkbox" bind:checked={keep} /> Keep other sessions signed in</label>
          <button class="primary" disabled={busy}>Change password</button>
        </form>
      {/if}
      {#if !$hub.needsSignIn && $hub.state.user}<button class="pill" disabled={busy} onclick={() => void run(signOut)}>Sign out</button>
      {:else}<p>Sign in to view your account.</p>{/if}
    {:else if section === "Hubs"}
      <dl>
        <dt>Current hub</dt><dd>{hubName || "No hub configured"}</dd>
        <dt>Connection path</dt><dd>{$hub.state.path || "Disconnected"}</dd>
        <dt>Certificate fingerprint</dt><dd><code>{$hub.state.fingerprint || "Unavailable"}</code></dd>
      </dl>
      <button class="pill" onclick={switchHub}>Switch hub…</button>
      <form onsubmit={(event) => {
        event.preventDefault();
        if (!window.confirm("Did the hub owner confirm that its signing key changed?")) return;
        void run(() => invoke("reset_hub_signing_key", { replacement: signingKey.trim() || null }), "Signing pin updated");
      }}>
        <label>Hub signing key <input bind:value={signingKey} placeholder="Leave empty to reset the pin" /></label>
        <button class="pill" disabled={busy || !hubName}>{signingKey.trim() ? "Replace signing pin" : "Reset signing pin"}</button>
      </form>
    {:else if section === "Appearance"}
      <label>Theme
        <select value={selectedTheme} disabled={!info || busy} onchange={(event) => save(event.currentTarget.value, notifications)}>
          <option value="system">System</option><option value="light">Light</option><option value="dark">Dark</option>
          {#each $packs.filter((pack) => pack.content?.theme) as pack (pack.id)}
            <option value={`${baseTheme}:${pack.id}`}>{pack.manifest?.name} ({pack.id})</option>
          {/each}
        </select>
      </label>
    {:else if section === "Packs"}
      <Packs />
    {:else if section === "Extensions"}
      <Extensions />
    {:else if section === "Notifications"}
      <label><input type="checkbox" checked={notifications} disabled={!info || busy}
        onchange={(event) => save(selectedTheme, event.currentTarget.checked)} /> Desktop notifications</label>
      <small>Show a notification for new messages when backchannel is unfocused.</small>
    {:else if section === "Clipboard"}
      <p>Clipboard sync is unavailable on desktop.</p>
    {:else if section === "Devices & keys"}
      <dl><dt>This device’s fingerprint</dt><dd><code>{fingerprint || "Unavailable"}</code></dd></dl>
      {#each $hub.channels.filter((room) => room.e2e) as room (room.name)}
        {@const localEpoch = keys.find(([name]) => name === room.name)?.[1]}
        <div class="settings-key">
          <div><b>{room.name}</b><small>Room epoch {room.epoch} · {localEpoch === undefined ? "Waiting for key" : `Local key epoch ${localEpoch}`}</small></div>
          <div>
            {#if room.kind === "dm" || ["mod", "admin", "owner"].includes(room.role ?? "") || ["admin", "owner"].includes($hub.state.role)}
              <button class="pill" disabled={busy || !$hub.state.connected} onclick={() => shareKeys(room.name, true)}>Rotate</button>
            {/if}
            <button class="pill" disabled={busy || !$hub.state.connected || localEpoch === undefined || localEpoch !== room.epoch} onclick={() => shareKeys(room.name, false)}>Reshare</button>
          </div>
        </div>
      {:else}<p>No encrypted channels.</p>{/each}
    {:else}
      <dl>
        <dt>Data folder</dt><dd><code>{info?.data_folder}</code></dd>
        <dt>Secrets backend</dt><dd>{info?.secrets_backend}</dd>
      </dl>
      <button class="pill" disabled={!info || busy} onclick={() => void run(() => invoke("open_data_folder"))}>Open data folder</button>
    {/if}
    {#if error}<p class="error" role="alert">{error}</p>{/if}
    {#if status}<p role="status">{status}</p>{/if}
  </main>
</div>
