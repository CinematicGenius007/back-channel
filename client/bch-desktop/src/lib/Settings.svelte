<script lang="ts">
  import { Channel, invoke } from "@tauri-apps/api/core";
  import Extensions from "./Extensions.svelte";
  import Packs from "./Packs.svelte";
  import { packs } from "../packs";
  import { hub } from "../hub";

  const sections = ["General", "Account", "Hubs", "Appearance", "Packs", "Extensions", "Notifications", "Clipboard", "Devices & keys", "Advanced"] as const;
  type Section = (typeof sections)[number];
  type Info = { device: string; theme: string; notifications: boolean; clip_sync: boolean; data_folder: string; secrets_backend: string };
  type Backup = { enabled: boolean; sync_enabled: boolean; revision: number };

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
  let clipSync = $state(false);
  let busy = $state(false);
  let error = $state("");
  let status = $state("");
  let oldPassword = $state("");
  let newPassword = $state("");
  let repeat = $state("");
  let keep = $state(false);
  let signingKey = $state("");
  let backup = $state<Backup>();
  let backupError = $state("");
  let recoveryCode = $state("");
  let restoreCode = $state("");
  let restoring = $state(false);
  let enabling = $state(false);

  $effect(() => {
    let active = true;
    void invoke<Info>("settings_info").then((result) => {
      if (!active) return;
      info = result;
      device = result.device;
      theme = result.theme || "system";
      notifications = result.notifications;
      clipSync = result.clip_sync;
    }).catch((err) => { if (active) error = String(err); });
    return () => { active = false; };
  });

  $effect(() => {
    if (section !== "Devices & keys" || !$hub.state.connected || $hub.state.role === "guest") return;
    let active = true;
    backup = undefined;
    backupError = "";
    void invoke<Backup>("key_backup_status").then((result) => {
      if (active) backup = result;
    }).catch((err) => { if (active) backupError = String(err); });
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

  async function run(action: () => Promise<void | string>, message = "") {
    if (busy) return;
    busy = true;
    error = "";
    status = "";
    try { status = (await action()) ?? message; }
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

  function saveClipboard(enabled: boolean) {
    void run(async () => {
      await invoke("set_clipboard_sync", { enabled });
      clipSync = enabled;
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

  function exportAccount() {
    void run(async () => {
      const saved = await invoke<string | null>("export_account");
      return saved ? `Account export saved to ${saved}` : "";
    });
  }

  function shareKeys(ch: string, rotate: boolean) {
    if (rotate && !window.confirm(`Rotate the key for ${ch}?`)) return;
    void run(async () => {
      await invoke("share_keys", { ch, rotate });
      keys = await invoke("key_status");
    }, rotate ? "New key shared with online devices" : "Key shared with online devices");
  }

  function enableBackup() {
    void run(async () => {
      enabling = true;
      const recovery = new Channel<string>((code) => { recoveryCode = code; });
      try {
        await invoke("key_backup_enable", { recovery });
      } finally {
        enabling = false;
        await refreshBackup();
      }
    });
  }

  async function refreshBackup() {
    backupError = "";
    try { backup = await invoke<Backup>("key_backup_status"); }
    catch (err) { backup = undefined; backupError = String(err); }
  }

  function restoreBackup(event: SubmitEvent) {
    event.preventDefault();
    void run(async () => {
      const code = restoreCode;
      restoreCode = "";
      await invoke("key_backup_restore", { code });
      restoring = false;
      await refreshBackup();
    }, "Channel keys restored");
  }

  function disableBackup() {
    if (!window.confirm("Delete the encrypted key backup from this hub?")) return;
    void run(async () => {
      await invoke("key_backup_disable");
      restoring = false;
      restoreCode = "";
      await refreshBackup();
    }, "Key backup deleted");
  }
</script>

<div class="settings-screen">
  <nav aria-label="Settings sections">
    <h2>Settings</h2>
    {#each sections as item}
      <button class="room" class:current={section === item} aria-current={section === item ? "page" : undefined}
        disabled={enabling} onclick={() => {
          if (item !== section) { recoveryCode = restoreCode = ""; restoring = false; }
          section = item; error = status = "";
        }}>{item}</button>
    {/each}
  </nav>
  <main class="settings-content">
    <header><h1>{section}</h1><button class="pill" disabled={enabling} onclick={close}>Done</button></header>
    {#if section === "General"}
      <form onsubmit={(event) => { event.preventDefault(); void run(() => invoke("set_device_name", { device }), "Device name saved"); }}>
        <label>Device name <input bind:value={device} disabled={busy || !info || !$hub.needsSignIn && Boolean($hub.state.user)} required /></label>
        {#if !$hub.needsSignIn && $hub.state.user}<small>Sign out to change the device name.</small>{/if}
        <button class="primary" disabled={busy || !info || !$hub.needsSignIn && Boolean($hub.state.user) || !device.trim()}>Save</button>
      </form>
    {:else if section === "Account"}
      {#if $hub.state.connected}
        <div class="account-info">{#each account as line}<div>{line}</div>{/each}</div>
        {#if $hub.state.role !== "guest"}
          <h3>Account export</h3>
          <p>The signed ZIP contains your account details, including your password hash, and the messages and files the hub still keeps for you. Keep it private.</p>
          <button class="pill" disabled={busy} onclick={exportAccount}>Export account…</button>
        {/if}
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
      <label><input type="checkbox" checked={clipSync} disabled={!info || busy}
        onchange={(event) => {
          const enabled = event.currentTarget.checked;
          event.currentTarget.checked = clipSync;
          saveClipboard(enabled);
        }} /> Sync clipboard</label>
      <small>Sync clipboard text with your other devices on this hub. The hub can read what you send.</small>
      <div>
        <button class="pill" disabled={busy || !$hub.state.connected}
          onclick={() => void run(() => invoke("push_clipboard"))}>Push once</button>
        <button class="pill" disabled={busy || !$hub.clipboard.pending}
          onclick={() => void run(() => invoke("pull_clipboard"))}>Pull last received</button>
      </div>
      {#if $hub.clipboard.status}<small role="status">{$hub.clipboard.status}</small>{/if}
    {:else if section === "Devices & keys"}
      <dl><dt>This device’s fingerprint</dt><dd><code>{fingerprint || "Unavailable"}</code></dd></dl>
      <div class="settings-key">
        <div>
          <b>Encrypted key backup</b>
          {#if !$hub.state.connected}<small>Connect to the hub to manage backup.</small>
          {:else if $hub.state.role === "guest"}<small>Sign in with an account to use key backup.</small>
          {:else if backupError}<small>{backupError}</small>
          {:else if backup?.enabled}
            <small>Revision {backup.revision} · {backup.sync_enabled ? "Sync enabled on this device" : "Restore to enable sync on this device"}</small>
          {:else if backup}<small>Off</small>
          {:else}<small>Checking backup…</small>{/if}
        </div>
        {#if $hub.state.connected && $hub.state.role !== "guest"}
          <div>
            <button class="pill" disabled={busy} onclick={() => void run(refreshBackup)}>Check status</button>
            {#if backup?.enabled}
              <button class="pill" disabled={busy || !!recoveryCode} onclick={() => { restoring = true; }}>Restore</button>
              <button class="pill" disabled={busy || !!recoveryCode} onclick={disableBackup}>Turn off</button>
            {:else if backup}
              <button class="pill" disabled={busy || !!recoveryCode} onclick={enableBackup}>Turn on</button>
            {/if}
          </div>
        {/if}
      </div>
      {#if recoveryCode}
        <dl><dt>Save this recovery code. It is shown once.</dt><dd><code>{recoveryCode}</code></dd></dl>
        <button class="pill" disabled={busy} onclick={() => void run(() => invoke("copy_recovery_code", { code: recoveryCode }), "Recovery code copied")}>Copy code</button>
        <button class="pill" disabled={busy} onclick={() => { recoveryCode = ""; status = ""; }}>Hide code</button>
      {/if}
      {#if restoring && $hub.state.connected && backup?.enabled}
        <form onsubmit={restoreBackup}>
          <label>Recovery code <input type="password" bind:value={restoreCode} autocomplete="off" spellcheck={false} required /></label>
          <div>
            <button class="primary" disabled={busy || !restoreCode.trim()}>Restore keys</button>
            <button class="pill" type="button" disabled={busy} onclick={() => { restoreCode = ""; restoring = false; }}>Cancel</button>
          </div>
        </form>
      {/if}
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
