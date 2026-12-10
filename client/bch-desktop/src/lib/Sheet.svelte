<script lang="ts">
  import { onMount } from "svelte";
  import { invoke } from "@tauri-apps/api/core";
  import { hub } from "../hub";

  type Device = { user: string; device: string; fingerprint: string };
  let { sheet, sheetRoom, initialPeer, hubName, sessionUser, fingerprint, select, close }: {
    sheet: "room" | "invite" | "verify" | "dm"; sheetRoom: string; initialPeer: string;
    hubName: string; sessionUser: string; fingerprint: string;
    select: (channel: string) => void; close: () => void;
  } = $props();

  let dmTarget = $state("");
  let busy = $state(false);
  let error = $state("");
  let roomName = $state("");
  let encrypted = $state(false);
  let peerStorage = $state(false);
  let inviteLink = $state("");
  let inviteRole = $state("member");
  let inviteUses = $state("1");
  let inviteHours = $state("72");
  let allowSignup = $state(true);
  let copied = $state(false);
  let peerName = $state("");
  let devices = $state<Device[]>();

  onMount(() => {
    peerName = initialPeer;
    if (peerName) lookupPeer();
  });

  function modal(node: HTMLDialogElement) { node.showModal(); }
  function focusInput(node: HTMLInputElement) { node.focus(); }

  async function perform(action: () => Promise<void>) {
    if (busy) return;
    busy = true;
    error = "";
    hub.update((model) => ({ ...model, error: "" }));
    try { await action(); }
    catch (err) { error = String(err); }
    finally { busy = false; }
  }

  function createRoom(event: SubmitEvent) {
    event.preventDefault();
    void perform(async () => {
      const name = roomName.trim().toLowerCase();
      await invoke("create_channel", { name, encrypted, peerStorage });
      select(name);
      close();
    });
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

  function newDm(event: SubmitEvent) {
    event.preventDefault();
    void perform(async () => {
      select(await invoke<string>("open_dm", { target: dmTarget.trim() }));
      close();
    });
  }

</script>

<dialog class="sheet" use:modal aria-labelledby="sheet-title" oncancel={(event) => {
  event.preventDefault();
  if (!busy) close();
}}>
  {#if sheet === "room"}
    <h2 id="sheet-title">Make a room on {hubName}</h2>
    <p>You become its owner.</p>
    <form onsubmit={createRoom}>
      <label>Name<input bind:value={roomName} use:focusInput placeholder="incident-0412" required maxlength="32" /><small>1–32 characters using letters, digits, dashes or underscores.</small></label>
      <label class="sheet-row"><span>End-to-end encrypted<small>Encryption is set when the room is created.</small></span><input type="checkbox" bind:checked={encrypted} /></label>
      <label class="sheet-row"><span>Peer storage<small>Member devices keep messages and files.</small></span><input type="checkbox" bind:checked={peerStorage} /></label>
      <div class="sheet-actions"><button type="button" class="pill" disabled={busy} onclick={close}>Cancel</button><button class="primary" disabled={busy || !roomName.trim()}>Create room</button></div>
    </form>
  {:else if sheet === "dm"}
    <h2 id="sheet-title">New DM</h2>
    <form onsubmit={newDm}>
      <label>Username or DM link <input bind:value={dmTarget} use:focusInput required /></label>
      <small>Enter the username of someone who shares a room with you, or paste a DM link.</small>
      <div class="sheet-actions"><button type="button" class="pill" disabled={busy} onclick={close}>Cancel</button><button class="primary" disabled={busy}>Open DM</button></div>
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
      <div class="sheet-actions"><button type="button" class="pill" disabled={busy} onclick={close}>{inviteLink ? "Done" : "Cancel"}</button><button class="primary" disabled={busy}>{inviteLink ? "New link" : "Create invite"}</button></div>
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
    <div class="sheet-actions"><button class="primary" disabled={busy} onclick={close}>Done</button></div>
  {/if}
  {#if error || $hub.error}<p class="error" role="alert">{error || $hub.error}</p>{/if}
</dialog>
