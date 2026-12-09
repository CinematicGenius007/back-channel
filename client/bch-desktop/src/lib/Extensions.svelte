<script lang="ts">
  import { onMount } from "svelte";
  import { invoke } from "@tauri-apps/api/core";

  type Entry = { id: string; pin: { disabled?: boolean; version: string }; status: string; log: string };
  type Review = {
    ticket: number;
    manifest: { id: string; name: string; version: string; capabilities: string[] };
    commit: string;
    argv: string[];
    added: string[];
    removed: string[];
  };
  let entries = $state<Entry[]>([]);
  let review = $state<Review | null>(null);
  let confirmed = $state(false);
  let source = $state("");
  let busy = $state(false);
  let error = $state("");
  let mounted = true;
  const refresh = async () => { entries = await invoke<Entry[]>("list_extensions"); };
  const finish = (item: Review, install: boolean) =>
    invoke("finish_extension_review", { ticket: item.ticket, install, confirmAdded: confirmed });

  onMount(() => {
    void run(refresh);
    return () => {
      mounted = false;
      if (review) void finish(review, false).catch(() => {});
    };
  });

  async function run(action: () => Promise<void>) {
    if (busy) return;
    busy = true;
    error = "";
    try { await action(); }
    catch (err) { error = String(err); }
    finally { busy = false; }
  }

  function inspect(args: { git?: string; update?: string } = {}) {
    void run(async () => {
      const item = await invoke<Review | null>("review_extension", args);
      confirmed = false;
      if (mounted) review = item;
      else if (item) await finish(item, false);
    });
  }

  function complete(install: boolean) {
    void run(async () => {
      if (!review) return;
      const item = review;
      review = null;
      await finish(item, install);
      await refresh();
    });
  }

  function change(id: string, disabled?: boolean) {
    void run(async () => {
      await invoke("change_extension", { id, disabled });
      await refresh();
    });
  }

  function describe(cap: string): string {
    if (cap === "commands") return "Add slash commands to the composer";
    if (cap === "files") return "List visible file message IDs in the current channel";
    if (cap === "transport") return "Suggest addresses for connections secured by the hub fingerprint";
    if (cap === "ui:panel") return "Reserve access to an extension panel (no panel opens today)";
    const [op, target] = cap.split(":");
    if (op === "read") return target === "*"
      ? "Read live text in ordinary channels"
      : `Read live text in ${target}, including decrypted text`;
    return target === "*" ? "Send text to available channels" : `Send text to ${target}`;
  }

  function modal(node: HTMLDialogElement) { node.showModal(); }
</script>

<button class="pill" disabled={busy} onclick={() => inspect()}>Add from folder…</button>
<form onsubmit={(event) => { event.preventDefault(); inspect({ git: source.trim() }); }}>
  <label>Git source <input bind:value={source} placeholder="github.com/owner/repo@ref" required disabled={busy} /></label>
  <button class="pill" disabled={busy || !source.trim()}>Add from Git…</button>
</form>
<button class="pill" disabled={busy} onclick={() => void run(refresh)}>Refresh status and logs</button>
{#if error}<p class="error" role="alert">{error}</p>{/if}
{#if busy}<p role="status">Working…</p>{/if}
{#each entries as entry (entry.id)}
  <div class="settings-key">
    <div><b>{entry.id}</b><small>{entry.pin.version} · {entry.status}</small></div>
    <div>
      <button class="pill" disabled={busy} onclick={() => change(entry.id, !entry.pin.disabled)}>
        {entry.pin.disabled ? "Enable" : "Disable"}
      </button>
      <button class="pill" disabled={busy} onclick={() => inspect({ update: entry.id })}>Update…</button>
      <button class="pill" disabled={busy} onclick={() => change(entry.id)}>Remove</button>
    </div>
    <details><summary>Log</summary><pre>{entry.log || "No log entries."}</pre></details>
  </div>
{:else}
  <p>No extensions installed.</p>
{/each}

{#if review}
  <dialog class="sheet" use:modal aria-labelledby="extension-review-title" oncancel={(event) => {
    event.preventDefault();
    complete(false);
  }}>
    <h2 id="extension-review-title">{review.manifest.name} · {review.manifest.version}</h2>
    <p>This extension runs with your own rights. This is not a sandbox.</p>
    {#if review.commit}<p>Git commit <code>{review.commit}</code></p>{/if}
    <p>Command and arguments</p>
    {#if review.argv.length}<pre>{JSON.stringify(review.argv, null, 2)}</pre>
    {:else}<p>No command for this platform.</p>{/if}
    <ul>{#each review.manifest.capabilities as cap}<li>{describe(cap)}</li>{:else}<li>No capabilities requested</li>{/each}</ul>
    {#each review.added as cap}<p>Added: {describe(cap)}</p>{/each}
    {#each review.removed as cap}<p>Removed: {describe(cap)}</p>{/each}
    {#if review.added.length}
      <label><input type="checkbox" bind:checked={confirmed} /> Allow the added capabilities</label>
    {/if}
    <button class="pill" onclick={() => complete(false)}>Cancel</button>
    <button class="pill" disabled={review.added.length > 0 && !confirmed} onclick={() => complete(true)}>Approve installation</button>
  </dialog>
{/if}

<style>
  pre { white-space: pre-wrap; overflow-wrap: anywhere; max-height: 16rem; overflow: auto; }
  dialog { max-height: 85vh; overflow: auto; }
</style>
