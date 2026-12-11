<script lang="ts">
  import { onDestroy } from "svelte";
  import { invoke } from "@tauri-apps/api/core";
  import { packs, packError, type Manifest } from "../packs";

  type Review = { ticket: number; manifest: Manifest; commit: string };
  let review = $state<Review | null>(null);
  let source = $state("");
  let busy = $state(false);
  let error = $state("");
  let status = $state("");
  let mounted = true;

  onDestroy(() => {
    mounted = false;
    if (review && !busy) void finish(review, false).catch(() => {});
  });

  function modal(node: HTMLDialogElement) { node.showModal(); }
  const finish = (item: Review, install: boolean) =>
    invoke("finish_pack_review", { ticket: item.ticket, install });

  async function run(action: () => Promise<void>) {
    if (busy) return;
    busy = true;
    error = status = "";
    try { await action(); }
    catch (err) { error = String(err); }
    finally { busy = false; }
  }

  function inspect(args: { git?: string; update?: string } = {}) {
    void run(async () => {
      const item = await invoke<Review | null>("review_pack", args);
      if (mounted) review = item;
      else if (item) await finish(item, false);
    });
  }

  function confirm(install: boolean) {
    void run(async () => {
      if (!review) return;
      const item = review;
      review = null;
      await finish(item, install);
      if (install) status = `Installed ${item.manifest.id}`;
    });
  }
</script>

<button class="pill" disabled={busy} onclick={() => inspect()}>Add from folder…</button>
<form onsubmit={(event) => { event.preventDefault(); inspect({ git: source.trim() }); }}>
  <label>Git source <input bind:value={source} placeholder="github.com/owner/repo@ref" required disabled={busy} /></label>
  <button class="pill" disabled={busy || !source.trim()}>Add from git…</button>
</form>
{#if error || $packError}<p class="error" role="alert">{error || $packError}</p>{/if}
{#if busy || status}<p role="status">{busy ? "Working…" : status}</p>{/if}
{#each $packs as pack (pack.id)}
  <div class="settings-key">
    <div><b>{pack.manifest?.name ?? pack.id}</b><small>{pack.id} · {pack.pin.version}</small>
      {#if pack.error}<p class="error">{pack.error}</p>{/if}
    </div>
    <div>
      {#if pack.content?.preset.typing}
        <button class="pill" disabled={busy} onclick={() => void run(async () => {
          await invoke("apply_pack_preset", { id: pack.id });
          status = "Typing preference applied";
        })}>Apply preset</button>
      {/if}
      {#if pack.pin.source !== "local"}
        <button class="pill" disabled={busy} onclick={() => inspect({ update: pack.id })}>Update…</button>
      {/if}
      <button class="pill" disabled={busy} onclick={() => void run(async () => {
        await invoke("remove_pack", { id: pack.id });
        status = `Removed ${pack.id}`;
      })}>Remove</button>
    </div>
  </div>
{:else}
  {#if !$packError}<p>No packs installed.</p>{/if}
{/each}

{#if review}
  <dialog class="sheet" use:modal aria-labelledby="pack-review-title" oncancel={(event) => {
    event.preventDefault();
    confirm(false);
  }}>
    <h2 id="pack-review-title">Install {review.manifest.name}?</h2>
    <p>{review.manifest.id} · {review.manifest.version} · {review.manifest.kinds.join(", ")}</p>
    {#if review.commit}<p>Commit <code>{review.commit}</code></p>{/if}
    <ul class="pack-files">
      <li><code>pack.json</code></li>
      {#each review.manifest.files as name}<li><code>{name}</code></li>{/each}
    </ul>
    <div class="sheet-actions">
      <button class="pill" onclick={() => confirm(false)}>Cancel</button>
      <button class="primary" onclick={() => confirm(true)}>Install pack</button>
    </div>
  </dialog>
{/if}
