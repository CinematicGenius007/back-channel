<script lang="ts">
  import { nickColor } from "../packs";
  import { hub } from "../hub";
  import type { Channel, Message } from "../hub";
  import type { Snippet } from "svelte";
  const tabs = ["People", "Files", "Info"] as const;
  let { tab, setTab, active, roomLabel, roomFiles, peers, fingerprint, canInvite, openSheet, fileCard }: { tab: "People" | "Files" | "Info"; setTab: (item: "People" | "Files" | "Info") => void; active?: Channel; roomLabel: (room: Channel) => string; roomFiles: Message[]; peers: string[]; fingerprint: string; canInvite: boolean; openSheet: (kind: "invite" | "verify", peer?: string) => void; fileCard: Snippet<[Message, boolean]> } = $props();
</script>

<aside class="people" aria-label="People and room security">
      <header><div class="tabs">{#each tabs as item}<button aria-current={tab === item ? "page" : undefined} onclick={() => setTab(item)}>{item}</button>{/each}</div></header>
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
          <div class="person"><span class="avatar">{peer[0]}</span><strong style:--nick={nickColor(peer)}>{peer}</strong>{#if active && $hub.bots.get(active.name)?.includes(peer)}<span class="bot-tag">bot</span>{/if}{#if peer === $hub.state.user}<code>{active?.role || $hub.state.role}</code>{:else if active?.e2e}<button class="link" onclick={() => openSheet("verify", peer)}>Verify</button>{/if}</div>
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
