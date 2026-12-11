<script lang="ts">
  import { hub } from "../hub";
  import type { Channel } from "../hub";
  let jump = $state("");
  const visible = (room: Channel) => roomLabel(room).toLowerCase().includes(jump.trim().toLowerCase());
  let { hubName, channel, roomLabel, select, newRoom, newDm, settings }: { hubName: string; channel: string; roomLabel: (room: Channel) => string; select: (name: string) => void; newRoom: () => void; newDm: () => void; settings: () => void } = $props();
</script>

<aside class="sidebar" aria-label="Channels">
      <header class="hub">
        <span class="hub-icon">{hubName.slice(0, 2)}</span>
        <div><strong>{hubName}</strong><small><i class:online={$hub.state.connected}></i> {$hub.state.fingerprint ? "TLS 1.3 · pinned" : "Direct hub"}</small></div>
      </header>
      <div class="jump"><input aria-label="Jump to a room or buddy" placeholder="Jump to…" bind:value={jump} /></div>
      <nav>
        <div class="section-label">Rooms <button type="button" title="New room" aria-label="New room" onclick={newRoom} disabled={!$hub.state.connected}>+</button></div>
        {#each $hub.channels.filter((room) => room.kind !== "dm" && visible(room)) as room (room.name)}
          <button class="room" class:current={channel === room.name} aria-current={channel === room.name ? "page" : undefined} onclick={() => select(room.name)}>
            <span class="room-mark">#</span>{room.name}
            {#if room.e2e}<span class="room-lock" role="img" aria-label="Encrypted"></span>{/if}
          </button>
        {/each}
        <div class="section-label buddies">Buddies <button title="New DM" aria-label="New DM" onclick={newDm} disabled={!$hub.state.connected}>+</button></div>
        {#each $hub.channels.filter((room) => room.kind === "dm" && visible(room)) as room (room.name)}
          <button class="room" class:current={channel === room.name} aria-current={channel === room.name ? "page" : undefined} onclick={() => select(room.name)}>
            <i class:online={$hub.presence.get(room.name)?.includes(roomLabel(room))}></i>{roomLabel(room)}
          </button>
        {/each}
      </nav>
      <footer class="you">
        <span class="avatar">{($hub.state.user || "?")[0]}</span>
        <div><strong>{$hub.state.user}</strong><small>{$hub.state.role}</small></div>
        <button class="pill" onclick={settings}>Settings</button>
      </footer>
    </aside>
