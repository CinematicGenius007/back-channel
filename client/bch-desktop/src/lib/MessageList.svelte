<script lang="ts">
  import { nickColor } from "../packs";
  import { hub } from "../hub";
  import type { Message } from "../hub";
  import type { Snippet } from "svelte";
  const dayFormat = new Intl.DateTimeFormat(undefined, { dateStyle: "medium" });
  const timeFormat = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit" });
  let { messages, channel, dragging, fileCard, scroll = $bindable() }: { messages: Message[]; channel: string; dragging: boolean; fileCard: Snippet<[Message, boolean]>; scroll?: HTMLElement } = $props();
</script>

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
              <div><strong class:own={msg.from === $hub.state.user} style:--nick={nickColor(msg.from)}>{msg.from}</strong>{#if msg.bot} <span class="bot-tag">bot</span>{/if}
                {#if msg.kind === "file"}{@render fileCard(msg, false)}
                {:else if msg.held}<p class="muted">waiting for key</p>
                {:else}<p>{msg.text}</p>{/if}
              </div>
            </article>
          {/if}
        {/each}
      </section>
