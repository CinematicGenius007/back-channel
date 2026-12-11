<script lang="ts">
  import { packs } from "../packs";
  import { firstQuoteLine, hub } from "../hub";
  import type { Message } from "../hub";
  let { typers, error, gap, replyTo, cancelReply, draft, setDraft, canSend, transferring, sending, placeholder, composerKey, send, attach }: { typers: string[]; error: string; gap: string; replyTo?: Message; cancelReply: () => void; draft: string; setDraft: (text: string) => void; canSend: boolean; transferring: boolean; sending: boolean; placeholder: string; composerKey: (event: KeyboardEvent) => void; send: () => void; attach: () => void } = $props();
  let input: HTMLTextAreaElement;
  export function focus() {
    input?.focus();
  }
  const snippets = $derived.by(() => {
    const entries = new Map<string, string>();
    for (const pack of $packs) {
      for (const [name, value] of Object.entries(pack.content?.snippets ?? {})) {
        if (!entries.has(name)) entries.set(name, value);
      }
    }
    return [...entries].sort(([a], [b]) => a.localeCompare(b));
  });

  function insertSnippet(event: Event & { currentTarget: HTMLSelectElement }) {
    const value = snippets.find(([name]) => name === event.currentTarget.value)?.[1];
    if (value === undefined) return;
    event.currentTarget.value = "";
    input.setRangeText(value, input.selectionStart, input.selectionEnd, "end");
    setDraft(input.value);
    input.focus();
  }
</script>

<div class="composer-area">
        <div class="typing" aria-live="polite">{#if typers.length}{typers.join(", ")} {typers.length === 1 ? "is" : "are"} typing…{/if}</div>
        {#if error || $hub.error}<p class="error" role="alert">{error || $hub.error}</p>{/if}
        {#if gap}<p class="typing" role="status">{gap}</p>{/if}
        {#if replyTo}
          <div class="reply-banner">
            <span>Replying to <strong>{replyTo.from}</strong>: {firstQuoteLine(replyTo.text)}</span>
            <button type="button" class="link" aria-label="Cancel reply" onclick={cancelReply}>Cancel</button>
          </div>
        {/if}
        <div class="composer">
          <textarea bind:this={input} aria-label="Message" {placeholder} bind:value={() => draft, setDraft} onkeydown={composerKey} disabled={!canSend}></textarea>
          <div class="composer-actions"><button class="link attach" disabled={!canSend || transferring} onclick={attach}>{transferring ? "Transferring…" : "Attach"}</button>{#if snippets.length}
            <select aria-label="Insert snippet" disabled={!canSend} onchange={insertSnippet}>
              <option value="">Insert snippet…</option>
              {#each snippets as [name]}<option value={name}>{name}</option>{/each}
            </select>
          {/if}<span>↵ send · ⇧↵ newline</span><button class="primary" disabled={!canSend || sending || !draft.trim()} onclick={send}>Send</button></div>
        </div>
      </div>
