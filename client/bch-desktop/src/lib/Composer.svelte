<script lang="ts">
  import { hub } from "../hub";
  let { typers, error, draft, setDraft, canSend, transferring, sending, placeholder, composerKey, send, attach }: { typers: string[]; error: string; draft: string; setDraft: (text: string) => void; canSend: boolean; transferring: boolean; sending: boolean; placeholder: string; composerKey: (event: KeyboardEvent) => void; send: () => void; attach: () => void } = $props();
</script>

<div class="composer-area">
        <div class="typing" aria-live="polite">{#if typers.length}{typers.join(", ")} {typers.length === 1 ? "is" : "are"} typing…{/if}</div>
        {#if error || $hub.error}<p class="error" role="alert">{error || $hub.error}</p>{/if}
        <div class="composer">
          <textarea aria-label="Message" {placeholder} bind:value={() => draft, setDraft} onkeydown={composerKey} disabled={!canSend}></textarea>
          <div class="composer-actions"><button class="link attach" disabled={!canSend || transferring} onclick={attach}>{transferring ? "Transferring…" : "Attach"}</button><span>↵ send · ⇧↵ newline</span><button class="primary" disabled={!canSend || sending || !draft.trim()} onclick={send}>Send</button></div>
        </div>
      </div>
