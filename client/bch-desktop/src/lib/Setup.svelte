<script lang="ts">
  import { hub } from "../hub";
  import SignOn from "./SignOn.svelte";
  let { startupFailed, configured, switching, account, step, input = $bindable(), preview, invite, register = $bindable(), username = $bindable(), password = $bindable(), busy, error, lan, inviteMode = $bindable(), hubName, authenticate, trustHub, findHub, back, cancelSwitch, onSettings }:
    { startupFailed: boolean; configured: string | null; switching: boolean; account: boolean; step: number; input: string; preview?: { fingerprint: string }; invite: string; register: boolean; username: string; password: string; busy: boolean; error: string; lan: string[]; inviteMode: boolean; hubName: string; authenticate: (event: SubmitEvent) => void; trustHub: () => void; findHub: (event: SubmitEvent) => void; back: () => void; cancelSwitch: () => void; onSettings: () => void } = $props();
  function focusInput(node: HTMLInputElement) { node.focus(); }
</script>
  <main class="onboarding">
    <section class="setup">
      {#if startupFailed || configured === null || (configured && !switching && !account && step !== 3)}
        <h1>backchannel</h1>
        {#if !startupFailed}<p>{configured ? `Connecting to ${hubName}…` : "Starting…"}</p>{/if}
      {:else}
        {#if !account || step === 3}
          <ol class="steps" aria-label="Setup progress">
            {#each ["Hub", "Trust", "Account"] as name, index}
              <li class:here={step === index + 1}>{step > index + 1 ? "✓" : index + 1} {name}</li>
            {/each}
          </ol>
        {/if}
        {#if account || step === 3}
          <SignOn bind:register bind:username bind:password {hubName} {busy} {invite} {authenticate} settings={onSettings} />
        {:else if step === 2 && preview}
          <h1>Is this really {hubName}?</h1>
          {#if preview.fingerprint}
            <p>Compare this fingerprint with the one from your hub operator before trusting it.</p>
            <div class="certificate"><div class="section-label">Hub certificate fingerprint · SHA-256</div><code>{preview.fingerprint}</code>
              <p>Once trusted, this fingerprint is pinned for future connections.</p>
            </div>
          {:else}
            <p>This hub uses a plain connection. There is no certificate fingerprint to compare.</p>
          {/if}
          <div class="setup-actions"><button class="link" disabled={busy} onclick={() => { back(); }}>Back</button>
            <button class="primary" disabled={busy} onclick={trustHub}>{preview.fingerprint ? "They match · Trust" : "Continue with plain connection"}</button></div>
        {:else}
          <h1>Where is your hub?</h1>
          <p>A hub is the machine everyone’s messages pass through.</p>
          {#if !inviteMode && lan.length}
            <div class="lan-hubs" aria-label="Hubs on your network">
              {#each lan as address}
                <button type="button" aria-pressed={input === address} onclick={() => input = address}>{address.replace(/^tls:\/\//, "")}<small>{address.startsWith("tls://") ? "TLS" : "Plain connection"}</small></button>
              {/each}
            </div>
          {/if}
          <form class="find-hub" onsubmit={findHub}>
            {#key inviteMode}
              <label>{inviteMode ? "Invite link" : "Or type an address"} <input use:focusInput bind:value={input} placeholder={inviteMode ? "bch://join?…" : "chat.example.net:7777"} spellcheck="false" required /></label>
            {/key}
            <div class="setup-actions"><button type="button" class="link" onclick={() => { inviteMode = !inviteMode; input = ""; }}>{inviteMode ? "Enter an address instead" : "I have an invite link"}</button><button class="primary" disabled={busy || !input.trim()}>Continue</button></div>
          </form>
        {/if}
      {/if}
      {#if !configured && step === 1 && !startupFailed}<button class="link" onclick={onSettings}>Settings</button>{/if}
      {#if switching && step === 1}<button class="link" onclick={cancelSwitch}>Cancel switch</button>{/if}
      {#if error || $hub.error}<p class="error" role="alert">{error || $hub.error}</p>{/if}
    </section>
  </main>
