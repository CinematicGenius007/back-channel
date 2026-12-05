<script lang="ts">
  let { register = $bindable(), username = $bindable(), password = $bindable(), hubName, busy, invite, authenticate, settings }:
    { register: boolean; username: string; password: string; hubName: string; busy: boolean; invite: string; authenticate: (event: SubmitEvent) => void; settings: () => void } = $props();
</script>
          <h1>{register ? "Create your account" : "Sign in"}</h1>
          <p>{hubName}</p>
          <form onsubmit={authenticate}>
            <label>Username <input bind:value={username} autocomplete="username" required /></label>
            <label>Password <input type="password" bind:value={password} autocomplete={register ? "new-password" : "current-password"} required /></label>
            <div class="setup-actions">
              {#if invite}<button type="button" class="link" disabled={busy} onclick={() => register = !register}>{register ? "Sign in instead" : "Use invite to sign up"}</button>{/if}
              <button class="primary" disabled={busy}>{register ? "Create account" : "Sign in"}</button>
            </div>
          </form>
<button class="link" onclick={settings}>Settings</button>
