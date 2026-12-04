# Setup prompts

Each file here is a prompt you can paste into an AI assistant (a local model, or a
cloud one) to walk you through one task. An assistant that can run commands can do the
steps for you. One that can't will tell you what to type.

| File | Task |
|---|---|
| [install-macos.md](install-macos.md) | Install `bch` on a Mac with Homebrew and get past Gatekeeper |
| [install-windows.md](install-windows.md) | Install `bch` on Windows with Scoop and get past SmartScreen |
| [run-a-hub.md](run-a-hub.md) | Run a hub on a spare machine, start it at boot, invite people |
| [join-from-invite.md](join-from-invite.md) | Join a hub from a `bch://join` invite link |

The two install prompts need a published release, which doesn't exist yet (PLAN.md §15,
Phase 5.7). Until then, build `bch` from source as in the README, then use the hub and
join prompts.

Every prompt has the same five parts: what bch is and what will change on the machine,
the steps, checks that prove each step worked, what the assistant must never do, and
what to do when a step fails.

The "Never" list matters most. Each prompt tells the assistant not to print or upload
session tokens, passwords, invite links or key files, and not to turn off Gatekeeper,
SmartScreen or Defender for the whole system. Read that list before you paste the
prompt into a cloud service, and check that the assistant follows it.

Later phases add prompts for the relay, the Tailscale extension, moving to a new laptop
and troubleshooting (PLAN.md §12).
