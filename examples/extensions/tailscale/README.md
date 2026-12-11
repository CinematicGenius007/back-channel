# Tailscale extension

Install from a checkout of this repository:

```sh
bch ext add examples/extensions/tailscale
```

Install Python 3 and Tailscale on the same device. The extension uses `python3`
on macOS and Linux, and `python` on Windows. It looks for `tailscale` on PATH,
then checks the standard macOS app bundle or Windows installation path.
Connect to your hub with the Go terminal client, then run `/tailscale`.
The hub policy must allow the `tailscale` extension.

The extension runs `tailscale status --json` with a timeout. It shows whether
the local device is connected, its tailnet IPs and which visible peers match
known hub endpoints. It matches the configured or learned host against peer
names, MagicDNS names or tailnet IPs and uses the hub's existing TCP port.
The client checks its pinned hub certificate before using a proposed route.

To join for the first time, use an address you can already reach, such as the
tailnet address in a [hub invite](../../../PUBLIC-SERVER.md#hosting-over-tailscale).
The extension starts once the client has received hub policy. It cannot identify
the hub from an unrelated public hostname, sign you in to Tailscale, grant
access to peers or verify peer reachability from status output.

As recorded in [the project plan](../../../PLAN.md#35-tailscale-as-an-extension),
Tailscale Personal allows six users with unlimited devices for non-commercial use.
That limit applies to the Tailscale plan.
