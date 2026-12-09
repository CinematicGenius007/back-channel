import ipaddress
import itertools
import json
import os
import shutil
import subprocess
import sys


def cli_path():
    path = shutil.which("tailscale")
    if path:
        return path
    fallback = {
        "darwin": "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
        "win32": r"C:\Program Files\Tailscale\tailscale.exe",
    }.get(sys.platform)
    if fallback and os.path.isfile(fallback):
        return fallback
    return None


def addresses(values):
    if not isinstance(values, list):
        return []
    result = []
    for value in values:
        if isinstance(value, str):
            try:
                result.append(ipaddress.ip_address(value))
            except ValueError:
                pass
    return result


def status(hub_addrs):
    cli = cli_path()
    if not cli:
        return [], "Tailscale CLI not found."
    try:
        output = subprocess.run(
            [cli, "status", "--json"], capture_output=True, timeout=0.8, check=True
        )
        data = json.loads(output.stdout)
    except subprocess.TimeoutExpired:
        return [], "Tailscale status timed out."
    except (OSError, subprocess.CalledProcessError):
        return [], "Tailscale status failed. Check that Tailscale is running."
    except (ValueError, RecursionError):
        return [], "Tailscale returned invalid status JSON."
    if not isinstance(data, dict) or not isinstance(data.get("BackendState"), str):
        return [], "Tailscale returned invalid status JSON."
    if data["BackendState"] != "Running":
        return [], "This device is not connected to a tailnet."

    device = data.get("Self")
    local = addresses(data.get("TailscaleIPs"))
    if not local and isinstance(device, dict):
        local = addresses(device.get("TailscaleIPs"))
    local_text = ", ".join(map(str, local)) or "unavailable"
    peers = data.get("Peer")
    routes, matches = {}, {}
    for peer in peers.values() if isinstance(peers, dict) else ():
        if not isinstance(peer, dict):
            continue
        ips = addresses(peer.get("TailscaleIPs"))
        names = [
            peer[key].rstrip(".").lower()
            for key in ("HostName", "DNSName")
            if isinstance(peer.get(key), str) and peer[key]
        ]
        if isinstance(peer.get("DNSName"), str):
            names.append(peer["DNSName"].split(".")[0].lower())
        for addr in hub_addrs:
            host, _, port = addr.rpartition(":")
            host = host.strip("[]").rstrip(".").lower()
            if host not in names and host not in map(str, ips):
                continue
            for ip in ips:
                endpoint = f"[{ip}]:{port}" if ip.version == 6 else f"{ip}:{port}"
                routes[endpoint] = None
            matches[next(iter(names), host)] = None
    match_text = ", ".join(matches) or "none"
    return list(routes)[:8], f"Connected to a tailnet. Device IP: {local_text}. Matching hub peers: {match_text}."


def main():
    ids = itertools.count(1)

    def request(op, **fields):
        print(json.dumps({"id": next(ids), "op": op, **fields}), flush=True)

    hello = json.loads(sys.stdin.readline())
    if hello.get("type") != "hello" or hello.get("protocol") != 1:
        sys.exit("expected protocol 1 hello")
    request("register_command", name="tailscale", help="Show local tailnet status and matching hub peers")
    for line in sys.stdin:
        frame = json.loads(line)
        kind = frame.get("type")
        if kind == "routes":
            routes, _ = status(frame.get("hub_addrs", []))
            request("routes", addrs=routes)
        elif kind == "command" and frame.get("name") == "tailscale":
            _, message = status(frame.get("hub_addrs", []))
            message = "".join(char for char in message if char.isprintable())
            request("print", text=message.encode()[:1024].decode(errors="ignore"))


if __name__ == "__main__":
    main()
