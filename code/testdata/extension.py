import json
import os
import sys


def send(**frame):
    print(json.dumps(frame), flush=True)


hello = json.loads(sys.stdin.readline())
assert hello["type"] == "hello" and hello["protocol"] == 1
assert hello["id"] == os.environ["BCH_EXTENSION_ID"]
assert all(key == "BCH_EXTENSION_ID" for key in os.environ if key.startswith("BCH_"))
print("started", file=sys.stderr, flush=True)

if hello["id"] == "oversized":
    print("x" * 65537, flush=True)
    sys.stdin.read()
    sys.exit()

if "commands" in hello["caps"]:
    send(id=1, op="send", channel="#b", text="out of scope")
    send(id=2, op="register_command", name="help")
    send(id=3, op="register_command", name="shortcut")
    send(id=4, op="register_command", name="custom")
    send(id=5, op="register_command", name="custom")
    send(id=6, op="print", text="ready")

for line in sys.stdin:
    frame = json.loads(line)
    if frame.get("type") == "routes":
        send(op="routes", addrs=sys.argv[1:] + ["invalid", "127.0.0.1:0"])
    else:
        print(json.dumps(frame, sort_keys=True), file=sys.stderr, flush=True)
