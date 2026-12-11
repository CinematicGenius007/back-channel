#!/usr/bin/env python3
"""A plain TCP backchannel bot with in-memory reminders."""

import heapq
import json
import os
import re
import socket
import threading
import time


def run(conn, channel, auth):
    changed = threading.Condition()
    pending = []
    closed = False

    def send(frame):
        conn.sendall((json.dumps(frame) + "\n").encode())

    def deliver():
        with changed:
            while pending and not closed:
                delay = pending[0][0] - time.monotonic()
                if delay > 0:
                    changed.wait(delay)
                    continue
                _, text = heapq.heappop(pending)
                try:
                    send({"t": "msg", "ch": channel, "text": text})
                except OSError:
                    pending.clear()
                    break

    send({"t": "hello", "v": 3, "device": "reminder-bot", "auth": auth})
    me = None
    ready = False
    try:
        with conn.makefile("rb") as frames:
            for line in frames:
                frame = json.loads(line)
                kind = frame["t"]
                if kind == "err":
                    raise SystemExit("hub refused request: " + frame["code"])
                if kind == "ok":
                    me = frame["user"]
                    send({"t": "sub", "ch": channel})
                if kind == "synced" and frame.get("ch") == channel:
                    ready = True
                if (ready and kind == "msg" and frame.get("ch") == channel
                        and not frame.get("hist") and frame.get("from") != me):
                    match = re.fullmatch(r"!remind ([1-9][0-9]{0,5})([smh]) (.+)", frame["text"])
                    if match:
                        amount, unit, text = match.groups()
                        due = time.monotonic() + int(amount) * {"s": 1, "m": 60, "h": 3600}[unit]
                        with changed:
                            idle = not pending
                            heapq.heappush(pending, (due, text))
                            if idle:
                                threading.Thread(target=deliver, daemon=True).start()
                            else:
                                changed.notify()
    finally:
        with changed:
            closed = True
            changed.notify()


def main():
    host, port = os.environ["BCH_ADDR"].rsplit(":", 1)
    session = os.getenv("BCH_SESSION")
    auth = {"session": session} if session else {
        "user": os.environ["BCH_USER"], "pass": os.environ["BCH_PASSWORD"],
    }
    with socket.create_connection((host.strip("[]"), int(port)), timeout=5) as conn:
        conn.settimeout(None)
        run(conn, os.environ["BCH_CHANNEL"], auth)


if __name__ == "__main__":
    main()
