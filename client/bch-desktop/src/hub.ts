import { writable } from "svelte/store";

export type Channel = {
  name: string;
  topic?: string;
  role?: string;
  readonly?: boolean;
  default?: boolean;
  expire?: number;
  e2e?: boolean;
  epoch?: number;
  kind?: string;
  uid?: string;
  store?: string;
};

export type Message = {
  id: number;
  re?: number;
  seq?: number;
  ts: number;
  from: string;
  bot?: boolean;
  text: string;
  held: boolean;
  hist: boolean;
  kind: string;
  fid: string;
  size: number;
  epoch: number;
};

export const UNAVAILABLE_QUOTE = "reply to a message you don't have";

export function firstQuoteLine(text: string): string {
  const index = text.search(/[\r\n]/);
  return index >= 0 ? text.slice(0, index) : text;
}

type State = { connected: boolean; path: string; fingerprint: string; user: string; role: string; replies: boolean };

export type HubEvent =
  | { type: "State"; data: State }
  | { type: "Channels"; data: Channel[] }
  | { type: "ExtensionLine"; data: { ch: string; text: string } }
  | { type: "Message"; data: { ch: string; msg: Message } }
  | { type: "Presence"; data: { ch: string; peers: string[]; bots: string[] } }
  | { type: "Typing"; data: { ch: string; user: string } }
  | { type: "Clipboard"; data: { pending: boolean; status: string } }
  | { type: "RemovedMessages"; data: { ch: string; ids: number[] } }
  | { type: "HistoryGap"; data: { ch: string; text: string } }
  | { type: "Error"; data: { code: string; text: string } }
  | { type: "NeedsSignIn" };

export const hub = writable({
  state: { connected: false, path: "", fingerprint: "", user: "", role: "", replies: false },
  channels: [] as Channel[],
  messages: new Map<string, Message[]>(),
  presence: new Map<string, string[]>(),
  bots: new Map<string, string[]>(),
  typing: new Map<string, Set<string>>(),
  clipboard: { pending: false, status: "" },
  historyGaps: new Map<string, string>(),
  needsSignIn: false,
  error: "",
});

const typingExpiry = new Map<string, ReturnType<typeof setTimeout>>();
const typingKey = (ch: string, user: string) => JSON.stringify([ch, user]);

function clearTyping(typing: Map<string, Set<string>>, ch: string, user: string) {
  const key = typingKey(ch, user);
  clearTimeout(typingExpiry.get(key));
  typingExpiry.delete(key);
  typing.get(ch)?.delete(user);
}

export function receive(event: HubEvent) {
  hub.update((model) => {
    switch (event.type) {
      case "State":
        model.state = event.data;
        if (event.data.connected) {
          model.needsSignIn = false;
          model.error = "";
        } else {
          model.presence.clear();
          model.bots.clear();
          model.typing.clear();
          for (const timer of typingExpiry.values()) clearTimeout(timer);
          typingExpiry.clear();
        }
        break;
      case "Channels": {
        const previous = model.channels;
        model.channels = event.data;
        for (const { name, uid } of previous) {
          if (event.data.some((channel) => channel.name === name && channel.uid === uid)) continue;
          model.messages.delete(name);
          model.presence.delete(name);
          model.bots.delete(name);
          for (const user of model.typing.get(name) ?? []) clearTyping(model.typing, name, user);
          model.typing.delete(name);
          model.historyGaps.delete(name);
        }
        break;
      }
      case "ExtensionLine": {
        const { ch, text } = event.data;
        if (ch) model.messages.set(ch, mergeMessages(model.messages.get(ch) ?? [], [
          { id: 0, ts: Date.now(), from: "", text, kind: "system", fid: "", held: false, hist: false, size: 0, epoch: 0 },
        ]));
        break;
      }
      case "Message": {
        const { ch, msg } = event.data;
        clearTyping(model.typing, ch, msg.from);
        model.messages.set(ch, mergeMessages(model.messages.get(ch) ?? [], [msg]));
        break;
      }
      case "RemovedMessages": {
        const { ch, ids } = event.data;
        const removed = new Set(ids);
        model.messages.set(ch, (model.messages.get(ch) ?? []).filter(({ id }) => !removed.has(id)));
        break;
      }
      case "HistoryGap":
        if (event.data.text) model.historyGaps.set(event.data.ch, event.data.text);
        else model.historyGaps.delete(event.data.ch);
        break;
      case "Presence": {
        const { ch, peers, bots } = event.data;
        model.bots.set(ch, bots);
        const before = model.presence.get(ch);
        if (before) {
          const lines = [
            ...peers.filter((peer) => !before.includes(peer)).map((peer) => `${peer} joined`),
            ...before.filter((peer) => !peers.includes(peer)).map((peer) => `${peer} left`),
          ];
          for (const peer of before) {
            if (!peers.includes(peer)) clearTyping(model.typing, ch, peer);
          }
          let messages = model.messages.get(ch) ?? [];
          for (const text of lines) {
            messages = mergeMessages(messages, [
              { id: 0, ts: Date.now(), from: "", text, kind: "system", fid: "", held: false, hist: false, size: 0, epoch: 0 },
            ]);
          }
          model.messages.set(ch, messages);
        }
        model.presence.set(ch, peers);
        break;
      }
      case "Typing": {
        const { ch, user } = event.data;
        if (user === model.state.user) break;
        clearTyping(model.typing, ch, user);
        const users = model.typing.get(ch) ?? new Set<string>();
        users.add(user);
        model.typing.set(ch, users);
        typingExpiry.set(typingKey(ch, user), setTimeout(() => {
          hub.update((current) => {
            clearTyping(current.typing, ch, user);
            return current;
          });
        }, 5000));
        break;
      }
      case "Error":
        model.error = event.data.text;
        break;
      case "Clipboard":
        model.clipboard = event.data;
        break;
      case "NeedsSignIn":
        model.clipboard = { pending: false, status: "" };
        model.historyGaps.clear();
        model.needsSignIn = true;
        model.messages.clear();
        model.presence.clear();
        model.bots.clear();
        model.channels = [];
        break;
    }
    return model;
  });
}

export function mergeMessages(older: Message[], newer: Message[]): Message[] {
  const identified = new Map<number, Message>();
  const system: Message[] = [];
  for (const item of [...older, ...newer]) {
    if (item.id > 0) {
      const previous = identified.get(item.id);
      if (!previous || previous.held || !item.held) identified.set(item.id, item);
    } else {
      system.push(item);
    }
  }
  const ordered = [...identified.values(), ...system].sort((a, b) => a.ts - b.ts || a.id - b.id);
  const peerEntries = ordered.filter((item) => item.seq).sort((a, b) => a.seq! - b.seq!);
  let nextPeer = 0;
  return ordered.map((item) => item.seq ? peerEntries[nextPeer++] : item).slice(-2000);
}
