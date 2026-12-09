import { invoke } from "@tauri-apps/api/core";
import { writable } from "svelte/store";

export type Manifest = { id: string; version: string; name: string; kinds: string[]; files: string[] };
export type Pack = {
  id: string;
  manifest: Manifest | null;
  pin: { version: string; source: string; commit?: string };
  content: { theme: Record<string, string | string[]> | null; snippets: Record<string, string>; preset: Record<string, string> } | null;
  error: string | null;
};
export const packs = writable<Pack[]>([]);
export const packError = writable("");
let request = 0;

export async function loadPacks() {
  const current = ++request;
  try {
    const entries = await invoke<Pack[]>("list_packs");
    if (current === request) {
      packs.set(entries);
      packError.set("");
    }
  } catch (err) {
    if (current === request) {
      packs.set([]);
      packError.set(String(err));
    }
  }
}

const tokenVars = {
  bg: ["surface"], panel: ["sidebar", "people", "status", "tabs", "title", "pill"],
  ink: ["ink"], copy: ["copy"], muted: ["muted", "quiet"], rule: ["border"],
  sig: ["blue", "pack-button"], sigText: ["link"], sigInk: ["button-ink"],
  warn: ["own"], danger: ["error"],
};

export function applyAppearance(selection: string, entries: Pack[]) {
  const [base, id] = selection.split(":");
  const theme = entries.find((pack) => pack.id === id)?.content?.theme;
  const root = document.documentElement;
  root.dataset.theme = base || "system";
  for (const [token, names] of Object.entries(tokenVars)) {
    const value = theme?.[token];
    for (const name of names) {
      if (typeof value === "string") root.style.setProperty(`--${name}`, value);
      else root.style.removeProperty(`--${name}`);
    }
  }
  const nicks = theme?.nicks;
  for (let index = 0; index < 8; index++) {
    if (Array.isArray(nicks)) root.style.setProperty(`--nick-${index}`, nicks[index]);
    else root.style.removeProperty(`--nick-${index}`);
  }
}

export function nickColor(name: string) {
  let hash = 0;
  for (const char of name) hash = (hash * 31 + char.charCodeAt(0)) >>> 0;
  return `var(--nick-${hash % 8}, var(--peer))`;
}
