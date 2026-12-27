import "./style.css";
import seedSites from "../../registry/sites.json";
import {
  CONTACT_URL,
  SUBMIT_URL,
  type Site,
} from "./config";
import { hrefFor, watchRegistry } from "./freenet";

const el = <T extends HTMLElement>(id: string): T => {
  const node = document.getElementById(id);
  if (!node) throw new Error(`missing #${id}`);
  return node as T;
};

const hopLink = el<HTMLAnchorElement>("hop");
const hopTitle = el<HTMLSpanElement>("hop-title");
const hopSnippet = el<HTMLSpanElement>("hop-snippet");
const hopTags = el<HTMLSpanElement>("hop-tags");
const skipBtn = el<HTMLButtonElement>("skip-site");
const nextBtn = el<HTMLButtonElement>("next-site");
const statusEl = el<HTMLDivElement>("status");
const statusText = el<HTMLSpanElement>("status-text");
const countEl = el<HTMLSpanElement>("count");
const hideBtn = el<HTMLButtonElement>("hide-site");
const hiddenNote = el<HTMLSpanElement>("hidden-note");
const hiddenCountEl = el<HTMLSpanElement>("hidden-count");
const showAllBtn = el<HTMLButtonElement>("show-all");
const submitLink = el<HTMLAnchorElement>("submit-link");
const contactLink = el<HTMLAnchorElement>("contact-link");

submitLink.href = SUBMIT_URL;
contactLink.href = CONTACT_URL;
contactLink.textContent = CONTACT_URL.replace(/^mailto:/, "");

const HIDDEN_STORAGE_KEY = "freehop.hidden.v1";

function loadHidden(): Set<string> {
  try {
    const raw = localStorage.getItem(HIDDEN_STORAGE_KEY);
    const parsed: unknown = raw ? JSON.parse(raw) : [];
    return new Set(
      Array.isArray(parsed) ? parsed.filter((k): k is string => typeof k === "string") : [],
    );
  } catch {
    return new Set();
  }
}

const siteKey = (site: Site) => `${site.contract_id}|${site.path}`;
let hidden = loadHidden();

function saveHidden() {
  try {
    localStorage.setItem(HIDDEN_STORAGE_KEY, JSON.stringify([...hidden]));
  } catch {
    // Storage may be unavailable; hides still apply for this page view.
  }
}

let sites: Site[] = [];
let bag: Site[] = [];
let current: Site | null = null;
let statusState: "connecting" | "live" | "snapshot" = "connecting";

function visibleSites(): Site[] {
  const visible = sites.filter((s) => !hidden.has(siteKey(s)));
  // If everything is hidden, fall back to the full list with a visible note
  // rather than leaving the UI empty.
  return visible.length > 0 ? visible : sites;
}

function allHidden(): boolean {
  return sites.length > 0 && sites.every((s) => hidden.has(siteKey(s)));
}

function randIndex(n: number): number {
  // Rejection sampling keeps the pick uniform.
  const limit = Math.floor(0x1_0000_0000 / n) * n;
  const buf = new Uint32Array(1);
  for (;;) {
    crypto.getRandomValues(buf);
    if (buf[0] < limit) return buf[0] % n;
  }
}

function refillBag() {
  const next = visibleSites().slice();
  for (let i = next.length - 1; i > 0; i--) {
    const j = randIndex(i + 1);
    [next[i], next[j]] = [next[j], next[i]];
  }
  // Never start the new bag with the site we are already showing.
  if (current && next.length > 1 && siteKey(next[next.length - 1]) === siteKey(current)) {
    [next[0], next[next.length - 1]] = [next[next.length - 1], next[0]];
  }
  bag = next;
}

function renderStatus() {
  statusEl.dataset.state = statusState;
  if (statusState === "live") {
    statusText.textContent = `live · ${sites.length} places on Freenet`;
  } else if (statusState === "snapshot") {
    statusText.textContent = `local snapshot · ${sites.length} places`;
  } else {
    statusText.textContent = "connecting to Freenet";
  }
}

function renderHiddenUi() {
  countEl.textContent = String(visibleSites().length);
  hideBtn.disabled = !current;
  skipBtn.disabled = !current;
  nextBtn.disabled = !current;
  hideBtn.setAttribute(
    "aria-label",
    current ? `Hide ${current.title} from future hops` : "Hide this site from future hops",
  );

  const hiddenCount = sites.filter((s) => hidden.has(siteKey(s))).length;
  hiddenNote.hidden = hiddenCount === 0;
  if (hiddenCount > 0) {
    hiddenCountEl.textContent = allHidden()
      ? "All places hidden — showing all"
      : `${hiddenCount} hidden`;
  }
}

function pickNext() {
  const pool = visibleSites();
  if (pool.length === 0) return;
  if (bag.length === 0) refillBag();
  let next = bag.pop()!;
  if (current && pool.length > 1) {
    let guard = 0;
    while (
      next.contract_id === current.contract_id &&
      next.path === current.path &&
      guard++ < pool.length
    ) {
      if (bag.length === 0) refillBag();
      next = bag.pop()!;
    }
  }
  current = next;
  hopLink.href = hrefFor(next);
  hopTitle.textContent = next.title;
  hopSnippet.textContent = next.snippet ?? "";
  hopSnippet.hidden = !next.snippet;
  hopTags.replaceChildren(
    ...(next.tags ?? []).map((tag) => {
      const chip = document.createElement("span");
      chip.className = "hop-tag";
      chip.textContent = tag;
      return chip;
    }),
  );
  hopTags.hidden = !next.tags?.length;
  hopLink.setAttribute(
    "aria-label",
    `Open this Freenet site in a new tab: ${next.title}`,
  );
  renderHiddenUi();
}

function applySites(nextSites: Site[], label: "live" | "snapshot") {
  if (nextSites.length === 0) return;
  const prevKey = current ? siteKey(current) : null;
  sites = nextSites.slice();
  bag = [];
  current =
    prevKey && sites.some((s) => siteKey(s) === prevKey) && !allHidden()
      ? sites.find((s) => siteKey(s) === prevKey) ?? null
      : null;
  statusState = label;
  renderStatus();
  pickNext();
}

function flashHop() {
  hopLink.classList.remove("is-flashing");
  void hopLink.offsetWidth;
  hopLink.classList.add("is-flashing");
}

hopLink.addEventListener("click", () => {
  // The anchor opens the current pick; prepare the next one for the return visit.
  flashHop();
  window.setTimeout(pickNext, 250);
});

// Skip/Next move to another pick without opening the page in a new tab.
for (const btn of [skipBtn, nextBtn]) {
  btn.addEventListener("click", () => {
    if (!current) return;
    pickNext();
    flashHop();
  });
}

hideBtn.addEventListener("click", () => {
  if (!current) return;
  hidden.add(siteKey(current));
  saveHidden();
  bag = [];
  // Drop the just-hidden current pick so the next pick comes from the visible pool.
  if (!allHidden()) current = null;
  pickNext();
});

showAllBtn.addEventListener("click", () => {
  hidden.clear();
  saveHidden();
  bag = [];
  renderHiddenUi();
});

// Paint immediately from the bundled snapshot (same list signed into the contract).
applySites(seedSites as Site[], "snapshot");
statusState = "connecting";
renderStatus();

let warnedOffline = false;
watchRegistry(
  __REGISTRY_INSTANCE_ID__,
  (liveSites) => {
    warnedOffline = false;
    applySites(liveSites, "live");
  },
  (err) => {
    if (statusState !== "snapshot" || !warnedOffline) {
      console.warn("FreeHop: using local snapshot (", err, ")");
      warnedOffline = true;
    }
    if (statusState !== "snapshot") applySites(seedSites as Site[], "snapshot");
  },
);
