import "./style.css";
import seedSites from "../../registry/sites.json";
import {
  CONTACT_URL,
  SUBMIT_URL,
  type Site,
} from "./config";
import { fetchRegistry, hrefFor } from "./freenet";

const el = <T extends HTMLElement>(id: string): T => {
  const node = document.getElementById(id);
  if (!node) throw new Error(`missing #${id}`);
  return node as T;
};

const hopLink = el<HTMLAnchorElement>("hop");
const hopTitle = el<HTMLSpanElement>("hop-title");
const statusEl = el<HTMLDivElement>("status");
const statusText = el<HTMLSpanElement>("status-text");
const countEl = el<HTMLSpanElement>("count");
const submitLink = el<HTMLAnchorElement>("submit-link");
const contactLink = el<HTMLAnchorElement>("contact-link");

submitLink.href = SUBMIT_URL;
contactLink.href = CONTACT_URL;
contactLink.textContent = CONTACT_URL.replace(/^mailto:/, "");

let sites: Site[] = (seedSites as Site[]).slice();
let bag: Site[] = [];
let current: Site | null = null;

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
  const next = sites.slice();
  for (let i = next.length - 1; i > 0; i--) {
    const j = randIndex(i + 1);
    [next[i], next[j]] = [next[j], next[i]];
  }
  // Never start the new bag with the site we are already showing.
  if (current && next.length > 1 && next[next.length - 1].contract_id === current.contract_id) {
    [next[0], next[next.length - 1]] = [next[next.length - 1], next[0]];
  }
  bag = next;
}

function pickNext() {
  if (sites.length === 0) return;
  if (bag.length === 0) refillBag();
  let next = bag.pop()!;
  if (current && sites.length > 1) {
    let guard = 0;
    while (
      next.contract_id === current.contract_id &&
      next.path === current.path &&
      guard++ < sites.length
    ) {
      if (bag.length === 0) refillBag();
      next = bag.pop()!;
    }
  }
  current = next;
  hopLink.href = hrefFor(next);
  hopTitle.textContent = next.title;
  hopLink.setAttribute(
    "aria-label",
    `Take me to a random Freenet site: ${next.title}`,
  );
}

function setSites(nextSites: Site[], label: "live" | "snapshot") {
  if (nextSites.length === 0) return;
  const prev = current;
  sites = nextSites.slice();
  bag = [];
  countEl.textContent = String(sites.length);
  current = prev && sites.some((s) => s.contract_id === prev.contract_id && s.path === prev.path)
    ? prev
    : null;
  pickNext();
  statusEl.dataset.state = label;
  statusText.textContent =
    label === "live"
      ? `live · ${sites.length} places on Freenet`
      : `local snapshot · ${sites.length} places`;
}

hopLink.addEventListener("click", () => {
  // The anchor opens the current pick; prepare the next one for the return visit.
  hopLink.classList.remove("is-flashing");
  void hopLink.offsetWidth;
  hopLink.classList.add("is-flashing");
  window.setTimeout(pickNext, 250);
});

// Paint immediately from the bundled snapshot (same list signed into the contract).
setSites(sites, "snapshot");
statusEl.dataset.state = "connecting";
statusText.textContent = "connecting to Freenet";

fetchRegistry(__REGISTRY_INSTANCE_ID__)
  .then((liveSites) => {
    if (liveSites.length > 0) setSites(liveSites, "live");
    else throw new Error("empty registry");
  })
  .catch((err) => {
    console.warn("FreeHop: using local snapshot (", err, ")");
    setSites(seedSites as Site[], "snapshot");
  });
