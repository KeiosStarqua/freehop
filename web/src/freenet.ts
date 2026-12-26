import {
  ContractKey,
  DisconnectRequest,
  FreenetWsApi,
  GetRequest,
  type GetResponse,
  type ResponseHandler,
} from "@freenetorg/freenet-stdlib";
import type { RegistryState, Site } from "./config";

function wsUrl(): URL {
  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  // Derive from the page so it works on any host/port and behind the gateway
  // shell; the dev server proxies /v1 to the node in vite.config.ts.
  return new URL(`${proto}//${location.host}/v1/contract/command`);
}

const noopHandler: ResponseHandler = {
  onContractPut: () => {},
  onContractGet: (_response: GetResponse) => {},
  onContractUpdate: () => {},
  onContractUpdateNotification: () => {},
  onContractNotFound: () => {},
  onDelegateResponse: () => {},
  onErr: () => {},
  onOpen: () => {},
  onClose: () => {},
};

export async function fetchRegistry(instanceId: string): Promise<Site[]> {
  if (!instanceId) throw new Error("registry contract id is not configured");

  let markOpen!: () => void;
  let markFailed!: (err: Error) => void;
  const opened = new Promise<void>((resolve, reject) => {
    markOpen = resolve;
    markFailed = reject;
  });
  const handler: ResponseHandler = {
    ...noopHandler,
    onOpen: () => markOpen(),
    onClose: (code, reason) =>
      markFailed(new Error(`connection closed (${code}${reason ? `: ${reason}` : ""})`)),
  };

  const api = new FreenetWsApi(wsUrl(), handler, "");
  try {
    // WebApi::start connects asynchronously; wait for open before sending.
    await Promise.race([
      opened,
      new Promise<never>((_, reject) =>
        setTimeout(() => reject(new Error("connection timed out")), 15_000),
      ),
    ]);
    // GET needs only the instance id; don't fetch the contract WASM.
    const key = ContractKey.fromInstanceId(instanceId);
    const response = await api.get(new GetRequest(key, false, false, false));
    const text = new TextDecoder().decode(Uint8Array.from(response.state));
    const doc = JSON.parse(text) as RegistryState;
    const sites = doc?.body?.sites;
    if (!Array.isArray(sites) || sites.length === 0) {
      throw new Error("registry state has no sites");
    }
    return sites.filter(
      (s): s is Site =>
        typeof s?.title === "string" &&
        typeof s?.contract_id === "string" &&
        typeof s?.path === "string",
    );
  } finally {
    api.disconnect(new DisconnectRequest("done")).catch(() => {});
  }
}

export function hrefFor(site: Site): string {
  const base = `/v1/contract/web/${site.contract_id}`;
  if (!site.path) return `${base}/`;
  if (site.path.startsWith("/")) return `${base}${site.path}`;
  return `${base}/${site.path}`;
}
