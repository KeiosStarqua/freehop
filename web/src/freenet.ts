import {
  ContractKey,
  DisconnectRequest,
  FreenetWsApi,
  GetRequest,
  UpdateDataType,
  type GetResponse,
  type ResponseHandler,
  type UpdateNotification,
} from "@freenetorg/freenet-stdlib";
import type { RegistryState, Site } from "./config";

const CONNECT_TIMEOUT_MS = 15_000;
const RETRY_DELAY_MS = 5_000;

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

function parseSites(state: ArrayLike<number>): Site[] {
  const text = new TextDecoder().decode(Uint8Array.from(state));
  const doc = JSON.parse(text) as RegistryState;
  const sites = doc?.body?.sites;
  if (!Array.isArray(sites) || sites.length === 0) {
    throw new Error("registry state has no sites");
  }
  const valid = sites.filter(
    (s): s is Site =>
      typeof s?.title === "string" &&
      typeof s?.contract_id === "string" &&
      typeof s?.path === "string",
  );
  if (valid.length === 0) {
    throw new Error("registry state has no valid sites");
  }
  return valid;
}

// A subscribed GET delivers state updates as StateUpdate (or StateAndDeltaUpdate
// with the full state); anything else needs a fresh GET.
function notificationSites(notification: UpdateNotification): Site[] | null {
  const update = notification.update;
  const data = update?.updateData as { state?: ArrayLike<number> } | null | undefined;
  const hasFullState =
    update?.updateDataType === UpdateDataType.StateUpdate ||
    update?.updateDataType === UpdateDataType.StateAndDeltaUpdate;
  if (!hasFullState || !data?.state) return null;
  try {
    return parseSites(data.state);
  } catch {
    return null;
  }
}

// Stdlib 0.4 has no public close(); close its WebSocket directly so failed or
// stopped attempts cannot leak a connection.
function closeApi(api: FreenetWsApi) {
  const ws = (api as unknown as { ws?: WebSocket }).ws;
  if (ws) {
    if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
      try {
        ws.close();
      } catch {
        // already closing/closed
      }
    }
    return;
  }
  void api.disconnect(new DisconnectRequest("done")).catch(() => {});
}

export interface RegistryWatch {
  stop(): void;
}

// Keeps a subscribed read open and reconnects if the node goes away.
export function watchRegistry(
  instanceId: string,
  onSites: (sites: Site[]) => void,
  onUnavailable: (err: Error) => void,
): RegistryWatch {
  if (!instanceId) throw new Error("registry contract id is not configured");
  const key = ContractKey.fromInstanceId(instanceId);
  let stopped = false;
  let retryTimer: number | undefined;
  let attemptCleanup: (() => void) | null = null;

  const scheduleRetry = () => {
    if (stopped) return;
    retryTimer = window.setTimeout(startAttempt, RETRY_DELAY_MS);
  };

  const startAttempt = () => {
    retryTimer = undefined;
    if (stopped) return;

    let done = false;
    let timer: number | undefined;
    let api: FreenetWsApi | undefined;
    let resolveOpen!: () => void;
    let rejectOpen!: (err: Error) => void;
    const opened = new Promise<void>((resolve, reject) => {
      resolveOpen = resolve;
      rejectOpen = reject;
    });

    const cleanup = () => {
      if (timer !== undefined) {
        clearTimeout(timer);
        timer = undefined;
      }
      if (api) closeApi(api);
      if (attemptCleanup === cleanup) attemptCleanup = null;
    };

    const fail = (err: Error) => {
      if (done) return;
      done = true;
      rejectOpen(err);
      cleanup();
      if (stopped) return;
      onUnavailable(err);
      scheduleRetry();
    };

    let refreshPending = false;
    const refresh = async () => {
      if (done || refreshPending || !api) return;
      refreshPending = true;
      try {
        const response = await api.get(new GetRequest(key, false, false, false));
        if (done) return;
        onSites(parseSites(response.state));
      } catch (err) {
        // Keep the subscription alive; a closed socket still triggers fail().
        console.warn("FreeHop: registry refresh failed (", err, ")");
      } finally {
        refreshPending = false;
      }
    };

    const handler: ResponseHandler = {
      ...noopHandler,
      onOpen: () => {
        resolveOpen();
      },
      onClose: (code, reason) =>
        fail(new Error(`connection closed (${code}${reason ? `: ${reason}` : ""})`)),
      onContractNotFound: () => fail(new Error("registry contract not found")),
      onErr: (err) => fail(new Error(err.cause || "freenet host error")),
      onContractUpdateNotification: (notification) => {
        if (done) return;
        let matches = false;
        try {
          matches = notification.key?.encode() === instanceId;
        } catch {
          matches = false;
        }
        if (!matches) return;
        const sites = notificationSites(notification);
        if (sites) onSites(sites);
        else void refresh();
      },
    };

    api = new FreenetWsApi(wsUrl(), handler, "");
    attemptCleanup = cleanup;
    timer = window.setTimeout(() => fail(new Error("connection timed out")), CONNECT_TIMEOUT_MS);

    (async () => {
      try {
        await opened;
        if (done || !api) return;
        // subscribe=true registers this connection for registry update
        // notifications after the initial state is returned.
        const response = await api.get(new GetRequest(key, false, true, false));
        if (done) return;
        const sites = parseSites(response.state);
        if (timer !== undefined) {
          clearTimeout(timer);
          timer = undefined;
        }
        onSites(sites);
      } catch (err) {
        fail(err instanceof Error ? err : new Error(String(err)));
      }
    })();
  };

  startAttempt();

  return {
    stop() {
      stopped = true;
      if (retryTimer !== undefined) {
        clearTimeout(retryTimer);
        retryTimer = undefined;
      }
      attemptCleanup?.();
    },
  };
}

export function hrefFor(site: Site): string {
  const base = `/v1/contract/web/${site.contract_id}`;
  if (!site.path) return `${base}/`;
  if (site.path.startsWith("/")) return `${base}${site.path}`;
  return `${base}/${site.path}`;
}
