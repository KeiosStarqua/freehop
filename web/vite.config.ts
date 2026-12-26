import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";

// 32-byte Freenet contract instance id in Base58 (43 or 44 chars).
const CONTRACT_ID_RE = /^[1-9A-HJ-NP-Za-km-z]{43,44}$/;

function readContractId(): string {
  const file = fileURLToPath(new URL("../published/contract-id.txt", import.meta.url));
  let raw: string;
  try {
    raw = readFileSync(file, "utf8");
  } catch {
    throw new Error(`FreeHop build: missing registry contract id file (${file})`);
  }
  const id = raw.trim();
  if (!id) {
    throw new Error(`FreeHop build: registry contract id is empty (${file})`);
  }
  if (!CONTRACT_ID_RE.test(id)) {
    throw new Error(
      `FreeHop build: invalid registry contract id in ${file}: ${JSON.stringify(id)} ` +
        "(expected 43-44 Base58 characters)",
    );
  }
  return id;
}

const nodeTarget = process.env.FREENET_NODE ?? "http://127.0.0.1:7509";

export default defineConfig({
  base: "./",
  define: {
    __REGISTRY_INSTANCE_ID__: JSON.stringify(readContractId()),
  },
  server: {
    proxy: {
      "/v1": {
        target: nodeTarget,
        ws: true,
        changeOrigin: true,
      },
    },
  },
});
