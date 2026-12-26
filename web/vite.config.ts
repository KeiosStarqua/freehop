import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";

function readContractId(): string {
  try {
    return readFileSync(
      fileURLToPath(new URL("../published/contract-id.txt", import.meta.url)),
      "utf8",
    ).trim();
  } catch {
    return "";
  }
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
