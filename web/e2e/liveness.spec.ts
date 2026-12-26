import { test, expect, type ConsoleMessage } from "@playwright/test";

// Set FREENET_BASE_URL to the gateway-hosted webapp URL, e.g.
//   FREENET_BASE_URL=http://127.0.0.1:7510/v1/contract/web/<id>/
const BASE_URL = process.env.FREENET_BASE_URL;
const SKIP = !BASE_URL || !/\/v1\/contract\/web\//.test(BASE_URL);

const FATAL_CONSOLE_PATTERNS = [
  /Content Security Policy/i,
  /Refused to (load|apply|execute|connect)/i,
  /Failed to load resource/i,
  /net::ERR_/i,
];

test.describe("production liveness", () => {
  test.skip(SKIP, "FREENET_BASE_URL not set to a /v1/contract/web/... path");

  test("webapp mounts, CSS loads, registry is live, hop changes", async ({ page, context }) => {
    const fatalErrors: string[] = [];
    page.on("console", (msg: ConsoleMessage) => {
      if (msg.type() !== "error") return;
      const text = msg.text();
      if (FATAL_CONSOLE_PATTERNS.some((re) => re.test(text))) fatalErrors.push(text);
    });
    page.on("pageerror", (err) => fatalErrors.push(String(err)));
    page.on("requestfailed", (req) =>
      fatalErrors.push(`requestfailed: ${req.url()} (${req.failure()?.errorText})`),
    );
    // Clicking a hop may open a new tab for the destination contract; close it.
    context.on("page", (extra) => {
      if (extra !== page) void extra.close().catch(() => {});
    });

    await page.goto(BASE_URL!);
    await expect(page.locator("iframe#app")).toHaveAttribute("src", /__sandbox=1/, {
      timeout: 10_000,
    });

    const app = page.frameLocator("iframe#app");
    const h1 = app.locator("h1");
    await expect(h1).toBeVisible({ timeout: 20_000 });
    await expect(h1).toHaveText("FreeHop");

    // Assert our vendored stylesheet actually loaded (not the UA default).
    expect(await h1.evaluate((el) => getComputedStyle(el).fontWeight)).toBe("600");

    // The registry contract must be fetched live from the node, not left on the snapshot.
    await expect(app.locator("#status")).toHaveAttribute("data-state", "live", {
      timeout: 20_000,
    });
    const count = Number(await app.locator("#count").textContent());
    expect(count).toBeGreaterThan(0);

    const hop = app.locator("#hop");
    const href = await hop.getAttribute("href");
    expect(href).toMatch(/^\/v1\/contract\/web\/[1-9A-HJ-NP-Za-km-z]{43,44}\//);

    await hop.click();
    await expect
      .poll(async () => hop.getAttribute("href"), { timeout: 3_000 })
      .not.toBe(href);

    expect(fatalErrors, `fatal console/network errors:\n${fatalErrors.join("\n")}`).toEqual([]);
  });
});
