import { chromium } from '@playwright/test';
const url = process.argv[2];
const browser = await chromium.launch({ headless: true });
try {
  const page = await browser.newPage();
  page.on('console', m => { if (m.type() === 'error') console.error('console:', m.text()); });
  page.on('pageerror', e => console.error('pageerror:', e.message));
  await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 30000 });
  await page.waitForTimeout(4000);
  console.log('frames:', page.frames().map(f => f.url()));
  for (const frame of page.frames()) {
    const html = await frame.evaluate(() => document.body ? document.body.innerText.slice(0,1000) : '');
    console.log('--- frame', frame.url(), '\n', html);
    const links = await frame.evaluate(() => Array.from(document.querySelectorAll('a')).slice(0,15).map(a => ({text: a.textContent.trim().slice(0,60), href: a.href})));
    if (links.length) console.log(JSON.stringify(links, null, 2));
  }
} finally {
  await browser.close();
}
