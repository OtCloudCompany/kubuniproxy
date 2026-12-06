// Drives a real headless Chromium against a proxied DSpace-like page and
// prints what the page's scripts saw. Run by internal/proxy's
// TestShimInBrowser when KPX_E2E=1; it is not a standalone test.
const { chromium } = require('playwright');

(async () => {
  const [url, cookieDomain, session] = process.argv.slice(2);
  const browser = await chromium.launch();
  try {
    const context = await browser.newContext();
    await context.addCookies([{ name: 'kp_session', value: session, domain: cookieDomain, path: '/' }]);
    const page = await context.newPage();
    const errors = [];
    page.on('pageerror', (e) => errors.push(String(e)));
    await page.goto(url);
    await page.waitForFunction(() => document.title.startsWith('done:'), null, { timeout: 15000 });
    const result = JSON.parse((await page.title()).slice(5));
    result.pageErrors = errors;
    process.stdout.write(JSON.stringify(result));
  } finally {
    await browser.close();
  }
})().catch((e) => { console.error(e); process.exit(1); });
