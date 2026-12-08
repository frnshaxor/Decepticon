#!/usr/bin/env node
/**
 * CloakBrowser fetcher - stealth Chromium for Turnstile / CAPTCHA-ish walls.
 *
 * Usage (driven by engine/executor.py):
 *   echo '{"url":"...","profileDir":"/tmp/.p","timeout":90000}' | node cloakbrowser_chrome.js
 *
 * Drop-in companion of playwright_real_chrome.js: same stdin JSON, same stdout
 * envelope {html, finalUrl, status, cookies, userAgent, automation}.
 *
 * Dependencies (install once):
 *   npm i -g cloakbrowser
 *   export CLOAKBROWSER_LICENSE_KEY=...   # key dari cloakbrowser.dev
 *
 * NO-SITE-NAME RULE: never branch on hostnames here.
 */

const { launchPersistentContext } = require('cloakbrowser');

function writeStdoutAsync(payload) {
  return new Promise((resolve, reject) => {
    process.stdout.write(payload, (err) => (err ? reject(err) : resolve()));
  });
}

async function readStdinJson() {
  return await new Promise((resolve, reject) => {
    let data = '';
    process.stdin.on('data', (c) => (data += c));
    process.stdin.on('end', () => {
      try { resolve(JSON.parse(data || '{}')); } catch (e) { reject(e); }
    });
  });
}

(async () => {
  if (!process.env.CLOAKBROWSER_LICENSE_KEY && !require('fs').existsSync(require('os').homedir() + '/.cloakbrowser/license.key')) {
    throw new Error('no CloakBrowser license key (env or ~/.cloakbrowser/license.key); executor.py keeps the Playwright path');
  }
  const input = await readStdinJson();
  const url = input.url;
  if (!url) throw new Error('missing url');
  const profileDir = input.profileDir || '/tmp/.cloakbrowser';
  const timeout = input.timeout || 90000;
  const headless = input.headless !== false;

  const context = await launchPersistentContext({ userDataDir: profileDir, headless });
  try {
    const page = context.pages()[0] || (await context.newPage());
    let resp = null;
    try {
      resp = await page.goto(url, { waitUntil: 'domcontentloaded', timeout });
    } catch (e) {
      // keep whatever loaded; report below
    }
    if (input.waitSelector) {
      try { await page.waitForSelector(input.waitSelector, { timeout: Math.min(timeout, 30000) }); } catch (e) {}
    }
    // let challenge scripts settle before reading the DOM
    await new Promise((r) => setTimeout(r, Math.min(8000, Math.max(1500, Math.floor(timeout / 10)))));
    const html = await page.content();
    let cookies = [];
    try { cookies = (await context.cookies()).map((c) => ({ name: c.name, value: c.value, domain: c.domain })); } catch (e) {}
    let userAgent = '';
    try { userAgent = await page.evaluate(() => navigator.userAgent); } catch (e) {}
    const finalUrl = page.url();
    const status = resp ? resp.status() : 0;
    await writeStdoutAsync(JSON.stringify({ html, finalUrl, status, cookies, userAgent, automation: 'cloakbrowser' }));
  } finally {
    await context.close().catch(() => {});
  }
})().catch((err) => {
  console.error(String((err && err.stack) || err));
  process.exit(1);
});
