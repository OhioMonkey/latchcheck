// Shared set-up for the tests that drive the app in a real browser.
import { createServer } from '../src/server.js';
import { listen } from './sites.js';
process.env.LATCHCHECK_SECRET = 'test-secret';

export let browser; try { const { chromium } = await import('playwright-core'); browser = await chromium.launch(process.env.LATCHCHECK_BROWSER ? { executablePath: process.env.LATCHCHECK_BROWSER } : { channel: 'chrome' }); } catch { /* none here */ }
export const opts = { skip: !browser && 'no browser installed', concurrency: false };
export async function open(t, o = {}) {
  const s = await listen(createServer()), c = await browser.newContext({ viewport: { width: 1280, height: 800 }, permissions: ['clipboard-read', 'clipboard-write'], ...o }), page = await c.newPage(), errors = [];
  page.on('pageerror', (e) => errors.push(e.message)); page.on('console', (m) => { if (m.type() === 'error') errors.push(m.text()); });
  t.after(async () => { await c.close(); await s.close(); });
  await page.goto(s.url); await page.waitForSelector('html[data-ready]'); return { page, errors, url: s.url };
}

