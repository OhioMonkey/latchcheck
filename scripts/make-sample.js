// Records the sample report from the practice site in test/sites.js.
import fs from 'node:fs';
import { leaky, listen } from '../test/sites.js';
import { scan } from '../src/scan.js';
const site = await listen(leaky());
const r = await scan(site.url, { mode: 'owner', allowPrivate: true });
await site.close();
fs.writeFileSync('public/sample.json', JSON.stringify(r).replaceAll(site.url, 'https://practice-site.example').replaceAll(site.url.replace('http://', ''), 'practice-site.example'));
console.log(r.findings.length, 'findings');
