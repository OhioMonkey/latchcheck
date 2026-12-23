# Contributing

Thank you. The most useful help is a false alarm report: say which finding was wrong and show the smallest page or line that causes it.

1. `npm install`, then `npm start` to run the app and `npm test` to test it.
2. A new check needs an entry in `src/knowledge.js` (what it means, how it affects the owner, the quickest fix), a planted mistake in `test/`, and a safe example that must stay quiet.
3. After changing the catalogue, run `node scripts/make-coverage.js`. After changing a check, run `node scripts/make-sample.js`.

**What will not be accepted:** exploits, password guessing, requests that change a site, ways around the ownership step, or showing the contents of exposed files.
