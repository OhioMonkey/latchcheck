# Latchcheck

A free checkup for your own website. It finds what is open, explains how that could hurt you, and shows the quickest way to close it. It also checks how the site looks, how fast it loads, and whether its links and buttons work.

![A Latchcheck report](docs/report.png)

**[Try the code check and see a sample report](https://ohiomonkey.github.io/latchcheck/)** · site checks need the free app below

## Start

You need [Node.js](https://nodejs.org/) 20.11 or newer, and Chrome, Edge or Chromium for the design, speed and button tests.

```
npx --yes github:OhioMonkey/latchcheck
```

This opens the app at `http://localhost:4173`. It runs on your computer; there is no account and no tracking.

## Three kinds of check

| Check | What it covers | Who can run it |
| --- | --- | --- |
| **Visitor** | Encryption, headers, cookies, email records, leaked keys in the page, old libraries, signs of a hacked site, broken links, layout, accessibility, speed | Anyone |
| **Owner** | All of that, plus leaked files and backups, unsafe inputs, open redirects, server settings, and a click on every safe button | Only a site that carries your code |
| **Code** | Database injection, command injection, secrets in code, missing row security, weak password storage, vulnerable packages, risky workflows | Files on your computer |

What each one covers, and what it cannot, is listed in [docs/coverage.md](docs/coverage.md).

## From the terminal

```
latchcheck scan example.com              # visitor check
latchcheck owner example.com             # show the code that proves the site is yours
latchcheck scan example.com --owner      # owner check
latchcheck scan localhost:3000 --owner   # a local copy needs no code
latchcheck code ./my-project             # code check
latchcheck code . --fail-on high         # exit code 1 for CI
latchcheck scan example.com --brief      # a fix brief for a coding assistant
```

Add `--json` or `--md` for other formats, and `--out file` to save. Put `latchcheck-ignore` in a comment on a line, or the line above it, to accept a code finding.

## Defensive by design

- Only `GET`, `HEAD` and `OPTIONS` requests are sent to a site. The test browser blocks everything else, so nothing is submitted, bought or deleted.
- Deeper checks need proof of ownership. The proof belongs to one person and one host.
- It carries no exploits. Input handling is tested with one harmless marker, and an open file is named but never shown or saved.
- Keys are masked in every report.
- Requests are paced and capped (70 for a visitor check, 320 for an owner check). The visitor check respects `robots.txt`.
- The scanner cannot be pointed at private networks through DNS, redirects or odd address formats, and the browser's traffic goes through the same guard.

This is open code, so someone could remove these limits. They are here to make the careful way the easy way. Only check sites you own or have permission to check.

## What it cannot do

No tool finds every hole. Automated checks cannot tell whether one customer can open another customer's order, or whether your backups work. The app has a list of thirteen hand checks for that. A clean report is not proof that a site is secure.

## Hosting it for others

```
docker build -t latchcheck .
docker run -p 4173:4173 -e LATCHCHECK_SECRET=<long random text> latchcheck
```

`LATCHCHECK_PUBLIC=1` (already set in the image) refuses private addresses and unusual ports, and limits how often it can be used. Behind your own HTTPS proxy, also set `LATCHCHECK_TRUST_PROXY=1`. A public scanner can be misused, so watch its logs.

## Privacy

The app talks to the site being checked and to [osv.dev](https://osv.dev/), which receives library names and versions only. The code check reads files inside your browser or terminal and never uploads them.

## More

- [What is covered](docs/coverage.md)
- [The research behind it](docs/research.md)
- [Contributing](CONTRIBUTING.md) · [Reporting a security problem](SECURITY.md)

MIT licence. Fonts: Gabarito and Atkinson Hyperlegible Next, SIL Open Font License.
