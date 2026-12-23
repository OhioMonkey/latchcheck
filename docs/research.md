# The research behind Latchcheck

What was read, and what it changed. Figures marked "secondary" were taken from reporting about a study, not from the study itself.

## How sites get broken into

- **Known holes are now the most common way in.** They began 31% of breaches in Verizon's 2026 report, ahead of stolen passwords at 13% (secondary: [TechRepublic](https://www.techrepublic.com/article/news-verizon-dbir-vulnerability-exploitation-2026/), [Descope](https://www.descope.com/blog/post/verizon-dbir-2026)). *So:* library and server versions are looked up in a live database, and updates are grouped into one step.
- **Leaked keys are used almost at once.** Of 100 AWS keys planted in public container images, all were used within 15 minutes, with a median of 51 seconds ([summary of a Stony Brook University study](https://labs.cloudsecurityalliance.org/research/csa-research-note-container-image-secret-exposure-ai-keys-20/)). That study was about container images, not websites. *So:* the advice for a leaked key is always "replace it", never only "remove it".
- **Hacked sites are turned on their visitors.** Real WordPress sites were made to show fake "verify you are human" boxes that install password stealers ([Rapid7](https://www.rapid7.com/blog/post/tr-malicious-websites-wordpress-compromise-advances-global-stealer-operation/)). *So:* Latchcheck looks for that wording, hidden spam links and disguised scripts.
- **The categories** come from the [OWASP Top 10:2025](https://owasp.org/Top10/2025/) and the [OWASP Web Security Testing Guide](https://github.com/OWASP/wstg). Header advice follows the [OWASP headers cheat sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html), and was compared with the [MDN HTTP Observatory](https://developer.mozilla.org/en-US/observatory/docs/tests_and_scoring).

## How attackers work on people

- **Authority and urgency.** Studies disagree about which persuasion trick is strongest, and many are small, but both come up again and again in phishing ([survey](https://arxiv.org/abs/2412.18488), [review of human factors](https://arxiv.org/abs/2202.07905)). *So:* missing email protection is explained as "an email in your name", and one hand check is a rule for urgent requests.
- **Habit.** People carry the habit of dismissing one warning over to others ([Crying Wolf, 2009](https://www.usenix.org/legacy/event/sec09/tech/full_papers/sunshine.pdf)). Later field data was kinder to browser users: 9% to 23% clicked through malware and phishing warnings ([Alice in Warningland](https://research.google.com/pubs/archive/41323.pdf)).
- **Memory.** NIST says sites must allow password managers, should allow pasting and at least 64 characters, and must not demand mixtures of character types ([SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b/authenticators)). *So:* blocked pasting and short limits are findings.

## How to tell people about problems

- **Fear works when a doable fix comes with it.** A review of 127 articles found warnings more effective when they included statements that the person can act ([Tannenbaum and others, 2015](https://pubmed.ncbi.nlm.nih.gov/26501228/)). In information security, belief in the fix predicts protective intent better than the threat does ([meta-analysis](https://vtechworks.lib.vt.edu/items/65f22403-710d-4dff-b160-081cfcc31bd3)). *So:* impact and fix always sit side by side.
- **Noise costs trust.** Across projects, a median of 37% of one tool's alerts led to action, and fixes took a median of 96 days ([Coverity study](https://www.microsoft.com/en-us/research/?p=690690), figures secondary). *So:* guesses are marked "please confirm", count for less in the grade, and never fail a CI run.

## What makes a site feel good

- **First opinions form in 17 to 50 milliseconds**, and simple, familiar pages are liked best ([Google research](https://research.google/blog/users-love-simple-and-familiar-designs-why-websites-need-to-make-a-great-first-impression/)). *So:* font, text-size and menu clutter are measured.
- **Being reachable builds trust** ([Stanford guidelines](https://credibility.stanford.edu/guidelines), 2002). *So:* a missing contact route is a finding.
- **Pressure tricks are common.** A crawl of about 11,000 shops found 1,818 of them ([Princeton study](https://arxiv.org/abs/1907.07032)). *So:* pre-ticked boxes and countdown wording are pointed out.
- **Speed limits** follow [web.dev](https://web.dev/articles/defining-core-web-vitals-thresholds): 2.5 seconds for the main content and 0.1 for layout shift. Accessibility uses [axe-core](https://github.com/dequelabs/axe-core) against WCAG 2.2 AA.

## Keeping the scanner itself safe

A server that fetches any address it is given can be turned against private networks. The design follows the [OWASP SSRF cheat sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html): every address is judged at the moment of connecting, all answers from DNS must be public, each redirect is judged again, and the browser is held to the same rules by a local proxy.
