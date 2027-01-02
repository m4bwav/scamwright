# Changelog: scamwright

Every change to [SKILL.md](SKILL.md) and its companions, newest first, each with its reason. Reasons cite findings in [RESEARCH.md](RESEARCH.md) (`R-`) and lessons in [LEARNINGS.md](LEARNINGS.md) (`L-`); test runs are in [TESTS.md](TESTS.md) (`T-`). Released versions: `CHANGELOG.md` in the repository root.

### C-20270101-2 · 2027-01-01 · 0.4.4: blackmail with a real picture is not a bluff
because: R-20270101-2
files: references/patterns.md
The row for sextortion is split in two: the mass email, and somebody met online who has a real clip.

### C-20270101-1 · 2027-01-01 · 0.4.3: plots of land sold on the hope of a building permission
because: R-20270101-1; the pages knew people who pose as the owner of a vacant lot, not this.
files: references/patterns.md (Scam families), scripts/sw.py (flag land-plot), tests/test_known_answers.py, evals/evals.json (trigger-land), version fields
The flag wants land, a permission, a word that says the permission is still to come, and a gain, within 250 characters. On two sets of sentences made for a check it marks 8 of 11 offers and 1 of 12 harmless ones (a neighbour who sold two acres), so read the text before you call it a scam; it is quiet on ten ordinary land listings ("zoned commercial, great investment") and on all 5,574 texts of the UCI SMS collection

### C-20261230-1 · 2026-12-30 · 0.4.2: a fund that pays old investors with new money
because: R-20261230-1; the only investment rows were chat friendships that end in a trading app.
files: references/patterns.md (Scam families), scripts/sw.py (investment flag), tests/test_known_answers.py, version fields
One row for Ponzi schemes and the friend or church they travel through. The flag takes a return quoted by the day, week or month, and stays quiet where a fee, a loan, tax, wages or a bank rate is meant: on 20 sentences written after the last change it marks 8 of 10 invitations (3 before that change) and 1 of 10 harmless ones; none of 4,827 harmless texts of the UCI SMS collection

### C-20261222-5 · 2026-12-22 · eval checks name the call they mean
- because: 7 checks used the key `match`, which no runner reads, so any call of the tool passed; 2 said `absent`, so a prompt that must leave the skill alone was asked to call it. No version change.
- files: evals/evals.json

### C-20261222-4 · 2026-12-22 · 0.4.1: the help explains every command
- because: an agent that starts with `sw.py --help` saw how to call two commands, not what they are for.
- files: skills/scamwright/scripts/sw.py, tests/test_help.py (new), version fields
- `sw.py --help` says what each of its 2 commands does. Before, it showed only how to call them.

### C-20261222-1 · 2026-12-22 · 0.4.0: the checker knows whose address it is, reads the sender, and tells a warning from a request
because: R-20261222-1, R-20261222-2, R-20261222-3; a hard "wrong brand" flag stood on one in twenty of the most visited sites, classic copies passed, and real one-time-code texts were called scams.
files: scripts/sw.py, tests/test_known_answers.py, tests/test_sw.py.
Brands: a table of 86 brands and agencies with the addresses that are theirs, each opened on 2026-12-22. Short names such as "ups" or "irs" count only next to a word like "refund" or "delivery". Copies are found by look (`paypa1`, `arnazon`, Cyrillic letters) and by one changed letter; `irs.gov-refund.example` is `fake-suffix`. The owner of an address follows country rules (`example.co.il`, `example.police.uk`). Links inside mail filters and redirects are unpacked, IP addresses are read in every spelling, defanged and bare addresses are found, broken ones no longer crash it.
Words: "never share your code" is not a request, asking for a code needs both the handing over and the code, an advert with a gift card is not a payment demand. New flags for cash couriers, device codes, blackmail, virus warnings, money before delivery, moves to a private chat and more; two flags that make a known script add weight. New for mail: sender against domain, Reply-To, SPF, DKIM and DMARC results, link text against target, attached pages and programs, also in forwarded mail. A "low" result now says that it is no sign of safety.

### C-20261222-2 · 2026-12-22 · 0.4.0: new scams, help lines and money rules on the pages
because: R-20261222-2, R-20261222-3, R-20261222-4, R-20261222-5, R-20261222-6, R-20261222-7, R-20261218-1.
files: SKILL.md, references/channels.md, references/patterns.md, references/recovery.md.
Permission screens and device codes, couriers for cash and gold, court notices with a QR code, city permit fees, sellers of vacant land, seasonal jobs, hospice sign-ups, election and investor schemes. Recovery gains Regulation E in plain words, removing an app's access, signing out everywhere, and lines for Canada and Singapore; the elder fraud hotline has its right name and hours. The rule on codes and gift cards now speaks of a company that contacts the user, since a clerk whom the user called may ask for a code. The checker section says how often it is wrong. channels.md lost its list of free hosts, which `sw.py` holds.

### C-20261222-3 · 2026-12-22 · Records and eval cases in the shape the unit's lint reads
because: L-001, L-002; claims had no check date, findings no headings, and the eval file was not read at all.
files: RESEARCH.md, CHANGELOG.md, LEARNINGS.md, TESTS.md, evergreen.json, evals/evals.json.
Search plan in four tracks, claims with a date and an interval, companions link to each other. Eval cases carry their evidence; new ones for an app permission, a saved mail and a genuine code text.

### C-20261220-1 · 2026-12-20 · Influence levers
because: scamwright named fear and urgency but none of the other levers. Source: Hadnagy, *Social Engineering* (2011), ch. 3 and 6.
files: references/patterns.md, scripts/sw.py, tests/test_sw.py.
Influence levers table and elicitation row; `scarcity`, `reciprocity`, `social-proof` flags at weight 1 with false-positive tests.

### C-20261215-3 · 2026-12-15 · 0.3.0: sw.py scan flags fake software downloads (repository archives, cracks, cheats, paste-a-command)
- because: R-20261215-1; the README of a fake repository that spreads malware scored low, 0 points
- files: SKILL.md, references/channels.md, scripts/sw.py
- New signs: `repo-archive` and `file-download` on links, `generic-archive`, `archive-password`, `av-off`, `warning-bypass`, `crack`, `cheat`, `paste-command` (ClickFix), `obfuscated-command` (hard) and the combination `download-lure`. A link with a port followed by a backtick no longer stops the scan. channels.md has a section on software downloads.

### C-20261215-2 · 2026-12-15 · 0.3.0: sw.py scan reads the message as a person sees it (hidden text)
- because: split red-flag words went from 0 of 5 to 5 of 5 caught on hand-made fixtures, with 0 of 8 false alarms on clean text that carries the same code points
- files: SKILL.md, scripts/sw.py
- Invisible characters inside words are dropped before matching (`hidden-chars`), a left-to-right or right-to-left override is quoted in its real order (`reversed-text`), and text in Unicode tag characters is decoded and shown as a hard flag (`hidden-tags`). Idea from the issue sanitizer of Dyad, written fresh.

### C-20261215-1 · 2026-12-15 · Fake software downloads
because: R-20261215-1.
files: references/channels.md, scripts/sw.py, tests/test_sw.py.
Flags `download-lure`, `crack`, `cheat`, `paste-command`, `obfuscated-command`, `repo-archive`, and a section on repositories, cheats and cracks.

### C-20261205-2 · 2026-12-05 · sw.py fixes from the wiki review
because: wiki verify run 2026-12-05 (ai-docs/notes/2026-12-05-github-wiki.md).
files: scripts/sw.py, tests/test_sw.py.
`tracking-id` needs a mixed letters and digits code, raw IP domain, "pay now" urgency, wire deposit, payment or rent.

### C-20261205-1 · 2026-12-05 · First web-verified refresh
because: R-20261205-1, R-20261205-2, R-20261205-3, R-20261205-4, R-20261205-5, R-20261205-8.
files: SKILL.md, references/, evals/evals.json.
UK Action Fraud became Report Fraud; fake IC3 sites, FBI recovery-scam warning and elder hotline (recovery.md); agencies never call to demand payment (channels.md, phone); search-ad clones (channels.md, websites); VA benefits row and loss ranking (patterns.md); injected-instruction eval.

### C-20261118-1 · 2026-11-18 · Created
because: a skill that judges messages, calls and letters and knows what to do afterwards did not exist here.
files: SKILL.md, references/, scripts/sw.py, tests/.
Channels, patterns and recovery pages, `sw.py` scan and url, 8 unit tests.
