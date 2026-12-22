# Learnings: scamwright

Procedural lessons for [SKILL.md](SKILL.md) and `scripts/sw.py`. Findings from the web live in [RESEARCH.md](RESEARCH.md); changes in [CHANGELOG.md](CHANGELOG.md); test runs in [TESTS.md](TESTS.md). Format and the test for writing one: MAINTENANCE.md, "Learnings".

## Active

### L-001 · 2026-12-22 · `brand-names-are-words`: try a hard flag on the most visited sites first
- Trigger: the "wrong brand" flag fired on 52 of the 1,000 most visited domains and on 29 of 50 hand-picked real ones ("citi" in citizensbank.com, "ups" in groups.google.com)
- Hypothesis: the flag was tested only on scam addresses, and short brand names stand inside many ordinary words
- Rule: before a flag may decide a verdict, run it over a list of popular real domains and over the brand's own country sites; the count of false hits goes into RESEARCH.md
- Evidence: R-20261222-1, C-20261222-1, tests/test_known_answers.py
- Scope: skill
- Status: active · helpful 1 · harmful 0 · last_confirmed 2026-12-22

### L-002 · 2026-12-22 · `warning-uses-the-same-words`: every word flag needs a genuine message that must stay quiet
- Trigger: "We will NEVER ask for this code" was flagged as asking for the code; 37% of genuine support chats in a labelled set were rated high
- Hypothesis: the pattern looked for "share ... code" and never at the words in front of it
- Rule: for each word flag write two tests, the request and the bank's own warning against it
- Evidence: R-20261222-1, C-20261222-1 (`WARNS`, `asks_for_code`)
- Scope: skill
- Status: active · helpful 1 · harmful 0 · last_confirmed 2026-12-22

### L-003 · 2026-12-22 · `open-every-address`: a table of owners is checked by opening each entry
- Trigger: of the addresses planned for the brand table some had moved to another name (an E-ZPass address forwards to e-zpassgroup.org, TxTag to txdot.gov), and about ten could not be tied to the brand by any page
- Hypothesis: owners change addresses, and memory keeps the old ones
- Rule: keep an address only when its page, certificate, registrant or an official page that links to it names the brand; note the date in the table's comment
- Evidence: C-20261222-1 (comment above `BRANDS`)
- Scope: skill
- Status: active · helpful 1 · harmful 0 · last_confirmed 2026-12-22
