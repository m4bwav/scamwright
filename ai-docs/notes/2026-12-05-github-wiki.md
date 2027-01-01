# GitHub wiki (2026-12-05)

Wiki: https://github.com/m4bwav/scamwright/wiki, written with the wikiwright skill (1.0.3) for scamwright v0.2.1. Working copy: sibling clone `scamwright.wiki` (branch master). Wiki commit f895e7a.

## Pages

Home (logo), Getting-Started, How-Verdicts-Are-Reached, Checker-Commands, Red-Flags, Recovery-and-Reporting, Privacy, FAQ, Development, _Sidebar, _Footer.

## How it was published

Preflight found GitHub's placeholder Home page (state `placeholder`), so the pages were committed on top and pushed with a plain fast-forward. No browser step was needed.

## How the examples were verified

`2026-12-05-wiki-verify.py` runs every `sw.py` example on Checker-Commands and Getting-Started against the repo's `sw.py` (unchanged between 0.2.0 and 0.2.1) and prints the output; `2026-12-05-wiki-verify.out.txt` is that output. Run: `python ai-docs/notes/2026-12-05-wiki-verify.py skills/scamwright/scripts/sw.py`. Red-Flags tables were taken from the `FLAGS`, `GOOD`, `check_url` and `hard` set in `sw.py`. Recovery-and-Reporting follows `references/recovery.md` and SKILL.md as of 0.2.1. Repo tests: 9 pass.

Checks: `wikiwright.py check --version 0.2.1` 0 errors; `outputs` 10 checked, 0 missing, 2 skipped (usage text, test timing); `live` 9 pages, 0 failures, sidebar, footer and anchors fine. The everwrite tells.py script was not found on this machine, so the prose check was by hand.

## Facts the README does not state

- Both commands exit 0 whatever they find; only the text or JSON carries the result.
- Risk levels: high on any hard flag or score 9+, elevated 5-8, some 2-4, low 0-1; each link counts at most 6 toward a scan's score.
- Nine hard flags: gift-card, crypto-pay, wire-safe, share-code, remote, brand-mismatch, at-trick, punycode, unicode-host. `secrecy` (weight 3) is not one.
- The brand list holds 35 names; brands outside it are not checked. Patterns are English only.
- `opt-out` is reported as a good sign but does not lower the score.

## README and code inaccuracies or quirks

1. `tracking-id` fires on short ordinary paths: `http://192.168.4.20:8080/login` and `https://www.chase.com@evil.example/login` both get "per-person ID in the link" from the `/login` path (regex `/[A-Za-z0-9]{5,8}$` with path length <= 10).
2. For a raw IP host, `domain=` prints the last two octets (`4.20`), which is meaningless.
3. README says `scan` looks for "urgency", but "Pay now" in its own toll example matches no urgency flag; the toll example scores high only because of the brand mismatch.
4. "Wire the deposit" does not match `wire-safe` (needs wire money/funds or "safe account"), so the README's rental example class misses a hard flag.
5. CHANGELOG 0.1.0 says 8 unit tests; there are 9 now (fine, but README gives no count).

## Update procedure

Since 2027-01-01 the verify script reads the examples from the pages: `python ai-docs/notes/2026-12-05-wiki-verify.py <unpacked release> <wiki folder>`. Its saved output is that of 0.4.3, and 0 of 16 examples differ.

Pull the wiki clone, rerun the verify script against the new `sw.py`, diff with the saved output (`wikiwright.py diffout`), fix pages whose output changed, update Red-Flags from the source, Recovery-and-Reporting from `references/recovery.md`, the version in the footer, Home, Checker-Commands ("printed by sw.py X"), How-Verdicts-Are-Reached, Getting-Started (test count) and Development (versions table), then `check`, `outputs`, push and `live`.
