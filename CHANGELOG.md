# Changelog

## 0.3.0 (2026-12-20)

- patterns.md: an influence levers table (reciprocity, concession, scarcity, authority, commitment, liking, social proof, fear) with one tell and one question each, and an elicitation row (profile building, no money asked). sw.py: weight-1 flags `scarcity`, `reciprocity`, `social-proof`; three together score 3 ("some"), so they never decide a verdict alone. Book harvest: Hadnagy, *Social Engineering* (2011), ch. 3 and 6.

## 0.2.2 (2026-12-05)

- sw.py: "/login" and other plain words no longer count as a per-person tracking ID (the code needs letters and digits); raw IP links report the IP as the domain; "pay now" counts as urgency; "wire the deposit/payment/rent" is a hard flag. Found while writing the wiki.

## 0.2.1 (2026-12-05)

- First web-verified research refresh: UK Report Fraud replaces Action Fraud, IC3 recovery-scam warning, elder fraud hotline, VA benefits and search-ad scams.

## 0.2.0 (2026-12-04)
- sw.py rental flags: owner-away, sight-unseen, and a rental-combo bonus when both fire (a classic rental scam went from low/0 to elevated/7). Idea from fredy rental-scam signals, clean room.

## 0.1.0 (2026-11-18)
- First version: scamwright skill, channel/pattern/recovery references, sw.py scan and url, 8 unit tests.
