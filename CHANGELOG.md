# Changelog

## 0.4.4 (2027-01-01)

- Scam families: blackmail by somebody you met online has a row of its own. The old row called every case a bluff, and there the picture is real.

## 0.4.3 (2027-01-01)

- Scam families: a row for land banking, small plots of land sold on the promise of a building permission, with what to ask and how long a US contract can be cancelled. `sw.py scan` flags such an offer.

## 0.4.2 (2026-12-30)

- Scam families: a row for Ponzi schemes, which often arrive through a friend, a church or a club. `sw.py scan` flags a return quoted by the day, week or month.
- Email: a genuine platform notification can carry a stranger's text, so a passed sender check settles nothing there.
- Installs in Google Antigravity.

## 0.4.1 (2026-12-22)

- `sw.py --help` says what each of its 2 commands does. Before, it showed only how to call them.

## 0.4.0 (2026-12-22)

The checker was wrong about real companies. Its hard "wrong brand" flag stood on 52 of the 1,000 most visited sites, and on addresses such as citizensbank.com, groups.google.com and amazon.de. It missed plain copies such as `paypa1.com`, and it called genuine one-time-code texts a request for the code. All three are fixed and tested.

- sw.py, addresses: 86 brands and agencies with the addresses that are theirs, each opened on 2026-12-22. Short names count only next to a word like "refund" or "delivery". Copies are found by look, by foreign letters and by one changed letter. New: addresses that only start right (`irs.gov-refund.example`), links inside mail filters and redirects, IP addresses in any spelling, defanged and bare addresses, owners under country endings. Broken addresses no longer crash it.
- sw.py, words: a warning ("we never ask for your code") is not a request, and a gift card advert is not a demand. New flags for cash couriers, device codes, blackmail, virus warnings, money before delivery, moves to a private chat and QR codes to pay with. Two flags that make a known script count extra.
- sw.py, mail: give it a saved email. It compares the sender with the domain, looks at Reply-To and at SPF, DKIM and DMARC results, at link texts that name another site, and at attached pages and programs.
- Measured on labelled messages kept apart from tuning: scam texts rated "low" fell from 77% to 38%, scam emails from 60% to 23%. Hard flags on 19,683 harmless messages (these include the ones used for tuning) fell from 541 to 16. "Low" is no sign of safety, and the output now says so.
- New on the pages: app permissions and device codes on real sign-in pages, couriers for cash and gold, court notices with a QR code, city permit fees, sellers of vacant land, seasonal job ads, election and investor schemes; what US law gives back when somebody else moved the money; the right name and hours of the National Elder Fraud Hotline; report lines for Canada and Singapore.
- Scores moved: `call-number`, `invoice` and `p2p-pay` weigh 1 instead of 2, "urgent" as a bare word 1 instead of 2. JSON output has new keys: `official` and `goes_to` on a link, `hard` on a finding.

## 0.3.0 (2026-12-20)

- patterns.md: an influence levers table (reciprocity, concession, scarcity, authority, commitment, liking, social proof, fear) with one tell and one question each, and an elicitation row (profile building, no money asked). sw.py: weight-1 flags `scarcity`, `reciprocity`, `social-proof`; three together score 3 ("some"), so they never decide a verdict alone. Source: Hadnagy, *Social Engineering* (2011), ch. 3 and 6.

## 0.2.2 (2026-12-05)

- sw.py: "/login" and other plain words no longer count as a per-person tracking ID (the code needs letters and digits); raw IP links report the IP as the domain; "pay now" counts as urgency; "wire the deposit/payment/rent" is a hard flag. Found while writing the wiki.

## 0.2.1 (2026-12-05)

- First web-verified research refresh: UK Report Fraud replaces Action Fraud, IC3 recovery-scam warning, elder fraud hotline, VA benefits and search-ad scams.

## 0.2.0 (2026-12-04)
- sw.py rental flags: owner-away, sight-unseen, and a rental-combo bonus when both fire (a classic rental scam went from low/0 to elevated/7). Idea from fredy rental-scam signals, clean room.

## 0.1.0 (2026-11-18)
- First version: scamwright skill, channel/pattern/recovery references, sw.py scan and url, 8 unit tests.
