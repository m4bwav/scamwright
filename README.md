# scamwright

![A kitchen table at night: a glowing phone with a text bubble, a brass magnifying glass over it showing a fishing hook dangling on a line, envelopes and an invoice beside it, and a shield-shaped lamp glowing in the background](https://raw.githubusercontent.com/m4bwav/scamwright/main/.github/images/banner.jpg)

Is this a scam, and what do I do now? An agent plugin for that question.

Scams work by rushing you: a toll you owe, a package on hold, a grandchild in jail, a boss who needs gift cards in the next hour. scamwright slows the agent down to check who really sent the message. It also stops the agent waving a real message through because it looks official, or calling every political text a scam.

## What you get

Paste the message, save the email as a file, or describe the call. You get:

- A verdict: Scam, Likely scam, Unclear (verify first), Likely legit or Legit.
- The evidence that decided it, and what could not be checked.
- The safe next step, and how to check with the sender through a channel you trust (their app, a number you look up yourself, never the one in the message).
- Recovery steps if you already clicked, paid or shared something: who to call first, which card or account to lock, where to report it.

It covers texts, email, letters, phone calls and voicemails, people at the door, websites and pop-ups, marketplace and rental deals, job offers, romance and "family emergency" messages, crypto and investment pitches, fake invoices, QR codes, and AI voice or video clones.

## Install

```
claude plugin marketplace add m4bwav/scamwright
claude plugin install scamwright@scamwright
```

Google Antigravity: `agy plugin install https://github.com/m4bwav/scamwright`.

The checker needs Python 3.10 or later and nothing else. Other agents (Copilot, Codex, Cursor, Gemini CLI) can read `skills/scamwright/SKILL.md` and run the script directly.

## Try it

```
python skills/scamwright/scripts/sw.py scan --text "TxTag: You have an unpaid toll balance. Pay now: https://txtag-pay.top/pay"
python skills/scamwright/scripts/sw.py scan --file message.eml
python skills/scamwright/scripts/sw.py url "https://paypal-secure-login.com/x"
```

`scan` looks for payment by gift card, crypto, wire or courier, requests for codes, threats, deadlines, fees, parcels, "new number" family messages, easy jobs, rental scams, returns quoted by the week and plots of land that are about to be rezoned. In a saved email it also reads the sender, the Reply-To, the authentication results and where the links really go. `url` looks at whose address it is: about 85 brands and agencies used by somebody else (`paypa1.com`, `irs.gov-refund.example`), free hosting, link shorteners, raw IP addresses, `@` tricks, redirects and per-person tracking IDs. It never opens a link.

The scores are hints; the verdict comes from checking the sender. On real messages kept apart from tuning, the checker rated 38% of scam texts and 23% of scam emails "low" (December 2026), so "low" is no sign of safety. Of 19,683 harmless messages, tuning ones included, 16 got a hard red flag. The word flags know English only.

The agent never puts your name, number or account details in a web search. It searches for the sender, the domain or a distinctive phrase instead.

## Keeping current

Scam waves change monthly. The skill is an [evergreen](https://github.com/m4bwav/evergreen-protocol) unit: it re-checks FTC, FBI IC3 and similar guidance on a schedule and records what it learns in `RESEARCH.md` and `LEARNINGS.md`.

More in the [wiki](https://github.com/m4bwav/scamwright/wiki).

## Tests

```
python -m unittest discover -s tests
```

## Licence

MIT. Banner and logo made with Z-Image Turbo; prompts and seeds are in [.github/images](.github/images).
