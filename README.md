# scamwright

An agent plugin for checking whether something is a scam and working out what to do next. It covers texts, emails, letters, phone calls and voicemails, people at the door, websites, marketplace deals, job offers, romance and "family emergency" messages, investment pitches, QR codes and AI voice clones.

Paste the message or describe the call. You get:

- **A verdict:** Scam, Likely scam, Unclear (verify first), Likely legit or Legit.
- **The evidence** that decided it, and what could not be checked.
- **The safe next step**, and how to check with the sender through a channel you trust.
- **Recovery steps** if you already clicked, paid or shared something.

`skills/scamwright/scripts/sw.py` is a checker that uses only the Python standard library and never opens links:

```
python sw.py scan --text "paste the message"
python sw.py url https://example.netlify.app/?id=123
```

`scan` looks for urgency, payment by gift card or crypto, requests for codes, threats and impersonated brands. `url` looks for free hosting, link shorteners, lookalike and punycode domains, raw IP addresses, `@` tricks and per-person tracking IDs. The scores are hints. The verdict comes from checking who sent the message.

Tests: `python -m unittest discover -s tests`.

MIT licence.
