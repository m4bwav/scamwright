# Research: scamwright

## Current understanding
Written 2026-11-18 from model knowledge; web-verified 2026-12-05 (R-20261205-1..9). Core playbook: emotion + cut-off verification + irreversible payment. Strongest single tells: requests for codes, gift cards, crypto, wires to a "safe account", remote access, secrecy. Free hosting (netlify.app etc.), shorteners and per-person IDs in links are common in SMS phishing; political and advocacy texts are mostly legit and use their own or texting-platform domains.

## Open questions
- Google and Apple on-device scam detection and carrier filters: not yet researched.
- USPIS 2026 alerts; APWG address reportphishing@apwg.org not re-verified.
- Unconfirmed: FTC May 2026 calling toll texts the fastest-growing imposter scam.

## Search plan
- Subject: the FTC monthly archive consumer.ftc.gov/consumer-alerts/archive/YYYYMM and ic3.gov/PSA/YYYY are the best primary feeds; reportfraud.police.uk for the UK; "new text scam <year>".
- Tooling: Glama, ClawHub and skills.sh listings (GitHub `path:` search is unsupported), "scam detection mcp server", "phishing url checker open source".
- Practice: "AI scam checker how people use", AARP Fraud Watch.
- Testing: phishing URL datasets (PhishTank, OpenPhish), SMS spam corpora for regression cases.

## Findings
- R-20261205-1 · major · UK Action Fraud replaced by Report Fraud (reportfraud.police.uk, 0300 123 2040), live 4 Dec 2025; Scotland: Police Scotland 101. Sources: gov.uk/government/news/report-fraud-new-service-from-city-of-london-police; reportfraud.police.uk/news/report-fraud-service-goes-live/. Produced: C-20261205-1.
- R-20261205-2 · moderate · FBI PSA I-072026: fake IC3 sites and deepfake FBI videos target past victims; IC3 never contacts victims or charges; DOJ Elder Justice Hotline 1-833-372-8311. ic3.gov/PSA/2026/PSA260720. Produced: C-20261205-1.
- R-20261205-3 · minor · FBI PSA I-091726: ~61,000 government-impersonation complaints, $1.6B lost Jan 2025-Jul 2026; agencies never call or text to demand payment. ic3.gov/PSA/2026/PSA260917.
- R-20261205-4 · minor · FTC Nov 2026 alerts: Giving Tuesday charity, holiday search-ad shops, grandkid, VA benefits, FTC impersonators, imposter ads; Dec 3 home-warranty letters. consumer.ftc.gov/consumer-alerts/archive/202611.
- R-20261205-5 · minor · FTC 2025 data: $15.9B lost, investment $7.9B, imposters >1M reports and $3.5B; bank transfers then crypto lead losses; FBI IC3 2025: $20.9B, AI-related ~$893M (figures from search snippets).
- R-20261205-6 · minor · Toll/DMV smishing: no new 2026 official alert; rotating-domain tactic confirmed (Unit 42). Existing guidance holds.
- R-20261205-7 · note · Scam-check MCP servers (ScamVerify, scam-detector-mcp, scamgate) exist, none widely adopted; sw.py stays offline.
- R-20261205-8 · adopt · 1Password SCAM benchmark (1password.github.io/SCAM): cases where a pasted message holds instructions to the agent. Produced: eval prompt-injection-in-message.
- R-20261205-9 · note · Trail of Bits 2026-06-03: skill scanners miss malicious SKILL.md text; don't delegate to unknown third-party scam skills.
- R-20261215-1 · adopt-partly · Fake software downloads: fake GitHub repositories serving malware archives (Trend Micro 2025-03, SmartLoader in Release.zip; Island 2026-07 "AgentBaiting" and Apiiro 2026-10 "FakeGit", thousands of README-only repositories re-aimed at a ZIP, some aimed at AI agents), found through an awesome list of HR agents that carried one; crack and cheat repositories; ClickFix paste-a-command pages. Produced: C-20261215-1 (sw.py download-lure, crack, cheat, paste-command, obfuscated-command, repo-archive; channels.md section).

### R-20261218-1 · 2026-12-18 · Evaluating AI models' capability to automate voice phishing attacks
- Summary: In a survey experiment (N=4100) with scam calls voiced by current AI voice models, overall compliance was 16.5% and up to 36% would or might comply in the relative-in-distress scenario; persuasiveness drove compliance and some synthetic voices rated as convincing as humans. For scamwright: rank relative-in-distress calls as the top voice threat and push a family code word or call-back rule rather than relying on spotting a fake voice.
- Track: subject
- Sources: https://doi.org/10.1016/j.eswa.2026.133620
- Magnitude: minor
- Applied: none (note from the institutions backfill, technique-harvest candidates/inst-2026-backfill-b1-keepers.json)

### R-20261219-1 · 2026-12-19 · Real-time Chatbot Romance Scam Detection in Stage Classification
- Summary: LLM classifies a chat into the seven stages of a romance scam and explains the stage with advice. For scamwright: use the stage model when assessing romance-scam conversations.
- Track: subject
- Sources: https://arxiv.org/abs/2610.20631
- Magnitude: minor
- Applied: none (note from the institutions backfill, technique-harvest candidates/inst-2026-backfill-b2-keepers.json)

### R-20261219-2 · 2026-12-19 · Loneliness, scam risk, and the formation of weak ties among older adults in Taiwan
- Summary: Interviews: older adults avoid talking to strangers because of pervasive fraud, so anti-loneliness schemes clash with scam fear. Watch item for scamwright advice to older users.
- Track: subject
- Sources: https://doi.org/10.1016/j.socscimed.2026.120139
- Magnitude: minor
- Applied: none (note from the institutions backfill, technique-harvest candidates/inst-2026-backfill-b2-keepers.json)

### R-20261220-1 · 2026-12-20 · A Large-Scale Empirical Study of Modern Phishing Email Content
- Summary: Measures theme, call to action and impersonation in modern phishing at scale, with their associations and drift over time. For scamwright: current base rates for which lures and CTAs to flag.
- Track: subject
- Sources: https://arxiv.org/abs/2609.30683
- Magnitude: minor
- Applied: none (note from the institutions backfill, technique-harvest candidates/inst-2026-backfill-b3-keepers.json)
