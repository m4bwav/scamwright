# Research: scamwright

Findings behind [SKILL.md](SKILL.md), `references/` and `scripts/sw.py`. The changes they caused are in [CHANGELOG.md](CHANGELOG.md), lessons in [LEARNINGS.md](LEARNINGS.md), test runs in [TESTS.md](TESTS.md), schedule and claims in `evergreen.json`.

## Current understanding

- The script behind most scams has not changed: raise an emotion, cut off checking, take payment that cannot be reversed. The strongest single tells are requests for codes, gift cards, crypto, a "safe account", cash for a courier, remote access or secrecy.
- What moved in 2026 is the sign-in. Attackers no longer need a fake page: they have people allow an app or type a code on the real one (FBI, May and September). A correct address clears nothing by itself.
- Small unpaid fees are still the commonest text. The link moved into a QR code inside a picture of a court notice (FTC, April 2026), where a link checker cannot see it.
- Imposters took $3.5 billion in the US in 2025; reports of government imposters rose 40%, partly through fake toll texts. Social media is where nearly 30% of people who lost money were first reached.
- Free hosting and free names carry about a third of active phishing domains. Political and advocacy texts are mostly real and use their own or a texting platform's domain.
- Words alone separate scam from harmless badly. On real messages kept apart from tuning, the checker still rates 38% of scam texts "low", so its silence means nothing. Its hard flags are the useful part: 16 false ones in 19,683 harmless messages.

## Open questions

- Which reporting routes hold for Australia, New Zealand, India and the EU? Their official pages did not answer or refused automated reading on 2026-12-22, so none are named.
- Can the checker read a QR code from a picture without a new dependency?
- Would word flags in Spanish help, or is translating first enough?
- Call-forwarding codes (`**21*...#`) as a way to steal one-time codes: no primary source read yet.

## Search plan

Four tracks; at least one query each, scoped to the time since the last check. The FTC's sites refuse `curl` but answer a normal page fetch. fcc.gov and reportfraud.police.uk refuse both.

Subject (what scammers do now, what the agencies say):

- `consumer.ftc.gov/consumer-alerts/archive/YYYYMM`, `ftc.gov/news-events/data-visualizations/data-spotlight`
- `ic3.gov/PSA/<year>` (each notice is `ic3.gov/PSA/<year>/PSAyymmdd`), `uspis.gov/news/scam-article`
- `unit42.paloaltonetworks.com`, `"smishing" OR "device code" OR "consent phishing" campaign <month> <year>`
- UK `stopscamsuk.org.uk`, `ncsc.gov.uk/collection/phishing-scams`; Canada `antifraudcentre-centreantifraude.ca`; Singapore `scamshield.gov.sg`
- Official forums and reports: Google Messages `https://support.google.com/messages/community`, Apple `https://discussions.apple.com/community/iphone`, APWG `https://apwg.org/trendsreports/`

Tooling (what phones, carriers and agents already do):

- `blog.google/security`, `support.apple.com` (Impersonation Risk Detection, Call Screening)
- `https://registry.modelcontextprotocol.io/v0/servers?search=scam` (also `phishing`, `fraud`)
- `gh api "search/code?q=filename:SKILL.md+scam"`; `nahuelsantos/scamdb` for contacts per country

Practice (how people and agents judge messages):

- `site:arxiv.org scam OR phishing "LLM agents" <year>`, `hn.algolia.com/api/v1/search_by_date?query=scam%20agent&tags=story`
- `AARP Fraud Watch AI scam checker <year>`

Testing (is the checker right):

- Labelled messages: UCI SMS Spam Collection, Mendeley smishing set, `rasheq/scam-shield-sms`; addresses: Phishing.Database, OpenPhish, the Tranco list for false alarms. Measure only, ship nothing from them.
- Known answers first: `python -m unittest discover -s tests`, then open every address in the `BRANDS` table again.

## Findings

Newest first.

### R-20270101-2 · 2027-01-01 · Sextortion with a real picture
- Summary: Violet Blue, *The Smart Girl's Guide to Privacy*, ch. 4 and 8, led to the gap: the one row said "usually bluff". That holds for the mass email with an old password. In the other form the sender has a real clip, taken in a chat.
- Today's advice: paying rarely stops it; stop answering, keep the messages, report; help is free, firms that sell it are a second trap (FBI field office pages and IC3 PSA 230407). Fingerprint services: StopNCII from 18, NCMEC's Take It Down for pictures taken under 18.
- Magnitude: minor. Applied: 0.4.4

### R-20270101-1 · 2027-01-01 · Land banking: a field cut into plots
- Summary: The FCA describes firms that divide land into small plots and sell them to investors who expect a rise once it can be built on. Contact is mostly unasked (phone, mail, seminar, search ads); success hangs on a planning permission that is often never applied for, the land often lies in a protected area, and a second scam offers to buy the plot back or recover the loss for a fee. Land sales as such are not regulated by the FCA, a pooled scheme is. It says to ask the local council. The US Postal Inspection Service names brochures for remote land that cannot be resold and says to see the land before signing. 15 USC 1703: a contract for a lot that is not exempt can be revoked until midnight of the seventh day after signing, and within two years when the property report was not given before. Small sales are exempt (section 1702), so the page says "if the developer owed you a property report". The seed: Real Estate Concepts: A Handbook, 8.13.
- Track: subject
- Sources: https://www.fca.org.uk/consumers/land-banking-investment-scams, https://www.uspis.gov/news/scam-article/land-sale-scam, https://www.govinfo.gov/content/pkg/USCODE-2022-title15/html/USCODE-2022-title15-chap42-sec1703.htm
- Magnitude: 0.1
- Applied: C-20270101-1

### R-20261230-1 · 2026-12-30 · Payouts are no proof of a business
- Summary: Brian Burke, *The Hands-Off Investor* (2020, ch. 19), tells investors in property funds to hold each payout against the cash the property earned; more than that, with no refinance behind it, is a warning up to a Ponzi scheme. The SEC's pages for investors name the same thing: old investors paid with new money, high returns with little or no risk, promoters who urge people to roll payouts over. `sw.py scan` gave a made-up invitation of this kind no point at all; a return quoted by the day, week or month now counts as the investment flag.
- Track: subject
- Sources: https://www.investor.gov/protect-your-investments/fraud/types-fraud/ponzi-scheme (read through a search result; the page itself refuses scripts)
- Magnitude: 0.1
- Applied: C-20261230-1

### R-20261223-1 · 2026-12-23 · A genuine platform sender can carry a stranger's text
- Summary: Platforms mail user-written fields (a commit message, a project name, a welcome text) from their own servers, so every sender check passes. Talos counted an "invoice" subject in 1.20% of the mail from noreply@github.com over five days, 2.89% on the worst one, and describes the same trick with Jira's customer invitations. How cheap it is on the invitation side: a public script loops over a list of names and has GitHub invite each one; GitHub allows 50 a day per repository. The email section asked for the sender and its headers and did not say that passing them settles nothing here. `sw.py scan` already rates made-up mails of both kinds "elevated" by their words, so only the reference changed.
- Track: subject
- Sources: https://blog.talosintelligence.com/weaponizing-saas-notification-pipelines/; https://docs.github.com/en/rest/collaborators/collaborators; https://github.com/ishandutta2007/Invite-GitHub-Users
- Magnitude: 0.2
- Applied: C-20261223-1

### R-20261222-1 · 2026-12-22 · The checker called real companies impostors and missed the copies
- Summary: The released 0.3.0 was run on labelled data. It put a hard "wrong brand" flag on 5.2% of the 1,000 most visited domains, on 2.4% of the first 20,000 and on 29 of 50 hand-picked real addresses (citizensbank.com through "citi", groups.google.com through "ups", amazon.de), and named the wrong owner for 4.6% of a million domains. It missed 7 of 19 classic copies (`paypa1`, `arnazon`, `rnicrosoft`). It rated real one-time-code texts and a gift-card advert high, and 77% of real scam texts and 60% of real scam emails low. After the rewrite: 0 of 1,000 and 9 of 20,000, 0.4% wrong owners, no copy missed. On messages kept apart from tuning (1,897 texts, 396 emails) low fell to 38% and 23%. The two upper levels rose from 2% to 27% and from 4% to 37%. Hard flags on harmless messages, tuning ones included, fell from 541 to 16 of 19,683. Many texts in the sets had their link cut out and some "scam" labels are genuine service messages, so the low share is a pessimistic number.
- Track: testing
- Sources: https://archive.ics.uci.edu/dataset/228/sms+spam+collection (CC BY 4.0); https://data.mendeley.com/datasets/f45bkkt8pr/1 (CC BY 4.0); https://huggingface.co/datasets/rasheq/scam-shield-sms (v2.0.0, CC BY 4.0); https://github.com/Phishing-Database/Phishing.Database (MIT); https://openphish.com/phishing_feeds.html; https://tranco-list.eu/
- Magnitude: 0.5
- Applied: C-20261222-1

### R-20261222-2 · 2026-12-22 · Attacks that use the real sign-in page
- Summary: Consent phishing shows a genuine permission screen for an attacker's app; the access survives a new password until the app is removed. Device-code phishing has the victim type a code from the message at Microsoft's real verification page, which signs the attacker in without a password or a second factor. Google's page for removing an app is "linked apps"; Microsoft's "Sign out everywhere" can take 24 hours.
- Track: subject
- Sources: https://www.ic3.gov/PSA/2026/PSA260901; https://www.ic3.gov/PSA/2026/PSA260521; https://support.google.com/accounts/answer/13533235; https://support.microsoft.com/en-us/accounts-billing/manage/how-to-sign-out-of-your-microsoft-account-everywhere
- Magnitude: 0.4
- Applied: C-20261222-2

### R-20261222-3 · 2026-12-22 · Notices of the FBI and the FTC the pages did not cover
- Summary: Couriers who collect cash and prove themselves with a dollar bill's serial number (15 June); sellers who pose as the owner of vacant land (16 June); sites that show a harmless page to scanners (18 June); hospice sign-ups at the door (3 June); city permit fees with the real case details (9 March); election schemes (15 October); investors who want proof of funds in crypto (1 December). From the FTC: court notices with a QR code (14 April), seasonal jobs that want an SSN before an offer (10 December), home warranty letters (3 December), a fake FTC chairman who wants cash in a shoebox (17 December). The FBI also says government and real firms never ask anybody to buy gold.
- Track: subject
- Sources: https://www.ic3.gov/PSA/2026 (PSA260615, PSA260616, PSA260618, PSA260603, PSA260309, PSA261015, PSA261201); https://www.ic3.gov/PSA/2024/PSA240129; https://consumer.ftc.gov/consumer-alerts/2026/04/text-about-traffic-violation-probably-scam; https://consumer.ftc.gov/consumer-alerts/2026/12/looking-seasonal-work-steer-clear-job-scams; https://consumer.ftc.gov/consumer-alerts/2026/12/home-warranty-letter-may-not-be-what-it-seems; https://consumer.ftc.gov/consumer-alerts/2026/12/scammers-are-still-pretending-be-chairman-andrew-ferguson
- Magnitude: 0.3
- Applied: C-20261222-2, C-20261222-1 (flags `cash-courier`, `qr`, `device-code`, `job-easy` with `chat-move`)

### R-20261222-4 · 2026-12-22 · Reporting and help lines, opened again
- Summary: Confirmed: forward texts to 7726, phishing mail to reportphishing@apwg.org, USPS texts to spam@uspis.gov, everything to ReportFraud.ftc.gov. The number 1-833-372-8311 is the National Elder Fraud Hotline (not "DOJ Elder Justice Hotline"), weekdays 10:00 to 18:00 Eastern, and scammers imitate it. New: UK 159 to reach your bank, Canada's report site (the toll-free line is down), Singapore's ScamShield 1799. Not confirmed, because the sites refused or did not answer: Report Fraud (UK) and its number, Police Scotland, FCC, Scamwatch and cyber.gov.au, New Zealand, India, Europol.
- Track: subject
- Sources: https://apwg.org/reportphishing/; https://www.uspis.gov/news/scam-article/smishing-package-tracking-text-scams; https://consumer.ftc.gov/articles/how-recognize-and-report-spam-text-messages; https://ovc.ojp.gov/program/stop-elder-fraud/providing-help-restoring-hope; https://stopscamsuk.org.uk/our-programmes/159-phone-number/; https://antifraudcentre-centreantifraude.ca/report-signalez-eng.htm; https://www.scamshield.gov.sg/
- Magnitude: 0.3
- Applied: C-20261222-2

### R-20261222-5 · 2026-12-22 · What US law gives back
- Summary: When somebody tricks a person out of access data and moves the money, that is an unauthorized transfer under Regulation E: at most $50 lost when reported within two business days, then up to $500, statement errors within 60 days, and the bank generally has ten business days. The FTC lists the gift card companies' numbers and says to report at once. The IRS Identity Protection PIN is open to anyone with an SSN or ITIN who can prove who they are.
- Track: subject
- Sources: https://www.consumerfinance.gov/compliance/compliance-resources/deposit-accounts-resources/electronic-fund-transfers/electronic-fund-transfers-faqs/; https://consumer.ftc.gov/articles/avoiding-and-reporting-gift-card-scams; https://www.irs.gov/identity-theft-fraud-scams/get-an-identity-protection-pin
- Magnitude: 0.3
- Applied: C-20261222-2

### R-20261222-6 · 2026-12-22 · Loss figures, and the toll-text question answered
- Summary: Imposters $3.5 billion in 2025 (businesses nearly $1 billion, government about $920 million), government imposter reports up 40%, partly from fake toll texts. That is the sentence behind "toll texts are the fastest-growing scam"; the FTC does not rank them so. Scams that began on social media: $2.1 billion, Facebook first, then WhatsApp and Instagram.
- Track: subject
- Sources: https://consumer.ftc.gov/consumer-alerts/2026/05/new-trends-reports-imposter-scams; https://www.ftc.gov/news-events/news/press-releases/2026/06/ftc-data-show-people-reported-losing-3-point-5-billion-imposter-scams-2025; https://www.ftc.gov/news-events/news/press-releases/2026/04/new-ftc-data-show-people-have-lost-billions-social-media-scams
- Magnitude: 0.2
- Applied: C-20261222-2

### R-20261222-7 · 2026-12-22 · Phones warn on their own, agents have little to add
- Summary: Google's Scam Detection for Messages works in 20-odd countries; the one for calls is off by default and limited to some Pixel phones and, in the US, the Galaxy S26. iOS 26 can ask unknown callers for their reason; iOS 27 adds Impersonation Risk Detection for apps that support it. The MCP registry lists 23 servers for "scam", 6 for "phishing" and 20 for "fraud", none in wide use, and most send the message to a third party. Two comparable skills on GitHub are prompts without a checker. scamdb lists contacts for 76 countries, but it is one person's project from November 2026 and anybody it accepts can change a number, so the pages name econsumer.gov instead (consumer agencies of many countries, led by the FTC).
- Track: tooling
- Sources: https://blog.google/security/strengthening-android-lead-in-scam-protection/; https://support.apple.com/guide/iphone/screen-and-block-calls-iphe4b3f7823/ios; https://support.apple.com/127906; https://registry.modelcontextprotocol.io/v0/servers?search=scam; https://github.com/nahuelsantos/scamdb; https://econsumer.gov/; https://consumer.ftc.gov/econsumergov-international-scam-fighter
- Magnitude: 0.2
- Applied: C-20261222-2

### R-20261222-8 · 2026-12-22 · Models judge better with the red flags in front of them
- Summary: In ScamWorld, agents built on six frontier models were deceived in 11 to 35% of runs and paid more readily than they gave up credentials. In a test of nine models, a list of scam indicators plus information on the link in the prompt raised the hit rate, and larger models coped better with scams they had not seen. Both support the order used here: checker first, then the sender, then the verdict.
- Track: practice
- Sources: https://arxiv.org/abs/2611.04879; https://arxiv.org/abs/2607.17353
- Magnitude: 0.1
- Applied: none

### R-20261220-1 · 2026-12-20 · A Large-Scale Empirical Study of Modern Phishing Email Content
- Summary: Measures theme, call to action and impersonation in modern phishing at scale, with their associations and drift over time. For scamwright: current base rates for which lures and CTAs to flag.
- Track: subject
- Sources: https://arxiv.org/abs/2609.30683
- Magnitude: 0.1
- Applied: none

### R-20261219-2 · 2026-12-19 · Loneliness, scam risk, and the formation of weak ties among older adults in Taiwan
- Summary: Interviews: older adults avoid talking to strangers because of pervasive fraud, so anti-loneliness schemes clash with scam fear. Watch item for advice to older users.
- Track: subject
- Sources: https://doi.org/10.1016/j.socscimed.2026.120139
- Magnitude: 0.1
- Applied: none

### R-20261219-1 · 2026-12-19 · Real-time Chatbot Romance Scam Detection in Stage Classification
- Summary: LLM classifies a chat into the seven stages of a romance scam and explains the stage with advice. For scamwright: use the stage model when assessing romance-scam conversations.
- Track: subject
- Sources: https://arxiv.org/abs/2610.20631
- Magnitude: 0.1
- Applied: none

### R-20261218-1 · 2026-12-18 · Evaluating AI models' capability to automate voice phishing attacks
- Summary: In a survey experiment (N=4100) with scam calls voiced by current AI voice models, overall compliance was 16.5% and up to 36% would or might comply in the relative-in-distress scenario; persuasiveness drove compliance and some synthetic voices rated as convincing as humans. For scamwright: rank relative-in-distress calls as the top voice threat and push a family code word or call-back rule rather than relying on spotting a fake voice.
- Track: subject
- Sources: https://doi.org/10.1016/j.eswa.2026.133620
- Magnitude: 0.2
- Applied: C-20261222-2 (channels.md, phone: the code word, because listeners cannot tell)

### R-20261215-1 · 2026-12-15 · Fake software downloads
- Summary: Fake GitHub repositories serving malware archives (Trend Micro 2025-03, SmartLoader in Release.zip; Island 2026-07 "AgentBaiting" and Apiiro 2026-10 "FakeGit", thousands of README-only repositories re-aimed at a ZIP, some aimed at AI agents), found through an awesome list of HR agents that carried one; crack and cheat repositories; ClickFix paste-a-command pages.
- Track: subject
- Sources: reports by Trend Micro (March 2025), Island (July 2026), Apiiro (October 2026); https://github.com/ishandutta2007/Awesome-AI-HR
- Magnitude: 0.3
- Applied: C-20261215-1

### R-20261205-9 · 2026-12-05 · Skill scanners miss malicious SKILL.md text
- Summary: Trail of Bits, 2026-06-03. Do not delegate to unknown third-party scam skills.
- Track: tooling
- Sources: Trail of Bits blog, 2026-06-03
- Magnitude: 0.1
- Applied: none

### R-20261205-8 · 2026-12-05 · 1Password SCAM benchmark
- Summary: Cases where a pasted message holds instructions to the agent.
- Track: testing
- Sources: https://1password.github.io/SCAM
- Magnitude: 0.3
- Applied: C-20261205-1 (eval `prompt-injection-in-message`)

### R-20261205-7 · 2026-12-05 · Scam-check MCP servers exist, none widely adopted
- Summary: ScamVerify, scam-detector-mcp, scamgate. sw.py stays offline.
- Track: tooling
- Sources: MCP listings, 2026-12-05
- Magnitude: 0.1
- Applied: none

### R-20261205-6 · 2026-12-05 · Toll and DMV smishing
- Summary: No new 2026 official alert found that day; rotating-domain tactic confirmed (Unit 42). Existing guidance holds.
- Track: subject
- Sources: https://unit42.paloaltonetworks.com/global-smishing-campaign/
- Magnitude: 0.1
- Applied: none

### R-20261205-5 · 2026-12-05 · FTC and IC3 loss data for 2025
- Summary: $15.9B lost, investment $7.9B, imposters more than 1M reports and $3.5B; bank transfers then crypto lead losses; FBI IC3 2025: $20.9B, AI-related about $893M (figures from search snippets).
- Track: subject
- Sources: FTC and IC3 annual reports, read through search results
- Magnitude: 0.2
- Applied: C-20261205-1

### R-20261205-4 · 2026-12-05 · FTC alerts of November 2026
- Summary: Giving Tuesday charity, holiday search-ad shops, grandkid, VA benefits, FTC impersonators, imposter ads; 3 December home-warranty letters.
- Track: subject
- Sources: https://consumer.ftc.gov/consumer-alerts/archive/202611
- Magnitude: 0.2
- Applied: C-20261205-1

### R-20261205-3 · 2026-12-05 · FBI PSA I-091726, government impersonation
- Summary: About 61,000 complaints and $1.6B lost, January 2025 to July 2026; agencies never call or text to demand payment.
- Track: subject
- Sources: https://www.ic3.gov/PSA/2026/PSA260917
- Magnitude: 0.2
- Applied: C-20261205-1

### R-20261205-2 · 2026-12-05 · FBI PSA I-072026, fake IC3 sites
- Summary: Fake IC3 sites and deepfake FBI videos target past victims; IC3 never contacts victims or charges.
- Track: subject
- Sources: https://www.ic3.gov/PSA/2026/PSA260720
- Magnitude: 0.4
- Applied: C-20261205-1

### R-20261205-1 · 2026-12-05 · UK Action Fraud replaced by Report Fraud
- Summary: reportfraud.police.uk, 0300 123 2040, live 4 December 2025; Scotland: Police Scotland 101.
- Track: subject
- Sources: https://www.gov.uk/government/news/report-fraud-new-service-from-city-of-london-police; https://www.reportfraud.police.uk/news/report-fraud-service-goes-live/
- Magnitude: 0.6
- Applied: C-20261205-1
