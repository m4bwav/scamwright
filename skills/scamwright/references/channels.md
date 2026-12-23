# Channel tells

Each channel's strongest signs of a scam, and how to verify. A good sign never clears a message on its own; scammers copy them.

## Text / SMS / chat apps
- Scam: unpaid toll or traffic fine (also as a picture of a court notice with a QR code), package held, bank lock, "reply Y", job offers by text, "Mom, new number", wrong-number "Hi, is this Anna?" openers (pig butchering), shorteners, an ID in the link.
- Read a link from its end: `irs.gov-refund.example` belongs to gov-refund.example, not to irs.gov. One texting campaign used 136,933 domains, many built that way (Unit 42, Oct 2025). A third of 393,419 active phishing domains stood on free hosting or free names, most on duckdns.org, pages.dev, appspot.com, webflow.io and vercel.app (Phishing.Database, 2026-12-22).
- Legit signs: a short code the company publishes, a link on its own domain, no request for a code or payment.
- Verify: open the company's app or type its known address. Never reply, even STOP, to a suspected scam. Forward to 7726.

## Email
- Scam: the display name doesn't match the domain, answers go elsewhere, an attached web page, "your account will be closed", invoices for software you never bought ("call to cancel"), DocuSign/SharePoint lures, changed bank details from a "supplier", city permit fees quoting your real application (FBI, Mar 2026).
- Real page, wrong purpose: a genuine Microsoft or Google screen that asks to let an unknown app read your mail (consent phishing), or a code from the message to type in at `microsoft.com/devicelogin`, which signs the sender in. The address is right and no password is asked, so look at what you are allowing (FBI, May and Sep 2026).
- Real platform, a stranger's words: anybody can open a GitHub repository or a Jira help desk, and the platform then mails their commit message, project name or invitation from its own address, with SPF, DKIM and DMARC all passing. In one five-day sample 1.2% of the mail from `noreply@github.com` carried an "invoice" subject (Cisco Talos, Apr 2026). Judge the text the stranger could write, not the sender: a bill and a number to call do not belong in a code or help desk notification. An invitation nobody expected gives nothing until it is accepted, so leave it and block the inviter.
- Ask for the full sender address or, better, the saved mail: `sw.py` reads its headers.
- Verify: log in by typing the site, call a known number. Report as phishing in the mail app.

## Letters and postal mail
- Scam: prizes and sweepstakes needing a fee, "final notice" vehicle and home warranty letters, deed-copy services ($80+ for a free public record), unclaimed property finders, invoices for listings and trademarks, checks for "mystery shopper" jobs, QR codes, government letters with a number to call.
- Real agencies (IRS, SSA) do send letters, but verify by calling the number on the agency's website, never the letter.
- Report to the US Postal Inspection Service.

## Phone calls and voicemail
- Scam: caller ID shows a bank, police or agency (spoofing is easy), a threat of arrest or account freeze, asks you to move money to a "safe account", read a code, buy gift cards, hand cash to a courier or mail it, stay on the line, keep it secret, install an app. Couriers "prove" themselves with a dollar bill's serial number (FBI, Jun 2026). Tech support calls. Jury duty warrants. Grandchild or relative in jail. A voice that sounds exactly like a family member (AI clone).
- Verify: hang up and call back on a number you look up. Police, the FBI and government agencies never call or text to demand payment or personal data (FBI PSA I-091726). Families should agree a code word for emergencies: listeners cannot rely on hearing that a voice is fake.
- Help on the phone itself: iPhone Call Screening (iOS 26) asks unknown callers for their reason. Android's Scam Detection warns during calls on some Pixel and Galaxy phones and is off until switched on (Google, Feb 2026). Neither replaces calling back.

## In person / at the door
- Scam: utility workers demanding entry or immediate payment, roofers and pavers after storms ("leftover asphalt"), fake charity collectors, distraction burglary (one talks, one enters), "your car is leaking" in parking lots, skimmers on card readers and ATMs, somebody signing older people up for hospice or medical equipment (FBI, Jun 2026), a courier for your cash or gold.
- Verify: ask for ID and call the company on its published number while they wait outside. Real utilities don't take cash at the door.

## Websites, pop-ups and search ads
- Scam: pop-up saying the computer is infected with a number to call, store with prices far too low and only crypto/Zelle/wire, a search ad that copies a bank's login, a cloned brand site, fake tracking pages. Sponsored search results copy stores, banks and government sites (FTC, Nov 2026): type the address yourself.
- Check: domain age (search "whois <domain>"), reviews off the site itself, payment methods without buyer protection.

## Software downloads, GitHub repositories, cheats and cracks
<!-- harvestwright: ishandutta2007-awesome-ai-hr https://github.com/ishandutta2007/Awesome-AI-HR tier - 2026-12-15 -->
- Scam: a code repository that is only a README with a Download button to a zip in an odd folder or to a generic `Release.zip`; paid software "free", cracked or pre-activated; game cheats; an archive with a password; "More info" then "Run anyway", antivirus off, an exclusion; a page that has you press Win+R or Win+X and paste a command (ClickFix, often behind a fake CAPTCHA). Campaigns copy thousands of repositories at once (Trend Micro, 2025; Island and Apiiro, 2026), and "awesome" lists have carried them.
- Check: the project's own site links to the repository, the history shows real code rather than "Update README.md", downloads come from the Releases page. Unsigned hobby apps also ask you to click past SmartScreen, so that alone is not a verdict; together with any item above it is.
- Already ran it: treat it as an infostealer. From a clean device change passwords, starting with email and banking, sign out of all sessions, and follow recovery step 4.

## Marketplaces, rentals, tickets
- Scam: seller wants payment off-platform, overpayment then refund, shipping-only for local items, rental landlords who can't show it, sellers of vacant land who will not meet (the owner's name is real, the seller is not; owners can ask the county recorder for alerts, FBI, Jun 2026), verification codes ("send me the code to prove you're real" = Google Voice takeover).

## Social media and dating
- Scam: romance that never meets on video, then needs money; investment mentors; crypto "trading platforms" showing fake profits; hacked friends selling things or sharing "is this you in this video?" links; giveaways from copied celebrity accounts.

## Jobs and money offers
- Scam: ads under a real employer's name, an application that wants your licence, SSN or bank number before there is an offer (FTC, Dec 2026), hired without an interview, asked to buy equipment with a check they send, task/"optimisation" jobs that ask you to deposit to unlock earnings, reshipping packages, money mule "payment processing". Founders: an "investor" who wants proof of funds in crypto (FBI, Dec 2026).

## Political, charity and survey texts
- Usually legit but pushy when: a known group, its own domain or a known texting platform, an opt-out that works. Suspicious when: an unknown group on free hosting, a unique-ID link, a donation through an unusual method, a link to "register" you (use vote.gov) or a campaign "investment" (FBI, Oct 2026). Check committees at fec.gov, charities on the IRS Tax Exempt Organization Search or Charity Navigator; pollsters on AAPOR's Transparency Initiative.
