# Scam families

The playbook behind most scams is the same: **create emotion (fear, greed, love, urgency), cut off verification (secrecy, "stay on the line"), and take payment that can't be reversed.**

| Family | Script | Tell |
|---|---|---|
| Impersonation (bank, IRS, SSA, police, Amazon, Microsoft) | Your account is compromised or you owe money | Asks you to move money, read a code or pay in gift cards or crypto |
| Toll, delivery, DMV and court fines | Small unpaid fee, link or QR code to pay | Free-hosting or odd-TLD link. TxDOT says it sends no texts or emails about past-due tolls; E-ZPass, FasTrak and courts warn the same way |
| Tech support | Pop-up or call about a virus | Number to call, remote-access app (AnyDesk, TeamViewer, Quick Assist) |
| Family emergency, grandparent, voice clone | Relative in jail or hospital, don't tell anyone | Secrecy plus urgency; call the relative on their known number |
| Romance | Months of chat, then a crisis or investment | Never meets on live video |
| Pig butchering (investment) | Wrong-number text becomes a friendship, then a trading app | Profits you can't withdraw without "taxes" or "fees" |
| Ponzi scheme, often through a friend, a church or a club | A fund or property deal that already pays people you know, high or strangely steady; leave the payouts in and earn more | Payouts nobody ties to what the business earned: new money pays the old. A friend who was paid proves nothing, he may be a victim too. Ask for the business's own accounts and look up the seller on investor.gov |
| Land banking: small plots as an investment | A field cut into plots, sold by phone, mail or seminar; it will be rezoned or get building permission soon and then be worth many times the price | No permission applied for, land where building is restricted, nobody to resell to. Ask the planning office of that county or council about this very parcel, and see the land before signing. UK: look the firm up on the FCA's Firm Checker and Warning List. US: if the developer owed you a property report, the contract can be cancelled until midnight of the seventh day, and for two years if you never got the report (15 USC 1703). Later an offer to buy the plot back for a fee is the second scam |
| Job and task scams | Easy remote work, pay to unlock tasks | You pay the employer |
| Fake check / overpayment | Check for more than owed, send back the difference | The check bounces days later |
| Prize, lottery, sweepstakes | You won, pay fees or taxes first | Real prizes never cost money |
| Fake invoice / callback phishing | Charge for software, call to cancel | Phone number in a PDF or email body |
| Business email compromise | Supplier or CEO changes bank details | Verify on a known number before paying |
| Account takeover by code | "Send me the code I just sent you" | Codes are never shared |
| Consent and device-code phishing | "Allow this app" or "enter this code" on a real sign-in page | No password asked, and a new password alone does not end the access |
| Cash courier | Withdraw it or buy gold, someone will collect it, or mail it in a box | The FTC never tells anyone to do that; government and real firms never ask you to buy gold (FBI) |
| Recovery scam | We can get your lost money back for a fee | Targets people already scammed |
| QR code | Sticker on parking meters, letters | Pay only in the official app |
| Charity after disasters | New charity name, urgent appeal | Check registries; give directly on the charity's own site |
| Rental and marketplace | Owner abroad or "can't show it", pay deposit before seeing, keys by mail; overpay and refund | Off-platform payment; sw.py flags owner-away + sight-unseen (rental-combo) |
| Crypto giveaways and deepfake celebrities | Send 1 and get 2 back | Always a scam |
| Home repair and storm chasers | Pay up front, never return | Unlicensed, cash only |
| Veterans' benefits | "Help" filing or boosting VA claims for a fee, pension buyouts | Real VA claim help is free through accredited reps |
| Elicitation (profile building) | Friendly stranger, survey, quiz or "verify your details" call collecting small facts, no money asked | The facts answer security questions later. Verdict: Unclear, profile building. Ask: do they need this fact for the reason they gave? Pressing after a no is the sign |
| Sextortion by email | Claims to have video, demands crypto | Usually bluff with a leaked password; don't pay, report |
| Sextortion by somebody you met online | A chat turns sexual fast, then a real clip or picture of you and a demand | No bluff, but the same answer: do not pay (it brings the next demand), stop answering, keep the messages. Block the picture at stopncii.org; taken under 18: takeitdown.ncmec.org, and nobody copies it. Steps: shieldwright, `sw.py incident private-images` or `private-images-minor` |

Irreversible payment methods are the strongest single tell: gift cards, crypto, wire, Zelle/Venmo/Cash App to strangers, cash couriers, gold bars. By total loss, bank transfers lead, then crypto (FTC 2025 data). Imposters took $3.5 billion in 2025; reports of government imposters rose 40%, partly through fake toll texts (FTC, May 2026). Nearly 30% of people who lost money were first reached on social media (FTC, Apr 2026).

## Influence levers

Name the levers you see in a verdict. One lever is ordinary marketing; several together, aimed at money, codes or personal data, are the pattern. After Hadnagy, *Social Engineering* (2011), ch. 6.

| Lever | Tell | Ask yourself |
|---|---|---|
| Reciprocity | "We already refunded you", a gift or favour first | Did I ask for it? Does accepting it oblige me? |
| Concession | A big ask, then a "reduced" one | Would I agree to the small ask on its own? |
| Scarcity | Only a few left, specially selected, ends tonight | Would it matter if I waited a day? |
| Authority | Badge, title, agency, uniform, letterhead | Can I reach them through a number I already have? |
| Commitment | Small yeses first, then the real ask | Would I say yes if this were the first question? |
| Liking | Flattery, shared interests, warmth from a stranger | Would I do this for a stranger I did not like? |
| Social proof | Your neighbours, thousands of customers already did | Can I check that anyone did? |
| Fear and urgency | Threats, deadlines, account locked | Already flagged as urgency, arrest, account-lock |

`sw.py` flags scarcity, reciprocity and social proof at weight 1 each, so they only lift a score that other flags already raised.

