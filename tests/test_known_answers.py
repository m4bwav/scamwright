"""Input with a known right answer: real addresses that must stay quiet, copies that must not, warnings and requests.

Every message here is made up. Numbers are from the 555-01xx range, mail domains are invented.
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "skills", "scamwright", "scripts")
sys.path.insert(0, SCRIPTS)
import sw  # noqa: E402


def url_codes(u):
    return {f["code"] for f in sw.check_url(u)["findings"]}


def heavy(u):
    return [f["flag"] for f in sw.check_url(u)["findings"] if f["weight"] >= 3]


def codes(text):
    r = sw.scan(text)
    return {h["code"] for h in r["flags"]} | {f["code"] for u in r["urls"] for f in u["findings"]}


class Addresses(unittest.TestCase):
    def test_real_addresses_stay_quiet(self):
        for u in """https://www.citizensbank.com/ https://www.firstcitizens.com/ https://groups.google.com/g/x https://messages.google.com/web
                https://www.purchasingpower.com/ https://www.jpmorganchase.com/ https://www.amazon.de/dp/B0 https://www.amazon.com.au/
                https://www.google.co.uk/maps https://www.ebay.co.uk/itm/1 https://www.dhl.de/ https://www.paypal.me/sam https://aws.amazon.com/
                https://s3.amazonaws.com/x/y.png https://www.chairs.com/ https://www.shirts.com/ https://www.startups.com/ https://www.messageboard.org/
                https://www.nortonhealthcare.com/ https://outlook.live.com/mail/ https://fonts.googleapis.com/css https://www.ssa.gov/ https://oig.ssa.gov/
                https://informeddelivery.usps.com/ https://www.theupsstore.com/ https://support.apple.com/en-us/ https://forms.gle/abc123
                https://www.gov.uk/ https://www.costco.co.uk/ https://home.barclays/ https://www.passaic.edu/ https://www.massage.com/""".split():
            self.assertEqual(heavy(u), [], u)

    def test_known_address_is_named(self):
        self.assertEqual(sw.check_url("https://www.amazon.co.uk/")["official"], "amazon")
        self.assertNotIn("official", sw.check_url("https://www.amazon-prime-refund.com/"))

    def test_lookalikes(self):
        for u, code in (("https://paypa1.com/login", "lookalike"), ("https://arnazon.com/", "lookalike"), ("https://rnicrosoft.com/", "lookalike"),
                        ("https://goog1e.com/", "lookalike"), ("https://faceb00k.com/", "lookalike"), ("https://wellsfarg0.com/", "lookalike"),
                        ("https://netfl1x-billing.com/", "lookalike"), ("https://micorsoft-login.com/", "lookalike"),
                        ("https://www.p\u0430ypal.com/", "unicode-host"), ("https://xn--pypal-4ve.com/", "punycode"),
                        ("https://secure-chase.com/", "brand-mismatch"), ("https://irs-refund.com/", "brand-mismatch"),
                        ("https://ups-delivery.net/", "brand-mismatch"), ("https://appleid-verify.com/", "brand-mismatch"),
                        ("https://amazon-prime-refund.com/", "brand-mismatch"), ("https://usps.top/", "brand-mismatch")):
            r = sw.check_url(u)
            self.assertIn(code, {f["code"] for f in r["findings"]}, u)
            self.assertTrue(any(sw.is_hard(f) for f in r["findings"]), u)

    def test_address_that_only_starts_right(self):
        for u, base in (("https://irs.gov-payment.cfd/x", "gov-payment.cfd"), ("https://txdmv.gov-kxs.cc/pay", "gov-kxs.cc"),
                        ("https://usps.com-track.top/i", "com-track.top"), ("https://paypal.com.account-verify.top/x", "account-verify.top")):
            r = sw.check_url(u)
            self.assertEqual(r["registrable"], base)
            self.assertIn("fake-suffix", {f["code"] for f in r["findings"]}, u)
        for u in ("https://www.example.com/", "https://mail.example.com.au/", "https://a.b.example.co.uk/", "https://www.education.gov.uk/"):
            self.assertNotIn("fake-suffix", url_codes(u), u)

    def test_registrable(self):
        for host, want in (("www.example.com", "example.com"), ("www.example.co.il", "example.co.il"), ("a.example.com.sg", "example.com.sg"),
                           ("shop.example.com.pl", "example.com.pl"), ("b.example.org.au", "example.org.au"), ("x.gov.in", "x.gov.in"),
                           ("pay.example.us.com", "example.us.com"), ("www.example.police.uk", "example.police.uk"),
                           ("foo.bar.s3.amazonaws.com", "bar.s3.amazonaws.com"), ("www.example.de", "example.de")):
            self.assertEqual(sw.registrable(host), want)

    def test_numeric_addresses(self):
        # 134744072 and 0x8.8.8.8 are 8.8.8.8 to a browser
        for u in ("http://8.8.8.8/login", "http://134744072/login", "http://0x8.8.8.8/login", "http://[2001:4860:4860::8888]/login"):
            self.assertIn("raw-ip", url_codes(u), u)
        for u in ("http://192.168.1.1/", "http://3232235777/", "http://localhost:3000/", "http://[::1]:8080/", "http://printer.local/"):
            self.assertEqual(url_codes(u), {"local-address"}, u)

    def test_at_sign_and_backslash(self):
        for u in ("https://chase.com@evil.example/", "https://chase.com:443@evil.example/", "https://chase.com%2Flogin@evil.example/x"):
            r = sw.check_url(u)
            self.assertEqual((r["host"], "at-trick" in {f["code"] for f in r["findings"]}), ("evil.example", True), u)
        self.assertEqual(sw.check_url("https://evil.example\\@chase.com/")["host"], "evil.example")

    def test_link_inside_a_link(self):
        evil = "https://paypal-billing.example/pay"
        for u in ("https://nam02.safelinks.protection.outlook.com/?url=https%3A%2F%2Fpaypal-billing.example%2Fpay&data=05%7C02&reserved=0",
                  "https://urldefense.proofpoint.com/v2/url?u=https-3A__paypal-2Dbilling.example_pay&d=DwMFaQ&c=x",
                  "https://urldefense.com/v3/__https://paypal-billing.example/pay__;!!abc$",
                  "https://www.google.com/url?q=https://paypal-billing.example/pay&sa=D",
                  "https://shop.example/redirect?url=https%3A%2F%2Fpaypal-billing.example%2Fpay"):
            r = sw.check_url(u)
            self.assertEqual(r["goes_to"]["url"], evil, u)
            self.assertIn("brand-mismatch", {f["code"] for f in r["findings"]}, u)
        # a link that carries an address of its own site goes nowhere else
        self.assertNotIn("goes_to", sw.check_url("https://shop.example/login?url=https://www.shop.example/cart"))

    def test_unreadable_addresses_do_not_crash(self):
        for u in ("https://evil[.]com", "http://[", "https://x.example/?url=http://a.b[", "http://a:b@c:99999/", "http://", "xn--a.com"):
            self.assertIn("score", sw.check_url(u), u)
        self.assertEqual(sw.check_url("hxxps://evil[.]example/x")["host"], "evil.example")


class Messages(unittest.TestCase):
    def test_links_without_https(self):
        for t, host in (("Your parcel is waiting. Update your address at usps-redelivery.top", "usps-redelivery.top"),
                        ("Court summons issued; pay the filing charge now at docketfee.top", "docketfee.top"),
                        ("Confirm at hxxps://paypal-verify[.]top/login today", "paypal-verify.top")):
            self.assertEqual([u["host"] for u in sw.scan(t)["urls"]], [host], t)
        for t in ("I left it over there.Live music starts at 8", "He said no.Then he left.", "Mail me at sam@shop-example.top"):
            self.assertEqual(sw.scan(t)["urls"], [], t)

    def test_code_requests(self):
        for t in ("Hi! I sent my verification code to your number by mistake, can you send it back to me?",
                  "To cancel the charge, please read me the 6-digit code you just received.",
                  "Fraud team here. An agent will call you and ask for the code we text you.",
                  "I need the code that just came to your phone so I can confirm you are real.",
                  "Reply with your PIN and online banking password to keep your account."):
            r = sw.scan(t)
            self.assertIn("share-code", {h["code"] for h in r["flags"]}, t)
            self.assertEqual(r["risk"], "high", t)

    def test_genuine_codes_are_not_requests(self):
        for t in ("G-123456 is your Google verification code. Don't share your code with anyone.",
                  "Your one-time code is 554820. We will NEVER call or text you to ask for this code. Do not share it.",
                  "Use verification code 123456 to sign in. Never give this code to anyone.",
                  "Your code is: 123456. Don\u2019t share it with anyone.",
                  "Give the driver your pickup code 4471 when they arrive.",
                  "Can you share the PIN for the conference room? Thanks!",
                  "No need to reset your password or share a code. You are all set."):
            r = sw.scan(t)
            self.assertNotIn("share-code", {h["code"] for h in r["flags"]}, t)
            self.assertIn(r["risk"], ("low", "some"), t)

    def test_gift_cards(self):
        for t in ("I'm in a meeting. I need you to get 5 Apple gift cards for a client, scratch the back and send me photos.",
                  "You can pay the bond with Target gift cards.", "Buy two gift cards and read me the numbers."):
            self.assertTrue(sw.scan(t)["hard_red_flag"], t)
        for t in ("This weekend at Target: get a $10 gift card when you spend $40 on groceries. Reply STOP to opt out.",
                  "Thanks for the gift card, the kids loved it!"):
            r = sw.scan(t)
            self.assertFalse(r["hard_red_flag"], t)
            self.assertIn(r["risk"], ("low", "some"), t)

    def test_a_warning_is_not_the_scam(self):
        for t in ("Bank tip: we will never ask you to move your money to a safe account or to install AnyDesk.",
                  "Scammers may ask you to pay with gift cards or at a Bitcoin ATM. Hang up.",
                  "If someone asks you to buy gift cards and read the numbers, it is a scam.",
                  "No officer will collect cash from your home."):
            self.assertFalse(sw.scan(t)["hard_red_flag"], t)

    def test_cash_blackmail_and_device_codes(self):
        for t, code in (("Withdraw the money and an officer will pick up the cash at 5.", "cash-courier"),
                        ("Put your cash in a shoebox and mail it to this address.", "cash-courier"),
                        ("I recorded you through your webcam. Pay or I send the video to all your contacts.", "blackmail"),
                        ("To join the meeting open microsoft.com/devicelogin and enter the code H7KD2QX.", "device-code"),
                        ("NOTICE OF DEFAULT. Traffic violation. Scan the QR code to pay $6.99 before your hearing.", "qr"),
                        ("Your computer is infected with a virus, call us.", "infected"),
                        ("The breeder needs the transport fee before delivery of the puppy.", "pay-first")):
            self.assertIn(code, codes(t), t)

    def test_brand_in_the_text_and_a_strange_link(self):
        t = "USPS: your package could not be delivered because of an incomplete address. Confirm it here: %s"
        r = sw.scan(t % "https://parcel-desk.example/us")
        self.assertIn("sender-link", {h["code"] for h in r["flags"]})
        self.assertIn(r["risk"], ("elevated", "high"))
        self.assertNotIn("sender-link", {h["code"] for h in sw.scan(t % "https://www.usps.com/redelivery")["flags"]})

    def test_words_of_everyday_life(self):
        # "14 cracked tiles" plus a photo link used to be called malware
        self.assertNotIn("download-lure", codes("The roof has 14 cracked tiles, photos: https://photos.example/a1"))
        # the point in $4.35 does not end the sentence, and a curly apostrophe is an apostrophe
        self.assertIn("unpaid-fee", codes("Your balance of $4.35 for the toll is unpaid."))
        self.assertIn("secrecy", codes("Don\u2019t tell your bank about this."))
        for t in ("Your package was delivered to the front porch at 2:14 PM.", "Reminder: appointment with Dr. Lee tomorrow at 3 PM. Reply Y to confirm.",
                  "Early dismissal today at 1 PM because of ice.", "Your statement is ready. Sign in to the app to view it."):
            self.assertEqual(sw.scan(t)["risk"], "low", t)

    def test_family_and_job_openers(self):
        for t in ("Hi mom, my phone broke, this is my new number. Can you send me 400 for the repair? Don't tell dad.",
                  "We have a remote job, 60 minutes a day, $150-$500 per day. Contact us on WhatsApp +1 432 555 0100: https://wa.me/14325550100"):
            self.assertIn(sw.scan(t)["risk"], ("elevated", "high"), t)

    def test_known_scripts(self):
        # two weak flags that together are a known script
        for t in ("Remote job, no experience needed, $200 per day. Write to me on Telegram.",
                  "Your PC is infected with a virus. Call +1 888 555 0142 now.",
                  "A warrant is out in your name. Call Sergeant Hill at 512-555-0134.",
                  "You have won our lucky draw! Call 512-555-0177 to collect."):
            r = sw.scan(t)
            self.assertIn("script", {h["code"] for h in r["flags"]}, t)
            self.assertIn(r["risk"], ("elevated", "high"), t)
        for t in ("Your card ending 1008 was used for $1,912.40. You'll earn 3,825 points. If you don't recognize it, call the number on your card.",
                  "The job starts on Monday. Text me on WhatsApp when you arrive.", "Mom, I got a new phone, same number as before."):
            self.assertNotIn("script", codes(t), t)

    def test_low_is_not_called_safe(self):
        self.assertIn("no sign of safety", sw.scan("Hello, is this a good time to talk?")["note"])


MAIL = """From: %s
To: you@example.org
Reply-To: %s
Subject: %s
Authentication-Results: mx.example.org; spf=%s smtp.mailfrom=x; dkim=%s; dmarc=%s
MIME-Version: 1.0
Content-Type: text/%s; charset=utf-8

%s
"""


class Mail(unittest.TestCase):
    def scan(self, sender, body, reply=None, subject="Your order", auth=("pass", "pass", "pass"), kind="plain"):
        return sw.scan(MAIL % (sender, reply or sender, subject, *auth, kind, body))

    def test_sender(self):
        r = self.scan("Amazon Support <desk@gmail.com>", "Your order has a problem. Reply with your phone number.")
        self.assertIn("sender-mismatch", {h["code"] for h in r["flags"]})
        self.assertEqual(r["risk"], "high")
        r = self.scan("PayPal Service <service@paypal-billing-help.example>", "You sent a payment of $699.99. If this was not you call +1 808 555 0142.")
        self.assertIn("brand-mismatch", {h["code"] for h in r["flags"]})
        self.assertIn("sender-domain", {h["code"] for h in self.scan("Netflix Billing <info@brightfield.example>", "Update your card.")["flags"]})

    def test_reply_to_and_authentication(self):
        found = {h["code"] for h in self.scan("Dana Ruiz <dana@brightfield.example>", "Can you pay this invoice today?", "dana@gmail.com",
                                              auth=("fail", "fail", "fail"))["flags"]}
        self.assertTrue({"reply-to", "auth-fail"} <= found, found)

    def test_genuine_mail_is_quiet(self):
        r = self.scan("Amazon.com <auto-confirm@amazon.com>", "Your order has shipped. Track it in your account: https://www.amazon.com/orders")
        self.assertEqual([h for h in r["flags"] if h["weight"] >= 2], [])
        self.assertEqual(r["risk"], "low")
        self.assertEqual(self.scan("Apple Grove Farm <hello@applegrove.example>", "The orchard opens on Saturday.")["flags"], [])

    def test_forwarded_mail_has_a_sender_too(self):
        for line in ("From: PayPal Service <service@brightfield.example>", "> From: PayPal Service <service@brightfield.example>",
                     "*From:* PayPal Service [mailto:service@brightfield.example]"):
            t = "Is this real?\n\n---------- Forwarded message ----------\n%s\nSubject: Your invoice\n\nYou sent a payment of $699.99." % line
            self.assertIn("sender-domain", codes(t), line)
        self.assertNotIn("sender-domain", codes("Fwd\nFrom: PayPal <service@paypal.com>\nSubject: Receipt\n\nYou paid $5.00."))

    def test_attached_page_or_program(self):
        text = ("From: Dana <dana@brightfield.example>\nTo: you@example.org\nSubject: Remittance\nMIME-Version: 1.0\n"
                "Content-Type: multipart/mixed; boundary=b\n\n--b\nContent-Type: text/plain\n\nSee attached.\n"
                "--b\nContent-Type: application/octet-stream\nContent-Disposition: attachment; filename=\"%s\"\n\nx\n--b--\n")
        for name, want in (("remittance.html", True), ("invoice.pdf.exe", True), ("invoice.pdf", False), ("photo.jpg", False)):
            self.assertEqual("attachment" in codes(text % name), want, name)

    def test_link_text_and_target(self):
        page = '<html><body><p>Hello</p><a href="%s">%s</a></body></html>'
        bad = self.scan("Service <a@brightfield.example>", page % ("https://evil.example/x", "https://www.paypal.com/signin"), kind="html")
        self.assertIn("link-text", {h["code"] for h in bad["flags"]})
        self.assertEqual([u["host"] for u in bad["urls"]][0], "evil.example")
        good = self.scan("Service <a@brightfield.example>", page % ("https://amzn.to/x", "www.amazon.com"), kind="html")
        self.assertNotIn("link-text", {h["code"] for h in good["flags"]})
        self.assertIn("link-text", codes("Sign in at [www.chase.com](https://evil.example/x)"))

    def test_encoded_body_is_read(self):
        text = ("From: a@brightfield.example\nTo: you@example.org\nSubject: =?utf-8?B?R2lmdCBjYXJkcw==?=\nMIME-Version: 1.0\n"
                "Content-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: base64\n\n"
                "QnV5IHR3byBnaWZ0IGNhcmRzIGFuZCByZWFkIG1lIHRoZSBudW1iZXJzLg==\n")  # Buy two gift cards and read me the numbers.
        self.assertIn("gift-card", {h["code"] for h in sw.scan(text)["flags"]})


class CommandLine(unittest.TestCase):
    def run_sw(self, *args, text=None):
        env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        return subprocess.run([sys.executable, os.path.join(SCRIPTS, "sw.py"), *args], input=None if text is None else text.encode("utf-8"),
                              capture_output=True, env=env)

    def test_every_way_in(self):
        text = "Don\u2019t tell your bank \U0001F92B Buy two gift cards and read me the numbers."
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "msg.txt")
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
            for args, given in ((("scan", "--text", text), None), (("scan", "--file", path), None), (("scan",), text)):
                p = self.run_sw(*args, text=given)
                self.assertEqual(p.returncode, 0, p.stderr)
                self.assertIn("risk: high", p.stdout.decode("utf-8"))
                self.assertIn("Don't tell your bank", p.stdout.decode("utf-8"))
        r = json.loads(self.run_sw("scan", "--json", text=text).stdout)
        self.assertTrue({"risk", "score", "hard_red_flag", "flags", "good_signs", "urls", "note"} <= set(r))

    def test_url_command(self):
        p = self.run_sw("url", "https://evil[.]example/x", "https://www.p\u0430ypal.com/", "https://www.usps.com/")
        out = p.stdout.decode("utf-8")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("host=evil.example", out)
        self.assertIn("known address of usps", out)
        self.assertEqual(len(json.loads(self.run_sw("url", "--json", "https://a.example/", "https://b.example/").stdout)), 2)



class LandPlots(unittest.TestCase):
    def test_plots_sold_on_a_coming_permission_are_flagged(self):
        for t in ("Own a quarter-acre plot outside Cambridge for \u00a39,500. Planning permission is expected within 18 months and your plot could be worth ten times as much.",
                  "We have divided prime farmland into 40 plots. Once the council rezones it, investors will double their money.",
                  "Invest in raw land in Arizona, $99 down, $99 a month. Right in the path of growth, values are set to soar.",
                  "A man at a seminar offered me a plot in a field. He said the council will approve houses there and I could sell it for ten times what I pay.",
                  "We hold title to greenbelt acreage being released for housing. Get in before the price rises. Minimum investment 12,000 euros.",
                  "A handful of plots left. The local plan is being reviewed, and once the land gets permission each plot could be worth five times what you pay.",
                  "Guaranteed buy back! Purchase a plot in our field now. Houses will be built here soon, and a builder will buy you out at a huge profit.",
                  "Your plot at Meadow View: a developer wants to buy it now that planning was granted. Pay the 2,400 transfer fee to release your profit."):
            self.assertIn("land-plot", codes(t), t)

    def test_zoning_notices_listings_and_gardens_stay_quiet(self):
        for t in ("Hearing notice: applicant requests rezoning from RR to MF-4 on 12.3 acres. Staff recommends approval.",
                  "Your building permit for lot 14 was approved. Pay the $85 fee at the counter.", "Lot 7, 1.2 acres, zoned R-2, utilities at the street, asking $95,000.",
                  "3 bed house on a half-acre lot, zoned residential, $320,000, open house Sunday.", "Farmland values in Iowa fell 4 percent last year.",
                  "Our investors' meeting is Tuesday. Lots to cover: planning for the new year and the office move.",
                  "I invest in rentals. Do you know if the duplex on Pine is zoned for short-term lets?", "Parking lots near the stadium double their prices on game days.",
                  "Great investment! 5.2 acres zoned commercial with highway frontage. $410,000.", "Building plot with full planning permission for a three-bed house, 0.3 acres. Ideal investment.",
                  "Children must get permission to enter the garden plots, and adults could help water twice a week. It doubles the harvest.",
                  "The local plan is open for comment until May. It covers 400 acres north of the river and would allow a new school.",
                  "Buyer to verify zoning. 1 acre, owner financing, invest in your future!"):
            self.assertNotIn("land-plot", codes(t), t)


class SteadyPayouts(unittest.TestCase):
    def test_a_return_by_the_month_is_flagged(self):
        for t in ("My friend from church has been in this fund for two years and it pays him 2% every month like clockwork.",
                  "Our investors get their money back at 1.5 percent per week.", "Returns of 3% a day, paid out on Fridays.",
                  "Join our real estate club, members receive 3% monthly on what they put in.", "Weekly dividends of 1.2% on your deposit, principal returned any time.",
                  "You earn 0.8% daily, compounded, for 200 days.", "Put $5,000 in and get 1.5% back every week until you withdraw.", "Fixed monthly income of 5% on your capital."):
            self.assertIn("investment", codes(t), t)

    def test_fees_interest_and_growth_stay_quiet(self):
        for t in ("The savings account pays 4.1% a year.", "A late fee of 2% per month applies to unpaid balances.", "The fund returned 7% last year.",
                  "Sales grew 3% every month this spring.", "Tenants pay a late fee of 1% per day after the fifth.",
                  "The savings account pays 0.35% a month, 4.2% APY.", "The fund's fee is 0.1% per month.", "Our payroll provider pays weekly; tax is 7.65% every week on gross pay."):
            self.assertNotIn("investment", codes(t), t)

if __name__ == "__main__":
    unittest.main()
