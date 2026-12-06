import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "skills", "scamwright", "scripts"))
import sw  # noqa: E402

POLL = ("Hello, this is the research team at PollSample, Inc. We are conducting a short, confidential survey "
        "of voters in State House District 7. this link is unique to you: "
        "https://pollsample-research.netlify.app/hd-7/?id=QX7RB2KD \nSTOP=END")
PETITION = ("Hey Sam! This is Dana with Civic Voices. Sign the petition today to address outside $$$ "
            "in TX elections - civicvoices.info/k3Zp\nReply STOP to unsubscribe")
TOLL = ("TxTag: You have an unpaid toll balance of $4.35. Pay immediately to avoid a late fee of $50: "
        "https://txtag-pay.top/pay")
GIFT = "This is the IRS. You owe back taxes. Buy Google Play gift cards and read me the numbers or a warrant will be issued."


RENTAL = ("I'm working overseas right now so I can't show you the apartment. Wire the deposit to hold it "
          "and I'll mail you the keys.")
REAL_RENTAL = ("The 1BR on Oak Ave is $1,450. Showings Saturday 10-2 with our leasing office; apply online after "
               "you tour. Questions? Call the office.")


class T(unittest.TestCase):
    def test_wiki_review_fixes(self):
        codes = lambda u: {f["code"] for f in sw.check_url(u)["findings"]}
        self.assertNotIn("tracking-id", codes("https://paypal-secure-login.com/login"))
        self.assertIn("tracking-id", codes("https://bit.ly/mo0Hf"))
        self.assertEqual(sw.check_url("http://192.168.4.20/x")["registrable"], "192.168.4.20")
        self.assertIn("urgent", {h["code"] for h in sw.scan("Pay now: https://txtag-pay.top/pay")["flags"]})
        self.assertIn("wire-safe", {h["code"] for h in sw.scan("Wire the deposit and I will mail the keys.")["flags"]})

    def test_rental_flags(self):
        codes = {h["code"] for h in sw.scan(RENTAL)["flags"]}
        self.assertTrue({"owner-away", "sight-unseen"} <= codes)
        self.assertNotIn(sw.scan(RENTAL)["risk"], ("low", "some"))
        real = {h["code"] for h in sw.scan(REAL_RENTAL)["flags"]}
        self.assertFalse(real & {"owner-away", "sight-unseen"})

    def test_free_host_and_id(self):
        r = sw.check_url("https://pollsample-research.netlify.app/hd-7/?id=QX7RB2KD")
        codes = {f["code"] for f in r["findings"]}
        self.assertIn("free-host", codes)
        self.assertIn("tracking-id", codes)
        self.assertEqual(r["registrable"], "pollsample-research.netlify.app")

    def test_brand_mismatch(self):
        r = sw.check_url("https://paypal-secure-login.com/x")
        self.assertIn("brand-mismatch", {f["code"] for f in r["findings"]})
        r2 = sw.check_url("https://www.paypal.com/signin")
        self.assertNotIn("brand-mismatch", {f["code"] for f in r2["findings"]})

    def test_at_trick_and_punycode(self):
        self.assertIn("at-trick", {f["code"] for f in sw.check_url("https://chase.com@evil.example/")["findings"]})
        self.assertIn("punycode", {f["code"] for f in sw.check_url("https://xn--pypal-4ve.com/")["findings"]})

    def test_toll_high(self):
        r = sw.scan(TOLL)
        self.assertEqual(r["risk"], "high")

    def test_gift_card_hard(self):
        r = sw.scan(GIFT)
        self.assertTrue(r["hard_red_flag"])
        self.assertEqual(r["risk"], "high")

    def test_poll_elevated_not_low(self):
        r = sw.scan(POLL)
        self.assertIn(r["risk"], {"some", "elevated", "high"})
        self.assertIn("opt-out", r["good_signs"])

    def test_petition_lower_than_toll(self):
        self.assertLess(sw.scan(PETITION)["score"], sw.scan(TOLL)["score"])

    def test_benign(self):
        self.assertEqual(sw.scan("See you at 6 for dinner, I'll bring the salad.")["risk"], "low")


if __name__ == "__main__":
    unittest.main()
