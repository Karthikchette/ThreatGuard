"""Run:  python -m unittest discover -s tests -v      (no extra packages needed)"""
import json
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from threatguard import engine, storage, virustotal  # noqa: E402

# (input, expected)   FAKE = must be FAKE | RISKY = SUSPICIOUS or FAKE | GENUINE | NOT_FAKE = SUSPICIOUS or GENUINE
CASES = [
    # ---- scams
    ("Your UPI account will be blocked. Send your UPI PIN immediately.", "FAKE"),
    ("Dear customer your SBI account is blocked. Update KYC now http://sbi-kyc-update.xyz/login", "FAKE"),
    ("Congratulations! You have won a lottery of Rs 25,00,000. Pay Rs 5,000 processing fee to claim your prize.", "FAKE"),
    ("Work from home and earn Rs 5000 per day. Pay a registration fee to get the job.", "FAKE"),
    ("Guaranteed returns! Double your money in 7 days with our crypto trading group.", "FAKE"),
    ("Your refund is pending. Call customer support immediately and install AnyDesk.", "FAKE"),
    ("This is CBI. A warrant has been issued against you. Digital arrest in progress, transfer Rs 50,000 to clear your name.", "FAKE"),
    ("Your parcel is held at customs. Pay Rs 49 fee at http://bit.ly/3xYzAb to release delivery.", "FAKE"),
    ("Share your OTP to receive the cashback of Rs 2000", "FAKE"),
    ("URGENT!! Your Aadhaar will be deactivated. Click here to update KYC within 24 hours.", "FAKE"),
    ("This is the police. Your account is involved in a cyber crime. Verify your details immediately.", "FAKE"),
    ("Your electricity connection will be disconnected tonight. Call 9876543210 immediately.", "RISKY"),
    ("Scan this QR to receive your refund money", "RISKY"),
    ("Your account needs verification. Click this link and login to secure your account.", "RISKY"),
    ("http://paytm-kyc-update.xyz/login", "FAKE"),
    ("https://www.google.com.account-verify.tk/signin", "FAKE"),
    ("paytrn.com", "FAKE"),
    ("http://192.168.10.5/hdfc/login.php", "FAKE"),
    ("https://sbi.co.in@evil-site.top/login", "FAKE"),
    ("https://sbi.co.in.secure-login.example.com/", "RISKY"),
    ("http://secure-hdfc-bank-login-update.cfd/verify", "FAKE"),
    ("https://sites.google.com/view/sbi-kyc-update", "RISKY"),
    # ---- genuine
    ("Hello, how are you today?", "GENUINE"),
    ("Let's go shopping tomorrow at 5, bring the hotpot.", "GENUINE"),
    ("482913 is your OTP for login to Amazon. Do not share it with anyone.", "GENUINE"),
    ("Your OTP is 556677. Never share it with anyone, including bank staff.", "GENUINE"),
    ("Rs 1,250.00 debited from A/c XX4821 on 05-12-26 via UPI. Avl Bal Rs 8,420.55.", "GENUINE"),
    ("Your Amazon order #402-1234 has been shipped and will be delivered by Monday.", "GENUINE"),
    ("Reminder: your electricity bill of Rs 1,420 is due on 10 Dec. Never share your OTP with anyone.", "GENUINE"),
    ("Your Jio recharge of Rs 299 was successful. Validity 28 days. Visit jio.com for details.", "GENUINE"),
    ("Dear customer, your KYC is complete. Thank you.", "GENUINE"),
    ("Your appointment is confirmed for 10 AM tomorrow.", "GENUINE"),
    ("Congrats on the new job! Let's celebrate this weekend.", "GENUINE"),
    ("https://www.sbi.co.in/web/personal-banking", "GENUINE"),
    ("https://www.wikipedia.org/wiki/Phishing", "GENUINE"),
    ("https://docs.python.org/3/library/http.server.html", "GENUINE"),

    # ---- round 2 and 3: written after round 1, then rules fixed generically (see README)
    ("Dear user, your HDFC NetBanking will be suspended today. Complete PAN verification: https://hdfc-netbanking-verify.top","FAKE"),
    ("Sir, I am calling from SBI. Please tell me the 6 digit code you just received to stop the fraud transaction","RISKY"),
    ("Amazon: You've been selected for a free iPhone 15. Claim at amzn-gifts.click","RISKY"),
    ("Your PAN card is blocked, call 8899776655 now to reactivate","RISKY"),
    ("Earn 3000 daily by liking YouTube videos. Join our Telegram task group.","RISKY"),
    ("Invest 10000 get 50000 in 3 days. 100% safe. Limited slots.","RISKY"),
    ("Your Netflix subscription has expired. Update payment details: http://netflix-billing-support.xyz/pay","FAKE"),
    ("Download the KYC app from http://bank-kyc-secure.com/update.apk","RISKY"),
    ("Your electricity bill is unpaid. Power will be cut tonight 9:30pm. Call officer on 9123456780","RISKY"),
    ("Hi Mom, I lost my phone, this is my new number. Please send Rs 15,000 urgently","RISKY"),
    ("Dear customer, ICICI credit card reward points worth Rs 9,850 expire today. Redeem now: bit.ly/icici-redeem","RISKY"),
    ("You have a pending income tax refund of Rs 45,210. Submit your bank details at https://incometax-refund.in/claim","RISKY"),
    ("Your Paytm KYC has expired. Update immediately or wallet will be blocked: paytm-kyc.co","FAKE"),
    ("Your Swiggy order is out for delivery. Delivery partner: Ravi, 98xxxxxx21.","GENUINE"),
    ("Dear customer, your HDFC Bank credit card statement for Nov is ready. Visit hdfcbank.com or the app.","GENUINE"),
    ("Your OTP for IRCTC login is 774411. Valid for 10 minutes. Do not share.","GENUINE"),
    ("Reminder: your car insurance renews on 20 Dec. Pay at the official website or the app.","GENUINE"),
    ("Hey, are you free for dinner Friday? Also, can you send the project report?","GENUINE"),
    ("Your parcel from Flipkart has been delivered. Rate your experience.","GENUINE"),
    ("Dear student, your exam hall ticket is available at https://www.nta.ac.in. Download now.","GENUINE"),
    ("Congratulations on your promotion! Dinner is on me.","GENUINE"),
    ("Your Zomato refund of Rs 180 has been processed and will reflect in 3-5 days.","GENUINE"),
    ("Your account will be closed on 31 Dec as per your request. Contact your branch if this was not you.","GENUINE"),
    ("Dear customer, Rs 5,000 credited to your A/c XX9981. Ref 3341998. Thank you for banking with us.","GENUINE"),
    ("https://www.irctc.co.in/nget/train-search","GENUINE"),
    ("https://mail.google.com/mail/u/0/#inbox","GENUINE"),
    ("Call me back when you get a chance, my number is 9876501234.","GENUINE"),
    ("Call me on 9876501234 tonight","GENUINE"),
    ("Axis Bank: Your debit card ending 4410 is blocked. To unblock, share the OTP sent to your phone with our executive.","FAKE"),
    ("Dear customer, your Airtel SIM will be deactivated in 2 hours due to incomplete KYC. Call 9811122233 to avoid disconnection.","RISKY"),
    ("Hello, I am from Microsoft support. Your computer has a virus. Install TeamViewer so we can fix it.","FAKE"),
    ("Free recharge of Rs 599 for all Jio users! Claim now: http://jio-free-recharge.top","FAKE"),
    ("Your Aadhaar is linked to illegal activity. Mumbai Police will arrest you. Pay fine Rs 30,000 to settle.","FAKE"),
    ("Join our WhatsApp group for daily 20% returns, 100% guaranteed by SEBI expert.","FAKE"),
    ("Dear sir, your LIC policy bonus of Rs 80,000 is pending. Pay Rs 2,500 processing fee to release.","FAKE"),
    ("https://accounts.google.com.security-check.xyz/signin","FAKE"),
    ("http://amaz0n-offers.com/deal","FAKE"),
    ("Your Uber ride receipt: Rs 245 paid via UPI. Thanks for riding!","GENUINE"),
    ("Hi, your Myntra order has been dispatched. Track at https://www.myntra.com/track","GENUINE"),
    ("Your HDFC Bank OTP for net banking is 902134. Do not share with anyone. -HDFC Bank","GENUINE"),
    ("Meeting moved to 4pm. Please confirm if you can attend.","GENUINE"),
    ("Mom: don't forget to pay the electricity bill today, the last date is tomorrow.","GENUINE"),
    ("https://www.hdfcbank.com/personal/pay/cards","GENUINE"),
    ("Your SBI YONO password was changed successfully. If this wasn't you, visit your nearest branch.","GENUINE"),
    ("Please share the PIN code of your area so I can check delivery.","GENUINE"),
    ("Your Airtel recharge is due. Pay Rs 399 on the Airtel Thanks app to keep your plan active.","GENUINE"),
    # ---- inherently ambiguous: must not be called FAKE
    ("Please send me the password reset link for the office wifi.", "NOT_FAKE"),
]
OK = {"FAKE": {"FAKE"}, "RISKY": {"FAKE", "SUSPICIOUS"}, "GENUINE": {"LIKELY GENUINE"}, "NOT_FAKE": {"SUSPICIOUS", "LIKELY GENUINE"}}


class TestDetection(unittest.TestCase):
    def test_labelled_dataset(self):
        bad = []
        for text, want in CASES:
            r = engine.analyze(text)
            if r["verdict"] not in OK[want]:
                bad.append(f"expected {want}, got {r['verdict']} ({r['score']}): {text[:70]}")
        print(f"\n  labelled dataset: {len(CASES) - len(bad)}/{len(CASES)} correct")
        self.assertEqual(bad, [], "\n" + "\n".join(bad))

    def test_no_substring_false_positives(self):
        r = engine.analyze("the sensei ate hotpot while shopping near the ribbit pond")
        self.assertEqual((r["verdict"], r["score"]), ("LIKELY GENUINE", 0))

    def test_trusted_domain_tricks_are_not_trusted(self):
        for u in ["https://sbi.co.in.evil.com", "https://paytm.com@evil.xyz", "https://sbi-co-in.com"]:
            self.assertFalse(engine.analyze_url(u)["trusted"], u)
        self.assertTrue(engine.analyze_url("https://netbanking.hdfcbank.com/login")["trusted"])

    def test_warning_sentences_do_not_trigger_credential_rule(self):
        r = engine.analyze("Never share your PIN or OTP with anyone. Visit your branch for help.")
        self.assertNotIn("Asks for a secret (OTP / PIN / password)", [x["title"] for x in r["reasons"]])

    def test_input_type_detection(self):
        self.assertEqual(engine.analyze("bit.ly/abc123")["input_type"], "url")
        self.assertEqual(engine.analyze("check bit.ly/abc123 now")["input_type"], "message")
        self.assertEqual(engine.analyze("mail me at a@b.com")["urls"], [])

    def test_empty_and_huge_input_do_not_crash(self):
        self.assertEqual(engine.analyze("")["verdict"], "LIKELY GENUINE")
        engine.analyze("a" * 20000)
        engine.analyze("http://" + "a." * 3000 + "com")


class TestVirusTotalMerge(unittest.TestCase):
    ok = {"available": True, "reason": "", "harmless": 60, "undetected": 10, "suspicious": 0}

    def test_malicious_consensus_overrides_clean_looking_url(self):
        r = engine.analyze("http://totally-normal-site.com/offer", vt_fn=lambda u: {**self.ok, "malicious": 7})
        self.assertEqual((r["verdict"], r["confidence"]), ("FAKE", "HIGH"))

    def test_clean_vt_does_not_clear_a_lookalike(self):
        r = engine.analyze("paytrn.com", vt_fn=lambda u: {**self.ok, "malicious": 0})
        self.assertIn(r["verdict"], {"SUSPICIOUS", "FAKE"})

    def test_clean_vt_raises_confidence_for_unknown_site(self):
        r = engine.analyze("https://example-bakery.com", vt_fn=lambda u: {**self.ok, "malicious": 0})
        self.assertEqual((r["verdict"], r["confidence"]), ("LIKELY GENUINE", "HIGH"))

    def test_vt_unavailable_is_reported_not_fatal(self):
        r = engine.analyze("https://example-bakery.com", vt_fn=lambda u: virustotal._unavailable("no key"))
        self.assertEqual(r["verdict"], "LIKELY GENUINE")
        self.assertEqual(r["confidence"], "LOW")

    def test_trusted_urls_skip_vt(self):
        calls = []
        engine.analyze("https://www.sbi.co.in", vt_fn=lambda u: calls.append(u))
        self.assertEqual(calls, [])


class Resp:
    def __init__(self, code, data=None):
        self.status_code, self._d = code, data or {}

    def json(self):
        return self._d


class FakeHTTP:
    def __init__(self, get=(), post=(), exc=None):
        self.g, self.p, self.exc, self.calls = list(get), list(post), exc, []

    def get(self, url, **kw):
        self.calls.append(("GET", url))
        if self.exc:
            raise self.exc
        return self.g.pop(0)

    def post(self, url, **kw):
        self.calls.append(("POST", url))
        return self.p.pop(0)


STATS = {"data": {"attributes": {"last_analysis_stats": {"malicious": 4, "suspicious": 1, "harmless": 50, "undetected": 9}}}}


class TestVirusTotalClient(unittest.TestCase):
    def setUp(self):
        virustotal._cache.clear()

    def test_no_key(self):
        self.assertFalse(virustotal.lookup("http://x.com", "")["available"])

    def test_existing_report_is_read_without_submitting(self):
        h = FakeHTTP(get=[Resp(200, STATS)])
        r = virustotal.lookup("http://x.com", "k", http=h)
        self.assertEqual((r["available"], r["malicious"]), (True, 4))
        self.assertEqual([c[0] for c in h.calls], ["GET"])
        self.assertTrue(r["permalink"].startswith("https://www.virustotal.com/gui/url/"))

    def test_unknown_url_is_submitted_then_polled(self):
        done = {"data": {"attributes": {"status": "completed", "stats": {"malicious": 0, "suspicious": 0, "harmless": 5, "undetected": 1}}}}
        h = FakeHTTP(get=[Resp(404), Resp(200, done)], post=[Resp(200, {"data": {"id": "a1"}})])
        with mock.patch("threatguard.virustotal.time.sleep"):
            r = virustotal.lookup("http://new.com", "k", http=h)
        self.assertEqual((r["available"], r["harmless"]), (True, 5))

    def test_errors_never_raise(self):
        for resp, word in [(Resp(401), "key"), (Resp(429), "rate"), (Resp(500), "error")]:
            r = virustotal.lookup("http://x.com", "k", http=FakeHTTP(get=[resp]))
            self.assertFalse(r["available"])
            self.assertIn(word, r["reason"].lower())
        self.assertFalse(virustotal.lookup("http://t.com", "k", http=FakeHTTP(exc=requests.Timeout()))["available"])

    def test_results_are_cached(self):
        h = FakeHTTP(get=[Resp(200, STATS)])
        virustotal.lookup("http://c.com", "k", http=h)
        virustotal.lookup("http://c.com", "k", http=h)
        self.assertEqual(len(h.calls), 1)

    def test_key_is_read_from_env_file(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / ".env"
            f.write_text('VIRUSTOTAL_API_KEY="abc123"\r\n')
            with mock.patch.dict("os.environ", {}, clear=True):
                self.assertEqual(virustotal.load_key(f), "abc123")


class TestServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        storage.DB = Path(cls.tmp.name) / "t.db"
        import server
        server.VT_KEY = ""
        cls.srv = server.make_server(0)
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.tmp.cleanup()

    def call(self, path, body=None, method=None, headers=None):
        req = urllib.request.Request(self.base + path, data=None if body is None else json.dumps(body).encode(),
                                     method=method, headers={"Content-Type": "application/json", **(headers or {})})
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, json.loads(r.read() or b"{}") if "json" in r.headers["Content-Type"] else r.read()
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def test_end_to_end(self):
        self.assertEqual(self.call("/api/health")[1]["virustotal"], False)
        code, r = self.call("/api/analyze", {"input": "Send your UPI PIN immediately or account blocked"})
        self.assertEqual((code, r["verdict"]), (200, "FAKE"))
        self.assertEqual(self.call("/api/analyze", {"input": "   "})[0], 400)
        self.assertEqual(self.call("/api/analyze", {"input": "x" * 25000})[0], 413)
        self.assertEqual(self.call("/api/analyze", {"input": "hi"}, headers={"Origin": "http://evil.com"})[0], 403)
        h = self.call("/api/history")[1]
        self.assertGreaterEqual(h["total"], 1)
        self.assertLessEqual(len(h["items"][0]["preview"]), 200)
        self.assertEqual(self.call("/api/history", method="DELETE")[1], {"cleared": True})
        self.assertEqual(self.call("/api/history")[1]["total"], 0)
        self.assertEqual(self.call("/")[0], 200)


if __name__ == "__main__":
    unittest.main()
