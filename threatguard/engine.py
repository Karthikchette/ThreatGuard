"""ThreatGuard detection engine. Pure Python, no network: every rule is unit-testable.

analyze(text, vt_fn=None) -> verdict dict. vt_fn(url) may return a VirusTotal result
(see virustotal.lookup); it is injected so tests can fake it.
"""
import re
import ipaddress
from urllib.parse import urlparse, unquote

# ------------------------------------------------------------------ data
MULTI_TLDS = {"co.in", "org.in", "gov.in", "nic.in", "ac.in", "net.in", "res.in", "com.au", "co.uk", "org.uk"}
TRUSTED = {
    "sbi.co.in", "onlinesbi.sbi", "hdfcbank.com", "icicibank.com", "axisbank.com", "kotak.com",
    "pnbindia.in", "bankofbaroda.in", "paytm.com", "phonepe.com", "amazon.in", "amazon.com",
    "flipkart.com", "google.com", "microsoft.com", "apple.com", "paypal.com", "netflix.com",
    "irctc.co.in", "rbi.org.in", "npci.org.in", "uidai.gov.in", "incometax.gov.in",
    "airtel.in", "jio.com", "github.com", "wikipedia.org",
}
# Anyone can publish here, so the parent brand's trust does NOT carry over.
USER_CONTENT = ("sites.google.com", "docs.google.com", "forms.gle", "drive.google.com", "storage.googleapis.com",
                "firebaseapp.com", "web.app", "github.io", "blogspot.com", "weebly.com", "wixsite.com", "netlify.app")
BRANDS = ["sbi", "onlinesbi", "yonosbi", "hdfc", "icici", "axis", "kotak", "paytm", "phonepe", "amazon", "flipkart",
          "google", "npci", "irctc", "uidai", "incometax", "aadhaar", "paypal", "microsoft", "apple", "netflix",
          "airtel", "jio", "whatsapp", "facebook", "instagram"]
STEMS = ["hdfcbank", "icicibank", "axisbank", "paytm", "phonepe", "amazon", "flipkart", "google", "paypal",
         "microsoft", "netflix", "incometax", "onlinesbi", "irctc", "airtel", "whatsapp", "facebook", "instagram"]
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "shorturl.at", "ow.ly",
              "buff.ly", "t.ly", "tiny.cc", "s.id", "bl.ink", "rebrand.ly", "wa.link"}
BAD_TLDS = {"tk", "ml", "ga", "cf", "gq", "top", "xyz", "click", "link", "zip", "mov", "icu", "buzz", "cyou", "cfd", "sbs", "rest", "vip"}
SENSITIVE = ("payment", "billing", "login", "signin", "verify", "update", "secure", "account", "kyc", "otp", "refund", "claim",
             "reward", "bonus", "wallet", "password", "unblock", "suspend")
BAD_EXT = {".apk": 35, ".exe": 30, ".scr": 30, ".bat": 30, ".msi": 30, ".jar": 25, ".zip": 15, ".rar": 15}
LEET = {ord(a): b for a, b in zip("01345$", "oleass")}


def _r(weight, title, detail, good=False):
    sev = "good" if good else "high" if weight >= 35 else "medium" if weight >= 15 else "low" if weight > 0 else "info"
    return {"weight": weight, "severity": sev, "title": title, "detail": detail}


def _dist(a, b):
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def reg_domain(host):
    p = host.split(".")
    if len(p) >= 3 and ".".join(p[-2:]) in MULTI_TLDS:
        return ".".join(p[-3:])
    return ".".join(p[-2:]) if len(p) >= 2 else host


def _on(host, domains):
    return any(host == d or host.endswith("." + d) for d in domains)


def is_trusted(host):
    if _on(host, USER_CONTENT):
        return False
    return reg_domain(host) in TRUSTED or (host.endswith((".gov.in", ".nic.in")) and host.count(".") >= 2)


def looks_typosquatted(name):
    n = name.replace("-", "").translate(LEET).replace("rn", "m").replace("vv", "w")
    for s in STEMS:
        if name == s:
            continue
        if n == s or (len(s) >= 6 and n[:1] == s[:1] and _dist(n, s) == 1):
            return s
    return None


# ------------------------------------------------------------------ URLs
def analyze_url(raw):
    url = raw.strip().strip(".,;:!?)]}>\"'")
    src = url if re.match(r"^[a-z][a-z0-9+.-]*://", url, re.I) else "https://" + url
    try:
        p = urlparse(src)
        host = (p.hostname or "").rstrip(".").lower()
        port = p.port
    except ValueError:
        return {"url": url, "host": "", "score": 60, "trusted": False,
                "reasons": [_r(60, "Malformed link", "The link cannot be parsed, which is typical of deceptive links.")]}
    if host.startswith("www."):
        host = host[4:]
    R = []
    if p.username or p.password or "@" in p.netloc:
        R.append(_r(45, "Hidden destination ('@' trick)", "Text before '@' is ignored by browsers; the real site is '%s'." % host))
    trusted = is_trusted(host) and not R
    if trusted:
        return {"url": url, "host": host, "score": 0, "trusted": True,
                "reasons": [_r(0, "Official domain", "%s is a recognised official domain." % reg_domain(host), good=True)]}
    sens = [w for w in SENSITIVE if w in (host + unquote(p.path + "?" + p.query)).lower()]
    try:
        ipaddress.ip_address(host)
        R.append(_r(45, "Raw IP address", "Legitimate services use domain names, not bare IP addresses."))
        is_ip = True
    except ValueError:
        is_ip = False
    if is_ip and sens:
        R.append(_r(min(18, 6 * len(sens)), "Sensitive words in address", "Contains: " + ", ".join(sens) + "."))
    if not is_ip:
        rd = reg_domain(host)
        tld = host.rsplit(".", 1)[-1]
        tokens = re.split(r"[.\-_]", host)
        stem = looks_typosquatted(rd.split(".")[0])
        if not stem:  # digit-for-letter swaps in any part of the name, e.g. amaz0n-offers.com
            stem = next((b for t in tokens for b in BRANDS if len(b) >= 4 and t.translate(LEET) != t and t.translate(LEET).startswith(b)), None)
        brand = next((b for b in BRANDS if any(t == b or (len(b) >= 4 and t.startswith(b)) for t in tokens)), None)
        if stem:
            R.append(_r(60, "Look-alike of '%s'" % stem, "'%s' imitates a well-known brand with swapped or altered characters." % rd))
        elif brand:
            R.append(_r(40 if sens else 30, "Brand name on an unofficial domain",
                        "The address uses '%s' but the real domain is '%s'." % (brand, rd)))
        if host in SHORTENERS:
            R.append(_r(30, "Shortened link", "The final destination is hidden; short links are common in SMS scams."))
        if "xn--" in host or any(ord(c) > 127 for c in host):
            R.append(_r(30, "Look-alike characters in domain", "Non-Latin or punycode characters can imitate real brand names."))
        if tld in BAD_TLDS:
            R.append(_r(12, "Abuse-prone domain ending", "'.%s' domains are cheap and heavily used for scams." % tld))
        if len(host.split(".")) - len(rd.split(".")) >= 3:
            R.append(_r(10, "Excessive subdomains", "Deep subdomains are used to push a fake brand name to the front."))
        if host.count("-") >= 3:
            R.append(_r(10, "Many hyphens in domain", "Strings like 'secure-login-update-bank' are typical of phishing hosts."))
        if sens:
            R.append(_r(min(18, 6 * len(sens)), "Sensitive words in address", "Contains: " + ", ".join(sens) + "."))
        if _on(host, USER_CONTENT):
            R.append(_r(10, "Free hosting platform", "Anyone can publish pages here, so the host's reputation does not apply."))
    if p.scheme.lower() == "http":
        R.append(_r(10, "No HTTPS", "The connection is not encrypted."))
    if port not in (None, 80, 443):
        R.append(_r(10, "Unusual port", "Non-standard port %s." % port))
    for ext, w in BAD_EXT.items():
        if p.path.lower().endswith(ext):
            R.append(_r(w, "Downloadable file (%s)" % ext, "Links that download files or apps are a common malware route."))
            break
    if len(url) > 180:
        R.append(_r(5, "Very long link", "Long links can hide the real destination."))
    if not R:
        R.append(_r(0, "No suspicious patterns in the address", "This does not prove the site is safe; it is simply unknown.", good=True))
    return {"url": url, "host": host, "score": min(100, sum(x["weight"] for x in R)), "trusted": False, "reasons": R}


URL_RE = re.compile(
    r"(?:https?://|www\.)[^\s<>\"']+|(?<![@\w.\-])[a-z0-9\-]+(?:\.[a-z0-9\-]+)*\."
    r"(?:com|in|co\.in|net|org|xyz|top|click|link|info|online|site|app|tk|ml|ga|cf|gq|icu|cc|me|ly|gl|co|vip|cfd|sbs)\b(?:/[^\s<>\"']*)?", re.I)


def extract_urls(text):
    out = []
    for m in URL_RE.findall(text):
        m = m.rstrip(".,;:!?)]}>\"'")
        if m and m.lower() not in [x.lower() for x in out]:
            out.append(m)
    return out[:5]


def looks_like_url(s):
    return " " not in s and "\n" not in s and bool(re.match(r"^(https?://\S+|[\w\-]+(\.[\w\-]+)+(/\S*)?)$", s, re.I))


# -------------------------------------------------------------- messages
CRED = r"(?:otp|one[- ]time password|upi pin|pin(?!\s*code)|mpin|cvv|password|passcode|card number|expiry date|aadhaar number|aadhar number|pan number|\d+[- ]?digit (?:code|number)|verification code|security code|authentication code)"
ASK = r"(?:share|send|tell|give|provide|enter|submit|forward|reply|type|read out|confirm|verify|update)"
WARNING = re.compile(r"(?:do not|don't|dont|never|not to)\s+(?:share|disclose|give|tell|reveal|send)[^.!?\n]*|never asks? (?:for|you)[^.!?\n]*", re.I)
MONEY = r"(?:₹|rs\.?|inr)\s?[\d,]+"
PATTERNS = [
    # key, weight, title, category, regex
    ("cred", 45, "Asks for a secret (OTP / PIN / password)", "Credential / OTP Phishing",
     rf"\b{ASK}\b[^.!?\n]{{0,45}}\b{CRED}\b|\b{CRED}\b[^.!?\n]{{0,30}}\b(?:to us|to me|to receive|to verify|to proceed|immediately)\b"),
    ("auth", 50, "Claims to be police / agency and threatens you", "Authority Impersonation ('Digital Arrest')",
     r"\b(?:police|cbi|crime branch|cyber ?crime|customs|narcotics|trai|enforcement directorate|court)\b[^.!?\n]{0,80}\b(?:arrest(?:ed)?|warrant|fir|illegal|laundering|summon|seiz(?:ed|ure))\b|digital arrest|"
     r"\b(?:involved in|linked to|connected with)\b[^.!?\n]{0,30}\b(?:cyber ?crime|laundering|fraud|illegal)\b"),
    ("remote", 35, "Asks you to install a remote-access app", "Tech-Support / Remote-Access Scam",
     r"\b(?:anydesk|any desk|teamviewer|team viewer|quick ?support|rustdesk|ultraviewer|remote (?:access|support))\b"),
    ("techsupport", 30, "Claims your device is infected / hacked", "Tech-Support / Remote-Access Scam",
     r"\b(?:your )?(?:computer|device|phone|pc|laptop|account)\b[^.!?\n]{0,20}\b(?:has|is|may be|been)\b[^.!?\n]{0,15}\b(?:virus|infected|hacked|compromised)\b|\b(?:microsoft|apple|windows|google) (?:support|technician|security)\b"),
    ("invest_hard", 60, "Guaranteed / impossible investment returns", "Investment Scam",
     r"\b(?:guaranteed (?:returns?|profits?|income)|double your money|risk[- ]free|100% (?:safe|guaranteed|secure|sure)|invest\s+(?:rs\.?|₹)?\s*[\d,]+[^.!?\n]{0,25}\b(?:get|earn|receive)\s+(?:rs\.?|₹)?\s*[\d,]+|(?:daily|weekly) (?:profits?|returns?|income)|\d{2,3}% (?:returns?|profits?) (?:daily|weekly|monthly))\b"),
    ("invest_soft", 20, "Investment tips / trading group pitch", "Investment Scam",
     r"\b(?:stock tips?|vip (?:group|tips)|insider (?:tips?|trading)|crypto (?:investment|trading)|forex (?:trading|signals?))\b"),
    ("fee", 35, "Asks for an upfront fee or deposit", "Advance-Fee / Fake Job Scam",
     r"\b(?:registration|processing|joining|security|clearance|refundable) (?:fee|deposit|charges?)\b"),
    ("job_hard", 30, "Unrealistic earning offer (daily pay / like-and-earn / task group)", "Fake Job Scam",
     r"\b(?:earn\s+(?:rs\.?|₹|inr)?\s*[\d,]+\s*(?:per |a |/)?\s*(?:day|daily|hour|week|weekly)|liking (?:youtube )?videos|like (?:and|&) (?:subscribe|share)|(?:youtube|telegram|whatsapp) (?:task|tasks|group))\b"),
    ("job_soft", 20, "Unsolicited work-from-home / part-time job offer", "Fake Job Scam",
     r"\b(?:work from home|part[- ]time job|data entry job)\b"),
    ("prize", 30, "Prize / lottery claim", "Lottery / Prize Scam",
     r"\b(?:you(?: have|'ve)? (?:won|been selected)|congratulations[^.!?\n]{0,40}\b(?:won|winner|selected|prize|reward|lottery|gift)\b|lucky (?:draw|winner)|lottery|jackpot|free (?:gift|iphone|recharge)|claim (?:your )?(?:reward|prize|gift|cashback))\b"),
    ("threat", 20, "Threatens to block / close your account", "Account-Suspension Scam",
     r"\b(?:account|a/c|card|sim|number|upi|wallet|kyc|aadhaar|aadhar|pan|connection|electricity|power|netbanking|net banking)\b[^.!?\n]{0,50}\b(?:cut(?: off)?|block(?:ed)?|suspend(?:ed)?|deactivat(?:ed|ion)|clos(?:ed|ure)|disconnect(?:ed)?|terminat(?:ed)?|freez(?:e|ing)|frozen)\b"),
    ("kyc", 18, "KYC / PAN / Aadhaar 'update' pressure", "KYC / Identity Scam",
     r"\b(?:kyc|pan|aadhaar|aadhar)\b[^.!?\n]{0,50}\b(?:update|expired?|pending|incomplete|verify|verification|suspend|block|link)\b|\b(?:update|complete|verify)\b[^.!?\n]{0,25}\b(?:kyc|pan|aadhaar|aadhar)\b"),
    ("verify", 20, "Says your account needs verification", "Phishing Link",
     r"\b(?:account|profile)\b[^.!?\n]{0,30}\b(?:needs? verif|verif(?:y|ication)|re-?activate|re-?validate)\b"),
    ("clicklink", 20, "Pushes you to click a link and log in", "Phishing Link",
     r"\bclick (?:on )?(?:this|the|below)? ?(?:link|here)\b|\btap (?:here|the link)\b|\b(?:login|log in|sign in)\b[^.!?\n]{0,20}\b(?:link|below)\b"),
    ("courier", 22, "Fake parcel / customs problem", "Courier / Customs Scam",
     r"\b(?:parcel|package|courier|shipment|consignment|customs)\b[^.!?\n]{0,60}\b(?:held|seized|failed|pending|on hold|stuck|returned|unclaimed|fee|duty|charges?)\b"),
    ("payask", 25, "Asks you to pay money to claim / unlock something", "Payment Request Scam",
     rf"\b(?:pay|send|transfer|deposit)\b[^.!?\n]{{0,40}}{MONEY}|{MONEY}[^.!?\n]{{0,40}}\b(?:to (?:claim|release|receive|unblock|activate)|fee|charges?)\b"),
    ("collect", 30, "Tricks you into approving a payment request / QR", "Payment Request Scam",
     r"\b(?:scan (?:the |this )?qr|collect request|approve (?:the )?request|accept (?:the )?(?:request|collect))\b[^.!?\n]{0,50}\b(?:receive|refund|cashback|money|payment)\b"),
    ("refund", 15, "Unexpected refund story", "Refund Scam",
     r"\brefund\b[^.!?\n]{0,40}\b(?:pending|failed|stuck|blocked|on hold|approved)\b|\b(?:excess|extra) (?:amount|payment)\b"),
    ("billing", 25, "Subscription / payment-details pressure", "Subscription / Billing Phishing",
     r"\b(?:subscription|membership|plan|payment method)\b[^.!?\n]{0,40}\b(?:expired?|suspended|cancel(?:l)?ed|failed|declined|on hold)\b|\b(?:update|verify|confirm)\b[^.!?\n]{0,20}\b(?:payment|billing|card) (?:details|info|method)\b"),
    ("urgency", 12, "Creates artificial urgency", None,
     r"\b(?:urgent(?:ly)?|immediate(?:ly)?|right now|asap|act now|last (?:chance|warning|reminder)|final (?:warning|notice)|within \d+\s*(?:hours?|hrs?|minutes?|mins?)|(?:today|tonight) only|expires? (?:today|soon|tonight))\b"),
    ("callnum", 8, "Asks you to call a mobile number", None, r"\bcall\b[^.!?\n]{0,30}(?:\+?91[\s-]?)?[6-9]\d{9}\b"),
]
COMPILED = [(k, w, t, c, re.compile(rx, re.I)) for k, w, t, c, rx in PATTERNS]
GENUINE = [
    (30, "Standard OTP notice that tells you not to share it",
     re.compile(r"\b\d{4,8}\b[^.\n]{0,30}\b(?:is|as) your (?:otp|one[- ]time password|verification code|login code)|your (?:otp|verification code) (?:is|for)\s*\d{4,8}", re.I)),
    (20, "Looks like a normal bank / UPI transaction alert",
     re.compile(r"\b(?:debited|credited)\b[^.\n]{0,80}\b(?:a/c|acct|account)\b|\b(?:a/c|acct|account)\b[^.\n]{0,40}\b(?:debited|credited)\b|\bavl\.? bal(?:ance)?\b", re.I)),
    (10, "Order / booking status update",
     re.compile(r"\b(?:order|booking|ticket|appointment)\b[^.\n]{0,40}\b(?:confirmed|shipped|delivered|out for delivery|scheduled)\b", re.I)),
]
ADVICE = {
    "default": ["Do not click links or call numbers in the message.", "Verify through the organisation's official app or website.", "Report scams at cybercrime.gov.in or call 1930 (India)."],
    "Credential / OTP Phishing": ["Never share an OTP, PIN, CVV or password with anyone - banks never ask.", "If you already shared one, call your bank's official number and block the card/UPI now.", "Report at cybercrime.gov.in or call 1930."],
    "Authority Impersonation ('Digital Arrest')": ["No agency arrests or interrogates people over WhatsApp/video call or SMS.", "Hang up, do not transfer money, and tell family.", "Report at cybercrime.gov.in or call 1930."],
    "Tech-Support / Remote-Access Scam": ["Never install AnyDesk/TeamViewer for someone who contacts you.", "If installed, uninstall it, disconnect the internet and call your bank.", "Report at cybercrime.gov.in or call 1930."],
    "Investment Scam": ["No genuine investment guarantees returns.", "Check the firm on the SEBI website before sending money.", "Do not join 'VIP' Telegram/WhatsApp groups."],
    "Phishing Link": ["Do not open the link or log in.", "Type the official website address yourself or use the official app.", "If you entered a password, change it now and enable 2-factor login."],
}


def _verdict(score):
    return "FAKE" if score >= 60 else "SUSPICIOUS" if score >= 30 else "LIKELY GENUINE"


def apply_vt(u, vt):
    """Fold a VirusTotal result into one URL result (mutates u)."""
    u["vt"] = vt
    if not vt or not vt.get("available"):
        u["reasons"].append(_r(0, "VirusTotal not used", (vt or {}).get("reason", "Unavailable."), good=False))
        return
    m, s = vt["malicious"], vt["suspicious"]
    if m >= 3:
        u["reasons"].append(_r(60, "VirusTotal: confirmed malicious", "%d security engines flag this URL as malicious." % m))
        u["score"] = max(u["score"] + 60, 90)
    elif m or s >= 2:
        u["reasons"].append(_r(30, "VirusTotal: flagged by some engines", "%d malicious / %d suspicious detections." % (m, s)))
        u["score"] = max(u["score"] + 30, 45)
    elif vt["harmless"] + vt["undetected"] > 0:
        u["reasons"].append(_r(0, "VirusTotal: no engine flagged it", "A clean scan is reassuring but not proof - brand-new scam sites are often not listed yet.", good=True))
    u["score"] = min(100, u["score"])


def analyze(text, vt_fn=None):
    text = (text or "").strip()
    itype = "url" if looks_like_url(text) else "message"
    urls = [analyze_url(u) for u in ([text] if itype == "url" else extract_urls(text))]
    if vt_fn:
        for u in urls:
            if not u["trusted"]:
                apply_vt(u, vt_fn(u["url"]))
    hits, reasons, cat_votes = [], [], []
    score, secret = 0, False
    url_score = max((u["score"] for u in urls), default=0)
    if itype == "message":
        clean = re.sub(r"\s+", " ", WARNING.sub(" ", text.lower()))
        for key, w, title, cat, rx in COMPILED:
            m = rx.search(clean)
            if m:
                hits.append(key)
                score += w
                if key == "cred":
                    secret = bool(re.search(r"\b(?:otp|one[- ]time|pin|mpin|cvv|card number|digit (?:code|number)|verification code|security code|authentication code)\b", m.group(0)))
                reasons.append(_r(w, title, 'Matched: "%s"' % m.group(0).strip()[:90]))
                if cat:
                    cat_votes.append((w, cat))
        if secret:  # OTP/PIN/CVV requests are always high risk; a lone 'password' mention is ambiguous
            score = max(score, 70)
        h = set(hits)
        if url_score >= 30 and h & {"threat", "kyc", "verify", "prize", "payask", "collect", "refund", "courier", "cred", "billing", "urgency"}:
            score += 15
            reasons.append(_r(15, "Pressure message plus a suspicious link", "Urgency or a problem claim paired with a risky link is the classic phishing pattern."))
        if "callnum" in h and h & {"threat", "kyc", "refund", "courier", "auth", "billing"}:
            score += 12
            reasons.append(_r(12, "Tells you to phone a number about a 'problem'", "Fraudsters use call-back numbers to pressure victims (vishing)."))
        letters = [c for c in text if c.isalpha()]
        if len(letters) >= 20 and sum(c.isupper() for c in letters) / len(letters) > 0.65:
            score += 5
            reasons.append(_r(5, "Mostly capital letters", "Shouting text is used to create pressure."))
        if not hits:
            for w, title, rx in GENUINE:
                if rx.search(text):
                    score = max(0, score - w)
                    reasons.append(_r(0, title, "Matches the format of genuine notifications.", good=True))
    total = url_score if itype == "url" else score + min(60, round(0.7 * url_score))
    vt_mal = max((u.get("vt", {}).get("malicious", 0) for u in urls if u.get("vt")), default=0)
    if vt_mal >= 3:
        total = max(total, 90)
    total = max(0, min(100, total))
    if url_score >= 30:
        cat_votes.append((url_score, "Phishing Link"))
    category = max(cat_votes)[1] if cat_votes and total >= 30 else None
    verdict = _verdict(total)
    n_sources = len(hits) + sum(u["score"] >= 30 for u in urls)
    if verdict == "FAKE":
        conf = "HIGH" if total >= 80 or vt_mal >= 3 or n_sources >= 3 else "MEDIUM"
    elif verdict == "SUSPICIOUS":
        conf = "MEDIUM" if total >= 40 else "LOW"
    else:
        untrusted = [u for u in urls if not u["trusted"]]
        vt_clean = untrusted and all(u.get("vt", {}).get("available") for u in untrusted)
        conf = "HIGH" if (urls and not untrusted) or vt_clean else "LOW" if untrusted else "MEDIUM"
    summaries = {
        "FAKE": "This looks like a scam%s. Do not act on it." % (" (%s)" % category if category else ""),
        "SUSPICIOUS": "Several warning signs%s. Treat it as unsafe until you verify it independently." % (" (%s)" % category if category else ""),
        "LIKELY GENUINE": "No scam patterns were found. This is not a guarantee - always verify unexpected requests.",
    }
    all_reasons = reasons + [dict(r, title="Link: " + r["title"]) for u in urls for r in u["reasons"] if r["weight"] or r["severity"] == "good"]
    all_reasons.sort(key=lambda r: (-r["weight"], r["severity"] != "good"))
    return {
        "input_type": itype, "verdict": verdict, "score": total, "confidence": conf, "category": category,
        "summary": summaries[verdict], "reasons": all_reasons,
        "urls": [{"url": u["url"], "host": u["host"], "score": u["score"], "trusted": u["trusted"], "vt": u.get("vt")} for u in urls],
        "advice": ADVICE.get(category, ADVICE["default"]) if verdict != "LIKELY GENUINE" else ADVICE["default"][1:2],
    }
