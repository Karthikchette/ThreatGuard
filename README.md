# ThreatGuard - fake message & link detector

Paste an SMS / WhatsApp / email text or a link. ThreatGuard returns **FAKE / SUSPICIOUS / LIKELY GENUINE**,
a 0-100 risk score, a confidence level, the exact reasons, and what to do next.

## Run (Windows / Mac / Linux)
```
pip install -r requirements.txt
copy .env.example .env        (Mac/Linux: cp .env.example .env)   then put your VirusTotal key in .env
The virusTotal API key is mandatory
python server.py              ->  open http://127.0.0.1:8000 (if any error in 8000 use port 5050)
```
No Node/npm needed. The UI is one file (`static/index.html`) served by `server.py`.

## Test
```
python -m unittest discover -s tests -v
```

## How it decides
1. **Message rules** (`threatguard/engine.py`): OTP/PIN requests, fake police/"digital arrest", remote-access apps,
   guaranteed returns, fake jobs/fees, lottery, KYC/account-block threats, fake parcel/customs, billing lures,
   QR/collect tricks. Whole-word regexes; "never share your OTP" warnings are ignored; genuine OTP/bank alerts reduce the score.
2. **Link rules**: look-alike domains (`paytrn.com`, `amaz0n-offers.com`), brand name on wrong domain, `@` trick,
   raw IP, shorteners, risky endings, `.apk` downloads, free-hosting pages. Trusted domains are matched on the
   *registered* domain, so `sbi.co.in.evil.com` is not trusted.
3. **VirusTotal**: reads the existing report first (nothing submitted); submits only unseen URLs. 3+ malicious engines = FAKE.
   A clean VirusTotal result raises confidence but never clears a look-alike domain (new scam sites are often unlisted).

Verdict: score >= 60 FAKE, 30-59 SUSPICIOUS, below 30 LIKELY GENUINE.

## Privacy & security
- Server listens on 127.0.0.1 only; cross-origin POSTs are rejected; input capped at 20,000 chars; output is rendered as text (no XSS).
- History stores only the first 200 characters, in `data/threatguard.db` (git-ignored).
- URLs in your input are sent to VirusTotal. Don't scan links containing tokens or passwords.

## Limits (be honest with users)
- Rule-based: it misses scams with no scam wording (romance / "hi dear" chats) and can't verify who really sent a message.
- "LIKELY GENUINE" means *nothing suspicious found*, never a guarantee. Always confirm in the official app.
- Report fraud: cybercrime.gov.in or call 1930 (India).
