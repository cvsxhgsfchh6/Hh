#!/usr/bin/env python3
"""
hi2_full_test.py — FakeMail / hi2.in full diagnostic + checker

KNOWN BEHAVIOUR (probed live Dec 2026)
─────────────────────────────────────
SMTP mail.hi2.in:25
  550 "...blocked by the FakeMail User..."  → TAKEN (solid)
  550 "does not exist" / "owner deleted"    → AVAILABLE (solid)
  250 Accepted                              → AMBIGUOUS
      admin@ gets 250 even when already claimed in @FakeMailBot
      random free names also get 250
      → never treat 250 alone as available

HTTP https://hi2.in/api/custom + invisible reCAPTCHA
  Real source of truth for 250 cases
  Free self-solved tokens often → 403 HTML (Cloudflare / WAF)
  Needs: residential HTTP proxy and/or CAPTCHA_API_KEY (2captcha)

BUGS / LIMITATIONS
  1. SMTP cannot detect all taken names (admin@ etc.)
  2. Free captcha tokens rejected → 403
  3. Datacenter IPs blocked by Cloudflare (empty body or 403)
  4. Message "Your IP or Email address blocked" is ambiguous
     (IP block vs mailbox taken) — probe random names first

Usage:
  python hi2_full_test.py
  python hi2_full_test.py admin@hi2.in test@hi2.in
  python hi2_full_test.py list.txt
  set HTTP_PROXY=http://user:pass@host:port
  set CAPTCHA_API_KEY=xxxxxxxx
  set MODE=smtp|http|both   (default both)
"""

from __future__ import annotations

import os
import random
import re
import secrets
import smtplib
import string
import sys
import time
import urllib.parse
from threading import Lock

import requests

ALLOWED = ("hi2.in", "telegmail.com")
MX = "mail.hi2.in"
SITEKEY = "6LfEUPkgAAAAAKTgbMoewQkWBEQhO2VPL4QviKct"
CO = "aHR0cHM6Ly9oaTIuaW46NDQz"
UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

PROXY = (
    os.environ.get("HTTP_PROXY", "").strip()
    or os.environ.get("HTTPS_PROXY", "").strip()
    or ""
)
CAPTCHA_KEY = os.environ.get("CAPTCHA_API_KEY", "").strip()
MODE = os.environ.get("MODE", "both").strip().lower()  # smtp | http | both
TIMEOUT = 12
DELAY = 0.4

_ver_lock = Lock()
_ver_cache = {"v": None, "ts": 0.0}


# ── SMTP ────────────────────────────────────────────────────────────────────

def smtp_rcpt(email: str) -> tuple[int, str]:
    s = smtplib.SMTP(timeout=TIMEOUT)
    try:
        s.connect(MX, 25)
        s.ehlo("probe.local")
        code, msg = s.mail("<>")
        if code != 250:
            raw = msg.decode(errors="replace") if isinstance(msg, bytes) else str(msg)
            return code, f"MAIL FROM failed: {raw}"
        code, msg = s.rcpt(email)
        raw = msg.decode(errors="replace") if isinstance(msg, bytes) else str(msg)
        return code, " ".join(raw.split())
    finally:
        try:
            s.quit()
        except Exception:
            pass


def smtp_classify(code: int, raw: str, ip_blocked: bool = False) -> str:
    low = raw.lower()
    if code == 250:
        return "likely"  # ambiguous
    if code == 550:
        if "blocked by the fakemail user" in low:
            return "error" if ip_blocked else "taken"
        if "does not exist" in low or "owner deleted" in low:
            return "available"
        return "error"
    return "error"


def probe_ip_blocked() -> bool:
    """If random free names also get FakeMail 550 → our IP is blocked."""
    blocked = ok = 0
    print("SMTP IP probe (2 random names)...")
    for i in range(2):
        name = "".join(secrets.choice(string.ascii_lowercase) for _ in range(14))
        email = f"{name}@hi2.in"
        try:
            code, raw = smtp_rcpt(email)
            print(f"  probe[{i+1}] {code} {email} | {raw[:65]}")
            low = raw.lower()
            if code == 550 and "blocked by the fakemail user" in low:
                blocked += 1
            elif code == 250 or (code == 550 and ("does not exist" in low or "owner deleted" in low)):
                ok += 1
        except Exception as e:
            print(f"  probe[{i+1}] FAIL {type(e).__name__}: {e}")
        time.sleep(DELAY)
    blocked_ip = blocked >= 1 and ok == 0
    print(f"IP blocked (FakeMail on free names): {blocked_ip}\n")
    return blocked_ip


# ── HTTP / reCAPTCHA ────────────────────────────────────────────────────────

def _sess() -> requests.Session:
    s = requests.Session()
    s.headers.update({
        "User-Agent": UA,
        "Accept-Language": "en-US,en;q=0.9",
        "Sec-Ch-Ua": '"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"',
        "Sec-Ch-Ua-Mobile": "?0",
        "Sec-Ch-Ua-Platform": '"Windows"',
    })
    if PROXY:
        s.proxies = {"http": PROXY, "https": PROXY}
    return s


def _version() -> str:
    with _ver_lock:
        if _ver_cache["v"] and time.time() - _ver_cache["ts"] < 3600:
            return _ver_cache["v"]
    try:
        r = _sess().get("https://www.google.com/recaptcha/api.js", timeout=8)
        m = re.search(r"/releases/([\w-]+)/", r.text)
        if m:
            with _ver_lock:
                _ver_cache["v"] = m.group(1)
                _ver_cache["ts"] = time.time()
            return m.group(1)
    except Exception:
        pass
    return "HzvUlBBhftrPtgXS-eyBM8Au"


def _token_free() -> str | None:
    ver = _version()
    cb = "".join(random.choices(string.ascii_lowercase + string.digits, k=12))
    sess = _sess()
    sess.headers["Referer"] = "https://hi2.in/"
    anchor = (
        f"https://www.google.com/recaptcha/api2/anchor"
        f"?ar=1&k={SITEKEY}&co={CO}&hl=en&v={ver}&size=invisible&cb={cb}"
    )
    try:
        r1 = sess.get(anchor, timeout=TIMEOUT)
    except Exception as e:
        print(f"    captcha anchor: {e}")
        return None
    challenge = None
    for pat in (r'id="recaptcha-token" value="([^"]+)"', r'"rresp","([^"]+)"'):
        m = re.search(pat, r1.text or "")
        if m:
            challenge = m.group(1)
            break
    if not challenge:
        print("    captcha: no challenge")
        return None
    time.sleep(0.3)
    payload = (
        f"v={ver}&reason=q&c={urllib.parse.quote(challenge)}"
        f"&k={SITEKEY}&co={CO}&hl=en&size=invisible"
        f"&chr=%5B89%2C64%2C27%5D&vh=13599012192&bg=!GgA4oQEAABkEBQAAAA"
    )
    try:
        r2 = sess.post(
            f"https://www.google.com/recaptcha/api2/reload?k={SITEKEY}",
            data=payload,
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Referer": anchor,
                "Origin": "https://www.google.com",
            },
            timeout=TIMEOUT,
        )
    except Exception as e:
        print(f"    captcha reload: {e}")
        return None
    for pat in (r'\["rresp","([^"]+)"', r'"rresp","([^"]+)"'):
        m = re.search(pat, r2.text or "")
        if m:
            return m.group(1)
    print("    captcha: no rresp")
    return None


def _token_2captcha() -> str | None:
    if not CAPTCHA_KEY:
        return None
    try:
        r = requests.post(
            "https://2captcha.com/in.php",
            data={
                "key": CAPTCHA_KEY,
                "method": "userrecaptcha",
                "googlekey": SITEKEY,
                "pageurl": "https://hi2.in/",
                "invisible": "1",
                "json": "1",
            },
            timeout=30,
        )
        data = r.json()
        if data.get("status") != 1:
            print(f"    2captcha submit: {data}")
            return None
        req_id = data["request"]
        print(f"    2captcha id={req_id} waiting...")
        for _ in range(36):
            time.sleep(5)
            r2 = requests.get(
                "https://2captcha.com/res.php",
                params={"key": CAPTCHA_KEY, "action": "get", "id": req_id, "json": 1},
                timeout=30,
            )
            data2 = r2.json()
            if data2.get("status") == 1:
                return data2["request"]
            if data2.get("request") != "CAPCHA_NOT_READY":
                print(f"    2captcha: {data2}")
                return None
    except Exception as e:
        print(f"    2captcha error: {e}")
    return None


def http_check(username: str, domain: str) -> tuple[str, str]:
    tok = _token_2captcha() or _token_free()
    if not tok:
        return "error", "captcha_failed"
    print(f"    captcha OK len={len(tok)}")

    sess = _sess()
    try:
        sess.get("https://hi2.in/", timeout=10)
    except Exception:
        pass

    try:
        r = sess.post(
            "https://hi2.in/api/custom",
            data={"domain": domain, "prefix": username, "recaptcha": tok},
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Origin": "https://hi2.in",
                "Referer": "https://hi2.in/",
                "Accept": "application/json, text/plain, */*",
                "X-Requested-With": "XMLHttpRequest",
                "Sec-Fetch-Dest": "empty",
                "Sec-Fetch-Mode": "cors",
                "Sec-Fetch-Site": "same-origin",
            },
            timeout=20,
        )
    except Exception as e:
        return "error", f"http_exc:{type(e).__name__}"

    body = r.text or ""
    print(f"    API {r.status_code} len={len(body)} ct={r.headers.get('content-type','')}")

    if r.status_code == 403 or (r.status_code == 200 and not body.strip()):
        title = re.search(r"<title>([^<]+)</title>", body, re.I)
        return "error", f"waf_{r.status_code}" + (f":{title.group(1)}" if title else "")

    if r.status_code == 429:
        return "error", "rate_limited"

    if r.status_code == 200 and body.strip():
        try:
            data = r.json()
        except Exception:
            return "error", "bad_json"
        got = str(data.get("email", "")).lower()
        if got == f"{username}@{domain}".lower():
            return "available", "http_match"
        return "taken", f"http_json:{str(data)[:60]}"

    if r.status_code == 400:
        try:
            err = str(r.json().get("error", "")).lower()
        except Exception:
            err = body.lower()
        if "recaptcha" in err:
            return "error", "captcha_rejected"
        if "taken" in err or "already" in err:
            return "taken", "http_400_taken"
        return "taken", "http_400"

    return "error", f"http_{r.status_code}"


# ── combine ─────────────────────────────────────────────────────────────────

def check_one(email: str, ip_blocked: bool = False) -> tuple[str, str]:
    email = email.strip().lower()
    if "@" not in email:
        return "invalid", "no @"
    user, domain = email.split("@", 1)
    if domain not in ALLOWED:
        return "invalid", f"domain {domain}"

    smtp_st = smtp_detail = None
    http_st = http_detail = None

    if MODE in ("smtp", "both"):
        try:
            code, raw = smtp_rcpt(email)
            smtp_st = smtp_classify(code, raw, ip_blocked=ip_blocked)
            smtp_detail = f"smtp {code} {raw[:70]}"
            print(f"    SMTP → {smtp_st} | {smtp_detail}")
        except Exception as e:
            smtp_st, smtp_detail = "error", f"smtp {type(e).__name__}: {e}"
            print(f"    SMTP → error | {smtp_detail}")

    # solid SMTP answers — no need HTTP
    if smtp_st in ("taken", "available") and MODE == "both":
        return smtp_st, smtp_detail or ""

    if MODE in ("http", "both") and (smtp_st is None or smtp_st in ("likely", "error")):
        http_st, http_detail = http_check(user, domain)
        print(f"    HTTP → {http_st} | {http_detail}")
        if http_st in ("available", "taken"):
            return http_st, http_detail

    # prefer solid smtp over error
    if smtp_st in ("taken", "available"):
        return smtp_st, smtp_detail or ""
    if smtp_st == "likely":
        return "likely", (smtp_detail or "") + (f" | http:{http_detail}" if http_detail else "")
    return "error", (http_detail or smtp_detail or "unknown")


def load_emails(argv: list[str]) -> list[str]:
    if not argv:
        return [
            "test@hi2.in",
            "admin@hi2.in",
            "info@hi2.in",
            "user@hi2.in",
            "".join(secrets.choice(string.ascii_lowercase) for _ in range(12)) + "@hi2.in",
            "".join(secrets.choice(string.ascii_lowercase) for _ in range(12)) + "@hi2.in",
        ]
    if len(argv) == 1 and os.path.isfile(argv[0]):
        lines = open(argv[0], encoding="utf-8-sig").read().splitlines()
    else:
        lines = argv
    out, seen = [], set()
    for line in lines:
        for item in re.split(r"[\s,;]+", line.split("#", 1)[0]):
            item = item.strip().lower()
            if not item:
                continue
            if "@" not in item:
                item = f"{item}@hi2.in"
            if item not in seen and item.split("@")[-1] in ALLOWED:
                seen.add(item)
                out.append(item)
    return out


def main() -> None:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    print("=" * 52)
    print("HI2 / FakeMail FULL TEST")
    print("=" * 52)
    print(f"MODE        : {MODE}")
    print(f"HTTP_PROXY  : {PROXY or '(direct)'}")
    print(f"CAPTCHA_KEY : {'set' if CAPTCHA_KEY else '(free self-solve)'}")
    print()
    print("Known bugs:")
    print("  • SMTP 250 = ambiguous (admin taken + free both 250)")
    print("  • Free captcha → often 403 Cloudflare")
    print("  • Need residential proxy / 2captcha for HTTP truth")
    print()

    # connectivity
    if MODE in ("smtp", "both"):
        try:
            smtp_rcpt("probe@hi2.in")
            print("SMTP connect: OK")
        except Exception as e:
            print(f"SMTP connect: FAIL {e}")
            if MODE == "smtp":
                sys.exit(1)

    if MODE in ("http", "both"):
        try:
            r = _sess().get("https://hi2.in/", timeout=10)
            print(f"HTTP hi2.in : {r.status_code} len={len(r.text)} cf={r.headers.get('cf-ray','-')}")
        except Exception as e:
            print(f"HTTP hi2.in : FAIL {e}")

    print()
    ip_blocked = False
    if MODE in ("smtp", "both"):
        ip_blocked = probe_ip_blocked()

    emails = load_emails(sys.argv[1:])
    print(f"checking {len(emails)} email(s)\n")

    icons = {
        "available": "✅",
        "taken": "❌",
        "likely": "🟡",
        "error": "⚠️",
        "invalid": "🚫",
    }
    counts = {k: 0 for k in icons}
    rows = []

    for i, email in enumerate(emails, 1):
        print(f"[{i}/{len(emails)}] {email}")
        st, detail = check_one(email, ip_blocked=ip_blocked)
        counts[st] = counts.get(st, 0) + 1
        rows.append((email, st, detail))
        print(f"  → {icons.get(st, '?')} {st.upper()}\n")
        time.sleep(DELAY)

    print("=" * 52)
    print(
        f"available: {counts['available']} | taken: {counts['taken']} | "
        f"likely: {counts['likely']} | error: {counts['error']}"
    )
    print()
    print("taken     = solid (SMTP 550 FakeMail or HTTP confirmed)")
    print("available = solid (SMTP does-not-exist or HTTP confirmed)")
    print("likely    = SMTP 250 only — claim in @FakeMailBot to confirm")
    print("error     = network / captcha / Cloudflare")
    if not PROXY and not CAPTCHA_KEY:
        print()
        print("For HTTP truth on 250 names:")
        print("  set HTTP_PROXY=http://user:pass@host:port")
        print("  set CAPTCHA_API_KEY=your_2captcha_key")

    for label, key in (("TAKEN", "taken"), ("AVAILABLE", "available"), ("LIKELY", "likely")):
        group = [e for e, s, _ in rows if s == key]
        if group:
            print(f"\n{label}:")
            for e in group:
                print(f"  {e}")


if __name__ == "__main__":
    main()
