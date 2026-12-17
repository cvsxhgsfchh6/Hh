#!/usr/bin/env python3
"""
hi2_available_test.py — AVAILABLE only when signal is solid

NO random-name heuristics.

Solid AVAILABLE:
  • SMTP 550 "does not exist" / "owner deleted"
  • HTTP /api/custom 200 + email match  (needs CAPTCHA_API_KEY and/or residential HTTP_PROXY)

Solid TAKEN:
  • SMTP 550 "blocked by the FakeMail User"
  • HTTP 400 already taken / 200 without match

Everything else on SMTP 250 → UNKNOWN (not available, not taken)
  HTTP is attempted when MODE=both/http. If HTTP dies on Cloudflare → stays UNKNOWN.

Env:
  MODE=smtp|http|both     default both
  HTTP_PROXY=http://user:pass@host:port
  CAPTCHA_API_KEY=2captcha_key
  ONLY_AVAILABLE=1        print only confirmed available

Usage:
  python hi2_available_test.py
  python hi2_available_test.py admin@hi2.in test@hi2.in
  python hi2_available_test.py list.txt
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

MX = "mail.hi2.in"
ALLOWED = ("hi2.in", "telegmail.com")
SITEKEY = "6LfEUPkgAAAAAKTgbMoewQkWBEQhO2VPL4QviKct"
CO = "aHR0cHM6Ly9oaTIuaW46NDQz"
UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
TIMEOUT = 12
DELAY = 0.4

MODE = os.environ.get("MODE", "both").strip().lower()
PROXY = (
    os.environ.get("HTTP_PROXY", "").strip()
    or os.environ.get("HTTPS_PROXY", "").strip()
)
CAPTCHA_KEY = os.environ.get("CAPTCHA_API_KEY", "").strip()
ONLY_AVAILABLE = os.environ.get("ONLY_AVAILABLE", "0") == "1"

_ver_lock = Lock()
_ver_cache = {"v": None, "ts": 0.0}


# ── SMTP ────────────────────────────────────────────────────────────────────

def smtp_rcpt(email: str) -> tuple[int, str]:
    s = smtplib.SMTP(timeout=TIMEOUT)
    try:
        s.connect(MX, 25)
        s.ehlo("probe.local")
        c, m = s.mail("<>")
        if c != 250:
            raw = m.decode(errors="replace") if isinstance(m, bytes) else str(m)
            return c, f"MAIL:{raw}"
        c, m = s.rcpt(email)
        raw = m.decode(errors="replace") if isinstance(m, bytes) else str(m)
        return c, " ".join(raw.split())
    finally:
        try:
            s.quit()
        except Exception:
            pass


def smtp_status(code: int, raw: str) -> tuple[str, str]:
    low = raw.lower()
    if code == 550 and ("does not exist" in low or "owner deleted" in low):
        return "available", f"smtp_550_missing"
    if code == 550 and "blocked by the fakemail user" in low:
        return "taken", "smtp_550_fakemail"
    if code == 250:
        return "unknown", "smtp_250"  # never claim available here
    return "error", f"smtp_{code}"


# ── HTTP + captcha ──────────────────────────────────────────────────────────

def _sess() -> requests.Session:
    s = requests.Session()
    s.headers.update({"User-Agent": UA, "Accept-Language": "en-US,en;q=0.9"})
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
    except Exception:
        return None
    challenge = None
    for pat in (r'id="recaptcha-token" value="([^"]+)"', r'"rresp","([^"]+)"'):
        m = re.search(pat, r1.text or "")
        if m:
            challenge = m.group(1)
            break
    if not challenge:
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
    except Exception:
        return None
    for pat in (r'\["rresp","([^"]+)"', r'"rresp","([^"]+)"'):
        m = re.search(pat, r2.text or "")
        if m:
            return m.group(1)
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
            return None
        req_id = data["request"]
        print(f"    2captcha id={req_id} ...")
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
                return None
    except Exception:
        return None
    return None


def http_check(username: str, domain: str) -> tuple[str, str]:
    tok = _token_2captcha() or _token_free()
    if not tok:
        return "error", "captcha_fail"
    print(f"    captcha ok len={len(tok)}")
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
            },
            timeout=20,
        )
    except Exception as e:
        return "error", f"http_{type(e).__name__}"

    body = r.text or ""
    print(f"    api {r.status_code} len={len(body)}")

    if r.status_code in (403, 429) or (r.status_code == 200 and not body.strip()):
        return "error", f"waf_{r.status_code}"

    if r.status_code == 200 and body.strip():
        try:
            data = r.json()
        except Exception:
            return "error", "bad_json"
        got = str(data.get("email", "")).lower()
        if got == f"{username}@{domain}".lower():
            return "available", "http_created"
        return "taken", "http_no_match"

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

def check_one(email: str) -> tuple[str, str]:
    email = email.strip().lower()
    if "@" not in email:
        return "invalid", "no @"
    user, domain = email.split("@", 1)
    if domain not in ALLOWED:
        return "invalid", f"domain {domain}"

    smtp_st = smtp_detail = None
    if MODE in ("smtp", "both"):
        try:
            code, raw = smtp_rcpt(email)
            smtp_st, smtp_detail = smtp_status(code, raw)
            print(f"    smtp {code} → {smtp_st} ({smtp_detail})")
        except Exception as e:
            smtp_st, smtp_detail = "error", f"{type(e).__name__}:{e}"
            print(f"    smtp error {smtp_detail}")

    # solid SMTP answers — done
    if smtp_st in ("available", "taken"):
        return smtp_st, smtp_detail or ""

    # 250 / error → try HTTP for truth
    if MODE in ("http", "both"):
        http_st, http_detail = http_check(user, domain)
        print(f"    http → {http_st} ({http_detail})")
        if http_st in ("available", "taken"):
            return http_st, http_detail
        return "unknown", f"{smtp_detail or 'no_smtp'}|{http_detail}"

    # smtp-only mode: 250 stays unknown
    return smtp_st or "unknown", smtp_detail or "no_signal"


def load_emails(argv: list[str]) -> list[str]:
    if not argv:
        return [
            "test@hi2.in",
            "admin@hi2.in",
            "info@hi2.in",
            "user@hi2.in",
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

    print("HI2 AVAILABLE — solid signals only (no random heuristics)")
    print(f"MODE={MODE}  PROXY={PROXY or 'direct'}  CAPTCHA={'2captcha' if CAPTCHA_KEY else 'free'}")
    print("available = SMTP missing OR HTTP create-ok")
    print("taken     = SMTP FakeMail blocked OR HTTP taken")
    print("unknown   = SMTP 250 + HTTP blocked/failed  ← not available")
    print()

    emails = load_emails(sys.argv[1:])
    icons = {
        "available": "✅",
        "taken": "❌",
        "unknown": "🟡",
        "error": "⚠️",
        "invalid": "🚫",
    }
    counts = {k: 0 for k in icons}
    available = []

    for i, email in enumerate(emails, 1):
        print(f"[{i}/{len(emails)}] {email}")
        st, reason = check_one(email)
        counts[st] = counts.get(st, 0) + 1
        if st == "available":
            available.append(email)
        if not (ONLY_AVAILABLE and st != "available"):
            print(f"  → {icons.get(st, '?')} {st.upper()}  {reason}\n")
        time.sleep(DELAY)

    print("=" * 48)
    print(
        f"available: {counts['available']} | taken: {counts['taken']} | "
        f"unknown: {counts['unknown']} | error: {counts['error']}"
    )
    if available:
        print("\nAVAILABLE:")
        for e in available:
            print(f"  {e}")
    else:
        print("\nNo solid available in this batch.")
        if not PROXY and not CAPTCHA_KEY:
            print("For 250 names set HTTP_PROXY + CAPTCHA_API_KEY (2captcha).")


if __name__ == "__main__":
    main()
