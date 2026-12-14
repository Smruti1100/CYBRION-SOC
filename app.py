import hashlib
import hmac
import json
import os
import random
import re
import time
import urllib.parse
from collections import defaultdict, deque
from datetime import datetime, timezone

import pyotp
from flask import Flask, Response, jsonify, render_template, request
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
USERS_FILE = os.path.join(BASE_DIR, "users.json")
HMAC_SECRET = b"CYBRION_SOC_FORENSIC_CHAIN_2026_SECRET"

CANARY_ACCOUNTS = {"admin", "root", "examcell", "hod_icb", "administrator"}

EVENTS = deque(maxlen=120)
FAILED_COUNTS = defaultdict(int)
BLOCKED_IPS = set()
TARPIT_IPS = set()
TARPIT_SECONDS_WASTED = 0.0
BEACON_TRIGGERS = 0
BOT_DETECTIONS = 0


def load_users():
    if not os.path.exists(USERS_FILE):
        return {}
    try:
        with open(USERS_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def save_users(users):
    with open(USERS_FILE, "w", encoding="utf-8") as f:
        json.dump(users, f, indent=2)


def get_client_ip():
    xff = request.headers.get("X-Forwarded-For", "")
    if xff:
        return xff.split(",")[0].strip()
    return request.remote_addr or "127.0.0.1"


def classify_mitre(vector, username, is_canary=False, bot_score=0):
    if is_canary:
        return "T1078.001 // Valid Accounts (Canary Decoy)"
    if bot_score >= 85:
        return "T1110.004 // Credential Stuffing (Automated Bot)"
    if vector == "SSH":
        return "T1110.001 // Password Guessing (SSH)"
    if username in {"admin", "root", "administrator"}:
        return "T1589 // Gather Victim Identity Info"
    return "T1110.003 // Password Spraying (Web)"


def record_event(ip, username, vector, status, severity, detail="", bot_score=0, tarpit=False):
    global BOT_DETECTIONS
    if bot_score >= 85:
        BOT_DETECTIONS += 1
    is_canary = username.lower() in CANARY_ACCOUNTS
    event = {
        "timestamp": datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
        "ip": ip,
        "username": username,
        "vector": vector,
        "status": status,
        "severity": severity,
        "mitre": classify_mitre(vector, username, is_canary, bot_score),
        "detail": detail,
        "bot_score": bot_score,
        "tarpit": tarpit,
    }
    EVENTS.appendleft(event)
    return event


def build_copilot_brief():
    total = len(EVENTS)
    if total == 0:
        return (
            "NOMINAL POSTURE: Autonomous SOC telemetry active. Zero anomalous bursts or canary probes detected. "
            "Hardware TOTP gate and behavioral keystroke telemetry standing by."
        )
    crit = sum(1 for e in EVENTS if e["severity"] == "CRITICAL")
    high = sum(1 for e in EVENTS if e["severity"] == "HIGH")
    targeted_users = list(dict.fromkeys(e["username"] for e in EVENTS if e["severity"] in {"CRITICAL", "HIGH"}))[:3]
    users_str = ", ".join(targeted_users) if targeted_users else "portal endpoints"
    return (
        f"TIER-1 SOC CO-PILOT BRIEF: Detected {crit + high} hostile authentication events ({crit} CRITICAL) targeting "
        f"[{users_str}]. Behavioral engine flagged {BOT_DETECTIONS} automated script submissions; {len(BLOCKED_IPS)} attacker "
        f"IPs quarantined into the Active Deception Tarpit ({TARPIT_SECONDS_WASTED:.1f}s botnet compute wasted, "
        f"{BEACON_TRIGGERS} canary data beacons tripped). Recommended action: Export block_attackers.sh for perimeter UFW enforcement."
    )


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/live-feed")
def live_feed():
    events_list = list(EVENTS)
    critical_count = sum(1 for e in events_list if e["severity"] == "CRITICAL")
    high_count = sum(1 for e in events_list if e["severity"] == "HIGH")
    success_count = sum(1 for e in events_list if "200" in e["status"] or "SUCCESS" in e["status"])

    buckets = defaultdict(int)
    for e in reversed(events_list):
        if e["severity"] in {"CRITICAL", "HIGH"}:
            minute_key = e["timestamp"][:5]
            buckets[minute_key] += 1

    if not buckets:
        now_label = datetime.now(timezone.utc).strftime("%H:%M")
        buckets[now_label] = 0

    return jsonify({
        "events": events_list,
        "blocked_ips": sorted(BLOCKED_IPS),
        "tarpit_ips": sorted(TARPIT_IPS),
        "stats": {
            "total": len(events_list),
            "critical": critical_count,
            "high": high_count,
            "blocked": len(BLOCKED_IPS),
            "success": success_count,
            "tarpit_seconds": round(TARPIT_SECONDS_WASTED, 1),
            "bot_detections": BOT_DETECTIONS,
            "beacon_triggers": BEACON_TRIGGERS,
        },
        "timeline": {
            "labels": list(buckets.keys())[-8:],
            "counts": list(buckets.values())[-8:],
        },
        "copilot_brief": build_copilot_brief(),
    })


@app.route("/portal-login", methods=["GET", "POST"])
def portal_login():
    global TARPIT_SECONDS_WASTED
    client_ip = get_client_ip()

    # Active Deception Tarpit for quarantined attackers
    if client_ip in BLOCKED_IPS:
        delay = 2.0
        time.sleep(delay)
        TARPIT_SECONDS_WASTED += delay
        TARPIT_IPS.add(client_ip)
        record_event(
            client_ip,
            "tarpit_probe",
            "DECEPTION",
            "TARPIT 200 DECOY",
            "CRITICAL",
            f"Attacker delayed {delay}s in Deception Tarpit; served watermarked decoy payload",
            bot_score=99,
            tarpit=True,
        )
        return render_template("portal_login.html", client_ip=client_ip, blocked=True, tarpit_wasted=round(TARPIT_SECONDS_WASTED, 1)), 403

    if request.method == "GET":
        return render_template("portal_login.html", client_ip=client_ip, blocked=False, active_tab="login")

    action = request.form.get("action", "login")
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    submit_ms = int(request.form.get("submit_ms", "1500") or 1500)
    keystrokes = int(request.form.get("keystrokes", "12") or 12)

    # Behavioral Bot Risk Score (0-100)
    bot_score = 12
    if submit_ms < 450 or keystrokes <= 1:
        bot_score = 96
    elif submit_ms < 900 or keystrokes < len(username):
        bot_score = 78

    users = load_users()

    if action == "register":
        if not username or not password:
            return render_template("portal_login.html", client_ip=client_ip, error="Username and password required.", active_tab="register")
        if username.lower() in CANARY_ACCOUNTS:
            BLOCKED_IPS.add(client_ip)
            TARPIT_IPS.add(client_ip)
            record_event(client_ip, username, "WEB", "403 CANARY TRAP", "CRITICAL", "Attempted registration of reserved canary account", bot_score=bot_score, tarpit=True)
            return render_template("portal_login.html", client_ip=client_ip, blocked=True, tarpit_wasted=round(TARPIT_SECONDS_WASTED, 1)), 403
        if username in users:
            return render_template("portal_login.html", client_ip=client_ip, error="Username already exists. Sign in instead.", active_tab="login")

        secret = pyotp.random_base32()
        users[username] = {
            "password_hash": generate_password_hash(password),
            "totp_secret": secret,
        }
        save_users(users)
        totp_uri = pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name="CYBRION-DSATM")
        record_event(client_ip, username, "WEB", "200 MFA ENROLLED", "LOW", f"Provisioned RFC 6238 TOTP secret (Human cadence: {submit_ms}ms)", bot_score=bot_score)
        return render_template(
            "portal_login.html",
            client_ip=client_ip,
            success=f"Account '{username}' created! Scan QR below in Authenticator.",
            totp_setup={"secret": secret, "uri": totp_uri},
            active_tab="register",
        )

    # Canary Honeypot Check
    if username.lower() in CANARY_ACCOUNTS:
        BLOCKED_IPS.add(client_ip)
        TARPIT_IPS.add(client_ip)
        record_event(
            client_ip,
            username,
            "WEB",
            "403 CANARY TRAP",
            "CRITICAL",
            f"1-Strike Canary Decoy triggered ({submit_ms}ms submit, BotScore {bot_score}%) -> Tarpit engaged",
            bot_score=bot_score,
            tarpit=True,
        )
        return render_template("portal_login.html", client_ip=client_ip, blocked=True, tarpit_wasted=round(TARPIT_SECONDS_WASTED, 1)), 403

    otp_code = request.form.get("otp", "").strip()
    user_record = users.get(username)

    if not user_record or not check_password_hash(user_record["password_hash"], password):
        FAILED_COUNTS[client_ip] += 1
        attempts = FAILED_COUNTS[client_ip]
        # Zero-tolerance 1-strike ban if behavioral engine detects automated bot script
        if attempts >= 5 or bot_score >= 90:
            BLOCKED_IPS.add(client_ip)
            TARPIT_IPS.add(client_ip)
            reason = f"Bot automation detected ({submit_ms}ms, BotScore {bot_score}%)" if bot_score >= 90 else f"Brute-force threshold ({attempts}/5)"
            record_event(client_ip, username or "unknown", "WEB", "403 QUARANTINED", "CRITICAL", f"{reason} -> Tarpit engaged", bot_score=bot_score, tarpit=True)
            return render_template("portal_login.html", client_ip=client_ip, blocked=True, tarpit_wasted=round(TARPIT_SECONDS_WASTED, 1)), 403

        record_event(client_ip, username or "unknown", "WEB", f"401 FAILED ({attempts}/5)", "HIGH", f"Invalid credentials (Submit: {submit_ms}ms, BotScore: {bot_score}%)", bot_score=bot_score)
        return render_template(
            "portal_login.html",
            client_ip=client_ip,
            error=f"Invalid credentials ({attempts}/5 before IP quarantine). Bot Risk Score: {bot_score}%.",
            active_tab="login",
        )

    totp = pyotp.TOTP(user_record["totp_secret"])
    if not totp.verify(otp_code, valid_window=1):
        FAILED_COUNTS[client_ip] += 1
        attempts = FAILED_COUNTS[client_ip]
        if attempts >= 5:
            BLOCKED_IPS.add(client_ip)
            TARPIT_IPS.add(client_ip)
            record_event(client_ip, username, "WEB", "403 MFA BYPASS", "CRITICAL", "Repeated invalid TOTP tokens -> Tarpit engaged", bot_score=bot_score, tarpit=True)
            return render_template("portal_login.html", client_ip=client_ip, blocked=True, tarpit_wasted=round(TARPIT_SECONDS_WASTED, 1)), 403

        record_event(client_ip, username, "WEB", f"401 BAD OTP ({attempts}/5)", "HIGH", "Valid password but invalid 6-digit TOTP code", bot_score=bot_score)
        return render_template("portal_login.html", client_ip=client_ip, error="Invalid 6-digit Authenticator OTP.", active_tab="login")

    FAILED_COUNTS[client_ip] = 0
    record_event(client_ip, username, "WEB", "200 MFA VERIFIED", "LOW", f"Zero-Trust TOTP login verified ({submit_ms}ms, BotScore {bot_score}%)", bot_score=bot_score)
    return render_template(
        "portal_login.html",
        client_ip=client_ip,
        success=f"MFA Verified! Authenticated as {username} (Bot Risk: {bot_score}% — Human Verified).",
        active_tab="login",
    )


@app.route("/canary-beacon/<token_id>")
def canary_beacon(token_id):
    global BEACON_TRIGGERS
    BEACON_TRIGGERS += 1
    ip = get_client_ip()
    BLOCKED_IPS.add(ip)
    record_event(
        ip,
        f"beacon:{token_id}",
        "DECEPTION",
        "CANARY BEACON TRIPPED",
        "CRITICAL",
        f"Watermarked decoy file opened by attacker! Exfiltration tracked via Beacon ID {token_id}",
        bot_score=99,
        tarpit=True,
    )
    return Response(
        "student_id,name,cgpa,status\n1DS26IC001,DECOY_RECORD_TRACKED,0.00,CYBRION_CANARY_BEACON_TRIGGERED\n",
        mimetype="text/csv",
    )


@app.route("/simulate-attack", methods=["POST"])
def simulate_attack():
    global TARPIT_SECONDS_WASTED
    samples = [
        ("185.220.101.44", "examcell", "WEB", "403 CANARY TRAP", "CRITICAL", "Canary decoy probed (140ms script burst) -> Tarpit engaged", 98, True),
        ("45.155.205.92", "root", "SSH", "403 SSH BRUTEFORCE", "CRITICAL", "42 failed sshd auth attempts in 4s -> Quarantined", 95, True),
        ("91.240.118.17", "hod_icb", "WEB", "403 CANARY TRAP", "CRITICAL", "Canary decoy probed -> Served watermarked CSV lure", 97, True),
        ("103.84.19.201", "student_26", "WEB", "401 FAILED (3/5)", "HIGH", "Credential stuffing spray (210ms submit latency)", 91, False),
        ("198.51.100.77", "admin", "SSH", "403 CANARY TRAP", "CRITICAL", "Privileged canary username probed over SSH", 96, True),
    ]
    for ip, user, vec, status, sev, detail, bscore, tp in samples:
        if sev == "CRITICAL":
            BLOCKED_IPS.add(ip)
            TARPIT_IPS.add(ip)
            TARPIT_SECONDS_WASTED += 2.5
        record_event(ip, user, vec, status, sev, detail, bot_score=bscore, tarpit=tp)
    return jsonify({"ok": True})


@app.route("/reset-demo", methods=["POST"])
def reset_demo():
    global TARPIT_SECONDS_WASTED, BEACON_TRIGGERS, BOT_DETECTIONS
    EVENTS.clear()
    FAILED_COUNTS.clear()
    BLOCKED_IPS.clear()
    TARPIT_IPS.clear()
    TARPIT_SECONDS_WASTED = 0.0
    BEACON_TRIGGERS = 0
    BOT_DETECTIONS = 0
    return jsonify({"ok": True})


@app.route("/export-ufw")
def export_ufw():
    lines = [
        "#!/usr/bin/env bash",
        "# CYBRION Active SOC — Automated Perimeter Quarantine Rules",
        f"# Generated: {datetime.now(timezone.utc).isoformat()}",
        "",
    ]
    if not BLOCKED_IPS:
        lines.append("echo 'No active quarantined IPs in CYBRION state.'")
    else:
        for ip in sorted(BLOCKED_IPS):
            if re.match(r"^[0-9a-fA-F:.]+$", ip):
                lines.append(f"sudo ufw insert 1 deny from {ip} to any comment 'CYBRION_QUARANTINE'")
        lines.append("sudo ufw reload")
    script = "\n".join(lines) + "\n"
    return Response(
        script,
        mimetype="text/x-shellscript",
        headers={"Content-Disposition": "attachment; filename=block_attackers.sh"},
    )


@app.route("/export-forensics")
def export_forensics():
    payload = {
        "platform": "CYBRION Active SOC",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "quarantined_ips": sorted(BLOCKED_IPS),
        "tarpit_seconds_wasted": round(TARPIT_SECONDS_WASTED, 1),
        "bot_detections": BOT_DETECTIONS,
        "beacon_triggers": BEACON_TRIGGERS,
        "incidents": list(EVENTS),
    }
    canonical = json.dumps(payload, sort_keys=True).encode("utf-8")
    signature = hmac.new(HMAC_SECRET, canonical, hashlib.sha256).hexdigest()
    bundle = {
        "forensic_bundle": payload,
        "integrity_signature": {
            "algorithm": "HMAC-SHA256",
            "sha256_hmac": signature,
        },
    }
    return Response(
        json.dumps(bundle, indent=2),
        mimetype="application/json",
        headers={"Content-Disposition": "attachment; filename=cybrion_forensic_report.json"},
    )


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)