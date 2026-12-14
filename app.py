import os
import re
import json
import hmac
import hashlib
import threading
import time
import pyotp
from datetime import datetime, timezone
from collections import defaultdict
from werkzeug.security import generate_password_hash, check_password_hash
from flask import Flask, render_template, request, jsonify, Response

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
TEMPLATE_DIR = os.path.join(BASE_DIR, "templates")
USERS_FILE = os.path.join(BASE_DIR, "users.json")

app = Flask(__name__, template_folder=TEMPLATE_DIR)

# Forensic HMAC integrity signing key (local SOC instance key)
FORENSIC_SIGNING_KEY = b"CYBRION-DSATM-SOC-FORENSIC-SEAL-2026"

# Decoy usernames: legitimate users never type these; 1 attempt triggers instant quarantine
CANARY_ACCOUNTS = {"admin", "root", "examcell", "hod_icb", "administrator"}

# Live state for real-time demo & auto-mitigation
LIVE_LOG_BUFFER = []
BLOCKED_IPS = set()
AUTO_SHIELD_ENABLED = True


def load_users():
    if os.path.exists(USERS_FILE):
        try:
            with open(USERS_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    default_users = {
        "student_cr": {
            "password_hash": generate_password_hash("dsatm@2026"),
            "totp_secret": "JBSWY3DPEHPK3PXP",
            "created_at": "2026-12-14 09:00:00",
        },
    }
    save_users(default_users)
    return default_users


def save_users(users_dict):
    with open(USERS_FILE, "w", encoding="utf-8") as f:
        json.dump(users_dict, f, indent=2)


USERS_DB = load_users()

SAMPLE_LOG = """Dec 14 08:12:01 dsatm-portal sshd[1021]: Failed password for invalid user admin from 185.220.101.44 port 51234 ssh2
Dec 14 08:12:03 dsatm-portal sshd[1022]: Failed password for root from 185.220.101.44 port 51238 ssh2
Dec 14 08:12:05 dsatm-portal sshd[1023]: Failed password for invalid user examcell from 185.220.101.44 port 51240 ssh2
Dec 14 08:12:07 dsatm-portal sshd[1024]: Failed password for invalid user hod_icb from 185.220.101.44 port 51245 ssh2
Dec 14 08:12:09 dsatm-portal sshd[1025]: Failed password for root from 185.220.101.44 port 51249 ssh2
Dec 14 08:15:20 dsatm-portal sshd[1040]: Accepted password for student_cr from 10.14.22.19 port 49812 ssh2
Dec 14 08:18:10 dsatm-portal sshd[1051]: Failed password for faculty_db from 45.95.147.211 port 39102 ssh2
Dec 14 08:18:12 dsatm-portal sshd[1052]: Failed password for faculty_db from 45.95.147.211 port 39105 ssh2
Dec 14 08:18:14 dsatm-portal sshd[1053]: Failed password for faculty_db from 45.95.147.211 port 39109 ssh2
Dec 14 08:18:16 dsatm-portal sshd[1054]: Failed password for faculty_db from 45.95.147.211 port 39112 ssh2
Dec 14 08:18:19 dsatm-portal sshd[1055]: Accepted password for faculty_db from 45.95.147.211 port 39118 ssh2"""

SSH_PATTERN = re.compile(
    r"^(?P<timestamp>\w+\s+\d+\s+\d+:\d+:\d+)\s+\S+\s+\S+:\s+"
    r"(?P<status>Failed|Accepted)\s+password\s+for\s+(?:invalid user\s+)?"
    r"(?P<user>\S+)\s+from\s+(?P<ip>\d+\.\d+\.\d+\.\d+)"
)

WEB_PATTERN = re.compile(
    r"^(?P<timestamp>\w+\s+\d+\s+\d+:\d+:\d+).*?"
    r"(?P<ip>\d+\.\d+\.\d+\.\d+).*?user=(?P<user>\S+).*?\s(?P<code_num>200|401|403)\b"
)


def parse_line(line):
    m = SSH_PATTERN.search(line)
    if m:
        return {
            "timestamp": m.group("timestamp"),
            "status": m.group("status"),
            "user": m.group("user"),
            "ip": m.group("ip"),
            "vector": "SSH",
        }
    w = WEB_PATTERN.search(line)
    if w:
        status = "Accepted" if w.group("code_num") == "200" else "Failed"
        return {
            "timestamp": w.group("timestamp"),
            "status": status,
            "user": w.group("user"),
            "ip": w.group("ip"),
            "vector": "WEB-PORTAL-MFA",
        }
    return None


def analyze_logs(raw_text):
    stats = defaultdict(
        lambda: {"failed": 0, "accepted": 0, "users": set(), "vectors": set(), "canary_hits": set()}
    )
    total_events = 0
    total_failed = 0
    minute_buckets = defaultdict(int)

    for line in raw_text.splitlines():
        parsed = parse_line(line.strip())
        if not parsed:
            continue
        total_events += 1
        ip = parsed["ip"]
        user_lower = parsed["user"].lower()
        minute_key = parsed["timestamp"][:12]

        stats[ip]["users"].add(parsed["user"])
        stats[ip]["vectors"].add(parsed["vector"])
        if user_lower in CANARY_ACCOUNTS:
            stats[ip]["canary_hits"].add(parsed["user"])

        if parsed["status"] == "Failed":
            stats[ip]["failed"] += 1
            total_failed += 1
            minute_buckets[minute_key] += 1
        else:
            stats[ip]["accepted"] += 1

    incidents = []
    for ip, data in stats.items():
        failed = data["failed"]
        accepted = data["accepted"]
        unique_users = len(data["users"])
        canary_hits = sorted(list(data["canary_hits"]))
        reasons = []
        mitre_tags = []
        severity = "LOW"
        score = min(100, failed * 15 + unique_users * 10)

        if canary_hits:
            severity = "CRITICAL"
            score = 99
            reasons.append(f"Canary Honeypot Triggered ({', '.join(canary_hits)})")
            mitre_tags.append("T1078.001 Default Accounts")
            mitre_tags.append("Honeypot Trap")

        if failed >= 3 and accepted >= 1:
            severity = "CRITICAL"
            score = 98
            reasons.append("Account Takeover: Brute-force followed by valid login")
            mitre_tags.append("T1078 Valid Accounts")
            mitre_tags.append("T1110 Brute Force")
        elif failed >= 5:
            if severity != "CRITICAL":
                severity = "HIGH"
            reasons.append(f"Brute-Force / MFA Attack ({failed} failed attempts)")
            mitre_tags.append("T1110.001 Password Guessing")
            mitre_tags.append("T1621 MFA Request Generation")

        if unique_users >= 3:
            if severity != "CRITICAL":
                severity = "HIGH"
            reasons.append(f"Account Enumeration ({unique_users} distinct usernames)")
            mitre_tags.append("T1589 Identity Enumeration")

        if reasons:
            incidents.append({
                "ip": ip,
                "severity": severity,
                "risk_score": score,
                "failed": failed,
                "accepted": accepted,
                "quarantined": ip in BLOCKED_IPS,
                "vectors": sorted(list(data["vectors"])),
                "mitre": list(dict.fromkeys(mitre_tags)),
                "targeted_users": sorted(list(data["users"])),
                "reasons": reasons,
                "remediation": f"sudo ufw deny from {ip} to any",
            })

    severity_rank = {"CRITICAL": 0, "HIGH": 1, "LOW": 2}
    incidents.sort(key=lambda x: (severity_rank[x["severity"]], -x["risk_score"]))

    return {
        "summary": {
            "total_events": total_events,
            "total_failed": total_failed,
            "flagged_ips": len(incidents),
            "critical_count": sum(1 for i in incidents if i["severity"] == "CRITICAL"),
            "quarantined_count": len(BLOCKED_IPS),
        },
        "auto_shield": AUTO_SHIELD_ENABLED,
        "blocked_ips": sorted(list(BLOCKED_IPS)),
        "incidents": incidents,
        "timeline": {
            "labels": list(minute_buckets.keys()),
            "counts": list(minute_buckets.values()),
        },
    }


@app.route("/")
def dashboard():
    return render_template("index.html", sample_log=SAMPLE_LOG, canary_list=sorted(list(CANARY_ACCOUNTS)))


@app.route("/portal-login", methods=["GET", "POST"])
def portal_login():
    client_ip = request.headers.get("X-Forwarded-For", request.remote_addr).split(",")[0].strip()

    if AUTO_SHIELD_ENABLED and client_ip in BLOCKED_IPS:
        return render_template("portal_login.html", blocked=True, client_ip=client_ip, active_tab="login"), 403

    error_msg = None
    success_msg = None
    active_tab = "login"
    totp_setup = None

    if request.method == "POST":
        action = request.form.get("action", "login")

        if action == "register":
            active_tab = "register"
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")

            if not username or len(password) < 4:
                error_msg = "Enter a username and a password (min 4 characters)."
            elif username.lower() in CANARY_ACCOUNTS:
                error_msg = f"'{username}' is a reserved system decoy identifier."
            elif username in USERS_DB:
                error_msg = f"Username '{username}' is already registered."
            else:
                secret = pyotp.random_base32()
                USERS_DB[username] = {
                    "password_hash": generate_password_hash(password),
                    "totp_secret": secret,
                    "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                }
                save_users(USERS_DB)
                provisioning_uri = pyotp.totp.TOTP(secret).provisioning_uri(
                    name=username, issuer_name="CYBRION-DSATM"
                )
                totp_setup = {
                    "username": username,
                    "secret": secret,
                    "uri": provisioning_uri,
                }
                success_msg = f"Account '{username}' created! Scan the QR below in Google/Microsoft Authenticator to activate 6-digit OTP."

        else:
            username = request.form.get("username", "unknown").strip() or "unknown"
            password = request.form.get("password", "")
            otp_code = request.form.get("otp", "").strip().replace(" ", "")
            now_str = datetime.now().strftime("%b %d %H:%M:%S")

            # Instant Canary Honeypot Trap Check
            if username.lower() in CANARY_ACCOUNTS:
                log_line = f"{now_str} dsatm-portal web-auth: {client_ip} - user={username} reason=CANARY_DECOY_TRIPPED POST /portal-login HTTP/1.1 401"
                LIVE_LOG_BUFFER.append(log_line)
                if AUTO_SHIELD_ENABLED:
                    BLOCKED_IPS.add(client_ip)
                    return render_template("portal_login.html", blocked=True, client_ip=client_ip, active_tab="login"), 403

            user_record = USERS_DB.get(username)
            password_ok = bool(user_record and check_password_hash(user_record["password_hash"], password))
            totp_secret = user_record.get("totp_secret") if user_record else None
            otp_ok = bool(totp_secret and pyotp.TOTP(totp_secret).verify(otp_code, valid_window=1))

            if password_ok and otp_ok:
                log_line = f"{now_str} dsatm-portal web-auth: {client_ip} - user={username} mfa=PASS POST /portal-login HTTP/1.1 200"
                LIVE_LOG_BUFFER.append(log_line)
                success_msg = f"MFA Verified! Authenticated as {username}."
            else:
                fail_reason = "BAD_OTP_MFA_BLOCK" if password_ok else "BAD_PASSWORD"
                log_line = f"{now_str} dsatm-portal web-auth: {client_ip} - user={username} reason={fail_reason} POST /portal-login HTTP/1.1 401"
                LIVE_LOG_BUFFER.append(log_line)

                analysis = analyze_logs("\n".join(LIVE_LOG_BUFFER))
                for inc in analysis["incidents"]:
                    if inc["ip"] == client_ip and AUTO_SHIELD_ENABLED:
                        BLOCKED_IPS.add(client_ip)
                        return render_template("portal_login.html", blocked=True, client_ip=client_ip, active_tab="login"), 403

                attempts = sum(1 for l in LIVE_LOG_BUFFER if client_ip in l and " 401" in l)
                if password_ok and not otp_ok:
                    error_msg = f"Password matched, but invalid 6-digit OTP blocked login! (Attempt {attempts}/5 before SOC quarantine)."
                else:
                    error_msg = f"Invalid credentials/OTP for '{username}' (Attempt {attempts}/5 before SOC quarantine)."

    return render_template(
        "portal_login.html",
        blocked=False,
        client_ip=client_ip,
        error=error_msg,
        success=success_msg,
        active_tab=active_tab,
        totp_setup=totp_setup,
    )


@app.route("/live-feed")
def live_feed():
    raw_text = "\n".join(LIVE_LOG_BUFFER)
    result = analyze_logs(raw_text)
    result["raw_log"] = raw_text
    return jsonify(result)


@app.route("/simulate-attack", methods=["POST"])
def simulate_attack():
    def _burst():
        attacker_1 = "185.220.101.44"
        attacker_2 = "91.240.118.172"
        # Wave 1: 5 rapid brute-force attempts against student_cr
        for idx in range(5):
            now_str = datetime.now().strftime("%b %d %H:%M:%S")
            LIVE_LOG_BUFFER.append(
                f"{now_str} dsatm-portal web-auth: {attacker_1} - user=student_cr reason=BAD_OTP_MFA_BLOCK POST /portal-login HTTP/1.1 401"
            )
            if idx == 4 and AUTO_SHIELD_ENABLED:
                BLOCKED_IPS.add(attacker_1)
            time.sleep(0.45)

        # Wave 2: Instant Canary decoy probe on 'examcell'
        now_str = datetime.now().strftime("%b %d %H:%M:%S")
        LIVE_LOG_BUFFER.append(
            f"{now_str} dsatm-portal sshd[4410]: Failed password for invalid user examcell from {attacker_2} port 55210 ssh2"
        )
        if AUTO_SHIELD_ENABLED:
            BLOCKED_IPS.add(attacker_2)

    threading.Thread(target=_burst, daemon=True).start()
    return jsonify({"status": "attack_burst_started"})


@app.route("/toggle-shield", methods=["POST"])
def toggle_shield():
    global AUTO_SHIELD_ENABLED
    AUTO_SHIELD_ENABLED = not AUTO_SHIELD_ENABLED
    if not AUTO_SHIELD_ENABLED:
        BLOCKED_IPS.clear()
    return jsonify({"auto_shield": AUTO_SHIELD_ENABLED, "blocked_ips": list(BLOCKED_IPS)})


@app.route("/reset-live", methods=["POST"])
def reset_live():
    LIVE_LOG_BUFFER.clear()
    BLOCKED_IPS.clear()
    return jsonify({"status": "cleared"})


@app.route("/analyze", methods=["POST"])
def analyze():
    if "file" in request.files and request.files["file"].filename:
        raw_text = request.files["file"].read().decode("utf-8", errors="ignore")
    else:
        payload = request.get_json(silent=True) or {}
        raw_text = payload.get("raw_log", "")
    result = analyze_logs(raw_text)
    result["raw_log"] = raw_text
    return jsonify(result)


@app.route("/export-remediation", methods=["POST"])
def export_remediation():
    payload = request.get_json(silent=True) or {}
    incidents = payload.get("incidents", [])
    now_utc = datetime.now(timezone.utc).isoformat()
    lines = [
        "#!/usr/bin/env bash",
        "# CYBRION Automated Incident Remediation Script",
        f"# Generated (UTC): {now_utc}",
        "set -e",
        "",
    ]
    for inc in incidents:
        lines.append(f"# [{inc['severity']} | {', '.join(inc['mitre'])}] {', '.join(inc['reasons'])}")
        lines.append(f"sudo ufw deny from {inc['ip']} to any")
    script_body = "\n".join(lines)
    return Response(
        script_body,
        mimetype="text/x-shellscript",
        headers={"Content-Disposition": "attachment;filename=block_attackers.sh"},
    )


@app.route("/export-forensic-report", methods=["POST"])
def export_forensic_report():
    payload = request.get_json(silent=True) or {}
    incidents = payload.get("incidents", [])
    raw_log = payload.get("raw_log", "")

    evidence_payload = {
        "system": "CYBRION Autonomous SOC Triage & Active Defense",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "auto_shield_active": AUTO_SHIELD_ENABLED,
        "quarantined_ips": sorted(list(BLOCKED_IPS)),
        "incident_count": len(incidents),
        "incidents": incidents,
        "raw_telemetry_sha256": hashlib.sha256(raw_log.encode("utf-8")).hexdigest(),
    }

    canonical_bytes = json.dumps(evidence_payload, sort_keys=True).encode("utf-8")
    report_sha256 = hashlib.sha256(canonical_bytes).hexdigest()
    hmac_signature = hmac.new(FORENSIC_SIGNING_KEY, canonical_bytes, hashlib.sha256).hexdigest()

    signed_bundle = {
        "evidence": evidence_payload,
        "cryptographic_chain_of_custody": {
            "algorithm": "HMAC-SHA256",
            "report_sha256": report_sha256,
            "hmac_signature": hmac_signature,
            "tamper_evident_note": "Any modification to the evidence object invalidates report_sha256 and hmac_signature.",
        },
    }

    return Response(
        json.dumps(signed_bundle, indent=2),
        mimetype="application/json",
        headers={"Content-Disposition": "attachment;filename=cybrion_forensic_report.json"},
    )


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)