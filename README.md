# CYBRION // Real-Time SOC Triage & Active Defense

**CYBRION** is an autonomous Security Operations Center (SOC) triage, multi-factor authentication, and active defense platform built to detect credential brute-force attacks, map intrusion patterns to MITRE ATT&CK techniques, enforce hardware TOTP verification, and automatically quarantine malicious IPs in real time.

---

## Live Deployment
- **SOC Triage Dashboard:** https://cybrion.pythonanywhere.com
- **Protected Portal (TOTP MFA + Canary Trap):** https://cybrion.pythonanywhere.com/portal-login
- **Hosting Window:** Deployed **December 14, 2026** — Live through **March 14, 2027** *(90-day active PythonAnywhere instance; renewable via dashboard reload)*

---

## Key Capabilities
- **Dual-Vector Log Triage:** Parses SSH (`sshd`) and web authentication telemetry in real time to flag brute-force bursts, credential stuffing, and account enumeration.
- **TOTP Multi-Factor Authentication:** Built-in RFC 6238 Authenticator QR provisioning and 6-digit OTP verification (`pyotp`) blocking password-only takeover attempts.
- **Canary Decoy Trap Accounts:** Monitors reserved decoy usernames (`admin`, `root`, `examcell`, `hod_icb`, `administrator`) and triggers immediate 1-strike HTTP 403 IP quarantine upon probing.
- **MITRE ATT&CK Mapping & Auto-Quarantine:** Tags incidents with relevant ATT&CK techniques (`T1110`, `T1078`, `T1589`, `T1621`) and revokes portal access automatically after 5 failed attempts.
- **Live Attack Simulator & Remediation Exports:** Includes a one-click **Simulate Live Attack Burst** generator alongside downloadable `block_attackers.sh` (`ufw`) firewall scripts and HMAC-SHA256 signed forensic incident reports (`cybrion_forensic_report.json`).

---

## Project Structure
```text
├── app.py                     # Flask backend, regex log parser, TOTP MFA & active defense engine
├── requirements.txt           # Python dependencies (flask, pyotp)
├── .gitignore                 # Excludes runtime user secrets (users.json) and cache files
└── templates/
    ├── index.html             # Real-time SOC triage dashboard, Chart.js burst timeline & incident cards
    └── portal_login.html      # Protected portal with TOTP QR registration, 6-digit OTP login & 403 quarantine view