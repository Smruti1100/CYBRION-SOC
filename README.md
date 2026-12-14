# CYBRION // Real-Time SOC Triage & Active Defense



**CYBRION** is an autonomous Security Operations Center (SOC) triage, multi-factor authentication, and active defense platform built to detect credential brute-force attacks, map intrusion patterns to MITRE ATT&CK techniques, enforce hardware TOTP verification, and automatically quarantine malicious IPs in real time.



---



## Live Deployment

- **SOC Triage Dashboard:** https://cybrion.pythonanywhere.com

- **Protected Portal (TOTP MFA + Canary Trap):** https://cybrion.pythonanywhere.com/portal-login

- **Hosting Window:** Deployed **December 14, 2026** — Active through **March 14, 2027** *(standard 90-day PythonAnywhere active window; renewable via dashboard reload)*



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

```



---



## Local Setup on an Individual Machine



### Prerequisites

- **Python 3.10+** installed on your system

- **Git** installed (or download the repository ZIP from GitHub)

- An authenticator app on your phone (Google Authenticator, Microsoft Authenticator, or Authy) for testing TOTP MFA



### Step 1: Clone the Repository

```bash

git clone https://github.com/Smruti1100/CYBRION-SOC.git

cd CYBRION-SOC

```



### Step 2: Create & Activate a Virtual Environment



**Windows (Command Prompt):**

```cmd

python -m venv venv

venv\Scripts\activate

```



**Windows (PowerShell):**

```powershell

python -m venv venv

.\venv\Scripts\Activate.ps1

```



**Linux / macOS:**

```bash

python3 -m venv venv

source venv/bin/activate

```



### Step 3: Install Dependencies

```bash

pip install -r requirements.txt

```



### Step 4: Run the Application

```bash

python app.py

```

*(A local `users.json` store is generated automatically on first startup to hold registered TOTP secrets.)*



### Step 5: Access & Test Locally

1. **SOC Triage Dashboard:** Open `http://127.0.0.1:5000` in your browser.

2. **Protected Target Portal:** Open `http://127.0.0.1:5000/portal-login` in a second tab or on a phone connected to the same local network (`http://<YOUR_LOCAL_IP>:5000/portal-login`).

3. **Verify Features:**

   - Switch to **Register + OTP Setup** on `/portal-login`, create an account, scan the QR code in your Authenticator app, and sign in with the 6-digit OTP.

   - Click **Simulate Live Attack Burst** on the dashboard (or probe a canary username like `examcell` on `/portal-login`) to trigger automatic `HTTP 403` IP quarantine, MITRE ATT&CK tagging, `block_attackers.sh` generation, and SHA-256 forensic report export.
