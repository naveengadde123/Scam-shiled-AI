1. Project Overview
Goal: Automatically detect phishing and scam emails from a real Gmail inbox without manual copy-pasting.

What it does:

Connects to Gmail via Google OAuth 2.0 (credentials.json + token.json).

Fetches emails from the last 24 hours (newer_than:1d).

Strips HTML from email bodies.

Scores each email using:

ML Model: TF-IDF + Logistic Regression trained on UCI SMS Spam Collection.

URL Analyzer: Detects shortened URLs, raw IP hosts, suspicious TLDs, sensitive keywords.

Sender Trust: Checks sender domain against known legitimate domains.

Rule Engine: Detects urgency, KYC, OTP, threats.

Combines scores into a hybrid Risk Score (0–100) and Risk Level (Low / Medium / High).

Saves every scan to MySQL (scamshield_ai.detection_history) without storing raw message text (only SHA-256 hash).

Displays results in a Streamlit dashboard (Analyze, History, Analytics).

Runs automatically every day via Windows Task Scheduler.

2. How It Works (Architecture)
text
Gmail API (OAuth 2.0 Read-Only)
         │
         ▼
   src/gmail_reader.py  ──► Fetch emails (sender, subject, body, links)
         │
         ▼
   src/daily_scan.py    ──► Clean HTML, extract links & sender domain
         │
         ├──► src/predict.py       ──► ML spam score (TF-IDF + Logistic Regression)
         ├──► src/url_analyzer.py  ──► URL / domain risk score & indicators
         ├──► src/risk_engine.py   ──► Hybrid risk score (ML + URL + Rules + Sender)
         └──► src/explainability.py ─► Human-readable indicators
         │
         ▼
   MySQL: scamshield_ai.detection_history
         │
         ▼
   app.py (Streamlit) ──► Analyze | History | Analytics Dashboard
Hybrid Risk Formula:

text
risk_score = 0.35 * ML_score + 0.25 * URL_score + 0.25 * Rule_score + 0.15 * (100 - Sender_trust)
Low : risk_score < 40

Medium : 40 ≤ risk_score < 70

High : risk_score ≥ 70

3. Technology Stack
Component	Technology
OS	Windows 11
Language	Python 3.13 (venv)
ML	scikit-learn, Pandas, NumPy, Joblib
Text ML	TF-IDF Vectorizer + Logistic Regression
Email Access	Gmail API v1, OAuth 2.0
Database	MySQL 8 (scamshield_ai)
DB Connector	mysql-connector-python (use_pure=True)
Web UI	Streamlit
Scheduling	Windows Task Scheduler + PowerShell
Credentials	Windows Credential Manager (DPAPI)
4. Folder Structure
text
ScamShield AI/
├── credentials.json              # Google OAuth Desktop client (DO NOT COMMIT)
├── token.json                    # Generated Gmail OAuth token (DO NOT COMMIT)
├── app.py                        # Streamlit dashboard
├── run_daily_scan.ps1            # PowerShell scheduled runner
├── run_daily_scan.bat            # Batch wrapper for Task Scheduler
├── requirements.txt
├── README.md
├── .gitignore
├── data/
│   ├── SMSSpamCollection         # Raw UCI SMS Spam dataset
│   ├── sms.zip
│   └── messages.csv              # Cleaned dataset
├── models/
│   └── scam_classifier.pkl       # Trained pipeline
├── reports/
│   ├── model_evaluation.txt      # Model metrics
│   └── scan_*.log                # Scheduled scan logs
├── src/
│   ├── preprocess.py
│   ├── train_model.py
│   ├── predict.py
│   ├── database.py
│   ├── gmail_reader.py
│   ├── test_gmail_auth.py
│   ├── test_integration.py
│   ├── daily_scan.py
│   ├── url_analyzer.py
│   ├── risk_engine.py
│   └── explainability.py
└── venv/
5. Prerequisites & Installation
Step 5.1: Install Python & MySQL
Python 3.13 installed.

MySQL 8.0 (MySQL80 Windows Service running on 127.0.0.1:3306).

Step 5.2: Create & Activate Virtual Environment
powershell
Set-Location -LiteralPath 'C:\Users\Naveen Gadde\OneDrive - Vkraft software services pvt ltd\ScamShield AI'
python -m venv venv
.\venv\Scripts\Activate.ps1
Step 5.3: Install Python Packages
powershell
python -m pip install --upgrade pip
python -m pip install pandas numpy scikit-learn joblib matplotlib tldextract streamlit mysql-connector-python
python -m pip install --upgrade google-api-python-client google-auth-httplib2 google-auth-oauthlib
Verify Google libs:

powershell
python -c "import googleapiclient, google_auth_oauthlib; print('Google libs OK')"
6. MySQL Database Setup
Run in MySQL Workbench connected as root:

sql
CREATE DATABASE IF NOT EXISTS scamshield_ai CHARACTER SET utf8mb4;
USE scamshield_ai;

CREATE TABLE IF NOT EXISTS detection_history (
    detection_id INT AUTO_INCREMENT PRIMARY KEY,
    message_source VARCHAR(30) NOT NULL,
    message_hash CHAR(64) NOT NULL,
    prediction VARCHAR(50) NOT NULL,
    scam_category VARCHAR(100),
    spam_score DECIMAL(5,2),
    risk_score DECIMAL(5,2),
    risk_level VARCHAR(20),
    suspicious_urls JSON,
    detected_indicators JSON,
    recommended_action TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE USER IF NOT EXISTS 'scamshield_user'@'localhost' IDENTIFIED BY 'vkraft';
ALTER USER 'scamshield_user'@'localhost' IDENTIFIED BY 'vkraft';
GRANT SELECT, INSERT ON scamshield_ai.* TO 'scamshield_user'@'localhost';
FLUSH PRIVILEGES;
Confirm:

sql
SHOW GRANTS FOR 'scamshield_user'@'localhost';
DESCRIBE scamshield_ai.detection_history;
7. Gmail API Setup
Go to Google Cloud Console.

Create project Phishing-mail-AI.

Enable Gmail API (APIs & Services → Library → Gmail API → Enable).

Configure OAuth consent screen:

App name: ScamShield AI

User type: External

Add your Gmail under Audience → Test users.

Create OAuth Client ID:

Type: Desktop app

Download JSON → rename to credentials.json → place in project root.

First authorization:

powershell
python .\src\test_gmail_auth.py
Browser opens → select Gmail → click Continue on warning → allow read-only Gmail access.

Terminal prints Gmail connection successful! Labels found: ...

token.json is created in project root.

8. Running the Project Step-by-Step
Step 8.1: Activate venv & Set DB Environment Variables
powershell
Set-Location -LiteralPath 'C:\Users\Naveen Gadde\OneDrive - Vkraft software services pvt ltd\ScamShield AI'
.\venv\Scripts\Activate.ps1

$env:DB_HOST = "127.0.0.1"
$env:DB_PORT = "3306"
$env:DB_USER = "scamshield_user"
$env:DB_NAME = "scamshield_ai"
$credential = Get-Credential -UserName "scamshield_user" -Message "Enter MySQL password"
$env:DB_PASSWORD = $credential.GetNetworkCredential().Password
In the popup enter password: vkraft.

Step 8.2: Run the Daily Gmail Phishing Scan
powershell
python .\src\daily_scan.py
This fetches recent emails from Gmail, analyzes them, prints the phishing report, and stores results in MySQL.

Step 8.3: Launch Streamlit Dashboard
powershell
python -m streamlit run app.py --server.address 127.0.0.1
Open in browser: http://127.0.0.1:8501

9. Testing the Pipeline
Test 1: MySQL Connection
powershell
python .\src\database.py
Expected: MySQL connection successful!, Connected database: scamshield_ai, detection_history listed.

Test 2: Gmail OAuth (first time only)
powershell
python .\src\test_gmail_auth.py
Expected: Gmail connection successful! Labels found: ... and token.json generated.

Test 3: Gmail Fetch
powershell
python .\src\gmail_reader.py
Expected: Fetched N emails with sender, subject, link count, body preview.

Test 4: Prediction → MySQL Insert
powershell
python .\src\test_integration.py
Expected: Saved detection_id: N.

Test 5: Full Daily Scan
powershell
python .\src\daily_scan.py
Expected: Fetched N emails, per-email risk lines, Suspicious emails: M.

Test 6: Streamlit Dashboard
powershell
python -m streamlit run app.py --server.address 127.0.0.1
Open http://127.0.0.1:8501 → check Analyze, History, Analytics pages.

10. Scheduled Daily Scanning
Step 10.1: Store Password Securely (once)
powershell
Install-Module -Name CredentialManager -Scope CurrentUser -Force
New-StoredCredential -Target "ScamShield_MySQL" -UserName "scamshield_user" -Password "vkraft" -Persist LocalMachine
Step 10.2: Create run_daily_scan.ps1
powershell
$ErrorActionPreference = "Stop"
$ProjectRoot = "C:\Users\Naveen Gadde\OneDrive - Vkraft software services pvt ltd\ScamShield AI"
Set-Location -LiteralPath $ProjectRoot

Import-Module CredentialManager -ErrorAction Stop
$cred = Get-StoredCredential -Target "ScamShield_MySQL"

$env:DB_HOST = "127.0.0.1"
$env:DB_PORT = "3306"
$env:DB_USER = $cred.UserName
$env:DB_NAME = "scamshield_ai"
$env:DB_PASSWORD = $cred.GetNetworkCredential().Password

& "$ProjectRoot\venv\Scripts\Activate.ps1"

$LogDir = Join-Path $ProjectRoot "reports"
if (!(Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
$LogFile = Join-Path $LogDir ("scan_" + (Get-Date -Format "yyyyMMdd_HHmmss") + ".log")
python .\src\daily_scan.py *>&1 | Tee-Object -FilePath $LogFile

Remove-Item Env:DB_PASSWORD -ErrorAction SilentlyContinue
Step 10.3: Create run_daily_scan.bat
bat
@echo off
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\Users\Naveen Gadde\OneDrive - Vkraft software services pvt ltd\ScamShield AI\run_daily_scan.ps1"
Step 10.4: Register Scheduled Task
powershell
$Action = New-ScheduledTaskAction -Execute "C:\Users\Naveen Gadde\OneDrive - Vkraft software services pvt ltd\ScamShield AI\run_daily_scan.bat"
$Trigger = New-ScheduledTaskTrigger -Daily -At "09:00AM"
$Principal = New-ScheduledTaskPrincipal -UserId "$env:USERNAME" -LogonType Interactive -RunLevel Limited
$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -WakeToRun

Register-ScheduledTask -TaskName "ScamShield_Daily_Gmail_Scan" -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings -Description "Runs daily Gmail phishing scan for ScamShield AI"
Test manually:

powershell
Start-ScheduledTask -TaskName "ScamShield_Daily_Gmail_Scan"
Check latest log:

powershell
Get-ChildItem .\reports\scan_*.log | Sort-Object LastWriteTime -Descending | Select-Object -First 1 | Get-Content
11. Database Verification Queries
sql
-- Latest 20 scans
SELECT detection_id, prediction, spam_score, risk_score, risk_level, created_at
FROM scamshield_ai.detection_history
ORDER BY detection_id DESC LIMIT 20;

-- Risk level breakdown
SELECT risk_level, COUNT(*) AS count
FROM scamshield_ai.detection_history
GROUP BY risk_level;

-- Full latest rows
SELECT * FROM scamshield_ai.detection_history
ORDER BY detection_id DESC LIMIT 5;
12. Security & Privacy Notes
Never commit credentials.json or token.json to Git. Add to .gitignore:

gitignore
credentials.json
token.json
.env
.env.*
venv/
__pycache__/
*.pyc
Do not hardcode MySQL password in .py or .bat files stored in OneDrive.

token.json in Google Testing mode expires after 7 days — re-run python .\src\test_gmail_auth.py when expired.

Raw email bodies are not stored in MySQL — only SHA-256 message_hash, scores, risk level, indicators, and timestamp.

Remove DB_PASSWORD from session when done: Remove-Item Env:DB_PASSWORD.

Follow company policy; use synthetic/public messages in demos.

13. Troubleshooting
Issue	Cause	Fix
MySQL 1045 Access denied	Password mismatch / old user password	In Workbench as root: ALTER USER 'scamshield_user'@'localhost' IDENTIFIED BY 'vkraft'; FLUSH PRIVILEGES;
MySQL 2017 named pipe	Connector tried named pipe	Ensure host="127.0.0.1", use_pure=True in database.py
ModuleNotFoundError: google.auth	Google libs not installed in venv	python -m pip install --upgrade google-api-python-client google-auth-httplib2 google-auth-oauthlib
Gmail 403 access_denied	Account not in Test users / wrong project JSON	Add Gmail to Audience → Test users, confirm credentials.json matches project
Gmail ERR_CONNECTION_REFUSED on localhost	Terminal closed before callback	Re-run test_gmail_auth.py, complete browser flow without closing terminal
Too many High Risk false positives	Raw HTML + SMS-only model	Use updated daily_scan.py with HTML stripping, URL analyzer, sender trust, rule engine
token.json missing	Auth flow not completed	Re-run test_gmail_auth.py, click Continue through warning and grant read-only Gmail
Streamlit not loading data	DB env vars not set in that terminal	Re-set $env:DB_PASSWORD in the same session before running Streamlit
14. What Has Been Completed
✅ Environment setup (Python 3.13 venv, MySQL 80, VS Code, PowerShell)

✅ MySQL database scamshield_ai, table detection_history, user scamshield_user configured and verified

✅ UCI SMS Spam dataset downloaded, preprocessed (messages.csv), TF-IDF + Logistic Regression model trained and saved (scam_classifier.pkl), evaluation report generated

✅ Google Cloud project Phishing-mail-AI, Gmail API enabled, Desktop OAuth client created, credentials.json placed, token.json generated

✅ Real Gmail fetching verified (gmail_reader.py)

✅ Hybrid detection modules implemented: url_analyzer.py, risk_engine.py, explainability.py, updated daily_scan.py (HTML stripping, sender-domain trust, rule detection)

✅ End-to-end pipeline verified: Gmail → analyze → MySQL insert (IDs 1–21+)

✅ Streamlit dashboard (app.py) with Analyze / History / Analytics pages

✅ Daily scheduled scan configured with Windows Task Scheduler and secure credential storage