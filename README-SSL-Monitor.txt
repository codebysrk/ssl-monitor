SSL MONITOR — WINDOWS 11
========================

FILES
-----
Check-SSL-Expiry.ps1       Windows PowerShell checker for local runs.
lib\ssl-core.mjs           Shared zero-dependency Node.js SSL/TLS inspection core.
check-ssl.mjs              Cross-platform CLI checker (for GitHub Actions / Linux / Windows).
api\check.mjs              Vercel Serverless Function endpoint (/api/check) for 1-click live refresh.
dashboard-template.html    Shared HTML/CSS/JS template used by both checkers.
vercel.json / package.json Vercel deployment config (bundles SSL-Monitor-Config.json with /api/check).
Run-SSL-Checker.bat        Double-click launcher for a manual Windows run.
SSL-Monitor-Config.json    Thresholds, domain list, report retention days, and explicit notification state.
.github\workflows\ssl-monitor.yml  Autonomous daily GitHub Actions workflow + GitHub Pages deploy.
SSL-Expiry-Report.csv      Latest CSV report snapshot.
index.html                 Interactive live dashboard.
Reports\                   Dated CSV history created on each run (reports older than ReportRetentionDays, 30 by default, are pruned; set 0 to keep all).

SETUP AND MANUAL RUN
--------------------
1. Put the supplied files in one folder, such as Documents\SSL-Monitor.
2. Keep the computer connected to the internet. The checker makes outbound connections to the listed domains on port 443.
3. Double-click Run-SSL-Checker.bat. Review the progress window and the dashboard opened at the end.
4. Each run creates/replaces SSL-Expiry-Report.csv and index.html, and adds Reports\SSL-Expiry-<timestamp>.csv.
5. Windows PowerShell 5.1 is included with Windows 11. The launcher does not bypass execution policy.

Thresholds are configured in SSL-Monitor-Config.json (30, 15, 7, and 3 days by default). Each certificate receives its closest reached threshold status. Expired, hostname mismatch, untrusted chain, and connection/TLS failures are shown separately. Review ConnectionError, SslPolicyErrors, and ChainErrors for details. A failed connection means no certificate was obtained; it does not prove a domain has no certificate.

The TLS handshake collects certificate information to report hostname and trust problems. Such a certificate is never reported as VALID. Trust is evaluated using the Windows certificate trust store and current system date/time.

DAILY SCHEDULING (OPTIONAL)
---------------------------
1. Open Start, search Task Scheduler, and choose Create Basic Task.
2. Name it SSL Monitor Daily; choose Daily and a run time.
3. Choose Start a program.
4. Program/script: powershell.exe
5. Arguments: -NoProfile -File "C:\full\path\to\SSL-Monitor\Check-SSL-Expiry.ps1" -NoOpenDashboard
6. Start in: the folder containing Check-SSL-Expiry.ps1 (for example C:\full\path\to\SSL-Monitor).
7. Finish, open task Properties, choose whether it may run while logged out or wake the computer, then save. Run it once from Task Scheduler and check Last Run Result and the Reports folder.

Scheduling is not active just because this guide is included. The task runs only when Windows is available and has network access.

CLOUD AUTONOMOUS MODE (GITHUB ACTIONS + GITHUB PAGES)
----------------------------------------------------
1. Create a GitHub repository and push this folder to the main branch.
2. In GitHub: Repo Settings -> Pages -> Build and deployment -> Source: select "GitHub Actions".
3. The workflow (.github/workflows/ssl-monitor.yml) runs automatically every day at 09:00 AM IST (03:30 UTC), when SSL-Monitor-Config.json changes, or manually via Actions -> "SSL Monitor" -> "Run workflow".
4. It publishes the live dashboard (index.html) and SSL-Expiry-Report.csv to GitHub Pages, and saves 30-day CSV history as workflow artifacts.
5. Optional alerts: Add repository Secrets (Settings -> Secrets and variables -> Actions):
   - Telegram: TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID
   - Slack / Discord / Google Chat: ALERT_WEBHOOK_URL

VERCEL LIVE REFRESH MODE (1-CLICK "REFRESH NOW" BUTTON)
-------------------------------------------------------
1. Import the GitHub repository (codebysrk/ssl-monitor) in Vercel (Framework Preset: Other, Build Command: empty, Output Directory: .).
2. Vercel serves index.html at / and api/check.mjs at /api/check.
3. Clicking "Refresh Now" in the dashboard calls /api/check, runs a live parallel SSL scan across all configured domains, and updates the dashboard in real time.

EMAIL AND NOTIFICATIONS (LOCAL WINDOWS)
---------------------------------------
Local Windows notifications are disabled. Setting Notifications.Enabled to true in JSON only displays a reminder in PowerShell output. Do not store secrets or passwords in SSL-Monitor-Config.json.

UPLOADED CSV COUNT CHECK
------------------------
The uploaded CSV contains 41 records: 22 VALID, 3 EXPIRING SOON, 3 EXPIRED, and 13 CHECK FAILED. The earlier summary of 26 valid and 10 failed was incorrect. The old failure text is a generic ConnectAsync().Wait() wrapper error, so it does not establish the current state of those sites. Run the updated checker for fresh results. The uploaded CSV is preserved as the historical source snapshot; the next run replaces it with a current-format report.
