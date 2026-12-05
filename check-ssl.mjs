import fs from 'node:fs';
import path from 'node:path';
import https from 'node:https';
import { fileURLToPath } from 'node:url';
import { checkAllDomains, loadConfig } from './lib/ssl-core.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

function parseArgs(argv) {
  const args = {
    configPath: path.join(__dirname, 'SSL-Monitor-Config.json'),
    outputDir: __dirname,
    reportsDir: '',
    timeoutSeconds: 12,
    retentionDays: -1,
    concurrency: 10,
    domains: null
  };

  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i];
    const next = argv[i + 1];
    if (flag === '--config' && next) { args.configPath = path.resolve(next); i++; }
    else if (flag === '--output-dir' && next) { args.outputDir = path.resolve(next); i++; }
    else if (flag === '--reports-dir' && next) { args.reportsDir = path.resolve(next); i++; }
    else if (flag === '--timeout' && next) { args.timeoutSeconds = Math.max(1, Number(next) || 12); i++; }
    else if (flag === '--retention-days' && next) { args.retentionDays = Number(next); i++; }
    else if (flag === '--concurrency' && next) { args.concurrency = Math.max(1, Number(next) || 10); i++; }
    else if (flag === '--domains' && next) {
      args.domains = next.split(',').map(s => s.trim()).filter(Boolean);
      i++;
    }
  }
  return args;
}

function csvCell(val) {
  if (val === null || val === undefined) return '';
  const s = String(val);
  return `"${s.replace(/"/g, '""')}"`;
}

function toCsv(rows) {
  const cols = [
    'Domain', 'CheckedAt', 'ExpiryDate', 'DaysRemaining', 'Status',
    'HostnameValid', 'TrustValid', 'SslPolicyErrors', 'ChainErrors',
    'ConnectionError', 'Issuer', 'Subject', 'SanDomains', 'WildcardDomains',
    'Thumbprint', 'TlsProtocol'
  ];
  const header = cols.map(csvCell).join(',');
  const body = rows.map(r => cols.map(c => csvCell(r[c])).join(','));
  return [header, ...body].join('\r\n') + '\r\n';
}

function formatStamp(d) {
  const pad = n => String(n).padStart(2, '0');
  return `${d.getUTCFullYear()}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}-${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}`;
}

function pruneOldReports(reportsDir, retentionDays, currentFile, now) {
  if (retentionDays <= 0 || !fs.existsSync(reportsDir)) return 0;
  const cutoff = now.getTime() - retentionDays * 86400000;
  let removed = 0;
  for (const name of fs.readdirSync(reportsDir)) {
    if (!name.startsWith('SSL-Expiry-') || !name.endsWith('.csv')) continue;
    const full = path.join(reportsDir, name);
    if (full === currentFile) continue;
    const stat = fs.statSync(full);
    if (stat.isFile() && stat.mtimeMs < cutoff) {
      fs.unlinkSync(full);
      removed++;
    }
  }
  return removed;
}

function postJson(targetUrl, payload) {
  return new Promise((resolve, reject) => {
    const u = new URL(targetUrl);
    const body = JSON.stringify(payload);
    const req = https.request({
      hostname: u.hostname,
      port: u.port || 443,
      path: u.pathname + u.search,
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(body)
      }
    }, res => {
      let data = '';
      res.on('data', chunk => { data += chunk; });
      res.on('end', () => {
        if (res.statusCode >= 200 && res.statusCode < 300) resolve(data);
        else reject(new Error(`HTTP ${res.statusCode}: ${data}`));
      });
    });
    req.on('error', reject);
    req.write(body);
    req.end();
  });
}

async function sendAlerts(summary, results) {
  const issues = results.filter(r => r.Status !== 'VALID');
  if (issues.length === 0) return;

  const dashboardUrl = process.env.DASHBOARD_URL || '';
  const lines = [
    `SSL Monitor Alert: ${issues.length} domain(s) need attention`,
    `Expired: ${summary.Expired} | Expiring: ${summary.Expiring} | Cert Issues: ${summary.HostnameIssues + summary.TrustIssues} | Unreachable: ${summary.Failed}`,
    ''
  ];
  for (const r of issues.slice(0, 15)) {
    const daysInfo = r.DaysRemaining !== null && r.DaysRemaining !== undefined ? ` (${r.DaysRemaining}d)` : '';
    lines.push(`- ${r.Domain}: ${r.Status}${daysInfo}`);
  }
  if (issues.length > 15) lines.push(`...and ${issues.length - 15} more.`);
  if (dashboardUrl) lines.push('', `Dashboard: ${dashboardUrl}`);
  const message = lines.join('\n');

  const tgToken = process.env.TELEGRAM_BOT_TOKEN;
  const tgChat = process.env.TELEGRAM_CHAT_ID;
  if (tgToken && tgChat) {
    try {
      await postJson(`https://api.telegram.org/bot${tgToken}/sendMessage`, {
        chat_id: tgChat,
        text: message,
        disable_web_page_preview: true
      });
      console.log('Alert sent to Telegram.');
    } catch (err) {
      console.warn(`Warning: Telegram alert failed: ${err.message}`);
    }
  }

  const webhook = process.env.ALERT_WEBHOOK_URL;
  if (webhook) {
    try {
      const isDiscord = /discord(app)?\.com/i.test(webhook);
      await postJson(webhook, isDiscord ? { content: message } : { text: message });
      console.log('Alert sent to Webhook.');
    } catch (err) {
      console.warn(`Warning: Webhook alert failed: ${err.message}`);
    }
  }
}

function writeGitHubSummary(summary, results) {
  const summaryPath = process.env.GITHUB_STEP_SUMMARY;
  if (!summaryPath) return;

  const issues = results.filter(r => r.Status !== 'VALID');
  const lines = [
    '## SSL Monitor Summary',
    '',
    '| Total | Healthy | Expiring | Expired | Hostname/Trust | Unreachable |',
    '| :---: | :---: | :---: | :---: | :---: | :---: |',
    `| ${summary.Total} | ${summary.Valid} | ${summary.Expiring} | ${summary.Expired} | ${summary.HostnameIssues + summary.TrustIssues} | ${summary.Failed} |`,
    ''
  ];

  if (issues.length > 0) {
    lines.push('### Domains Needing Attention', '', '| Domain | Status | Days Left | Details |', '| :--- | :--- | :---: | :--- |');
    for (const r of issues) {
      const days = r.DaysRemaining ?? '-';
      const detail = r.ConnectionError || r.ChainErrors || r.SslPolicyErrors || '';
      lines.push(`| ${r.Domain} | ${r.Status} | ${days} | ${detail.replace(/\|/g, '/')} |`);
    }
  } else {
    lines.push('All monitored certificates are healthy.');
  }

  fs.appendFileSync(summaryPath, lines.join('\n') + '\n', 'utf8');
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const { domains, retentionDays } = loadConfig(args.configPath, {
    domains: args.domains,
    retentionDays: args.retentionDays
  });
  const runAt = new Date();

  console.log(`SSL Monitor (Node) | ${domains.length} domains | ${runAt.toISOString()}`);
  const report = await checkAllDomains({
    configPath: args.configPath,
    domains: args.domains,
    timeoutSeconds: args.timeoutSeconds,
    concurrency: args.concurrency,
    onProgress: (res, i, total) => {
      console.log(`[${i + 1}/${total}] ${res.Domain}: ${res.Status}`);
    }
  });

  const sorted = report.Results;
  const summary = report.Summary;

  const reportsDir = args.reportsDir || path.join(args.outputDir, 'Reports');
  fs.mkdirSync(args.outputDir, { recursive: true });
  fs.mkdirSync(reportsDir, { recursive: true });

  const historyCsv = path.join(reportsDir, `SSL-Expiry-${formatStamp(runAt)}.csv`);
  const latestCsv = path.join(args.outputDir, 'SSL-Expiry-Report.csv');
  const dashboardPath = path.join(args.outputDir, 'index.html');

  const csvContent = '\uFEFF' + toCsv(sorted);
  fs.writeFileSync(historyCsv, csvContent, 'utf8');
  fs.writeFileSync(latestCsv, csvContent, 'utf8');

  const removedReports = pruneOldReports(reportsDir, retentionDays, historyCsv, runAt);

  const templatePath = path.join(__dirname, 'dashboard-template.html');
  if (!fs.existsSync(templatePath)) {
    throw new Error(`Dashboard template not found: ${templatePath}`);
  }
  const actionsUrl = process.env.GITHUB_REPOSITORY
    ? `https://github.com/${process.env.GITHUB_REPOSITORY}/actions/workflows/ssl-monitor.yml`
    : 'https://github.com/codebysrk/ssl-monitor/actions/workflows/ssl-monitor.yml';
  const jsonPayload = JSON.stringify({
    GeneratedAt: runAt.toISOString(),
    ActionsUrl: actionsUrl,
    Summary: summary,
    Thresholds: report.Thresholds,
    Results: sorted
  }).replace(/<\//g, '<\\/');

  const html = fs.readFileSync(templatePath, 'utf8').replace('__DATA__', jsonPayload);
  fs.writeFileSync(dashboardPath, html, 'utf8');

  console.log(`\nSummary: ${summary.Total} total | ${summary.Valid} valid | ${summary.Expiring} expiring | ${summary.Expired} expired | ${summary.HostnameIssues} hostname issues | ${summary.TrustIssues} trust issues | ${summary.Failed} failed`);
  console.log(`Latest CSV: ${latestCsv}\nHistory: ${historyCsv}\nDashboard: ${dashboardPath}`);
  if (removedReports > 0) {
    console.log(`Cleanup: Removed ${removedReports} historical report(s) older than ${retentionDays} days.`);
  }

  writeGitHubSummary(summary, sorted);
  await sendAlerts(summary, sorted);
}

main().catch(err => {
  console.error(err);
  process.exit(1);
});
