import fs from 'node:fs';
import path from 'node:path';
import net from 'node:net';
import tls from 'node:tls';
import crypto from 'node:crypto';
import https from 'node:https';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const DEFAULT_THRESHOLDS = [30, 15, 7, 3];
const DEFAULT_RETENTION_DAYS = 30;
const DEFAULT_DOMAINS = [
  'aarambhphysio.com', 'abvmschool.com', 'aleut.tech', 'arogyaman.in',
  'brijwasidawatcaterers.com', 'buzzhive.social', 'buzzisotope.com',
  'choprachest.aleut.tech', 'choprachesthospital.com', 'drambedkarcollege.co.in',
  'drshubhamthori.com', 'edteckh.co.in', 'edteckh.com', 'gkheritage.in',
  'greenbeeagri.com', 'indianmoversassociation.com', 'ipsschool.co.in',
  'jainpaanbhandar.com', 'jpbpaan.aleut.tech', 'kmcch.com',
  'krishnacolleges.co.in', 'maheshwarilogistics.com',
  'maheshwaripackersandmovers.co.in', 'misssillschool.com',
  'mountliteraaskn.com', 'okmytrips.com', 'rivierafashion.in',
  'rsmakeupstudio.in', 'saiopticians.com', 'sanjivinidental.com',
  'shivacollege.in', 'shivaschool.in', 'smilecaredental.co.in',
  'springvalleyschool.info', 'umbrellatree.co.in', 'umbrellatree.in',
  'umbrellatreeai.co.in', 'uniqueeyecare.aleut.tech', 'uniqueeyecare.in',
  'forms.umbrellatree.co.in', 'greenbee.buzzhive.social'
];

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

function loadConfig(args) {
  let thresholds = [...DEFAULT_THRESHOLDS];
  let domains = [...DEFAULT_DOMAINS];
  let retentionDays = DEFAULT_RETENTION_DAYS;

  if (fs.existsSync(args.configPath)) {
    try {
      const cfg = JSON.parse(fs.readFileSync(args.configPath, 'utf8'));
      if (Array.isArray(cfg.ThresholdDays) && cfg.ThresholdDays.length > 0) {
        const parsed = [...new Set(cfg.ThresholdDays.map(Number).filter(n => Number.isFinite(n) && n >= 1))].sort((a, b) => b - a);
        if (parsed.length > 0) thresholds = parsed;
      }
      if (Array.isArray(cfg.Domains)) {
        const configured = cfg.Domains.map(d => String(d).trim()).filter(Boolean);
        if (configured.length > 0) domains = configured;
      }
      if (cfg.ReportRetentionDays !== undefined && cfg.ReportRetentionDays !== null) {
        const ret = Number(cfg.ReportRetentionDays);
        if (Number.isFinite(ret) && ret >= 0) retentionDays = Math.floor(ret);
      }
    } catch (err) {
      console.warn(`Warning: Config could not be read; using defaults. ${err.message}`);
    }
  }

  if (args.domains && args.domains.length > 0) domains = args.domains;
  if (Number.isFinite(args.retentionDays) && args.retentionDays >= 0) {
    retentionDays = Math.floor(args.retentionDays);
  }

  return { thresholds, domains, retentionDays };
}

function getStatus(daysRemaining, hostnameValid, trustValid, thresholds) {
  if (daysRemaining === null || daysRemaining === undefined) return 'CHECK FAILED';
  if (daysRemaining < 0) return 'EXPIRED';
  if (hostnameValid === false) return 'HOSTNAME MISMATCH';
  if (trustValid === false) return 'TRUST ERROR';

  const asc = [...thresholds].sort((a, b) => a - b);
  for (const t of asc) {
    if (daysRemaining <= t) return `EXPIRING IN ${t} DAYS`;
  }
  return 'VALID';
}

function parseSanDomains(x509) {
  const raw = x509.subjectAltName || '';
  const seen = new Set();
  for (const part of raw.split(',')) {
    const trimmed = part.trim();
    if (trimmed.toUpperCase().startsWith('DNS:')) {
      const host = trimmed.slice(4).trim();
      if (host) seen.add(host);
    }
  }
  return [...seen];
}

function extractCN(subjectLine) {
  const m = String(subjectLine || '').match(/CN=([^,\n]+)/i);
  return m ? m[1].trim() : '';
}

function formatDn(dn) {
  return String(dn || '').replace(/\r?\n/g, ', ').trim();
}

function normalizeProtocol(proto) {
  if (!proto) return '';
  if (proto === 'TLSv1.3') return 'Tls13';
  if (proto === 'TLSv1.2') return 'Tls12';
  if (proto === 'TLSv1.1') return 'Tls11';
  return proto;
}

function checkDomain(domain, timeoutSeconds, thresholds) {
  return new Promise(resolve => {
    const timeoutMs = timeoutSeconds * 1000;
    let settled = false;
    let socket = null;

    const finish = payload => {
      if (settled) return;
      settled = true;
      if (socket && !socket.destroyed) socket.destroy();
      resolve(payload);
    };

    const fail = errMsg => {
      finish({
        Domain: domain,
        CheckedAt: new Date().toISOString(),
        ExpiryDate: null,
        DaysRemaining: null,
        Status: 'CHECK FAILED',
        HostnameValid: null,
        TrustValid: null,
        SslPolicyErrors: 'ConnectionFailed',
        ChainErrors: '',
        ConnectionError: errMsg,
        Issuer: '',
        Subject: '',
        SanDomains: '',
        WildcardDomains: '',
        Thumbprint: '',
        TlsProtocol: ''
      });
    };

    try {
      const tlsOpts = {
        host: domain,
        port: 443,
        rejectUnauthorized: false,
        timeout: timeoutMs
      };
      if (!net.isIP(domain)) tlsOpts.servername = domain;
      socket = tls.connect(tlsOpts);

      socket.setTimeout(timeoutMs, () => {
        fail(`TCP/TLS connection to ${domain}:443 timed out after ${timeoutSeconds} seconds.`);
      });

      socket.once('error', err => {
        const msg = err?.code === 'ENOTFOUND'
          ? `No such host is known (${err.message})`
          : (err?.message || String(err));
        fail(msg);
      });

      socket.once('secureConnect', () => {
        try {
          const peer = socket.getPeerCertificate(false);
          if (!peer || !peer.raw) {
            fail(`TLS handshake succeeded without returning a certificate for ${domain}.`);
            return;
          }

          const x509 = new crypto.X509Certificate(peer.raw);
          const validTo = new Date(x509.validTo);
          const daysRemaining = Math.floor((validTo.getTime() - Date.now()) / 86400000);
          const hostnameValid = Boolean(x509.checkHost(domain));

          let trustValid = true;
          let sslPolicyErrors = 'None';
          let chainErrors = '';

          if (!socket.authorized) {
            const authErr = String(socket.authorizationError || 'Unknown TLS verification error');
            if (!hostnameValid && authErr === 'ERR_TLS_CERT_ALTNAME_INVALID') {
              trustValid = true;
              sslPolicyErrors = 'RemoteCertificateNameMismatch';
            } else {
              trustValid = false;
              sslPolicyErrors = hostnameValid
                ? 'RemoteCertificateChainErrors'
                : 'RemoteCertificateNameMismatch, RemoteCertificateChainErrors';
              chainErrors = authErr;
            }
          }

          const subject = formatDn(x509.subject);
          const issuer = formatDn(x509.issuer);
          const sanDomains = parseSanDomains(x509);
          const wildSet = new Set(sanDomains.filter(s => s.startsWith('*.')));
          const cn = extractCN(subject);
          if (cn.startsWith('*.')) wildSet.add(cn);

          finish({
            Domain: domain,
            CheckedAt: new Date().toISOString(),
            ExpiryDate: validTo.toISOString(),
            DaysRemaining: daysRemaining,
            Status: getStatus(daysRemaining, hostnameValid, trustValid, thresholds),
            HostnameValid: hostnameValid,
            TrustValid: trustValid,
            SslPolicyErrors: sslPolicyErrors,
            ChainErrors: chainErrors,
            ConnectionError: '',
            Issuer: issuer,
            Subject: subject,
            SanDomains: sanDomains.join('; '),
            WildcardDomains: [...wildSet].join('; '),
            Thumbprint: x509.fingerprint.replace(/:/g, '').toUpperCase(),
            TlsProtocol: normalizeProtocol(socket.getProtocol())
          });
        } catch (err) {
          fail(err?.message || String(err));
        }
      });
    } catch (err) {
      fail(err?.message || String(err));
    }
  });
}

async function runPool(items, concurrency, worker) {
  const results = new Array(items.length);
  let cursor = 0;

  async function next() {
    while (cursor < items.length) {
      const idx = cursor++;
      results[idx] = await worker(items[idx], idx);
    }
  }

  const workers = Array.from({ length: Math.min(concurrency, items.length) }, () => next());
  await Promise.all(workers);
  return results;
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
    `| Total | Healthy | Expiring | Expired | Hostname/Trust | Unreachable |`,
    `| :---: | :---: | :---: | :---: | :---: | :---: |`,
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
  const { thresholds, domains, retentionDays } = loadConfig(args);
  const runAt = new Date();

  console.log(`SSL Monitor (Node) | ${domains.length} domains | ${runAt.toISOString()}`);
  const results = await runPool(domains, args.concurrency, async (domain, i) => {
    const res = await checkDomain(domain, args.timeoutSeconds, thresholds);
    console.log(`[${i + 1}/${domains.length}] ${domain}: ${res.Status}`);
    return res;
  });

  const sorted = [...results].sort((a, b) => {
    const da = a.DaysRemaining ?? 999999;
    const db = b.DaysRemaining ?? 999999;
    return da - db || a.Domain.localeCompare(b.Domain);
  });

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

  const summary = {
    Total: sorted.length,
    Valid: sorted.filter(r => r.Status === 'VALID').length,
    Expiring: sorted.filter(r => r.Status.startsWith('EXPIRING IN ')).length,
    Expired: sorted.filter(r => r.Status === 'EXPIRED').length,
    HostnameIssues: sorted.filter(r => r.Status === 'HOSTNAME MISMATCH').length,
    TrustIssues: sorted.filter(r => r.Status === 'TRUST ERROR').length,
    Failed: sorted.filter(r => r.Status === 'CHECK FAILED').length
  };

  const templatePath = path.join(__dirname, 'dashboard-template.html');
  if (!fs.existsSync(templatePath)) {
    throw new Error(`Dashboard template not found: ${templatePath}`);
  }
  const jsonPayload = JSON.stringify({
    GeneratedAt: runAt.toISOString(),
    Summary: summary,
    Thresholds: thresholds,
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
