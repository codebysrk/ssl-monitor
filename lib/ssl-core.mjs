import fs from 'node:fs';
import path from 'node:path';
import net from 'node:net';
import tls from 'node:tls';
import crypto from 'node:crypto';

export const DEFAULT_THRESHOLDS = [30, 15, 7, 3];
export const DEFAULT_RETENTION_DAYS = 30;
export const DEFAULT_DOMAINS = [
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

export function loadConfig(configPath, overrides = {}) {
  let thresholds = [...DEFAULT_THRESHOLDS];
  let domains = [...DEFAULT_DOMAINS];
  let retentionDays = DEFAULT_RETENTION_DAYS;

  if (configPath && fs.existsSync(configPath)) {
    try {
      const cfg = JSON.parse(fs.readFileSync(configPath, 'utf8'));
      if (Array.isArray(cfg.ThresholdDays) && cfg.ThresholdDays.length > 0) {
        const parsed = [...new Set(cfg.ThresholdDays.map(Number).filter(n => Number.isFinite(n) && n >= 1))].sort((a, b) => b - a);
        if (parsed.length > 0) thresholds = parsed;
      }
      if (Array.isArray(cfg.Domains)) {
        const configured = [...new Set(cfg.Domains.map(d => String(d).trim()).filter(Boolean))];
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

  if (Array.isArray(overrides.domains) && overrides.domains.length > 0) {
    domains = [...new Set(overrides.domains.map(d => String(d).trim()).filter(Boolean))];
  }
  if (Number.isFinite(overrides.retentionDays) && overrides.retentionDays >= 0) {
    retentionDays = Math.floor(overrides.retentionDays);
  }

  return { thresholds, domains, retentionDays };
}

export function getStatus(daysRemaining, hostnameValid, trustValid, thresholds) {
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

function parseTarget(target) {
  const m = String(target || '').trim().match(/^([^:]+):(\d{1,5})$/);
  if (m) {
    const port = Number(m[2]);
    if (port >= 1 && port <= 65535) return { host: m[1], port };
  }
  return { host: String(target || '').trim(), port: 443 };
}

function isTransientError(errMsg) {
  return /timed out|ETIMEDOUT|ECONNRESET|EAI_AGAIN|EPIPE/i.test(String(errMsg || ''));
}

function checkDomainOnce(domain, timeoutSeconds, thresholds) {
  return new Promise(resolve => {
    const { host, port } = parseTarget(domain);
    const timeoutMs = timeoutSeconds * 1000;
    let settled = false;
    let socket = null;
    let hardTimer = null;

    const finish = payload => {
      if (settled) return;
      settled = true;
      if (hardTimer) clearTimeout(hardTimer);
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
      hardTimer = setTimeout(() => {
        fail(`TCP/TLS connection to ${host}:${port} timed out after ${timeoutSeconds} seconds.`);
      }, timeoutMs);

      const tlsOpts = {
        host,
        port,
        rejectUnauthorized: false,
        timeout: timeoutMs
      };
      if (!net.isIP(host)) tlsOpts.servername = host;
      socket = tls.connect(tlsOpts);

      socket.setTimeout(timeoutMs, () => {
        fail(`TCP/TLS connection to ${host}:${port} timed out after ${timeoutSeconds} seconds.`);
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
          const hostnameValid = Boolean(x509.checkHost(host));

          let trustValid = true;
          let sslPolicyErrors = hostnameValid ? 'None' : 'RemoteCertificateNameMismatch';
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

export async function checkDomain(domain, timeoutSeconds, thresholds, retries = 1) {
  let result = await checkDomainOnce(domain, timeoutSeconds, thresholds);
  for (let attempt = 0; attempt < retries && result.Status === 'CHECK FAILED' && isTransientError(result.ConnectionError); attempt++) {
    await new Promise(r => setTimeout(r, 500));
    result = await checkDomainOnce(domain, timeoutSeconds, thresholds);
  }
  return result;
}

export async function runPool(items, concurrency, worker) {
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

export function sortAndSummarize(results) {
  const sorted = [...results].sort((a, b) => {
    const da = a.DaysRemaining ?? 999999;
    const db = b.DaysRemaining ?? 999999;
    return da - db || a.Domain.localeCompare(b.Domain);
  });

  const summary = {
    Total: sorted.length,
    Valid: sorted.filter(r => r.Status === 'VALID').length,
    Expiring: sorted.filter(r => r.Status.startsWith('EXPIRING IN ')).length,
    Expired: sorted.filter(r => r.Status === 'EXPIRED').length,
    HostnameIssues: sorted.filter(r => r.Status === 'HOSTNAME MISMATCH').length,
    TrustIssues: sorted.filter(r => r.Status === 'TRUST ERROR').length,
    Failed: sorted.filter(r => r.Status === 'CHECK FAILED').length
  };

  return { sorted, summary };
}

export async function checkAllDomains({ configPath, domains, timeoutSeconds = 12, concurrency = 10, onProgress } = {}) {
  const { thresholds, domains: resolvedDomains, retentionDays } = loadConfig(configPath, { domains });
  const results = await runPool(resolvedDomains, concurrency, async (domain, i) => {
    const res = await checkDomain(domain, timeoutSeconds, thresholds);
    if (onProgress) onProgress(res, i, resolvedDomains.length);
    return res;
  });
  const { sorted, summary } = sortAndSummarize(results);
  return {
    GeneratedAt: new Date().toISOString(),
    Summary: summary,
    Thresholds: thresholds,
    Results: sorted,
    RetentionDays: retentionDays
  };
}
