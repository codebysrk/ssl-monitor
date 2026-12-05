import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkAllDomains } from '../lib/ssl-core.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

function resolveConfigPath() {
  const candidates = [
    path.join(process.cwd(), 'SSL-Monitor-Config.json'),
    path.resolve(__dirname, '../SSL-Monitor-Config.json')
  ];
  return candidates.find(p => fs.existsSync(p)) || '';
}

export default async function handler(req, res) {
  if (req.method !== 'GET' && req.method !== 'POST') {
    res.statusCode = 405;
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.end(JSON.stringify({ error: 'Method not allowed' }));
    return;
  }

  const startedAt = Date.now();
  try {
    const configPath = resolveConfigPath();
    const report = await checkAllDomains({
      configPath,
      timeoutSeconds: 4,
      concurrency: 30
    });

    const payload = {
      GeneratedAt: report.GeneratedAt,
      Summary: report.Summary,
      Thresholds: report.Thresholds,
      Results: report.Results,
      DurationMs: Date.now() - startedAt
    };

    res.statusCode = 200;
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store, max-age=0');
    res.end(JSON.stringify(payload));
  } catch (err) {
    res.statusCode = 500;
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store, max-age=0');
    res.end(JSON.stringify({ error: err?.message || 'Live check failed' }));
  }
}
