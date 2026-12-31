import { readFileSync } from 'node:fs';
import { analyzeDnsLogs, renderReport } from '../src/index.js';

const sample = JSON.parse(readFileSync(new URL('../samples/sample-dns-log.json', import.meta.url), 'utf8'));
console.log(sample.label);
const result = analyzeDnsLogs(sample.records, { allowlist: ['telemetry-vendor.example'] });
console.log(renderReport(result));
