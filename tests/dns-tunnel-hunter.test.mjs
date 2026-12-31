import test from 'node:test';
import assert from 'node:assert/strict';
import {
  analyzeDnsLogs, parentDomain, subdomainPart, shannonEntropy, renderReport,
} from '../src/index.js';

const tunnel = (n = 60, client = '192.0.2.44') => Array.from({ length: n }, (_, i) => ({
  client,
  query: `${'abcdefghijklmnopqrstuvwxyz234567'.slice(i % 13, (i % 13) + 20)}${i.toString(32).padStart(4, 'a')}q7x9k2m4p8r3t6v5z1b.tunnel.example.net`,
  qtype: i % 3 ? 'TXT' : 'NULL',
  rcode: 'NOERROR',
}));

test('entropy separates encoded-looking labels from words', () => {
  assert.ok(shannonEntropy('mfrggzdfmztwq2lknnwg23tfoj2') > shannonEntropy('wwwmaildocs'));
  assert.equal(shannonEntropy(''), 0);
  assert.equal(shannonEntropy('aaaa'), 0);
});

test('parent domain handles second-level suffixes', () => {
  assert.equal(parentDomain('a.b.example.com'), 'example.com');
  assert.equal(parentDomain('a.b.example.co.uk'), 'example.co.uk');
  assert.equal(parentDomain('example.com.'), 'example.com');
  assert.equal(subdomainPart('x.y.example.co.uk'), 'x.y');
});

test('tunnel shape scores high with explained signals', () => {
  const result = analyzeDnsLogs(tunnel());
  assert.equal(result.findings.length, 1);
  const finding = result.findings[0];
  assert.equal(finding.severity, 'high');
  assert.ok(finding.score >= 70);
  assert.ok(finding.signals.some((s) => s.code === 'UNIQUE_SUBDOMAIN_VOLUME'));
  assert.ok(finding.signals.some((s) => s.code === 'TXT_NULL_HEAVY'));
  assert.deepEqual(finding.mitre, ['T1071.004', 'T1048.003', 'T1572']);
});

test('benign browsing does not produce a finding', () => {
  const records = ['www.example.com', 'mail.example.com', 'docs.example.com', 'www.example.com']
    .map((query) => ({ client: '192.0.2.10', query, qtype: 'A', rcode: 'NOERROR' }));
  assert.equal(analyzeDnsLogs(records).findings.length, 0);
});

test('one long CDN-style name alone does not score high', () => {
  const records = [{
    client: '192.0.2.10',
    query: 'a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0.cdn.example.net',
    qtype: 'A', rcode: 'NOERROR',
  }];
  const result = analyzeDnsLogs(records);
  assert.ok(result.findings.every((f) => f.severity !== 'high'));
});

test('allowlisted parent is suppressed, not hidden silently', () => {
  const result = analyzeDnsLogs(tunnel(), { allowlist: ['example.net'] });
  assert.equal(result.findings.length, 0);
  assert.equal(result.suppressed.length, 1);
  assert.match(result.suppressed[0].suppressedReason, /allowlist/);
});

test('grouping is per client, so two quiet clients do not combine', () => {
  const records = [...tunnel(30, '192.0.2.1'), ...tunnel(30, '192.0.2.2')];
  const result = analyzeDnsLogs(records);
  assert.equal(result.groupsAnalyzed, 2);
  assert.ok(result.findings.every((f) => f.uniqueSubdomains === 30));
});

test('NXDOMAIN-heavy shape adds its signal', () => {
  const records = tunnel(60).map((r) => ({ ...r, qtype: 'A', rcode: 'NXDOMAIN' }));
  const finding = analyzeDnsLogs(records).findings[0];
  assert.ok(finding.signals.some((s) => s.code === 'NXDOMAIN_HEAVY'));
  assert.equal(finding.nxdomainRatio, 1);
});

test('alternate field names from Zeek or SIEM exports are accepted', () => {
  const records = tunnel(60).map((r) => ({
    src_ip: r.client, qname: r.query, query_type: r.qtype, response_code: r.rcode,
  }));
  assert.equal(analyzeDnsLogs(records).findings.length, 1);
});

test('invalid records are skipped and counted', () => {
  const result = analyzeDnsLogs([{ client: 'x' }, { query: 'nodot' }, ...tunnel(60)]);
  assert.equal(result.recordsSkipped, 2);
  assert.equal(result.recordsAnalyzed, 60);
});

test('estimated payload capacity is labelled an estimate and grows with volume', () => {
  const small = analyzeDnsLogs(tunnel(60)).findings[0].estimatedPayloadBytes;
  const large = analyzeDnsLogs(tunnel(120)).findings[0].estimatedPayloadBytes;
  assert.ok(large > small);
});

test('thresholds are caller-tunable', () => {
  const strict = analyzeDnsLogs(tunnel(20), { thresholds: { uniqueSubdomains: 1000 } });
  assert.ok(!strict.findings[0]?.signals.some((s) => s.code === 'UNIQUE_SUBDOMAIN_VOLUME'));
});

test('render report names the lead and the honesty note', () => {
  const text = renderReport(analyzeDnsLogs(tunnel()));
  assert.match(text, /DNS Tunnel Hunter: 1 finding/);
  assert.match(text, /not proof of tunnelling/);
});

test('empty input is a clean empty result', () => {
  const result = analyzeDnsLogs([]);
  assert.equal(result.findings.length, 0);
  assert.equal(result.recordsAnalyzed, 0);
});

test('names are case-insensitive and trailing dots are ignored', () => {
  const records = tunnel(60).map((r) => ({ ...r, query: `${r.query.toUpperCase()}.` }));
  const finding = analyzeDnsLogs(records).findings[0];
  assert.equal(finding.parentDomain, 'example.net');
  assert.equal(finding.uniqueSubdomains, 60);
});

test('qtype breakdown is reported for triage', () => {
  const finding = analyzeDnsLogs(tunnel(60)).findings[0];
  assert.equal((finding.qtypes.TXT ?? 0) + (finding.qtypes.NULL ?? 0), 60);
});

test('findings sort by score, strongest first', () => {
  const weak = tunnel(30, '192.0.2.99').map((r) => ({ ...r, qtype: 'A' }));
  const result = analyzeDnsLogs([...weak, ...tunnel(60)]);
  assert.ok(result.findings[0].score >= result.findings.at(-1).score);
});

test('repeated identical queries do not inflate unique count', () => {
  const one = tunnel(1)[0];
  const result = analyzeDnsLogs(Array.from({ length: 80 }, () => ({ ...one })));
  assert.ok(result.findings.every((f) => f.uniqueSubdomains === 1));
  assert.ok(!result.findings[0]?.signals.some((s) => s.code === 'UNIQUE_SUBDOMAIN_VOLUME'));
});
