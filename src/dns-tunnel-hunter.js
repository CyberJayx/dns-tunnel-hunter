// DNS Tunnel Hunter by Cyberjay. Offline analysis of DNS query logs you supply.
// No network calls, no live feed, no resolver queries. Sample data is synthetic.

const SECOND_LEVEL_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.au', 'net.au', 'org.au',
  'co.nz', 'com.br', 'com.ng', 'co.za', 'com.mx', 'co.jp', 'co.kr', 'com.tr',
]);

export function shannonEntropy(value) {
  const text = String(value ?? '');
  if (!text) return 0;
  const counts = new Map();
  for (const ch of text) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / text.length;
    entropy -= p * Math.log2(p);
  }
  return Math.round(entropy * 1000) / 1000;
}

export function normaliseName(name) {
  return String(name ?? '').trim().toLowerCase().replace(/\.$/, '');
}

export function parentDomain(name) {
  const labels = normaliseName(name).split('.').filter(Boolean);
  if (labels.length <= 2) return labels.join('.');
  const lastTwo = labels.slice(-2).join('.');
  if (SECOND_LEVEL_SUFFIXES.has(lastTwo)) return labels.slice(-3).join('.');
  return lastTwo;
}

export function subdomainPart(name) {
  const clean = normaliseName(name);
  const parent = parentDomain(clean);
  if (clean === parent) return '';
  return clean.slice(0, -(parent.length + 1));
}

function field(record, names, fallback = '') {
  for (const name of names) {
    if (record?.[name] !== undefined && record?.[name] !== null && record?.[name] !== '') {
      return record[name];
    }
  }
  return fallback;
}

function round(value, places = 3) {
  const factor = 10 ** places;
  return Math.round(value * factor) / factor;
}

export const DEFAULT_THRESHOLDS = Object.freeze({
  uniqueSubdomains: 50,
  avgSubdomainLength: 30,
  avgEntropy: 3.8,
  txtNullRatio: 0.3,
  nxdomainRatio: 0.3,
  minQueries: 10,
});

// Analyse records shaped like resolver, Zeek dns.log, or SIEM exports.
// Accepted fields: client/src_ip, query/name/qname, qtype/type,
// rcode/response_code. Grouping is per client and parent domain, because
// tunnelling is a shape across many queries, not one long name.
export function analyzeDnsLogs(records = [], options = {}) {
  const thresholds = { ...DEFAULT_THRESHOLDS, ...(options.thresholds ?? {}) };
  const allowlist = new Set((options.allowlist ?? []).map(normaliseName));
  const groups = new Map();
  let skipped = 0;

  for (const record of records) {
    const query = normaliseName(field(record, ['query', 'name', 'qname', 'dns_query']));
    if (!query || !query.includes('.')) { skipped += 1; continue; }
    const client = String(field(record, ['client', 'src_ip', 'source_ip', 'host'], 'unknown'));
    const parent = parentDomain(query);
    const key = `${client}|${parent}`;
    if (!groups.has(key)) {
      groups.set(key, {
        client, parentDomain: parent, queries: 0, names: new Set(),
        subdomainChars: 0, entropyTotal: 0, entropySamples: 0,
        maxLabelLength: 0, txtNull: 0, nxdomain: 0, qtypes: {},
      });
    }
    const group = groups.get(key);
    const subdomain = subdomainPart(query);
    const labels = subdomain ? subdomain.split('.') : [];
    const qtype = String(field(record, ['qtype', 'type', 'query_type'], 'A')).toUpperCase();
    const rcode = String(field(record, ['rcode', 'response_code', 'status'], '')).toUpperCase();

    group.queries += 1;
    group.names.add(query);
    group.qtypes[qtype] = (group.qtypes[qtype] ?? 0) + 1;
    if (qtype === 'TXT' || qtype === 'NULL') group.txtNull += 1;
    if (rcode === 'NXDOMAIN' || rcode === '3') group.nxdomain += 1;
    if (subdomain) {
      group.subdomainChars += subdomain.replaceAll('.', '').length;
      group.entropyTotal += shannonEntropy(subdomain.replaceAll('.', ''));
      group.entropySamples += 1;
      group.maxLabelLength = Math.max(group.maxLabelLength, ...labels.map((l) => l.length));
    }
  }

  const findings = [];
  const suppressed = [];

  for (const group of groups.values()) {
    const uniqueSubdomains = group.names.size;
    const avgSubdomainLength = group.queries ? group.subdomainChars / group.queries : 0;
    const avgEntropy = group.entropySamples ? group.entropyTotal / group.entropySamples : 0;
    const txtNullRatio = group.queries ? group.txtNull / group.queries : 0;
    const nxdomainRatio = group.queries ? group.nxdomain / group.queries : 0;
    // Base32 carries 5 bits per character. This is an upper-bound style
    // estimate of encoded payload capacity, not recovered data.
    const estimatedPayloadBytes = Math.floor((group.subdomainChars * 5) / 8);

    const signals = [];
    let score = 0;
    const add = (points, code, detail) => { score += points; signals.push({ code, points, detail }); };

    if (uniqueSubdomains >= thresholds.uniqueSubdomains) {
      add(30, 'UNIQUE_SUBDOMAIN_VOLUME',
        `${uniqueSubdomains} unique names under one parent domain from one client`);
    } else if (uniqueSubdomains >= thresholds.uniqueSubdomains / 2) {
      add(15, 'UNIQUE_SUBDOMAIN_VOLUME_ELEVATED',
        `${uniqueSubdomains} unique names under one parent domain from one client`);
    }
    if (avgSubdomainLength >= thresholds.avgSubdomainLength) {
      add(20, 'LONG_SUBDOMAINS', `average subdomain length ${round(avgSubdomainLength, 1)} characters`);
    } else if (avgSubdomainLength >= thresholds.avgSubdomainLength * 0.7) {
      add(10, 'LONG_SUBDOMAINS_ELEVATED', `average subdomain length ${round(avgSubdomainLength, 1)} characters`);
    }
    if (avgEntropy >= thresholds.avgEntropy) {
      add(20, 'HIGH_ENTROPY', `average subdomain Shannon entropy ${round(avgEntropy)}`);
    } else if (avgEntropy >= thresholds.avgEntropy * 0.9) {
      add(10, 'HIGH_ENTROPY_ELEVATED', `average subdomain Shannon entropy ${round(avgEntropy)}`);
    }
    if (txtNullRatio >= thresholds.txtNullRatio) {
      add(15, 'TXT_NULL_HEAVY', `${round(txtNullRatio * 100, 1)}% TXT/NULL queries`);
    }
    if (nxdomainRatio >= thresholds.nxdomainRatio && group.queries >= thresholds.minQueries) {
      add(10, 'NXDOMAIN_HEAVY', `${round(nxdomainRatio * 100, 1)}% NXDOMAIN responses`);
    }
    if (group.maxLabelLength >= 50) {
      add(5, 'NEAR_LIMIT_LABEL', `longest label ${group.maxLabelLength} characters (DNS limit 63)`);
    }

    const finding = {
      client: group.client,
      parentDomain: group.parentDomain,
      queries: group.queries,
      uniqueSubdomains,
      uniqueRatio: round(group.queries ? uniqueSubdomains / group.queries : 0),
      avgSubdomainLength: round(avgSubdomainLength, 1),
      maxLabelLength: group.maxLabelLength,
      avgEntropy: round(avgEntropy),
      txtNullRatio: round(txtNullRatio),
      nxdomainRatio: round(nxdomainRatio),
      estimatedPayloadBytes,
      qtypes: group.qtypes,
      score: Math.min(score, 100),
      severity: score >= 70 ? 'high' : score >= 45 ? 'medium' : score >= 25 ? 'low' : 'info',
      mitre: ['T1071.004', 'T1048.003', 'T1572'],
      signals,
      nextSteps: [
        'Confirm the client process and user behind these queries before blocking.',
        'Check whether this parent domain is an approved security, CDN, or mail service.',
        'Hunt the same parent domain across other clients and preserve resolver logs.',
      ],
    };

    if (allowlist.has(group.parentDomain)) {
      suppressed.push({ ...finding, suppressedReason: 'parent domain on caller allowlist' });
    } else if (finding.score >= 25) {
      findings.push(finding);
    }
  }

  findings.sort((a, b) => b.score - a.score || b.uniqueSubdomains - a.uniqueSubdomains);
  return {
    recordsAnalyzed: records.length - skipped,
    recordsSkipped: skipped,
    groupsAnalyzed: groups.size,
    findings,
    suppressed,
    thresholds,
    note: 'Offline shape analysis only. A high score is a hunt lead, not proof of tunnelling.',
  };
}

export function renderReport(result) {
  const lines = [
    `DNS Tunnel Hunter: ${result.findings.length} finding(s) from ${result.recordsAnalyzed} record(s), ${result.groupsAnalyzed} client/domain group(s)`,
  ];
  for (const finding of result.findings) {
    lines.push(
      `  [${finding.severity.toUpperCase()} ${finding.score}/100] ${finding.client} -> ${finding.parentDomain} ` +
      `(${finding.queries} queries, ${finding.uniqueSubdomains} unique, avg entropy ${finding.avgEntropy}, ` +
      `TXT/NULL ${Math.round(finding.txtNullRatio * 100)}%, est. payload capacity ${finding.estimatedPayloadBytes} bytes)`,
    );
    for (const signal of finding.signals) {
      lines.push(`    +${signal.points} ${signal.code}: ${signal.detail}`);
    }
  }
  if (result.suppressed.length) {
    lines.push(`  Suppressed by allowlist: ${result.suppressed.map((s) => s.parentDomain).join(', ')}`);
  }
  lines.push(result.note);
  return lines.join('\n');
}
