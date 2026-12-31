# DNS Tunnel Hunter

By **Cyberjay**. Offline detection of DNS tunnelling and exfiltration shape
in resolver logs you supply. Zero dependencies, Node 20+, no network calls.

DNS is allowed out of almost every network, so attackers encode commands and
stolen data into subdomain labels and read replies from TXT or NULL records.
One long name proves nothing: CDNs and security telemetry look odd too. The
signal is the combination, per client and parent domain: many unique
subdomains, long labels, high Shannon entropy, heavy TXT/NULL use, and
NXDOMAIN noise. This tool scores that combination and explains every point.

## Quick start

```bash
npm test        # 18 tests
npm run demo    # synthetic sample, real output below
```

```js
import { analyzeDnsLogs, renderReport } from './src/index.js';

const result = analyzeDnsLogs(records, {
  allowlist: ['telemetry-vendor.example'], // approved services, suppressed openly
});
console.log(renderReport(result));
```

Records can come from a resolver export, Zeek `dns.log`, or a SIEM. Accepted
fields: `client`/`src_ip`, `query`/`name`/`qname`, `qtype`/`type`/`query_type`,
`rcode`/`response_code`. Grouping is per client and parent domain, with
second-level suffix handling (`example.co.uk`, not `co.uk`).

## Demo (real output, synthetic sample)

```text
$ npm run demo
Synthetic sample data. Documentation IP ranges and example domains only. No real DNS logs.
DNS Tunnel Hunter: 1 finding(s) from 119 record(s), 3 client/domain group(s)
  [HIGH 90/100] 192.0.2.44 -> example.net (60 queries, 60 unique, avg entropy 4.527, TXT/NULL 100%, est. payload capacity 2175 bytes)
    +30 UNIQUE_SUBDOMAIN_VOLUME: 60 unique names under one parent domain from one client
    +20 LONG_SUBDOMAINS: average subdomain length 58 characters
    +20 HIGH_ENTROPY: average subdomain Shannon entropy 4.527
    +15 TXT_NULL_HEAVY: 100% TXT/NULL queries
    +5 NEAR_LIMIT_LABEL: longest label 52 characters (DNS limit 63)
  Suppressed by allowlist: telemetry-vendor.example
Offline shape analysis only. A high score is a hunt lead, not proof of tunnelling.
```

The allowlisted telemetry shape in the sample scores like a tunnel on volume
and entropy. It is reported under `suppressed`, never silently dropped, so an
allowlist entry cannot quietly hide a real channel.

## Signals

| Signal | Points | Why |
|---|---:|---|
| Unique-subdomain volume | 30 (15 elevated) | Encoded chunks cannot repeat, so cache-busting unique names flood one parent |
| Long subdomains | 20 (10 elevated) | Data-carrying labels run long, toward the 63-character label limit |
| High entropy | 20 (10 elevated) | Base32 or hex payloads look random next to pronounceable names |
| TXT/NULL heavy | 15 | Those record types carry the most reply bytes |
| NXDOMAIN heavy | 10 | Tunnel and DGA traffic often resolves to nothing |
| Near-limit label | 5 | A label at 50+ characters is using the channel hard |

Thresholds are caller-tunable (`options.thresholds`). Start from your own
resolver baseline: anti-spam lookups, endpoint telemetry, and some CDN
patterns are the usual false positives, and they belong on the allowlist
only after review.

Estimated payload capacity assumes base32 encoding (5 bits per character).
It is an upper-bound style estimate of what the channel could have carried,
not recovered data.

## MITRE ATT&CK mapping

| Technique | Where it applies |
|---|---|
| Application Layer Protocol: DNS (T1071.004) | Command and control over DNS |
| Exfiltration Over Unencrypted Non-C2 Protocol (T1048.003) | Data theft in query labels |
| Protocol Tunneling (T1572) | Another protocol carried inside DNS |

## Limitations

- Shape analysis only. A high score is a hunt lead, not proof. Confirm the
  client process and user before blocking anything.
- Encrypted DNS (DoH or DoT) that bypasses your resolver never reaches these
  logs. Force clients to internal resolvers and block direct outbound DNS,
  or this channel stays invisible.
- Slow, low-volume tunnels under the thresholds will not fire. Tune per
  environment and hunt rare parent domains alongside this score.
- Parent-domain grouping uses a small second-level suffix list, not the full
  Public Suffix List. Add your regional suffixes if grouping looks wrong.
- No live feed, no reputation lookup, no automated blocking. By design.

## Safety

Defensive use on logs from systems you own or are authorised to analyse.
The tool sends no DNS queries and contacts no server. See `SECURITY.md`.

## License

MIT, see [LICENSE](LICENSE). Built by Cyberjay.
