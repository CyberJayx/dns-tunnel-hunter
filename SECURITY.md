# Security Policy

Maintained by Cyberjay. This is a small defensive tool that runs fully
offline on DNS logs you supply.

## Reporting a vulnerability

Please open a GitHub issue describing the problem without including real
credentials, personal data, or production DNS logs. For anything sensitive,
use GitHub private vulnerability reporting on this repo if enabled. Expect a
best-effort response; there is no bug-bounty programme for this repository.

## Scope notes

- The tool never sends DNS queries, resolves names, or contacts any server.
- A high score is a hunt lead, not proof of tunnelling. Confirm the client
  process and whether the domain is an approved service before blocking.
- Do not publish real resolver logs. They can reveal internal hostnames,
  users, and browsing patterns.
