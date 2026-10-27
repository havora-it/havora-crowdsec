# havora-crowdsec

Repo `freehold-crowdsec` (interner Codename, siehe `freehold-docs/architektur/repos.md`).

CrowdSec-Grundstufe von Havora Workspace nach ADR 0004 und ADR 0023 (Meilenstein M1): Engine und Local API nativ, nftables-Bouncer mit eigenen Tabellen, Allowlist gegen Aussperren, freie Blocklisten. Basismodul `crowdsec` für `havora`.

## Bauen und testen

```
tests/run-in-container.sh        # SUITE=trixie (Standard)
```
