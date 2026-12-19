# havora-crowdsec

Repo `freehold-crowdsec` (interner Codename, siehe `freehold-docs/architektur/repos.md`).

CrowdSec-Grundstufe von Havora Workspace nach ADR 0004 und ADR 0023 (Meilenstein M1): Engine und Local API nativ, nftables-Bouncer mit eigener Tabelle (WireGuard-Port nie gesperrt), Allowlist gegen Aussperren, freie Blocklisten. Basismodul `crowdsec` für `havora`.

Stand 0.2.0. Noch offen bzw. folgt:
- **debconf-Vorbelegung** `crowdsec/capi=false` und die Paketquelle gehören in den Installer (`havora-iso`) bzw. vor die erste Installation (`upstream/apt-source.sh` zeigt, was nötig ist). Ohne Vorbelegung meldet das postinst des Upstream-Pakets die Maschine sofort bei der Central API an. `havora-crowdsec sync` leert die Zugangsdaten danach und warnt; genutzt werden sie ohnehin nicht (`config.yaml.local`).
- **M2:** Caddy-Bouncer (in `havora-caddy`), AppSec auf `127.0.0.1:7422`, crowdsec-web-ui als Quadlet.

## Paketquelle und Updates

Woher `crowdsec` und `crowdsec-firewall-bouncer-nftables` kommen, legt `crowdsec.apt.source` fest. Die Vorgabe `auto` richtet sich nach dem Kanal der Havora-Quelle (`havora.sources`, Fakt `havora_apt_channel` ab havora-core 0.172.5; Entscheidung 2026-12-04):

| Server | Quelle | Schlüssel | Pinning (`havora-thirdparty.pref`) | Updates |
|---|---|---|---|---|
| Kanal **beta** bzw. **stable** (`apt.havora-it.de/beta`, `/stable`) | Havora-Quelle des Kanals, keine eigene; die Freigabe bringt crowdsec mit | `havora-archive-keyring` (Depends von havora-host) | beide Pakete `release o=Havora` 990, aus Debian nie (−1) | wie die Havora-Pakete nach `updates.apply`: `51havora-updates` bzw. `havora apply-auto window` |
| Kanal **testing** auf `apt.havora-it.de/testing` | `apt.havora-it.de/thirdparty-testing`, Suite `trixie-testing`, `main` | `havora-archive-keyring` | aus `o=Havora,l=havora-thirdparty-testing` nur die beiden Pakete (990), alles andere nie (−1) | wie beta/stable (`origin=Havora`) |
| Übergangs-Pulp bzw. ohne Kanal | Spiegel von Spille IT (Pulp, `mirror/README.md`), Vorgabe `repo.bashclub.org/havora/thirdparty-stable`, Suite `default`, `all` | `/usr/share/keyrings/havora-thirdparty.asc` (bashclub, im Paket) | vom Host des Spiegels nur die beiden Pakete (990), alles andere nie (−1) | `51havora-thirdparty`: `site=<host>,codename=default` |

`havora apply` schreibt dafür `/etc/apt/sources.list.d/havora-thirdparty.sources` (bei beta/stable nur ein Kommentar), `/etc/apt/preferences.d/havora-thirdparty.pref` und `/etc/apt/apt.conf.d/51havora-thirdparty`; bestehende Server stellt es so beim nächsten Lauf um. `source: havora` bzw. `source: mirror` erzwingen eine Variante. Eine eigene `uri` gilt auch bei `auto`; Adressen des Übergangs-Pulp (`repo.bashclub.org/havora/thirdparty-…`) zählen nicht als eigene. Liegt die eigene Quelle unter `apt.havora-it.de`, pinnt havora per Release (`l=havora-<pfad>`), sonst würde −1 auch die Havora-Pakete sperren. Vor der ersten Installation schreibt `upstream/apt-source.sh` dieselben Dateien (`CROWDSEC_APT_SOURCE`, Standard `auto` nach `havora.sources`).

Aus dem Spiegel installiert unattended-upgrades neue Versionen wie Debian-Updates (bashclub OS: stündlich, Snapshot vor jedem dpkg-Lauf, `needrestart`), aus der Havora-Quelle folgen sie `updates.apply`. Beim Update stoppt das `prerm` des Pakets die Engine und damit den Bouncer (`Requires=`); `Wants=crowdsec-firewall-bouncer.service` im Drop-in der Engine startet ihn mit der Engine wieder. Decisions bleiben erhalten (Datenbank im Dataset). Ob ein Update bereitsteht, zeigt `havora-crowdsec status` (`apt-cache policy`), nicht `cscli`.

## Verbindungen zu CrowdSec

| Ziel | Wer, wann | Schalter |
|---|---|---|
| `api.crowdsec.net`, `papi.api.crowdsec.net` (Central API, Console, Enrollment) | Engine/LAPI nur mit Zugangsdaten in `online_api_credentials.yaml` | `crowdsec.central_api` (Vorgabe **false**); anmelden nur von Hand: `havora-crowdsec enroll [--console <Schlüssel>]` |
| `version.crowdsec.net/latest` | `cscli` bei Hub-Operationen (`hub update`, `… install`, `upgrade`), um den Hub-Zweig zur Version zu wählen | `crowdsec.version_check` (Vorgabe **false**: `cscli.hub_branch: master` in `config.yaml.local`) |
| `cdn-hub.crowdsec.net` (Index, Parser, Szenarien) | `cscli hub update/upgrade`: Timer `crowdsec-hubupdate.timer`, postinst jedes Paket-Updates, `havora-crowdsec sync` (fehlende Einträge) | `crowdsec.hub_update` (Vorgabe **true**; false: Timer übersprungen) |
| `hub-data.crowdsec.net` (Datendateien: GeoLite2, Listen von CDN-Adressen, Bots) | beim Installieren bzw. Aktualisieren eines Hub-Eintrags mit `data:` | wie `hub_update` |

Hub-Inhalte (Community-Parser und -Szenarien, MIT) kommen nach Vorgabe (`crowdsec.hub_url: upstream`) direkt von CrowdSec. Mit `crowdsec.hub_url: <adresse>` kommen Index, Inhalte und Datendateien aus dem Hub-Spiegel von Spille IT (`mirror/havora-hub-mirror`, `cscli.__hub_url_template__` in `config.yaml.local`); dann braucht weder das postinst von crowdsec noch `havora-crowdsec sync` `cdn-hub.crowdsec.net` oder `hub-data.crowdsec.net`. Vor der ersten Installation setzt `CROWDSEC_HUB_URL` in `upstream/apt-source.sh` dasselbe. Der Spiegel liegt bisher nur intern (`http://192.168.221.6:8080/pulp/content/havora/testing-hub`), siehe `mirror/README.md`. Die Cloud-Dienste bleiben aus und sind nur von Hand mit eigenem Konto des Kunden einschaltbar.

## Modul crowdsec

`/usr/share/havora/modules/crowdsec/`, kein Dienstnutzer (Engine liest das Journal aller Dienstnutzer). `havora apply` legt an:

| Was | Wo |
|---|---|
| Dataset für die LAPI-Datenbank (SQLite mit WAL) und den Stand der Listen | `rpool/hv/crowdsec` (recordsize 16K) → `/srv/hv/crowdsec` |
| Overlay der Paketkonfiguration: LAPI `127.0.0.1:8180`, Prometheus `127.0.0.1:6060`, Journal statt Logdatei, Central API nur mit `crowdsec.central_api`, fester Hub-Zweig ohne `crowdsec.version_check` | `/etc/crowdsec/config.yaml.local` |
| Paketquelle, Pinning, unattended-upgrades (`crowdsec.apt`) | `/etc/apt/{sources.list.d,preferences.d,apt.conf.d}/…havora-thirdparty…` |
| Profile: Fehlanmeldungen (Szenarien `havora/<modul>-login-bf`) mit `crowdsec.login_ban_duration` (Vorgabe 10m), sonst `crowdsec.ban_duration` (Vorgabe 4h); Console-Freigaben aus | `/etc/havora/crowdsec/{profiles,console}.yaml` |
| SSH-Erfassung über das Journal (`_SYSTEMD_UNIT=ssh.service`) | `/etc/crowdsec/acquis.d/havora-host.yaml` |
| Bouncer: LAPI 8180, eigener Schlüssel (Secret `crowdsec_bouncer_key`), Modus nftables | `/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml.local` (0600) |
| Drop-ins: Start erst nach dem Entsperren, Härtung, `MemoryHigh`/`MemoryMax`; Hub-Update nach `crowdsec.hub_update` | `/etc/systemd/system/{crowdsec,crowdsec-firewall-bouncer,crowdsec-hubupdate,havora-unlock}.service.d/` |
| Eingabe für `havora-crowdsec`: Allowlist, Listen, Tokens | `/etc/havora/crowdsec/havora.json` (0600) |

Aktiviert: `crowdsec.service`, `havora-crowdsec-sync.service`, `crowdsec-firewall-bouncer.service`, `havora-crowdsec-import.timer`, `crowdsec-hubupdate.timer`. Kein Firewall-Snippet: Nichts ist öffentlich oder intern erreichbar.

- **Tabelle (ab 0.5.0):** `inet havora-crowdsec` aus `/etc/havora/crowdsec/bouncer.nft` (Hooks `input` und `forward`, Priorität −10, also vor `inet host`). Der Bouncer läuft im Modus `set-only` und füllt nur die Sets `crowdsec-blacklists` und `crowdsec6-blacklists`; Tabelle und Regeln lädt `ExecStartPre` des Bouncers bei jedem Start neu (danach trägt er alle Sperren wieder ein). `havora-firewall reload` ersetzt nur `inet host`. Bis 0.4 legte der Bouncer eigene Tabellen `ip crowdsec`/`ip6 crowdsec6` an; `bouncer.nft` löscht sie.
- **WireGuard-Port nie gesperrt:** In `inet havora-crowdsec` steht vor den Sperren `udp dport @exempt_udp accept` mit `access.wireguard.listen_port`. Ein `accept` beendet nur diese Kette, `inet host` entscheidet danach wie immer. So sperrt ein Fehlalarm nie den VPN-Zugang; WireGuard antwortet ohnehin nur auf Pakete mit gültigem Schlüssel. Eine Regel in `inet host` hätte nicht gereicht: Jede Basiskette entscheidet für sich, ein `drop` des Bouncers gilt unabhängig von einem `accept` anderswo.
- **Bouncer erst nach apply:** Das Paket liefert `/usr/lib/systemd/system/crowdsec-firewall-bouncer.service.d/havora-wait-apply.conf` mit `ConditionPathExists=` auf das Overlay. Bis zum ersten `havora apply` bleibt der Bouncer ohne Fehler angehalten statt alle 10 s mit „access forbidden“ neu zu starten; apply schreibt das Overlay, trägt den Schlüssel ein (sync) und startet ihn.
- **Prüfung der Bouncer-Konfiguration:** `havora apply` prüft `bouncer.nft` mit `unshare --net nft -f …` und das Overlay mit `unshare --net sh -c 'nft -f … && crowdsec-firewall-bouncer … -t'` in einem eigenen Netz-Namespace. `-t` braucht im Modus `set-only` die Tabelle und leert beim Beenden ihre Sets; im Netz des Hosts träfe das die Sperren des laufenden Bouncers.
- **Entsperren:** Engine und Bouncer starten nur mit eingehängtem `/srv/hv/crowdsec` und nach `havora-unlock.service`. War Tang beim Boot nicht erreichbar, startet `havora-unlock` sie nach dem Entsperren (`ExecStartPost`).
- **Härtung:** Die Engine läuft als root (Journal aller Dienstnutzer), mit `ProtectSystem=strict`, `NoNewPrivileges`, `PrivateTmp`, `PrivateDevices`, `RestrictAddressFamilies` u. a., `MemoryHigh=192M`/`MemoryMax=384M` (gemessen: ~115 MB mit 1 850 Decisions). Bouncer nur mit `CAP_NET_ADMIN`, `MemoryMax=128M` (~12 MB).

### havora-crowdsec sync

Oneshot `havora-crowdsec-sync.service`, den `apply` bei Änderungen an `havora.json` oder am Bouncer-Schlüssel neu startet:
- entfernt `acquis.d/setup.*.yaml` aus `cscli setup` des Pakets (Erfassung kommt nur aus den Modulen),
- Central API: bei `central_api: false` keine Zugangsdaten; bei `true` nur ein Hinweis, falls nicht angemeldet (anmelden nie automatisch, sondern `havora-crowdsec enroll`),
- Maschine `havora` und Bouncer `havora-firewall` in der LAPI (die Datenbank liegt nicht mehr dort, wo das Paket sie angelegt hat),
- fehlende Hub-Einträge der Module (`<modul>/crowdsec/hub.txt`, hier `crowdsecurity/linux`, `crowdsecurity/sshd`) vom Hub-CDN; Zeilen `remove <typ> <name>` (ab 0.7.0) entfernen einen Eintrag, den ein Modul durch eigene Dateien ersetzt (z. B. havora-identity die Collection `LePresidente/authelia`), sofern kein anderes Modul ihn wünscht,
- startet die Engine neu, falls sie noch mit der Paketkonfiguration läuft,
- gleicht die LAPI-Allowlist `havora` ab.

### Sperre nach Fehlanmeldungen (ab 0.7.0)

Entscheidung Thorsten 2026-12-19: Die Anmeldesperre ist Aufgabe von CrowdSec, sichtbar und vorführbar. Module liefern Parser und Szenario `havora/<modul>-login-bf` (Authelia: havora-identity ≥ 0.61.0, 6 Fehlversuche in 2 min je Adresse). Das Profil `havora_login_remediation` steht vor dem Standardprofil und sperrt diese Adressen nur `crowdsec.login_ban_duration` (Vorgabe 10 min): lang genug, dass Raten nichts bringt (höchstens etwa 6 Versuche je 12 min und Adresse), kurz genug für Menschen mit Tippfehlern. Diese Sperren setzt nur der Bouncer in Caddy (havora-proxy ≥ 0.36.0) durch und zeigt eine Sperrseite; der nftables-Bouncer übernimmt sie nicht (`scenarios_not_containing: ["-login-bf"]`), denn eine Sperre in der Firewall zeigt keine Seite, die Verbindung liefe ins Leere. Anmeldungen gehen ohnehin nur über Caddy. Alle anderen Sperren (Szenarien, Blocklisten) gelten weiter in beiden Bouncern. Adressen der Allowlist (unten) sperrt auch dieses Szenario nie.

### Allowlist (Aussperrschutz)

Automatisch: WireGuard-Netz, `allowed_ips` aller Peers, deren öffentliche Endpunkte, `access.internal_networks`, Tang-Server, Replikationsziel; dazu `crowdsec.allowlist` (z. B. die feste IP des Büros: Fehlanmeldungen mehrerer Mitarbeiter hinter einer NAT-Adresse sperrten sonst das ganze Büro aus). Namen löst `sync` bei jedem Lauf auf; ist einer nicht auflösbar, wird nichts entfernt. Adressen der Allowlist sperrt weder ein Szenario noch eine Liste noch `cscli decisions add`. Private Adressen verwirft schon der Parser `crowdsecurity/whitelists`.

Den Checkmk-Server nimmt die Allowlist ab 0.3.0 nicht mehr automatisch auf: havora-core (ab 0.71.0) ignoriert `monitoring.checkmk`, den Push-Agent rollt der Dienstleister per Tactical RMM aus. Bei Bedarf den Server in `crowdsec.allowlist` eintragen (der Push-Agent baut nur ausgehende SSH-Verbindungen auf).

**Pflegen (ab 0.5.0):** `havora crowdsec allow list|add|remove` (= `havora-crowdsec allow …`, ADR 0036) bzw. die Seite „Firewall“ in havora-admin. Einträge sind Adressen oder Netze (CIDR), wahlweise mit Kommentar:

```
havora crowdsec allow add 198.51.100.20 --comment "Büro Hauptstraße"
havora crowdsec allow remove 198.51.100.20
havora crowdsec allow list            # mit automatischen Ausnahmen und nie gesperrten Ports
```

`add` schreibt über `havora.module_api` (Prüfung, Sperre und Revision nach ADR 0041, Verlauf der Antwortdatei), hebt bestehende Sperren gleich auf (`cscli decisions delete -i …` bzw. `-r … [--contained]`) und ruft `havora apply` auf (`--no-apply`: nur schreiben). Auch `sync` hebt beim Eintragen in die Allowlist bestehende Sperren auf: Die Allowlist der LAPI verhindert nur neue. Abgewiesen werden ungültige Adressen, Loopback, Multicast und Netze kürzer als /8 bzw. /16 (IPv6), also auch `0.0.0.0/0`; ab kürzer als /24 bzw. /48 gibt es einen Warnhinweis. Dieselbe Prüfung läuft in `havora validate` (`module/scripts/check-allowlist` → `havora-crowdsec allow check`). Automatische Ausnahmen lassen sich nicht entfernen. Exit-Codes: 0, 1 ungültig, 4 Antwortdatei inzwischen geändert, 5 apply läuft.

**Notzugang** über die Konsole des Anbieters: `cscli decisions delete --all` bzw. `systemctl stop crowdsec-firewall-bouncer` (leert die Sets). Über WireGuard bleibt der Server auch bei einer Fehlsperre erreichbar.

### Blocklisten

`havora-crowdsec-import.timer` prüft alle 15 Minuten, welche Liste fällig ist (`interval`); sofort: `systemctl start havora-crowdsec-import@<liste>.service`. Der Importer (nur Standardbibliothek) lädt per HTTPS (ETag/If-Modified-Since, 60 s, höchstens 32 MiB) oder aus einer lokalen Datei (`file:///…`), prüft das Format und verwirft
- reservierte Netze: `0.0.0.0/8`, `10/8`, `100.64/10`, `127/8`, `169.254/16`, `172.16/12`, `192.168/16`, `224/3`, `::`, `::1`, `::ffff:0:0/96`, `fe80::/10`, `fc00::/7`, `ff00::/8`,
- Netze kürzer als /8 bzw. /19 (IPv6),
- alles, was die Allowlist berührt (Netze aus `havora.json`; Namen prüft die LAPI).

Die Bouncer-Kette liegt vor `inet host`; ein Eintrag wie `10.0.0.0/8` sperrte WireGuard und das LAN (Loopback lässt `inet havora-crowdsec` seit 0.5.0 selbst durch).

**Ohne Lücke, ohne Doppelte:** Decisions tragen das Szenario `havora-list:<liste>:<a|b>`. Ein neuer Stand kommt unter der anderen Generation hinzu, danach wird die alte gelöscht. Die LAPI meldet dem Bouncer eine gelöschte Decision nicht, solange für dieselbe Adresse eine andere gilt; in der Sandbox geprüft, das nft-Set blieb durchgehend vollständig. Schlägt ein Abruf fehl oder ist die Liste leer, bleiben die bisherigen Decisions bis zum Ablauf (`duration` ≥ 2 × `interval`, sonst lehnt `sync` die Liste ab). Stand je Liste mit Zeit, Anzahl, verworfenen Einträgen und Copyright-Zeile: `/srv/hv/crowdsec/lists/<liste>.json`.

**Messung** (Sandbox, crowdsec 1.8.2, 2026-10-27): Spamhaus DROP 1 760 Netze, `cscli decisions import` 0,22 s, DROPv6 92 Netze 0,09 s, `decisions delete --scenario` 0,13 s. Ein zweiter Import mit demselben Grund legt **alle Einträge neu an** (3 520 Decisions statt 1 760); bei 24h/72h wären es bis zu drei Kopien. Mit dem Generationswechsel bleibt es bei einer (kurz zwei).

| Liste | Quelle | Intervall / Gültigkeit | Vorgabe |
|---|---|---|---|
| `spamhaus-drop` | Spamhaus DROP, IPv4 | 24h / 72h | an |
| `spamhaus-dropv6` | Spamhaus DROPv6 | 24h / 72h | an |
| `feodo` | abuse.ch Feodo Tracker | 1h / 4h | aus (Nutzungsbedingungen ungeklärt) |
| `blocklist-de` | blocklist.de | 1h / 4h | aus (Zustimmung für kommerzielle Nutzung fehlt) |

Eigene Listen in `crowdsec.blocklists` (Formate `values`, `csv`, `json`, `spamhaus`; optional `auth: secret:<name>` als Bearer-Token). Nicht aufgenommen (ADR 0023): DShield (nicht kommerziell), FireHOL Level 1 (enthält Bogons), CINS, ET, IPsum.

### Daten Dritter

**Spamhaus DROP und DROPv6: Daten von The Spamhaus Project** (https://www.spamhaus.org/drop/). Kostenlos nutzbar unabhängig von Größe und Art des Unternehmens; Namensnennung Pflicht; Abruf höchstens einmal je Stunde (hier einmal am Tag); Bedingungen: https://www.spamhaus.org/drop/terms/. Die Namensnennung steht auch in `debian/copyright` und im Checkmk-Status.

### Status

Checkmk-Local-Check `Havora CrowdSec` (`/usr/lib/check_mk_agent/local/havora-crowdsec`): CRIT, wenn Daten gesperrt, Engine oder Bouncer aus, der Bouncer seit 5 min nicht abgerufen hat oder die Decisions einer Liste ausgelaufen sind; WARN, wenn der Stand einer Liste älter als 2 × `interval` ist, die Paketquelle fehlt oder die Central API eingeschaltet, aber nicht angemeldet ist. Im Text: bereitstehende Updates von crowdsec und dem Bouncer (`Update bereit: crowdsec 1.8.1 → 1.8.2`) und die Schalter (`Hub-Updates an, Versionsprüfung aus, Central API aus`). Metrik `list_entries`.

### Antwortdatei

```yaml
crowdsec:
  central_api: false       # Vorgabe; Cloud-Dienst, anmelden nur von Hand (havora-crowdsec enroll)
  console: false           # true verlangt central_api: true
  hub_update: true         # Vorgabe; Community-Parser/-Szenarien täglich (crowdsec-hubupdate.timer)
  hub_url: upstream        # Vorgabe; oder Adresse des Hub-Spiegels (mirror/README.md)
  version_check: false     # Vorgabe; cscli fragt version.crowdsec.net nicht
  apt:
    source: auto           # Vorgabe; nach dem Kanal (beta/stable: Havora-Quelle), havora oder mirror
    # nur für einen eigenen Spiegel (source: mirror):
    # uri: https://mirror.example.org/havora
    # suite: default
    # components: all
    # signed_by: /usr/share/keyrings/havora-thirdparty.asc
  ban_duration: 4h
  login_ban_duration: 10m  # Vorgabe; Szenarien havora/<modul>-login-bf
  allowlist: [198.51.100.20]
  default_blocklists: {spamhaus-drop: true, spamhaus-dropv6: true, feodo: false, blocklist-de: false}
  blocklists:
    - {name: kunde-extra, url: https://example.org/bad.txt, format: values, interval: 1h, duration: 4h,
       auth: secret:kunde_extra_token}
```

## Bauen und testen

```
tests/run-in-container.sh        # SUITE=trixie (Standard)
```

`tests/ci.sh` (auch in der Forgejo-CI): Lint (shellcheck, pyflakes3, gitleaks), pytest (Parser, Filter, Generationswechsel, Abgleich, Status, Rendern der Vorlagen, Schema), Paketbau, lintian, Installation mit `crowdsec` und Bouncer aus dem Spiegel (Kanal testing, Fingerabdruck geprüft, CAPI per debconf aus), `systemd-analyze verify`, danach Import und Allowlist mit echtem `cscli` und laufender Engine. Braucht Netz. E2E auf der VM: `freehold-vm/proxmox/run-s1.sh`.

## Zielgruppe und bestimmungsgemäße Verwendung

Havora Workspace ist eine Software für Unternehmen, Selbstständige und Organisationen (Unternehmer im Sinne von § 14 BGB). Sie ist dafür bestimmt, von fachkundigem Personal oder einem IT-Dienstleister auf einem eigenen Server installiert und betrieben zu werden, und ausschließlich für berufliche Zwecke gedacht. Ein Angebot an Verbraucher besteht nicht.

Der Quellcode in diesem Repository wird unentgeltlich unter der AGPL-3.0-or-later veröffentlicht, ohne Gewährleistung im Rahmen dieser Lizenz. Wer die Software aus diesem Repository selbst installiert und betreibt, tut das in eigener Verantwortung; Support, Updates und Betrieb sind nur Gegenstand eines gesonderten Vertrags mit Spille IT Solutions oder einem anderen Dienstleister.

Eine Haftung ist ausgeschlossen, soweit dies gesetzlich zulässig ist; die zwingende gesetzliche Haftung, insbesondere nach dem Produkthaftungsgesetz, bleibt unberührt.

### Sicherheitsregeln

Der Betrieb setzt voraus, dass der Betreiber diese Regeln einhält:

- Betrieb nur mit eingerichteter und regelmäßig geprüfter Datensicherung.
- Automatische Updates und Snapshots nicht abschalten.
- Dienste nur bewusst nach außen freigeben.

Einzelheiten stehen im Handbuch für Administratoren unter „Sicherheitskonzept“ (freehold-docs: `handbuch/admin/sicherheitskonzept.md`).

### Sicherheitslücken melden

Vermutete Sicherheitslücken bitte vertraulich an security@havora-it.de melden, nicht als öffentliches Ticket. Ablauf und unterstützte Versionen stehen in [SECURITY.md](SECURITY.md).

### Intended use

Havora Workspace is intended for businesses, self-employed professionals and organisations, for professional use only, installed and operated by qualified staff or an IT service provider. It is not offered to consumers. The source code is published free of charge under AGPL-3.0-or-later without warranty as set out in that licence; self-installation from this repository is at your own responsibility. Liability is excluded to the extent permitted by law; mandatory statutory liability, in particular under product liability law, remains unaffected.

Security rules for operators: run the server only with a configured and regularly tested backup; do not disable automatic updates and snapshots; expose services to the internet only deliberately. Details: administrator handbook, “Security concept” (freehold-docs: `handbuch/admin/sicherheitskonzept.md`).

Please report suspected vulnerabilities privately to security@havora-it.de, not as a public issue; see [SECURITY.md](SECURITY.md).
