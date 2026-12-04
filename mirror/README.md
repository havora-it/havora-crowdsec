# Spiegel für crowdsec, den nftables-Bouncer und den CrowdSec-Hub

ADR 0023, Option A3: Die Upstream-Pakete `crowdsec` und `crowdsec-firewall-bouncer-nftables` (packagecloud, MIT) kommen nicht direkt auf die Kundenserver, sondern über Pulp. Neue Versionen landen erst in **testing**, nach der E2E-Prüfung in **stable**. Server auf dem Übergangs-Pulp beziehen stable (`crowdsec.apt`); Server der Kanäle beta und stable beziehen crowdsec aus der Havora-Quelle ihres Kanals (README des Repos, „Paketquelle und Updates“).

## Pulp-Objekte (angelegt 2026-10-29)

| Objekt | Name | Inhalt |
|---|---|---|
| Remote (deb) | `havora-crowdsec-upstream` | `https://packagecloud.io/crowdsec/crowdsec/any`, Distribution `any`, Komponente `main`, amd64 + arm64, `on_demand`, Upstream-Schlüssel `6A89E3C2303A901A889971D3376ED5326E93CD0C` (Release-Signatur wird beim Sync geprüft) |
| Repository | `havora-crowdsec-upstream` | Abbild von packagecloud (nur Metadaten; Pakete lädt Pulp erst beim ersten Abruf) |
| Repository + Distribution | `havora-thirdparty-testing`, Basis-Pfad `havora/thirdparty-testing` | Auswahl: je Paket und Architektur die neuesten 3 Versionen (crowdsec ≥ 1.8.0, Bouncer ≥ 0.0.34) |
| Repository + Distribution | `havora-thirdparty-stable`, Basis-Pfad `havora/thirdparty-stable` | freigegebener Stand von testing |

Veröffentlicht im einfachen Modus (Suite `default`, Komponente `all`), signiert mit dem Signierdienst `bashclub-apt` (Schlüssel `5626758A9F0CF7DC27AD2ADFA18CB1DF03D84EF3`, liegt jedem Havora-Server ohnehin für `apt.bashclub.org` vor). Öffentlich:

- `https://repo.bashclub.org/havora/thirdparty-testing/`
- `https://repo.bashclub.org/havora/thirdparty-stable/`

```
Types: deb
URIs: https://repo.bashclub.org/havora/thirdparty-stable
Suites: default
Components: all
Signed-By: /usr/share/keyrings/havora-thirdparty.asc
```

Angelegt als `admin` auf dem Pulp-Server:

```sh
pulp deb remote create --name havora-crowdsec-upstream --url https://packagecloud.io/crowdsec/crowdsec/any \
  --distribution any --component main --architecture amd64 --architecture arm64 --policy on_demand \
  --gpgkey @upstream/crowdsec-packagecloud.asc
for r in havora-crowdsec-upstream havora-thirdparty-testing havora-thirdparty-stable; do
  pulp deb repository create --name $r --retain-repo-versions 10
done
pulp deb repository update --name havora-crowdsec-upstream --remote havora-crowdsec-upstream
pulp deb distribution create --name havora-thirdparty-testing --base-path havora/thirdparty-testing --repository havora-thirdparty-testing
pulp deb distribution create --name havora-thirdparty-stable --base-path havora/thirdparty-stable --repository havora-thirdparty-stable
```

Die Distributionen hängen am Repository und liefern dessen neueste Publikation aus.

## havora-mirror

```
mirror/havora-mirror sync      # packagecloud → upstream → testing, signiert veröffentlichen, Pakete einmal abrufen
mirror/havora-mirror promote   # stable := testing
mirror/havora-mirror status
```

Nur Standardbibliothek; Zugang aus `PULP_URL`, `PULP_USER`, `PULP_PASSWORD`, `PULP_SIGNING_SERVICE` (Name oder `pulp_href`). `sync` ruft nach einer Änderung jedes Paket über die Content-App ab: Erst dann speichert Pulp es (`on_demand`), und der Spiegel hängt nicht mehr an packagecloud.

## Workflow `Spiegel` (`.forgejo/workflows/mirror.yml`)

Nachts 2:40: `sync`; bei neuer Version `mirror/e2e.sh` (Szenario S1 aus `freehold-vm` gegen testing, mit Update von der Vorversion per unattended-upgrades); bei Erfolg `promote`. Fehlen Secrets oder Variablen, überspringt der Schritt mit Warnung, und stable bleibt, wie es ist. Von Hand: „Run workflow“ mit `freigabe` (testing → stable nach eigener Prüfung) bzw. `e2e` (auch ohne neue Version).

**Noch nötig (Thorsten):**

| Was | Wo |
|---|---|
| `PULP_URL`, `PULP_USER`, `PULP_PASSWORD`, `PULP_SIGNING_SERVICE` | Secrets der Orga `freehold-office` (bisher nur bei `bashclub`); am besten ein eigener Pulp-Nutzer, z. B. `havora-ci` |
| Rollen für diesen Nutzer | `deb.aptrepository_owner` auf `havora-crowdsec-upstream`, `havora-thirdparty-testing`, `havora-thirdparty-stable`; Lesen des Remotes `havora-crowdsec-upstream` (`deb.aptremote_viewer`); Nutzung des Signierdienstes `bashclub-apt` |
| `E2E_SSH_KEY` (Secret), `E2E_HOST`, `E2E_INPUT` (Variablen) | Zugang zum Proxmox-Host und ein Eingabe-Verzeichnis für `run-s1.sh` mit den aktuellen Havora-Paketen; solange es kein Havora-apt-Repo gibt, muss es jemand aktuell halten |
| Runner `debian-13` | muss `PULP_URL` (intern, `http://192.168.221.6:8080`) erreichen |

## Zweites Ziel: apt.havora-it.de (havora-infra Phase B5)

Jede Nacht, auch wenn `sync` scheitert, gibt der Workflow den veröffentlichten Stand von testing an den Pulp hinter `apt.havora-it.de` weiter:

| Schritt | Was |
|---|---|
| `mirror/havora-mirror export testing <dir>` | lädt jedes Paket aus der Content-App (`$PULP_URL/pulp/content/havora/thirdparty-testing`, ohne Pulp-Zugang), geprüft wie apt: `InRelease` per `gpgv` gegen `share/keyrings/havora-thirdparty.asc`, SHA256 der `Packages`-Datei, SHA256 jedes Pakets |
| `freehold-ci` `promote/promote_beta.py release havora-thirdparty-testing trixie-testing havora-thirdparty-testing` | Origin `Havora`, Label `havora-thirdparty-testing` im Release (vor dem ersten Upload) |
| `freehold-ci` `publish/check.sh` | nur Versionen, die dort noch fehlen (jede Version nur einmal) |
| `bashclub/ci-tools` `pulp-publish@v1` | Repository `havora-thirdparty-testing`, Suite `trixie-testing`, Komponente `main`, Signing Service `havora-apt` |

Ergebnis: `https://apt.havora-it.de/thirdparty-testing/dists/trixie-testing/` (Havora-Schlüssel, Unterschlüssel apt `74F33C14BF4C1605B987512DFA6EF350F69278A8`). Von dort holt die Freigabe beta (`freehold-ci`, Workflow „Freigabe beta“, `SOURCES` mit `thirdparty-testing:trixie-testing`) crowdsec und den Bouncer nach **`havora-beta`**: Beta-Server haben nur die eine Quelle `/beta` (havora-infra Bauplan Abschnitt 3), ein `thirdparty-beta` gibt es nicht.

Secrets (Org `freehold-office`, wie die Modul-Workflows nach B5): `HAVORA_PULP_URL`, `HAVORA_PULP_USER` (`ci-upload`, braucht `deb.aptrepository_owner` auf `havora-thirdparty-testing`), `HAVORA_PULP_PASSWORD`, `HAVORA_PULP_SIGNING_SERVICE`, dazu `FREEHOLD_CI_TOKEN`. Ohne `HAVORA_PULP_URL` überspringt der Workflow das zweite Ziel mit Hinweis. Ältere Versionen bleiben dort liegen (kein `KEEP` wie im Übergangs-Pulp); `promote` (testing → stable) betrifft nur den Übergangs-Pulp.

Server: Auf Testservern mit der Havora-Quelle `apt.havora-it.de/testing` wählt `crowdsec.apt.source: auto` diese Quelle (Pin per Release `o=Havora,l=havora-thirdparty-testing`, Schlüssel aus `havora-archive-keyring`). Server der Kanäle beta und stable beziehen crowdsec aus der Havora-Quelle des Kanals (Freigabe `promote_beta.py`, später stable); ein eigenes thirdparty-stable auf `apt.havora-it.de` gibt es nicht (Entscheidung 2026-12-04). Server auf dem Übergangs-Pulp bleiben bei `repo.bashclub.org/havora/thirdparty-*` mit dem bashclub-Schlüssel.

## Hub-Spiegel (havora-hub-mirror)

Der Hub ist kein apt-Paket: `cscli` lädt `<vorlage % (zweig, ".index.json")>` (Schlüssel `cscli.__hub_url_template__`, Vorgabe `https://cdn-hub.crowdsec.net/crowdsecurity/%s/%s`). Das postinst von crowdsec ruft unter `set -e` `cscli hub update`, `hub upgrade` und `setup unattended`; ohne erreichbaren Hub scheitert die Installation. Einträge mit `data:` laden zusätzlich Dateien von `hub-data.crowdsec.net` (u. a. GeoLite2 für `crowdsecurity/geoip-enrich`, Teil von `crowdsecurity/linux`), diese Adressen stehen fest im Inhalt.

`mirror/havora-hub-mirror sync` (nachts im Workflow `Spiegel`, Schritt „CrowdSec-Hub“):

1. Index `master/.index.json?with_content=true` holen; jeden Inhalt gegen den sha256 der neuesten Version prüfen (Abbruch bei Abweichung). Eine Signatur gibt es upstream nicht.
2. Datendateien von `hub-data.crowdsec.net` laden (bedingt per ETag/Last-Modified; fehlt eine upstream mit 404, bleibt der alte Stand).
3. In den Inhalten `https://hub-data.crowdsec.net/` durch `<spiegel>/data/` ersetzen, Prüfsumme der neuesten Version neu setzen. Umgeschriebene Prüfsummen früherer Versionen merkt sich der Spiegel in `havora-hub.json` und setzt sie wieder ein, sonst gälten installierte Einträge als verändert („tainted“) und `hub upgrade` ließe sie liegen. Andere Datenquellen (z. B. arvancloud) bleiben unverändert.
4. Geänderte Dateien `data/…`, `master/.index.json`, `havora-hub.json` (Hub-Stand mit Datum, Upstream-Prüfsummen, sha256 der Datendateien) ins Pulp-Datei-Repository; ohne Änderung keine neue Version.
   - Pulp nimmt Uploads eines Nutzers ohne Admin-Rechte nur mit Ziel-Repository an (sonst HTTP 400 „Destination upload repository was not provided“). Jeder Upload ergibt deshalb eine Zwischenversion, die autopublish sofort ausliefert.
   - Reihenfolge: erst die Datendateien, dann der Index, der auf sie zeigt, zuletzt `havora-hub.json`. Zum Schluss eine Version mit genau dem neuen Stand auf Basis der Version vor den Uploads; erst sie entfernt Dateien.
   - Folge für `rollback`: `retain_repo_versions` 30 zählt die Zwischenversionen mit, die Spanne reicht also über weniger Nächte als 30.

Einzelne Eintragsdateien gibt es im Spiegel nicht: Der Index enthält alle Inhalte, `cscli` nimmt sie von dort (auch ohne `hub_with_content`, Pulp liefert unter `.index.json` immer den Index mit Inhalten).

| Pulp-Objekt (angelegt 2026-11-04) | Name |
|---|---|
| Datei-Repository (`retain_repo_versions` 30, autopublish) | `havora-hub-testing`, Nutzer `ci` hat `file.filerepository_owner` |
| Distribution | `havora-hub-testing`, Basis-Pfad `havora/testing-hub` – über die Caddy-Regel `/havora/testing*` **nicht öffentlich**, intern `http://192.168.221.6:8080/pulp/content/havora/testing-hub/` |

```
mirror/havora-hub-mirror sync [--force]
mirror/havora-hub-mirror status            # Versionen, Hub-Stand
mirror/havora-hub-mirror rollback <n>      # Inhalt von Version n wird neueste Version
mirror/havora-hub-mirror build <dir> --mirror-url <url>   # ohne Pulp
```

Umgebung: `PULP_URL`, `PULP_USER`, `PULP_PASSWORD`; `HUB_MIRROR_URL` (Adresse, unter der Server den Spiegel erreichen – steht in den umgeschriebenen Datenquellen; Wechsel der Adresse baut den Stand neu auf), `HUB_REPOSITORY`, `HUB_UPSTREAM`.

Server: `crowdsec.hub_url: http://192.168.221.6:8080/pulp/content/havora/testing-hub` in der Antwortdatei, vor der ersten Installation `CROWDSEC_HUB_URL=… upstream/apt-source.sh`. Wer von `upstream` auf den Spiegel wechselt, hat Einträge mit Datendateien in der Upstream-Fassung; `hub upgrade` hält sie für verändert, bis `cscli hub upgrade --force` sie einmal ersetzt.

**Offen (Thorsten):** öffentlicher Spiegel (apt.havora-it.de bzw. Hetzner-Pulp) und Vorgabe `hub_url` auf den Spiegel. Vorher klären: Weiterverbreitung von **GeoLite2 (MaxMind)**, das CrowdSec über `hub-data` verteilt.
