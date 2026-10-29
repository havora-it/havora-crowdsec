# Spiegel für crowdsec und den nftables-Bouncer

ADR 0023, Option A3: Die Upstream-Pakete `crowdsec` und `crowdsec-firewall-bouncer-nftables` (packagecloud, MIT) kommen nicht direkt auf die Kundenserver, sondern über Pulp. Neue Versionen landen erst in **testing**, nach der E2E-Prüfung in **stable**. Kundenserver beziehen stable (`crowdsec.apt.uri`) und installieren Updates mit unattended-upgrades.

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

## Wechsel auf apt.havora-it.de

Caddy auf dem Pulp-Server: `apt.havora-it.de { import pulp /pulp/content/havora }` (dann `https://apt.havora-it.de/thirdparty-stable`). Auf den Servern genügt `crowdsec.apt.uri` in der Antwortdatei bzw. eine neue Vorgabe im Schema. Bekommt `apt.havora-it.de` einen eigenen Schlüssel (ADR 0019), liefert `havora-crowdsec` ihn in `/usr/share/keyrings/havora-thirdparty.asc` mit (in der Übergangszeit beide Schlüssel in der Datei).
