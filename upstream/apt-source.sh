#!/bin/sh
# Paketquelle für crowdsec und crowdsec-firewall-bouncer-nftables vor der
# ersten Installation (Installer, Tests), als root: Spiegel von Spille IT
# (Pulp, ADR 0023) mit Schlüssel, Pinning und unattended-upgrades – dieselben
# Dateien, die havora apply später aus der Antwortdatei schreibt
# (module/templates/apt.*.j2, crowdsec.apt) – und die debconf-Vorbelegung:
# Central API aus, bevor das Paket konfiguriert wird.
#
# Aufruf: apt-source.sh [schlüsseldatei]
#   Standard: share/keyrings/havora-thirdparty.asc dieses Repos
#   CROWDSEC_APT_SOURCE (wie crowdsec.apt.source, Entscheidung 2026-12-04):
#     auto (Standard): nach dem Kanal in /etc/apt/sources.list.d/havora.sources
#       (apt.havora-it.de/beta bzw. /stable → havora, /testing →
#       thirdparty-testing, sonst mirror)
#     havora: aus der Havora-Quelle des Kanals, keine eigene Quelle
#     thirdparty-testing: apt.havora-it.de/thirdparty-testing mit dem
#       Havora-Schlüssel (havora-archive-keyring)
#     mirror: Spiegel CROWDSEC_APT_URI mit dem bashclub-Schlüssel
#   CROWDSEC_APT_URI: Spiegel bei mirror (Standard: …/havora/thirdparty-stable;
#     Testserver: …/havora/thirdparty-testing)
#   CROWDSEC_HUB_URL: Hub-Spiegel (crowdsec.hub_url; Standard upstream)
#   HAVORA_ROOT: Wurzel für die Dateien (nur Tests)
set -eu
here=$(dirname "$0")
root=${HAVORA_ROOT:-}
key=${1:-$here/../share/keyrings/havora-thirdparty.asc}
uri=${CROWDSEC_APT_URI:-https://repo.bashclub.org/havora/thirdparty-stable}
source=${CROWDSEC_APT_SOURCE:-auto}
if [ "$source" = auto ]; then
	source=mirror
	# Eine eigene Adresse gilt; die des Übergangs-Pulp nur ohne Kanal
	case ${CROWDSEC_APT_URI:-} in
	"" | https://repo.bashclub.org/havora/thirdparty-*) detect=yes ;;
	*) detect=no ;;
	esac
	if [ "$detect" = yes ] && [ -f "$root/etc/apt/sources.list.d/havora.sources" ]; then
		# Mehrere Adressen je Zeile möglich: Wörter, nicht Zeilen
		# shellcheck disable=SC2013
		for u in $(sed -n 's/^URIs:[[:space:]]*//p' "$root/etc/apt/sources.list.d/havora.sources"); do
			case ${u%/} in
			https://apt.havora-it.de/beta | https://apt.havora-it.de/stable) source=havora; break ;;
			https://apt.havora-it.de/testing) source=thirdparty-testing; break ;;
			esac
		done
	fi
fi
suite=default components=all signed_by=/usr/share/keyrings/havora-thirdparty.asc
case $source in
havora | mirror) ;;
thirdparty-testing)
	uri=https://apt.havora-it.de/thirdparty-testing suite=trixie-testing components=main
	signed_by=/usr/share/keyrings/havora-archive-keyring.gpg
	if [ ! -f "$root$signed_by" ]; then
		echo "$signed_by fehlt (Paket havora-archive-keyring zuerst installieren)" >&2
		exit 1
	fi
	;;
*) echo "CROWDSEC_APT_SOURCE=$source: auto, havora, thirdparty-testing oder mirror erwartet" >&2; exit 1 ;;
esac
host=$(echo "$uri" | cut -d/ -f3)
# Signaturschlüssel des Spiegels (Pulp-Signierdienst bashclub-apt, bis
# apt.havora-it.de einen eigenen hat, ADR 0019)
fingerprint=5626758A9F0CF7DC27AD2ADFA18CB1DF03D84EF3

if [ "$source" = mirror ] && command -v gpg >/dev/null 2>&1; then
	actual=$(gpg --show-keys --with-colons "$key" | awk -F: '$1 == "fpr" { print $10; exit }')
	if [ "$actual" != "$fingerprint" ]; then
		echo "Schlüssel $key: Fingerabdruck $actual statt $fingerprint" >&2
		exit 1
	fi
fi
# Gleicher Pfad wie im Paket havora-crowdsec (dpkg übernimmt die Datei)
install -D -m 0644 "$key" "$root/usr/share/keyrings/havora-thirdparty.asc"
install -d "$root/etc/apt/sources.list.d" "$root/etc/apt/preferences.d" "$root/etc/apt/apt.conf.d"
rm -f "$root/etc/apt/sources.list.d/crowdsec.list" "$root/etc/apt/preferences.d/crowdsec.pref"
if [ "$source" = havora ]; then
	cat >"$root/etc/apt/sources.list.d/havora-thirdparty.sources" <<S
# Von havora verwaltet (Modul crowdsec, crowdsec.apt) – nicht von Hand ändern.
# crowdsec und crowdsec-firewall-bouncer-nftables kommen aus der
# Havora-Quelle des Kanals (havora.sources, Entscheidung 2026-12-04), eine
# eigene Quelle gibt es nicht; Pinning in havora-thirdparty.pref.
S
	cat >"$root/etc/apt/preferences.d/havora-thirdparty.pref" <<P
# Von havora verwaltet (Modul crowdsec, crowdsec.apt) – nicht von Hand ändern.
# crowdsec und den Bouncer nur aus der Havora-Quelle des Kanals, auch wenn
# Debian eine neuere Version hätte; Debians crowdsec nie.
Package: crowdsec crowdsec-firewall-bouncer-nftables
Pin: release o=Havora
Pin-Priority: 990

Package: crowdsec crowdsec-firewall-bouncer-nftables
Pin: release o=Debian
Pin-Priority: -1
P
else
	cat >"$root/etc/apt/sources.list.d/havora-thirdparty.sources" <<S
# Von havora verwaltet (Modul crowdsec, crowdsec.apt) – nicht von Hand ändern.
# crowdsec und crowdsec-firewall-bouncer-nftables aus dem Spiegel von
# Spille IT (Pulp, ADR 0023); nur diese Pakete (havora-thirdparty.pref),
# Updates über unattended-upgrades (51havora-thirdparty).
Types: deb
URIs: $uri
Suites: $suite
Components: $components
Signed-By: $signed_by
S
	if [ "$host" = apt.havora-it.de ]; then
		pin="release o=Havora,l=havora-${uri#https://apt.havora-it.de/}"
	else
		pin="origin \"$host\""
	fi
	cat >"$root/etc/apt/preferences.d/havora-thirdparty.pref" <<P
# Von havora verwaltet (Modul crowdsec, crowdsec.apt) – nicht von Hand ändern.
# Aus dem Spiegel $host nur crowdsec und den Bouncer, auch wenn Debian
# eine neuere Version hätte; alles andere von dort nie.
Package: *
Pin: $pin
Pin-Priority: -1

Package: crowdsec crowdsec-firewall-bouncer-nftables
Pin: $pin
Pin-Priority: 990
P
fi
if [ "$source" = mirror ] && [ "$host" != apt.havora-it.de ]; then
	cat >"$root/etc/apt/apt.conf.d/51havora-thirdparty" <<U
// Von havora verwaltet (Modul crowdsec, crowdsec.apt) – nicht von Hand ändern.
// Zusätzlich zu Debian und apt.bashclub.org (bashclub-updates): Updates von
// crowdsec und dem Bouncer aus dem Spiegel automatisch installieren.
Unattended-Upgrade::Origins-Pattern {
	"site=$host,codename=$suite";
};
U
else
	cat >"$root/etc/apt/apt.conf.d/51havora-thirdparty" <<U
// Von havora verwaltet (Modul crowdsec, crowdsec.apt) – nicht von Hand ändern.
// crowdsec und den Bouncer aktualisiert havora wie die Havora-Pakete nach
// updates.apply: unattended-upgrades (51havora-updates, origin=Havora) bzw.
// havora apply-auto window im Wartungsfenster. Kein eigenes Muster.
U
fi
# Fester Hub-Zweig schon für das postinst der ersten Installation
# (crowdsec.version_check: false): sonst fragt cscli version.crowdsec.net,
# bevor havora apply config.yaml.local schreibt (gleicher Inhalt dort).
# CROWDSEC_HUB_URL (crowdsec.hub_url): Hub aus dem Spiegel von Spille IT;
# das postinst ruft cscli hub update/upgrade und setup unattended unter set -e
# und scheitert ohne erreichbaren Hub
hub=${CROWDSEC_HUB_URL:-upstream}
case $hub in
upstream) ;;
http://* | https://*) hub=${hub%/} ;;
*) echo "CROWDSEC_HUB_URL=$hub: Adresse oder upstream erwartet" >&2; exit 1 ;;
esac
if [ ! -e "$root/etc/crowdsec/config.yaml.local" ]; then
	install -d "$root/etc/crowdsec"
	{
		printf 'cscli:\n  hub_branch: master\n'
		if [ "$hub" != upstream ]; then
			printf '  __hub_url_template__: "%s/%%s/%%s"\n' "$hub"
		fi
	} >"$root/etc/crowdsec/config.yaml.local"
fi
# Ohne Vorbelegung meldet das postinst die Maschine sofort bei der Central
# API an (Vorgabe crowdsec/capi=true)
printf '%s\n' "crowdsec crowdsec/lapi boolean true" "crowdsec crowdsec/capi boolean false" | debconf-set-selections
if [ "$source" = havora ]; then
	echo "CrowdSec-Paketquelle: Havora-Quelle des Kanals, Hub: $hub"
else
	echo "CrowdSec-Paketquelle: $uri, Hub: $hub"
fi
