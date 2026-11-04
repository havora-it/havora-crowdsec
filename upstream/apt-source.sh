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
#   CROWDSEC_APT_URI: Spiegel (Standard: …/havora/thirdparty-stable;
#     Testserver: …/havora/thirdparty-testing)
#   CROWDSEC_HUB_URL: Hub-Spiegel (crowdsec.hub_url; Standard upstream)
set -eu
here=$(dirname "$0")
key=${1:-$here/../share/keyrings/havora-thirdparty.asc}
uri=${CROWDSEC_APT_URI:-https://repo.bashclub.org/havora/thirdparty-stable}
host=$(echo "$uri" | cut -d/ -f3)
# Signaturschlüssel des Spiegels (Pulp-Signierdienst bashclub-apt, bis
# apt.havora-it.de einen eigenen hat, ADR 0019)
fingerprint=5626758A9F0CF7DC27AD2ADFA18CB1DF03D84EF3

if command -v gpg >/dev/null 2>&1; then
	actual=$(gpg --show-keys --with-colons "$key" | awk -F: '$1 == "fpr" { print $10; exit }')
	if [ "$actual" != "$fingerprint" ]; then
		echo "Schlüssel $key: Fingerabdruck $actual statt $fingerprint" >&2
		exit 1
	fi
fi
# Gleicher Pfad wie im Paket havora-crowdsec (dpkg übernimmt die Datei)
install -D -m 0644 "$key" /usr/share/keyrings/havora-thirdparty.asc
rm -f /etc/apt/sources.list.d/crowdsec.list /etc/apt/preferences.d/crowdsec.pref
cat >/etc/apt/sources.list.d/havora-thirdparty.sources <<S
# Von havora verwaltet (Modul crowdsec, crowdsec.apt) – nicht von Hand ändern.
# crowdsec und crowdsec-firewall-bouncer-nftables aus dem Spiegel von
# Spille IT (Pulp, ADR 0023); nur diese Pakete (havora-thirdparty.pref),
# Updates über unattended-upgrades (51havora-thirdparty).
Types: deb
URIs: $uri
Suites: default
Components: all
Signed-By: /usr/share/keyrings/havora-thirdparty.asc
S
cat >/etc/apt/preferences.d/havora-thirdparty.pref <<P
# Von havora verwaltet (Modul crowdsec, crowdsec.apt) – nicht von Hand ändern.
# Aus dem Spiegel $host nur crowdsec und den Bouncer, auch wenn Debian
# eine neuere Version hätte; alles andere von dort nie.
Package: *
Pin: origin "$host"
Pin-Priority: -1

Package: crowdsec crowdsec-firewall-bouncer-nftables
Pin: origin "$host"
Pin-Priority: 990
P
cat >/etc/apt/apt.conf.d/51havora-thirdparty <<U
// Von havora verwaltet (Modul crowdsec, crowdsec.apt) – nicht von Hand ändern.
// Zusätzlich zu Debian und apt.bashclub.org (bashclub-updates): Updates von
// crowdsec und dem Bouncer aus dem Spiegel automatisch installieren.
Unattended-Upgrade::Origins-Pattern {
	"site=$host,codename=default";
};
U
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
if [ ! -e /etc/crowdsec/config.yaml.local ]; then
	install -d /etc/crowdsec
	{
		printf 'cscli:\n  hub_branch: master\n'
		if [ "$hub" != upstream ]; then
			printf '  __hub_url_template__: "%s/%%s/%%s"\n' "$hub"
		fi
	} >/etc/crowdsec/config.yaml.local
fi
# Ohne Vorbelegung meldet das postinst die Maschine sofort bei der Central
# API an (Vorgabe crowdsec/capi=true)
printf '%s\n' "crowdsec crowdsec/lapi boolean true" "crowdsec crowdsec/capi boolean false" | debconf-set-selections
echo "CrowdSec-Paketquelle: $uri, Hub: $hub"
