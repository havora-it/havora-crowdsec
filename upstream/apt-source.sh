#!/bin/sh
# Paketquelle für crowdsec und crowdsec-firewall-bouncer-nftables, bis
# Pulp sie nach apt.havora-it.de spiegelt (ADR 0023, Option A3), und
# debconf-Vorbelegung: CAPI aus, bevor das Paket konfiguriert wird.
# Für Tests (tests/ci.sh, freehold-vm), als root. Später ändert sich nur
# CROWDSEC_APT bzw. der Schlüssel, nicht die Aufrufer.
#
# Aufruf: apt-source.sh [schlüsseldatei]
#   Standard: crowdsec-packagecloud.asc neben diesem Skript
#   CROWDSEC_APT: Quelle (Standard: packagecloud, Distribution any)
set -eu
key=${1:-$(dirname "$0")/crowdsec-packagecloud.asc}
source=${CROWDSEC_APT:-https://packagecloud.io/crowdsec/crowdsec/any any main}
# Fingerabdruck des Signaturschlüssels von packagecloud für crowdsec/crowdsec
# (rsa4096, 2021-06-09), gegen keyserver.ubuntu.com geprüft am 2026-10-27
fingerprint=6A89E3C2303A901A889971D3376ED5326E93CD0C

if command -v gpg >/dev/null 2>&1; then
	actual=$(gpg --show-keys --with-colons "$key" | awk -F: '$1 == "fpr" { print $10; exit }')
	if [ "$actual" != "$fingerprint" ]; then
		echo "Schlüssel $key: Fingerabdruck $actual statt $fingerprint" >&2
		exit 1
	fi
fi
install -d /etc/apt/keyrings
install -m 0644 "$key" /etc/apt/keyrings/crowdsec-packagecloud.asc
echo "deb [signed-by=/etc/apt/keyrings/crowdsec-packagecloud.asc] $source" >/etc/apt/sources.list.d/crowdsec.list
# Nur crowdsec und den Bouncer aus dieser Quelle, alles andere aus Debian
cat >/etc/apt/preferences.d/crowdsec.pref <<P
Package: *
Pin: origin packagecloud.io
Pin-Priority: 100

Package: crowdsec crowdsec-firewall-bouncer-nftables
Pin: origin packagecloud.io
Pin-Priority: 500
P
# Ohne Vorbelegung meldet das postinst die Maschine sofort bei der Central
# API an (Vorgabe crowdsec/capi=true)
printf '%s\n' "crowdsec crowdsec/lapi boolean true" "crowdsec crowdsec/capi boolean false" | debconf-set-selections
echo "CrowdSec-Paketquelle: $source"
