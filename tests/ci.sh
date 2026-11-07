#!/bin/sh
# Lint, Tests, Paketbau und Installationstest in Debian (als root, verändert
# das System: nur in einem Wegwerf-Container). Aufruf aus
# tests/run-in-container.sh (podman) oder direkt im CI-Container.
# $1: Quellverzeichnis (Standard: dieses Repo)
# Braucht Netz: crowdsec und den Bouncer aus dem Spiegel (Kanal testing,
# upstream/apt-source.sh), Hub.
set -eu
src=$(cd "${1:-$(dirname "$0")/..}" && pwd)
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -qq -y --no-install-recommends \
	build-essential shellcheck pyflakes3 gitleaks python3-pytest python3-yaml python3-jsonschema \
	python3-jinja2 debhelper devscripts lintian fakeroot gpg ca-certificates systemd >/dev/null
cp -a "$src" /build && cd /build
sh tests/lint.sh
python3 -m pytest -q -p no:cacheprovider tests
dpkg-buildpackage -us -uc -b >/dev/null
lintian --fail-on error,warning ../havora-crowdsec_*.deb

# Platzhalter für havora-core, havora-host und havora-firewall (eigene Repos);
# Version ist die Mindestversion aus debian/control (sonst 0.5.0)
for p in havora-core havora-host havora-firewall; do
	v=$(sed -n "s/.*$p (>= \([^)]*\)).*/\1/p" debian/control | head -n1)
	mkdir -p /tmp/$p/DEBIAN
	printf "Package: %s\nVersion: %s\nArchitecture: all\nMaintainer: Test <test@example.org>\nDescription: Platzhalter\n" $p "${v:-0.5.0}" > /tmp/$p/DEBIAN/control
	dpkg-deb -b /tmp/$p /tmp/$p.deb >/dev/null
done
DEBIAN_FRONTEND=noninteractive apt-get install -qq -y /tmp/havora-core.deb /tmp/havora-host.deb /tmp/havora-firewall.deb >/dev/null
# Ohne laufendes systemd: Die Maintainer-Skripte von crowdsec rufen
# systemctl start, das hier scheitern würde. Bis nach der Installation ein
# systemctl, das nichts tut
dpkg-divert --local --rename --add /usr/bin/systemctl >/dev/null
printf '#!/bin/sh\nexit 0\n' > /usr/bin/systemctl
chmod +x /usr/bin/systemctl

# Spiegel mit geprüftem Schlüssel, Central API per debconf aus; Kanal
# testing: neue CrowdSec-Versionen fallen hier vor der Freigabe auf
# Hub aus dem Spiegel (mirror/havora-hub-mirror, intern auf dem
# bashclub-Pulp); CrowdSec selbst gesperrt: Die Installation gelingt nur über
# den Spiegel. CROWDSEC_HUB_URL=upstream prüft den Weg über CrowdSec.
hub=${CROWDSEC_HUB_URL:-http://192.168.221.6:8080/pulp/content/havora/testing-hub}
if [ "$hub" != upstream ]; then
	printf '127.0.0.9 cdn-hub.crowdsec.net hub-data.crowdsec.net\n' >>/etc/hosts
fi
CROWDSEC_HUB_URL=$hub \
	CROWDSEC_APT_URI=${CROWDSEC_APT_URI:-https://repo.bashclub.org/havora/thirdparty-testing} sh upstream/apt-source.sh
apt-get update -qq
apt-cache policy crowdsec | grep -q 'repo.bashclub.org/havora/thirdparty'
DEBIAN_FRONTEND=noninteractive apt-get install -qq -y ../havora-crowdsec_*.deb >/dev/null
dpkg --compare-versions "$(dpkg-query -W -f '${Version}' crowdsec)" ge 1.8
test -x /usr/sbin/havora-crowdsec
test -f /usr/share/havora/modules/crowdsec/module.yaml
test -f /usr/share/havora/modules/crowdsec/crowdsec/hub.txt
test -f /usr/share/havora-crowdsec/blocklists.json
test -x /usr/lib/check_mk_agent/local/havora-crowdsec
# debconf-Vorbelegung wirkt: keine Anmeldung bei der Central API
test ! -s /etc/crowdsec/online_api_credentials.yaml
havora-crowdsec --version
if [ "$hub" != upstream ]; then
	# Index aus dem Spiegel, Collection mit Datendateien (GeoLite2 über
	# crowdsecurity/geoip-enrich) ohne CrowdSec
	grep -q "${hub}/data/" /etc/crowdsec/hub/.index.json
	cscli --error collections install crowdsecurity/linux
	test -s /var/lib/crowdsec/data/GeoLite2-City.mmdb
	cscli --error hub upgrade
	echo "Hub-Spiegel OK: $hub"
fi
rm /usr/bin/systemctl
dpkg-divert --local --rename --remove /usr/bin/systemctl >/dev/null
test -f /usr/lib/systemd/system/crowdsec-firewall-bouncer.service.d/havora-wait-apply.conf
systemd-analyze verify /usr/lib/systemd/system/havora-crowdsec-sync.service \
	/usr/lib/systemd/system/havora-crowdsec-import.service \
	/usr/lib/systemd/system/havora-crowdsec-import.timer \
	/usr/lib/systemd/system/havora-crowdsec-import@e2e.service
systemd-analyze verify /etc/systemd/system/crowdsec-firewall-bouncer.service
echo "Installationstest OK"

# Mit echtem cscli und laufender Engine (cscli prüft Decisions über die
# LAPI): Import, Generationswechsel, Allowlist
printf 'common:\n  log_media: stdout\napi:\n  server:\n    listen_uri: 127.0.0.1:8180\n' > /etc/crowdsec/config.yaml.local
cscli --error machines add havora --auto --force --url http://127.0.0.1:8180
crowdsec -c /etc/crowdsec/config.yaml > /tmp/crowdsec.log 2>&1 &
engine=$!
trap 'kill "$engine" 2>/dev/null || true' EXIT
python3 -c 'import sys; sys.path.insert(0, "tests"); from conftest import load_tool; load_tool().wait_lapi(60)' \
	|| { tail -20 /tmp/crowdsec.log; exit 1; }
HAVORA_TEST_CSCLI=1 python3 -m pytest -q -p no:cacheprovider tests/test_cscli.py
