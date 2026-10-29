#!/bin/sh
# E2E-Prüfung des Kanals testing (Workflow Spiegel): Szenario S1 aus
# freehold-vm auf dem Proxmox-Host, Testserver mit crowdsec aus
# …/havora/thirdparty-testing (CROWDSEC_APT_URI an run-s1.sh), samt
# Update von der Vorversion (CROWDSEC_UPGRADE_FROM, siehe freehold-vm).
# Ergebnis: ok=true|false in $GITHUB_OUTPUT. Fehlt der Zugang, Warnung und
# ok=false (keine automatische Freigabe), aber kein Fehler.
#
# Umgebung: E2E_SSH_KEY (privater Schlüssel), E2E_HOST (root@host),
# E2E_INPUT (Eingabe-Verzeichnis von run-s1.sh auf dem Host),
# E2E_VMID/E2E_IP/E2E_MAC (Test-VM; Vorgabe 9299, 10.91.0.199).
set -u
out=${GITHUB_OUTPUT:-/dev/stdout}
missing=""
for v in E2E_SSH_KEY E2E_HOST E2E_INPUT; do
	eval "test -n \"\${$v:-}\"" || missing="$missing $v"
done
if [ -n "$missing" ]; then
	echo "::warning::E2E übersprungen, es fehlen:$missing (mirror/README.md)"
	echo "ok=false" >>"$out"
	exit 0
fi
key=$(mktemp)
trap 'rm -f "$key"' EXIT
printf '%s\n' "$E2E_SSH_KEY" >"$key"
chmod 600 "$key"
ssh_opts="-i $key -o BatchMode=yes -o StrictHostKeyChecking=accept-new"
# shellcheck disable=SC2086,SC2029 # ssh_opts aufgeteilt, Befehl lokal zusammengesetzt
if ssh $ssh_opts "$E2E_HOST" \
	"VMID=${E2E_VMID:-9299} IP=${E2E_IP:-10.91.0.199} MAC=${E2E_MAC:-52:54:00:91:01:99} \
	CROWDSEC_APT_URI=https://repo.bashclub.org/havora/thirdparty-testing CROWDSEC_UPGRADE_FROM=previous \
	sh '$E2E_INPUT/run-s1.sh' '$E2E_INPUT'"; then
	echo "ok=true" >>"$out"
else
	echo "::error::E2E gegen testing gescheitert, stable bleibt"
	echo "ok=false" >>"$out"
	exit 1
fi
