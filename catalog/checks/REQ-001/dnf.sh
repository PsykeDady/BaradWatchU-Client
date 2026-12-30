#!/usr/bin/bash
# REQ-001 — software updates on Fedora and derivatives.
# Criterion: dnf check-update reports 0 pending updates from the enabled repositories (exit
# code 0 = none, 100 = available). It runs without root, on the user's own metadata cache,
# and contacts the mirrors. Flatpak applications and firmware are not covered.
set -u -o pipefail
id=REQ-001
coverage='dnf copre i repository RPM abilitati, non Flatpak o firmware'
if [[ -e /run/ostree-booted ]]; then
  printf '{"id":"%s","status":"WARN","summary":"Sistema basato su immagini (rpm-ostree): gli aggiornamenti non sono stati controllati","details":["Verifica a mano con: rpm-ostree upgrade --check"]}' "$id"
  exit 0
fi
if [[ ! -x /usr/bin/dnf ]]; then
  printf '{"id":"%s","status":"WARN","summary":"dnf non è disponibile; gli aggiornamenti non sono stati controllati","details":["Comando richiesto: /usr/bin/dnf"]}' "$id"
  exit 0
fi
# Shorter than the check timeout (90 s), so slow mirrors give a clear result.
updates=$(LC_ALL=C /usr/bin/timeout 80 /usr/bin/dnf -q --refresh check-update 2>/dev/null); result=$?
if (( result == 100 )); then
  # "name.arch version repository" lines; the obsoletes section repeats packages.
  count=$(printf '%s\n' "$updates" | /usr/bin/awk '/^Obsoleting/ { exit } NF == 3 && $1 ~ /\./ { n++ } END { print n+0 }')
  printf '{"id":"%s","status":"FAIL","summary":"Sono disponibili %s aggiornamenti dei pacchetti","details":["Pacchetti aggiornabili rilevati: %s","Aggiorna con: sudo dnf upgrade --refresh","%s"]}' "$id" "$count" "$count" "$coverage"
elif (( result == 0 )); then
  printf '{"id":"%s","status":"PASS","summary":"Il sistema è allineato ai repository abilitati: nessun aggiornamento disponibile","details":["%s; il controllo non valuta vulnerabilità"]}' "$id" "$coverage"
else
  printf '{"id":"%s","status":"WARN","summary":"dnf non è riuscito a determinare gli aggiornamenti disponibili (mirror non raggiungibili?)","details":["dnf exit-code=%s","%s"]}' "$id" "$result" "$coverage"
fi
