#!/usr/bin/bash
# REQ-001 — software updates on Debian, Ubuntu and derivatives.
# Criterion: after refreshing the indexes, a simulated apt-get dist-upgrade would upgrade 0
# packages. It runs without root: the indexes are refreshed in a temporary directory that
# starts from links to the system ones, so only what changed is downloaded and the system
# state is untouched. Snap, Flatpak and firmware are not covered.
set -u -o pipefail
id=REQ-001
coverage='apt copre i repository configurati, non Snap, Flatpak o firmware; i pacchetti bloccati (hold) o a rilascio graduale non ancora disponibili per questa macchina sono esclusi'
if [[ ! -x /usr/bin/apt-get ]]; then
  printf '{"id":"%s","status":"WARN","summary":"apt-get non è disponibile; gli aggiornamenti non sono stati controllati","details":["Comando richiesto: /usr/bin/apt-get"]}' "$id"
  exit 0
fi
# /var/tmp: the indexes can take more than 100 MB, too much for a /tmp in memory.
if ! work=$(/usr/bin/mktemp -d /var/tmp/baradwatchu-req001.XXXXXXXX) || ! /usr/bin/mkdir -p "$work/lists/partial" "$work/cache/archives/partial"; then
  printf '{"id":"%s","status":"WARN","summary":"Impossibile creare la directory temporanea; gli aggiornamenti non sono stati controllati","details":["Directory richiesta: /var/tmp"]}' "$id"
  exit 0
fi
trap '/usr/bin/rm -rf -- "$work"' EXIT
/usr/bin/find /var/lib/apt/lists -maxdepth 1 -type f ! -name lock -readable -exec /usr/bin/ln -s -t "$work/lists" {} + 2>/dev/null
apt=(/usr/bin/apt-get -o "Dir::State::Lists=$work/lists" -o "Dir::Cache=$work/cache" -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= -o Acquire::Languages=none)
# Together shorter than the check timeout (90 s), so slow mirrors give a clear result.
# Without Error-Mode=any an unreachable mirror is only a warning and old indexes look current.
LC_ALL=C /usr/bin/timeout 65 "${apt[@]}" -qq -o APT::Update::Error-Mode=any update >/dev/null 2>&1; refresh=$?
plan=$(LC_ALL=C /usr/bin/timeout 15 "${apt[@]}" -s dist-upgrade 2>/dev/null); result=$?
# "Inst name [installed] (candidate ...)": new packages have no [installed] version.
count=$(printf '%s\n' "$plan" | /usr/bin/awk '$1 == "Inst" && $3 ~ /^\[/ { n++ } END { print n+0 }')
if (( result == 0 && count > 0 )); then
  printf '{"id":"%s","status":"FAIL","summary":"Sono disponibili %s aggiornamenti dei pacchetti","details":["Pacchetti aggiornabili rilevati: %s","Aggiorna con: sudo apt update && sudo apt full-upgrade","%s"]}' "$id" "$count" "$count" "$coverage"
elif (( result == 0 && refresh == 0 )); then
  printf '{"id":"%s","status":"PASS","summary":"Il sistema è allineato ai repository configurati: nessun aggiornamento disponibile","details":["%s; il controllo non valuta vulnerabilità"]}' "$id" "$coverage"
else
  printf '{"id":"%s","status":"WARN","summary":"apt non è riuscito a determinare gli aggiornamenti disponibili (mirror non raggiungibili?)","details":["apt-get update exit-code=%s, dist-upgrade (simulazione) exit-code=%s","%s"]}' "$id" "$refresh" "$result" "$coverage"
fi
