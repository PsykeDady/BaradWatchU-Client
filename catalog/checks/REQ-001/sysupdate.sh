#!/usr/bin/bash
# REQ-001 — software updates on KDE Linux and derivatives (immutable image, systemd-sysupdate).
# Criterion: org.freedesktop.sysupdate1 CheckNew (the service behind updatectl) offers no newer
# version of the host image, its components or system extensions; the newest installed image is the
# running one; Flatpak, which delivers the applications here, has no pending update. It runs
# without root and contacts the update servers. Firmware, containers and Homebrew are not covered.
set -u -o pipefail
id=REQ-001
coverage='Il controllo copre immagine di sistema, componenti e Flatpak, non firmware o container; non valuta vulnerabilità'
bus=(/usr/bin/busctl --system --allow-interactive-authorization=no)
service=org.freedesktop.sysupdate1
clean() { /usr/bin/tr -cd 'A-Za-z0-9._:+~-'; }
# Every time limit fits in the check timeout (90 s), so slow servers give a clear result.
deadline=50
call() { # OBJECT INTERFACE METHOD: prints the reply, fails when the time is over
  local left=$((deadline - SECONDS))
  ((left > 0)) || return 124
  LC_ALL=C /usr/bin/timeout "$left" "${bus[@]}" "--timeout=$left" "${@:4}" call "$service" "$1" "$service.$2" "$3" 2>/dev/null
}
# Reply of a method that returns one string: s "value"
text() { local reply; reply=$(call "$@") || return 1; [[ $reply =~ ^s\ \"(.*)\"$ ]] || return 1; printf '%s' "${BASH_REMATCH[1]}" | clean; }

pending=() errors=() details=()
system=0 restart=0 apps=0

targets=$(call /org/freedesktop/sysupdate1 Manager ListTargets --json=short | /usr/bin/python3 -c '
import json, sys
for kind, name, path in json.load(sys.stdin)["data"][0]:
    if kind in ("host", "component", "sysext"):
        print(kind, name, path)
' 2>/dev/null) || targets=''
if [[ $'\n'$targets != *$'\n''host '* ]]; then
  errors+=("servizio systemd-sysupdate non disponibile o senza immagine di sistema")
fi
while read -r kind name path; do
  [[ -n $path ]] || continue
  label=$(printf '%s' "$name" | clean)
  [[ $kind == host ]] && label='immagine di sistema'
  installed=$(text "$path" Target GetVersion) || installed=''
  if ! new=$(text "$path" Target CheckNew); then
    errors+=("$label: verifica non riuscita")
  elif [[ -n $new ]]; then
    system=$((system + 1)); details+=("$label: ${installed:-?} -> $new")
  else
    details+=("$label: ${installed:-?}, nessuna versione più recente")
  fi
  if [[ $kind == host ]]; then
    running=$(/usr/bin/sed -n 's/^IMAGE_VERSION=//p' /etc/os-release 2>/dev/null | /usr/bin/head -n1 | clean)
    if [[ -n $installed && -n $running && $installed != "$running" ]]; then
      restart=1; details+=("immagine in uso: $running; installata: $installed (serve un riavvio)")
    fi
  fi
done <<<"$targets"

if [[ ! -x /usr/bin/flatpak ]]; then
  details+=("Flatpak non installato")
elif updates=$(LC_ALL=C /usr/bin/timeout 30 /usr/bin/flatpak remote-ls --updates --columns=application 2>/dev/null); then
  apps=$(printf '%s\n' "$updates" | /usr/bin/awk 'NF { n++ } END { print n+0 }')
  if ((apps)); then
    shown=$(printf '%s\n' "$updates" | /usr/bin/awk 'NF && n++ < 10 { printf "%s%s", sep, $1; sep = " " }' | /usr/bin/tr -cd 'A-Za-z0-9._ -')
    ((apps <= 10)) || shown+=' ...'
    details+=("Flatpak aggiornabili: $apps ($shown)")
  else
    details+=("Flatpak: nessun aggiornamento")
  fi
else
  errors+=("Flatpak: verifica non riuscita")
fi

((system == 0)) || { pending+=("sistema: $system"); details+=("Aggiorna il sistema con: updatectl update, poi riavvia"); }
((apps == 0)) || { pending+=("Flatpak: $apps"); details+=("Aggiorna le app con: flatpak update"); }
((restart == 0)) || pending+=("riavvio necessario per usare l'immagine già installata")
join() { local out=$1 item; shift; for item; do out+="; $item"; done; printf '%s' "$out"; }

# A pending update is certain even when another source fails; the absence of updates is not.
if ((${#pending[@]})); then
  status=FAIL; summary="Aggiornamenti da completare ($(join "${pending[@]}"))"
elif ((${#errors[@]})); then
  status=WARN; summary='Non è stato possibile verificare tutti gli aggiornamenti (server non raggiungibili?)'
else
  status=PASS; summary='Immagine di sistema, componenti e Flatpak sono aggiornati'
fi
details+=("${errors[@]}" "$coverage")
printf '{"id":"%s","status":"%s","summary":"%s","details":[' "$id" "$status" "$summary"
separator=''
for detail in "${details[@]}"; do printf '%s"%s"' "$separator" "$detail"; separator=','; done
printf ']}'
