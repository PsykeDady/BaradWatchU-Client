#!/usr/bin/bash
# REQ-006 provider "ecryptfs": a mounted eCryptfs folder, typically the home. Output contract: builtin JSON
# {id, status, summary, details}; the agent combines providers via acceptedProviders.
set -u -o pipefail
id=REQ-006
if [[ ! -x /usr/bin/findmnt ]]; then
  printf '{"id":"%s","status":"WARN","summary":"Cifratura eCryptfs non verificabile: findmnt non è disponibile","details":["Comando richiesto: /usr/bin/findmnt"]}' "$id"
  exit 0
fi
# findmnt exits 1 both on errors and when no mount matches; only errors write to stderr.
if ! mounts=$(/usr/bin/findmnt -rn -t ecryptfs -o TARGET 2>/dev/null); then
  if [[ -n $(/usr/bin/findmnt -rn -t ecryptfs -o TARGET 2>&1 >/dev/null) ]]; then
    printf '{"id":"%s","status":"WARN","summary":"Cifratura eCryptfs non verificabile: findmnt non è riuscito a enumerare i mount","details":[]}' "$id"
    exit 0
  fi
  mounts=''
fi
count=$(printf '%s\n' "$mounts" | /usr/bin/awk 'NF {n++} END {print n+0}')
if ((count == 0)); then
  printf '{"id":"%s","status":"FAIL","summary":"Nessun mount eCryptfs attivo","details":["Mount eCryptfs attivi: 0"]}' "$id"
  exit 0
fi
home_covered=no
while IFS= read -r target; do
  target=$(printf '%b' "$target")  # findmnt -r escapes spaces as \x20
  [[ -n ${HOME:-} && -n $target && ( $HOME == "$target" || $HOME == "$target"/* ) ]] && home_covered=yes
done <<<"$mounts"
printf '{"id":"%s","status":"PASS","summary":"Cifratura eCryptfs attiva","details":["Mount eCryptfs attivi: %s (percorsi omessi)","Home utente cifrata=%s"]}' "$id" "$count" "$home_covered"
