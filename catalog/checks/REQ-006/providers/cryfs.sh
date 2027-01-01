#!/usr/bin/bash
# REQ-006 provider "cryfs": a mounted CryFS container. Output contract: builtin JSON
# {id, status, summary, details}; the agent combines providers via acceptedProviders.
set -u -o pipefail
id=REQ-006
if [[ ! -x /usr/bin/findmnt ]]; then
  printf '{"id":"%s","status":"WARN","summary":"Cifratura CryFS non verificabile: findmnt non è disponibile","details":["Comando richiesto: /usr/bin/findmnt"]}' "$id"
  exit 0
fi
# findmnt exits 1 both on errors and when no mount matches; only errors write to stderr.
if ! mounts=$(/usr/bin/findmnt -rn -t fuse.cryfs -o TARGET 2>/dev/null); then
  if [[ -n $(/usr/bin/findmnt -rn -t fuse.cryfs -o TARGET 2>&1 >/dev/null) ]]; then
    printf '{"id":"%s","status":"WARN","summary":"Cifratura CryFS non verificabile: findmnt non è riuscito a enumerare i mount","details":[]}' "$id"
    exit 0
  fi
  mounts=''
fi
count=$(printf '%s\n' "$mounts" | /usr/bin/awk 'NF {n++} END {print n+0}')
if ((count > 0)); then
  printf '{"id":"%s","status":"PASS","summary":"Cifratura CryFS attiva","details":["Container CryFS montati: %s (percorsi omessi)"]}' "$id" "$count"
elif [[ -x /usr/bin/cryfs ]]; then
  printf '{"id":"%s","status":"FAIL","summary":"CryFS è installato, ma nessun container è montato","details":["Container CryFS montati: 0"]}' "$id"
else
  printf '{"id":"%s","status":"FAIL","summary":"Nessun container CryFS montato","details":["Container CryFS montati: 0"]}' "$id"
fi
