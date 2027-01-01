#!/usr/bin/bash
# REQ-006 provider "luks": an active LUKS/dm-crypt device. Output contract: builtin JSON
# {id, status, summary, details}; the agent combines providers via acceptedProviders.
set -u -o pipefail
id=REQ-006
if [[ ! -x /usr/bin/lsblk ]]; then
  printf '{"id":"%s","status":"WARN","summary":"Cifratura LUKS non verificabile: lsblk non è disponibile","details":["Comando richiesto: /usr/bin/lsblk"]}' "$id"
  exit 0
fi
if ! types=$(/usr/bin/lsblk -r -n -o TYPE 2>/dev/null); then
  printf '{"id":"%s","status":"WARN","summary":"Cifratura LUKS non verificabile: lsblk non è riuscito a enumerare i dispositivi","details":[]}' "$id"
  exit 0
fi
count=$(printf '%s\n' "$types" | /usr/bin/awk '$1=="crypt" {n++} END {print n+0}')
if ((count > 0)); then
  printf '{"id":"%s","status":"PASS","summary":"Cifratura LUKS/dm-crypt attiva","details":["Dispositivi dm-crypt attivi: %s"]}' "$id" "$count"
else
  printf '{"id":"%s","status":"FAIL","summary":"Nessun dispositivo LUKS/dm-crypt attivo","details":["Dispositivi dm-crypt attivi: 0"]}' "$id"
fi
