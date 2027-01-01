#!/usr/bin/bash
# shellcheck disable=SC1112
set -u -o pipefail
id=REQ-009
# PASS: Secure Boot on, SetupMode off. FAIL: Secure Boot known to be off or absent (legacy BIOS
# boot, or UEFI firmware without the variable). WARN: state exists but cannot be read.
firmware=/sys/firmware
efi=$firmware/efi/efivars
guid=8be4df61-93ca-11d2-aa0d-00e098032b8c
secure=unknown
setup=unknown
boot=unknown
details=()

read_efi_value() {
  local name=$1 variable file="$efi/$1-$guid" output value rc
  variable=secure
  [[ $name == SetupMode ]] && variable=setup
  if [[ ! -e $file ]]; then
    printf -v "$variable" '%s' unknown
    details+=("EFI $name: variabile assente")
    return
  fi
  if [[ ! -r $file ]]; then
    printf -v "$variable" '%s' unknown
    details+=("EFI $name: file presente ma non leggibile dall’utente")
    return
  fi
  output=$(/usr/bin/od -An -tu1 -j4 -N1 -- "$file" 2>&1); rc=$?
  value=$(printf '%s' "$output" | /usr/bin/tr -d '[:space:]')
  if ((rc == 0)) && [[ $value =~ ^[01]$ ]]; then
    printf -v "$variable" '%s' "$value"
    details+=("Comando: /usr/bin/od -An -tu1 -j4 -N1 $file")
    details+=("EFI $name: valore=$value, codice uscita od=$rc; output esatto od: $output")
  else
    printf -v "$variable" '%s' unknown
    details+=("Comando: /usr/bin/od -An -tu1 -j4 -N1 $file")
    details+=("EFI $name: codice uscita od=$rc; output=${output:-<vuoto>}")
  fi
}

# The kernel creates $firmware/efi on every UEFI boot, and only then.
if [[ -d $firmware/efi ]]; then
  boot=uefi
  details+=("Modalità di avvio: UEFI ($firmware/efi presente)")
  read_efi_value SecureBoot
  read_efi_value SetupMode
  # Other variables are listed but SecureBoot is not: the firmware does not implement it.
  if [[ ! -e $efi/SecureBoot-$guid ]] && compgen -G "$efi/*-*" >/dev/null; then
    secure=absent
  fi
elif [[ -d $firmware ]]; then
  boot=legacy
  details+=("Modalità di avvio: BIOS legacy ($firmware/efi assente); Secure Boot esiste solo in UEFI")
else
  details+=("Modalità di avvio non determinabile: $firmware assente")
fi
details+=("TPM2 comando: /usr/bin/systemd-analyze has-tpm2")
if [[ -x /usr/bin/systemd-analyze ]]; then
  tpm_output=$(/usr/bin/systemd-analyze has-tpm2 2>&1); tpm_rc=$?
  if ((tpm_rc == 0)); then
    details+=("TPM2: presente e utilizzabile")
  elif [[ $tpm_output == *-driver* ]]; then
    details+=("TPM2: non utilizzabile, nessun dispositivo TPM2 rilevato dal kernel (dato informativo, non incide sull’esito)")
  elif [[ $tpm_output == *+driver* ]]; then
    details+=("TPM2: dispositivo presente, supporto di sistema incompleto (dato informativo, non incide sull’esito)")
  fi
  details+=("TPM2 codice uscita: $tpm_rc" "TPM2 output: ${tpm_output:-<vuoto>}")
else
  details+=("TPM2 non verificabile: systemd-analyze non installato; pacchetto Arch: systemd")
fi

if [[ $secure == 1 && $setup == 0 ]]; then
  status=PASS
  summary='Il firmware riporta Secure Boot attivo e SetupMode disattivato'
elif [[ $boot == legacy ]]; then
  status=FAIL
  summary='Sistema avviato in BIOS legacy: Secure Boot non attivo'
elif [[ $secure == absent ]]; then
  status=FAIL
  summary='Il firmware UEFI non offre Secure Boot'
elif [[ $secure == 0 || $setup == 1 ]]; then
  status=FAIL
  summary='Il firmware riporta Secure Boot disattivato oppure SetupMode attivo'
else
  status=WARN
  summary='Secure Boot non è determinabile; il log riporta perché le variabili EFI non sono state lette'
fi
/usr/bin/python3 -c 'import json,sys; print(json.dumps({"id":sys.argv[1],"status":sys.argv[2],"summary":sys.argv[3],"details":sys.argv[4:]}, ensure_ascii=False))' "$id" "$status" "$summary" "${details[@]}"
