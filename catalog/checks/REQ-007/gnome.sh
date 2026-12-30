#!/usr/bin/bash
# REQ-007 — automatic screen lock on GNOME Shell (Wayland or X11). Called by check.sh with the
# validated thresholds: gnome.sh MAX_TIMEOUT_MINUTES MAX_LOCK_GRACE_SECONDS.
# Criterion, equivalent to Plasma: the session goes idle within the timeout (idle-delay, 0 =
# never), locks at once (lock-enabled, lock-delay) and locking is not forbidden by lockdown.
# GNOME Shell also locks on suspend when lock-enabled is true; Ubuntu adds its own switch.
# gsettings returns the effective value, administrator locks included.
set -u -o pipefail
id=REQ-007
max_timeout=$1 max_grace=$2
if [[ ! -x /usr/bin/gsettings ]]; then
  printf '{"id":"%s","status":"WARN","summary":"GNOME è rilevato, ma gsettings non è disponibile per leggere il blocco schermo","details":["Comando richiesto: /usr/bin/gsettings"]}' "$id"
  exit 0
fi
# Numbers are printed as "uint32 300": keep the last word. Missing keys give an empty value.
read_key() { local value; value=$(/usr/bin/gsettings get "$1" "$2" 2>/dev/null) || value=''; value=${value##* }; printf '%s' "${value//[^a-z0-9]/}"; }
idle=$(read_key org.gnome.desktop.session idle-delay)
enabled=$(read_key org.gnome.desktop.screensaver lock-enabled)
delay=$(read_key org.gnome.desktop.screensaver lock-delay)
forbidden=$(read_key org.gnome.desktop.lockdown disable-lock-screen)
suspend=$(read_key org.gnome.desktop.screensaver ubuntu-lock-on-suspend)
details=$(printf '"idle-delay=%s s (massimo %s, 0 = mai)","lock-enabled=%s","lock-delay=%s s (massimo %s)","disable-lock-screen=%s","Fonte: gsettings org.gnome.desktop.session, screensaver e lockdown"' \
  "${idle:-?}" "$((max_timeout * 60))" "${enabled:-?}" "${delay:-?}" "$max_grace" "${forbidden:-?}")
problems=()
[[ $enabled == false ]] && problems+=("blocco automatico disattivato")
[[ $forbidden == true ]] && problems+=("blocco schermo vietato da disable-lock-screen")
[[ $idle =~ ^[0-9]+$ ]] && { ((idle == 0)) && problems+=("oscuramento schermo impostato su Mai: la sessione non si blocca per inattività"); ((idle > max_timeout * 60)) && problems+=("inattività di $idle secondi oltre il massimo di $max_timeout minuti"); }
[[ $delay =~ ^[0-9]+$ ]] && ((delay > max_grace)) && problems+=("ritardo di blocco di $delay secondi: la password non è richiesta subito")
[[ $suspend == false ]] && problems+=("blocco alla sospensione disattivato")
if ((${#problems[@]})); then
  summary="Blocco schermo non conforme: $(IFS=';'; printf '%s' "${problems[*]}" | /usr/bin/sed 's/;/; /g')"
  printf '{"id":"%s","status":"FAIL","summary":"%s","details":[%s,"Si imposta in Impostazioni di GNOME: Privacy e sicurezza, Blocco schermo"]}' "$id" "$summary" "$details"
elif [[ $enabled == true && $forbidden == false && $idle =~ ^[1-9][0-9]*$ && $delay =~ ^[0-9]+$ ]]; then
  printf '{"id":"%s","status":"PASS","summary":"Blocco automatico dopo %s secondi di inattività con password immediata","details":[%s]}' "$id" "$idle" "$details"
else
  printf '{"id":"%s","status":"WARN","summary":"GNOME è rilevato, ma le impostazioni di blocco non sono tutte leggibili","details":[%s]}' "$id" "$details"
fi
