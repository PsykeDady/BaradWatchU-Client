#!/usr/bin/bash
# REQ-007 — automatic screen lock on Cinnamon (X11 or Wayland). Called by check.sh with the
# validated thresholds: cinnamon.sh MAX_TIMEOUT_MINUTES MAX_LOCK_GRACE_SECONDS.
# Same criterion as gnome.sh, but Cinnamon reads its own org.cinnamon schemas: the org.gnome
# ones also exist on Mint and do not affect it. Lock on suspend is a separate switch here.
# On X11 custom-screensaver-command replaces the Cinnamon locker with a program that need not
# follow these settings, so its compliance cannot be stated; Wayland ignores that key.
set -u -o pipefail
id=REQ-007
max_timeout=$1 max_grace=$2
if [[ ! -x /usr/bin/gsettings ]]; then
  printf '{"id":"%s","status":"WARN","summary":"Cinnamon è rilevato, ma gsettings non è disponibile per leggere il blocco schermo","details":["Comando richiesto: /usr/bin/gsettings"]}' "$id"
  exit 0
fi
# Numbers are printed as "uint32 300": keep the last word. Missing keys give an empty value.
read_key() { local value; value=$(/usr/bin/gsettings get "$1" "$2" 2>/dev/null) || value=''; value=${value##* }; printf '%s' "${value//[^a-z0-9]/}"; }
idle=$(read_key org.cinnamon.desktop.session idle-delay)
enabled=$(read_key org.cinnamon.desktop.screensaver lock-enabled)
delay=$(read_key org.cinnamon.desktop.screensaver lock-delay)
forbidden=$(read_key org.cinnamon.desktop.lockdown disable-lock-screen)
suspend=$(read_key org.cinnamon.settings-daemon.plugins.power lock-on-suspend)
custom=''
[[ ${XDG_SESSION_TYPE:-} == wayland ]] || custom=$(read_key org.cinnamon.desktop.screensaver custom-screensaver-command)
details=$(printf '"idle-delay=%s s (massimo %s, 0 = mai)","lock-enabled=%s","lock-delay=%s s (massimo %s)","lock-on-suspend=%s","disable-lock-screen=%s","Fonte: gsettings org.cinnamon.desktop.session, screensaver, lockdown e org.cinnamon.settings-daemon.plugins.power"' \
  "${idle:-?}" "$((max_timeout * 60))" "${enabled:-?}" "${delay:-?}" "$max_grace" "${suspend:-?}" "${forbidden:-?}")
problems=()
[[ $enabled == false ]] && problems+=("blocco automatico disattivato")
[[ $forbidden == true ]] && problems+=("blocco schermo vietato da disable-lock-screen")
[[ $idle =~ ^[0-9]+$ ]] && { ((idle == 0)) && problems+=("salvaschermo impostato su Mai: la sessione non si blocca per inattività"); ((idle > max_timeout * 60)) && problems+=("inattività di $idle secondi oltre il massimo di $max_timeout minuti"); }
[[ $delay =~ ^[0-9]+$ ]] && ((delay > max_grace)) && problems+=("ritardo di blocco di $delay secondi: la password non è richiesta subito")
[[ $suspend == false ]] && problems+=("blocco alla sospensione disattivato")
if ((${#problems[@]})); then
  summary="Blocco schermo non conforme: $(IFS=';'; printf '%s' "${problems[*]}" | /usr/bin/sed 's/;/; /g')"
  printf '{"id":"%s","status":"FAIL","summary":"%s","details":[%s,"Si imposta in Impostazioni di sistema di Cinnamon: Salvaschermo"]}' "$id" "$summary" "$details"
elif [[ -n $custom ]]; then
  printf '{"id":"%s","status":"WARN","summary":"Cinnamon usa un salvaschermo personalizzato: il blocco non è verificabile dalle impostazioni","details":[%s,"custom-screensaver-command è impostato"]}' "$id" "$details"
elif [[ $enabled == true && $forbidden == false && $suspend == true && $idle =~ ^[1-9][0-9]*$ && $delay =~ ^[0-9]+$ ]]; then
  printf '{"id":"%s","status":"PASS","summary":"Blocco automatico dopo %s secondi di inattività con password immediata","details":[%s]}' "$id" "$idle" "$details"
else
  printf '{"id":"%s","status":"WARN","summary":"Cinnamon è rilevato, ma le impostazioni di blocco non sono tutte leggibili","details":[%s]}' "$id" "$details"
fi
