#!/usr/bin/bash
# REQ-007 — automatic screen lock on Cutefish (Wayland). Called by check.sh with the validated
# thresholds: cutefish.sh MAX_TIMEOUT_MINUTES MAX_LOCK_GRACE_SECONDS.
# Cutefish has no separate lock switch or delay: its compositor locks the session, password
# required at once, when the idle timeout turns the last display off, and before every suspend.
# The timeouts are therefore the whole criterion, one on AC and one on battery; both must comply
# because the power source can change at any time. Cutefish reads $HOME/.config literally (not
# XDG_CONFIG_HOME) and treats negative values as "never".
set -u -o pipefail
id=REQ-007
max_timeout=$1 max_grace=$2
file=${HOME:-}/.config/cutefish/services.conf
if [[ -z ${HOME:-} || ( -e $file && ! -r $file ) ]]; then
  printf '{"id":"%s","status":"WARN","summary":"Cutefish è rilevato, ma le impostazioni di blocco non sono leggibili","details":["File richiesto: ~/.config/cutefish/services.conf"]}' "$id"
  exit 0
fi
read_key() { # KEY DEFAULT: last value in [Power], the Cutefish default when not set
  local value=''
  [[ -e $file ]] && value=$(/usr/bin/awk -v key="$1" '
    { sub(/\r$/, "") }
    /^[ \t]*\[/ { power = ($0 ~ /^[ \t]*\[Power\][ \t]*$/); next }
    power && (at = index($0, "=")) {
      name = substr($0, 1, at - 1); gsub(/[ \t]/, "", name)
      if (name == key) { value = substr($0, at + 1); gsub(/[ \t"]/, "", value); found = 1 }
    }
    END { if (found) print (value == "" ? "?" : value) }' "$file" 2>/dev/null)
  value=${value:-$2}
  # Anything but a plain integer is unreadable; it must not reach the JSON or the arithmetic.
  [[ $value =~ ^-?(0|[1-9][0-9]{0,8})$ ]] || value='?'
  printf '%s' "$value"
}
ac=$(read_key ACScreenOff 1200)
battery=$(read_key BatteryScreenOff 300)
details=$(printf '"ACScreenOff=%s s (rete elettrica, massimo %s, negativo = mai)","BatteryScreenOff=%s s (batteria, massimo %s, negativo = mai)","Cutefish blocca la sessione allo spegnimento dello schermo e prima della sospensione, con password immediata (tolleranza massima %s s)","Fonte: ~/.config/cutefish/services.conf [Power]; valori predefiniti di Cutefish se assenti"' \
  "$ac" "$((max_timeout * 60))" "$battery" "$((max_timeout * 60))" "$max_grace")
problems=()
judge() { # VALUE LABEL
  [[ $1 != '?' ]] || return 0
  if (($1 < 0)); then problems+=("$2: spegnimento schermo impostato su Mai, la sessione non si blocca per inattività")
  elif (($1 > max_timeout * 60)); then problems+=("$2: inattività di $1 secondi oltre il massimo di $max_timeout minuti"); fi
}
judge "$ac" 'rete elettrica'
judge "$battery" 'batteria'
if ((${#problems[@]})); then
  summary="Blocco schermo non conforme: $(IFS=';'; printf '%s' "${problems[*]}" | /usr/bin/sed 's/;/; /g')"
  printf '{"id":"%s","status":"FAIL","summary":"%s","details":[%s,"Si imposta nelle Impostazioni di Cutefish, sezione energia: spegnimento dello schermo"]}' "$id" "$summary" "$details"
elif [[ $ac == '?' || $battery == '?' ]]; then
  printf '{"id":"%s","status":"WARN","summary":"Cutefish è rilevato, ma le impostazioni di blocco non sono tutte leggibili","details":[%s]}' "$id" "$details"
else
  printf '{"id":"%s","status":"PASS","summary":"Blocco automatico dopo %s secondi di inattività (%s a batteria) con password immediata","details":[%s]}' "$id" "$ac" "$battery" "$details"
fi
