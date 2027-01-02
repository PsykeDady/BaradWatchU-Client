#!/usr/bin/bash
# REQ-001 — software updates: selects the script of the distribution's update system.
# Same criterion everywhere: no pending updates in the configured repositories.
set -u -o pipefail
id=REQ-001
dir=${BASH_SOURCE[0]%/*}
os_value() { /usr/bin/sed -n "s/^$1=//p" /etc/os-release 2>/dev/null | /usr/bin/head -n1 | /usr/bin/tr -cd 'A-Za-z0-9._ -'; }
distribution=$(os_value ID)
case " $distribution $(os_value ID_LIKE) " in
  *' arch '*) exec "$dir/pacman.sh";;
  *' fedora '*|*' rhel '*) exec "$dir/dnf.sh";;
  *' debian '*|*' ubuntu '*) exec "$dir/apt.sh";;
  *' kde-linux '*) exec "$dir/sysupdate.sh";;
esac
printf '{"id":"%s","status":"WARN","summary":"Controllo degli aggiornamenti non disponibile per questa distribuzione","details":["Distribuzione rilevata: %s","Distribuzioni supportate: Arch Linux, Fedora, Debian, Ubuntu, KDE Linux e derivate"]}' "$id" "${distribution:-sconosciuta}"
