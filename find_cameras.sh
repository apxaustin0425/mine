#!/data/data/com.termux/files/usr/bin/bash
#
# find_cameras.sh - Hunt for network (IP/WiFi) cameras on the LAN you're on.
#
# Purpose: privacy self-defense. If you're staying somewhere (Airbnb, hotel,
# rental) you have a right to know what's watching. This scans ONLY the local
# network your device is already connected to. Do not point it at networks you
# do not have permission to be on.
#
# Designed for Termux on Android (no root required), but works on any Linux
# with bash + nmap.
#
# Setup (Termux):
#   pkg update && pkg install -y nmap
#   chmod +x find_cameras.sh
#   ./find_cameras.sh
#
# Optional: pass a subnet explicitly if auto-detect fails:
#   ./find_cameras.sh 192.168.1.0/24
#
set -u

# --- Ports that IP cameras / NVRs / doorbells commonly expose -----------------
# 554/8554   RTSP video streams
# 3702       ONVIF WS-Discovery (almost every modern IP cam)
# 80/81/8080/8000/8081/8888  web admin UIs
# 88         Hikvision / some cams
# 443/8443   TLS web UI
# 9000       streaming / some cams
# 34567      Dahua/XMeye (Sofia) proprietary
# 37777/37778 Dahua DVR/NVR
# 49152      UPnP / Foscam
# 8899       generic Chinese DVR
CAM_PORTS="80,81,88,443,554,555,1935,3702,5000,5543,7001,8000,8001,8080,8081,8200,8443,8554,8888,8899,9000,9999,34567,37777,37778,49152"

# --- Vendor MAC OUI prefixes (lowercase) --------------------------------------
# Two tiers to avoid flagging your router/phone as a camera:
#   CAM_OUIS  = brands that almost ONLY make cameras/NVRs  -> strong signal (+3)
#   IOT_OUIS  = brands that make cameras AND routers/phones/speakers -> weak (+1)
CAM_OUIS="hikvision dahua hangzhou wyze amcrest reolink foscam ezviz lorex annke axis vivotek mobotix swann arlo geovision uniview tenvis zmodo vstarcam hanwha flir mobotix vivotek tvt"
IOT_OUIS="ubiquiti d-link tp-link tplink netgear ring nest google amazon trendnet sercomm shenzhen zhejiang tuya espressif sonoff"

# ------------------------------------------------------------------------------
echo "=============================================="
echo "   Network Camera Finder  (privacy self-check)"
echo "=============================================="

if ! command -v nmap >/dev/null 2>&1; then
  echo "[!] nmap not found. In Termux run:  pkg install -y nmap"
  exit 1
fi

# --- Determine subnet ---------------------------------------------------------
SUBNET="${1:-}"
if [ -z "$SUBNET" ]; then
  # Find the interface IP nmap should scan. Try a few methods for portability.
  IP=$(ip -4 addr show 2>/dev/null | awk '/inet /{print $2}' | grep -vE '^127\.' | head -n1)
  if [ -z "$IP" ]; then
    IP=$(ifconfig 2>/dev/null | awk '/inet /{print $2}' | grep -vE '^127\.|addr:127' | head -n1 | sed 's/addr://')
  fi
  if [ -z "$IP" ]; then
    echo "[!] Could not auto-detect your IP. Pass the subnet manually, e.g.:"
    echo "      ./find_cameras.sh 192.168.1.0/24"
    exit 1
  fi
  # Reduce to a /24 (covers the vast majority of home/Airbnb routers).
  BASE=$(echo "$IP" | sed 's/\/.*//' | cut -d. -f1-3)
  SUBNET="${BASE}.0/24"
fi

echo "[*] Scanning subnet: $SUBNET"
echo "[*] This takes ~1-3 minutes. Sit tight..."
echo

OUT=$(mktemp "${TMPDIR:-/tmp}/camscan.XXXXXX")
# -sn first would be faster, but a single port+service sweep gives us MAC vendor
# (when run with privilege) + open ports in one pass. -T4 = reasonably fast.
# --open  : only show hosts/ports that are open (less noise)
nmap -p "$CAM_PORTS" --open -T4 "$SUBNET" -oN "$OUT" >/dev/null 2>&1

# ------------------------------------------------------------------------------
# Parse nmap output into per-host blocks and flag likely cameras.
# ------------------------------------------------------------------------------
echo "=============================================="
echo "                 RESULTS"
echo "=============================================="

awk -v ouis="$CAM_OUIS" -v iot="$IOT_OUIS" '
  BEGIN { split(ouis, O, " "); split(iot, I, " "); host=""; ports=""; mac=""; vendor=""; n=0 }
  function flush() {
    if (host=="") return
    score=0; reasons=""
    # Strong port signals
    if (ports ~ /(^|,)554(,|$)/  || ports ~ /(^|,)8554(,|$)/) { score+=3; reasons=reasons " RTSP-stream" }
    if (ports ~ /(^|,)3702(,|$)/)                            { score+=3; reasons=reasons " ONVIF" }
    if (ports ~ /(^|,)34567(,|$)/ || ports ~ /(^|,)37777(,|$)/) { score+=3; reasons=reasons " DVR-proto" }
    if (ports ~ /(^|,)8899(,|$)/)                            { score+=1; reasons=reasons " DVR-web" }
    if (ports ~ /(^|,)80(,|$)/ || ports ~ /(^|,)8080(,|$)/ || ports ~ /(^|,)8000(,|$)/) { score+=1; reasons=reasons " web-ui" }
    # Vendor signal from MAC OUI lookup (strong vs. dual-use)
    lv=tolower(vendor); matched=0
    for (i in O) { if (O[i] != "" && index(lv, O[i])>0) { score+=3; reasons=reasons " CAM-VENDOR:" vendor; matched=1; break } }
    if (!matched) for (i in I) { if (I[i] != "" && index(lv, I[i])>0) { score+=1; reasons=reasons " iot-vendor:" vendor; break } }

    tag="    "
    if (score>=3) { tag=">>> LIKELY CAMERA" }
    else if (score>=1) { tag="  ? possible" }
    printf "%s  %s\n", tag, host
    if (vendor!="") printf "        vendor : %s\n", vendor
    if (mac!="")    printf "        mac    : %s\n", mac
    printf "        ports  : %s\n", ports
    if (reasons!="") printf "        signals:%s\n", reasons
    print ""
    if (score>=3) cams++
    total++
  }
  /^Nmap scan report for/ {
    flush()
    host=$0; sub(/^Nmap scan report for /,"",host)
    ports=""; mac=""; vendor=""
  }
  /^[0-9]+\/tcp/ {
    p=$1; sub(/\/tcp/,"",p)
    ports = (ports=="") ? p : ports","p
  }
  /^MAC Address:/ {
    mac=$3
    # Vendor is everything after the address in parentheses
    v=$0; sub(/^MAC Address: [^ ]+ /,"",v); gsub(/[()]/,"",v); vendor=v
  }
  END {
    flush()
    print "----------------------------------------------"
    printf "Hosts with camera-like ports: %d\n", total+0
    printf "Flagged as LIKELY cameras   : %d\n", cams+0
  }
' "$OUT"

echo
echo "Tips:"
echo "  * No MAC vendor shown? Run with root for OUI lookup:  sudo ./find_cameras.sh"
echo "    (Without root, nmap can't read MACs, so rely on the port signals.)"
echo "  * Open a flagged host in a browser:  http://<ip>  (look for a login page)."
echo "  * Test a stream:  ffplay rtsp://<ip>:554/   (install: pkg install ffmpeg)"
echo "  * Cross-check the IP/vendor against the router's client list if you can."
echo "  * Cameras hidden on a SEPARATE WiFi (e.g. host's own SSID) won't appear here."

rm -f "$OUT"
