# Network Camera Finder — Termux Quick Guide

A privacy self-defense tool. Staying in an Airbnb/hotel/rental? This scans the
**WiFi network you're already connected to** for devices that look like IP
cameras, NVRs, or video doorbells. It does not touch any other network.

> Only scan a network you are legitimately connected to and permitted to be on.
> Checking a rental you're a paying guest in for hidden cameras is a reasonable
> privacy precaution.

## Run it on your Android (Termux)

1. Install Termux from F-Droid (the Play Store build is outdated).
2. In Termux:
   ```sh
   pkg update && pkg install -y nmap git
   # get this file onto the phone, then:
   chmod +x find_cameras.sh
   ./find_cameras.sh
   ```
3. Wait 1–3 minutes. Read the results.

If auto-detect of your subnet fails, pass it manually (find your phone's IP in
WiFi settings, e.g. 192.168.1.37 → use the .0/24):
```sh
./find_cameras.sh 192.168.1.0/24
```

## How it decides something is a camera

It scores each device on two independent signals:

- **Open ports** — RTSP video (`554`, `8554`), ONVIF discovery (`3702`),
  Dahua/XMeye DVR protocols (`34567`, `37777`), and web admin UIs.
- **MAC vendor** — the hardware maker baked into the MAC address. Pure camera
  brands (Hikvision, Dahua, Reolink, Wyze, Amcrest, Arlo, Foscam…) score high;
  dual-use brands that also make routers/phones score low.

`>>> LIKELY CAMERA` = strong signal. `? possible` = worth a manual look.

## Following up on a hit

- Open it in a browser: `http://<ip>` — camera login pages are obvious.
- Test the stream: `pkg install -y ffmpeg` then `ffplay rtsp://<ip>:554/`.
- Cross-reference the IP in the router's client list if you have access.

## Limits — read these

- **No root on stock Android** means nmap can't read MAC addresses, so vendor
  detection won't fire — you'll be relying on the port signals alone. That's
  still useful (RTSP/ONVIF ports are a dead giveaway).
- A camera on a **different WiFi** (the host's own private SSID, or a hidden
  network) will **not** appear — it's not on your subnet.
- Cellular/4G cameras and purely-local SD-card cameras with WiFi off won't show.
- So: a clean scan reduces suspicion but is **not** a guarantee. For full peace
  of mind, also do a physical sweep (look at smoke detectors, alarm clocks, USB
  chargers, air purifiers; a flashlight in a dark room can catch lens glints).
