# Ubtouch-VoWiFi

<img src="screenshot20261210_073121978[1].png" width="400" alt="VoWiFi running on billie">

A **pure-userspace WiFi Calling (VoWiFi / IMS-over-WiFi) engine** for Ubuntu Touch.

I'm into open source and have **no mobile coverage at home** — WiFi Calling was
the one thing I needed to switch to Ubuntu Touch full-time, so I built it with claude.
Sharing it here in the hope it's useful, and to find testers on other devices
and operators.

It brings up the carrier IMS over WiFi entirely from userspace — no kernel
patches, no closed blobs — and wires into the native dialer and Messages through
Telepathy.

## What it does

- IKEv2/IPsec tunnel to the carrier **ePDG** (EAP-AKA done by the SIM via
  `oFono USimApplication.UmtsAuthenticate`)
- IMS registration (IMS-AKA), **incoming + outgoing calls**, DTMF, and
  **SMS over IMS** (incl. MMS notifications)
- Exposes a D-Bus service `org.vowifi.Engine`
- Config auto-discovered from the SIM + network (MCC/MNC → ePDG/P-CSCF)

## ⚠️ Required patch: libgbinder-radio

Hard prerequisite. On affected devices `UmtsAuthenticate` always returns Failed
(the request is freed mid-flight and reported as FAILED even though the SIM
returned valid 3G auth data), so EAP-AKA never completes and **nothing works**
without the fix. See
<https://github.com/mer-hybris/libgbinder-radio/issues/44>.
As far as I know it isn't in an upstream release yet — apply the patch and
rebuild libgbinder-radio yourself.
Tip: a run of auth failures can leak SIM logical channels — reboot if needed.

## Use it

### Option A — just the script (simplest, no rootfs remount)

Copy `vowifi_daemon.py` anywhere writable (home, `/tmp`) and run it as root:

```bash
sudo python3 vowifi_daemon.py
```

Needs **root** (XFRM + raw sockets), but writes **nothing** to the rootfs or to
the system logs — all messages go to stdout (the terminal). No autostart.

### Option B — system service (.deb)

```bash
sudo mount -o remount,rw /        # UT rootfs is read-only by default
sudo dpkg -i vowifi-engine_0.1.18_all.deb
systemctl status vowifi-engine
journalctl -u vowifi-engine -f    # logs (systemd captures stdout)
```

Installs a root systemd service + D-Bus system policy, starts at boot.

## Config (optional)

Everything is auto-discovered; a small `vowifi.conf` only for overrides
(`VOWIFI_<KEY>` env vars also work). Logs **redact IMSI/MSISDN/numbers by
default** (`privacy = 1`).

## Status (honest)

- ✅ Works for me: **OnePlus Nord N10 5G (billie)**, **Bouygues FR (208/20)** —
  tunnel, registration, two-way call audio, DTMF, SMS.
- ⚠️ Validated only with an **IPv6** inner IP (what Bouygues assigns); the IPv4
  path is detected and scoped but **not implemented/validated** yet.
- ⚠️ Call audio uses the **Halium/droid PulseAudio** stack
  (`source.droid`, `media.role=phone`) — may need per-HAL tweaks.
- ❓ Untested on other devices and operators — that's where I need help.

## RCS

Investigated, out of scope. Modern RCS (Google Jibe) gates provisioning behind
client attestation (DroidGuard) + Google identity, which a third-party UT client
can't satisfy. SMS works (over IMS); RCS realistically won't without
carrier/GSMA cooperation.

## Testers wanted

If your carrier offers WiFi Calling, please open an issue with: device + UT
version, operator (MCC/MNC), inner IP (**IPv6/IPv4**), and whether registration /
**call audio both ways** / DTMF / SMS work. The likely pain points on new setups
are the **patched library**, **audio (per-HAL)**, and **IPv4 operators**.

## License / credits

Engine: open source
