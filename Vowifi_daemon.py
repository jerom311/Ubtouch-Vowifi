#!/usr/bin/env python3
"""
Userspace VoWiFi (WiFi Calling / IMS-over-WiFi) engine.

Brings up the carrier IMS over WiFi entirely from userspace and plugs into the
native Ubuntu Touch dialer and Messages apps. Pipeline:
  1. IKE_SA_INIT with the ePDG (AES-CBC-256 / SHA256 / MODP-2048)
  2. IKE_AUTH with the SIM's EAP-AKA identity (0<IMSI>@nai.epc...)
  3. the ePDG returns an EAP-AKA challenge (RAND + AUTN)
  4. the SIM computes the response via org.ofono.USimApplication.UmtsAuthenticate
  5. IPsec/XFRM tunnel, IMS registration, calls, DTMF and SMS over IMS
The IMSI and keys are never printed (see the privacy redaction below).

Usage: sudo python3 vowifi_daemon.py --dbus
"""
import atexit, hashlib, hmac, os, secrets, signal, socket, struct, subprocess, sys, time
from collections import deque

import dbus
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# ---------------------------------------------------------------------------
# Optional INI config. Keys feed the VOWIFI_* variables WITHOUT overriding the
# environment: a variable already set in the env keeps priority.
# Locations searched (first found wins): $VOWIFI_CONF, ./vowifi.conf,
# ~/.config/vowifi/vowifi.conf, /etc/vowifi/vowifi.conf
# Section names are ignored: key "nat_keepalive" -> VOWIFI_NAT_KEEPALIVE.
# ---------------------------------------------------------------------------
def _load_config():
    import configparser
    cands = []
    if os.environ.get("VOWIFI_CONF"):
        cands.append(os.environ["VOWIFI_CONF"])
    cands += ["vowifi.conf",
              os.path.expanduser("~/.config/vowifi/vowifi.conf"),
              "/etc/vowifi/vowifi.conf"]
    path = next((p for p in cands if p and os.path.isfile(p)), None)
    if not path:
        return
    cp = configparser.ConfigParser()
    try:
        cp.read(path)
    except Exception as e:
        print(f">>> [conf] unreadable ({path}): {e.__class__.__name__}", flush=True)
        return
    n = 0
    for section in cp.sections():
        for key, val in cp.items(section):
            env = "VOWIFI_" + key.strip().upper()
            if env not in os.environ:          # the environment takes priority
                os.environ[env] = val.strip()
                n += 1
    print(f">>> [conf] {path} loaded ({n} key(s))", flush=True)

_load_config()
# NAT-T keepalive interval (s). Short = NAT mapping kept alive but more wakeups;
# long = better battery life but risks the UDP 4500 mapping expiring.
_NAT_KEEPALIVE = max(5, int(os.environ.get("VOWIFI_NAT_KEEPALIVE", "20") or 20))

MODEM = "/ril_0"
# MCC/MNC/ePDG are derived from the SIM at startup (see Sim.__init__).
# Default values (Bouygues FR) are replaced dynamically.
MCC, MNC = "208", "020"
EPDG = "epdg.epc.mnc020.mcc208.pub.3gppnetwork.org"
APN = "ims"
SIM_IMSI = ""
SIM_OBJ = None

P14 = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)

# IKEv2 payload types
SA, KE, IDI, IDR, CERT, CERTREQ, AUTH, NONCE, NOTIFY, DELETE, VID, TSI, TSR, SK, CP, EAP = \
    33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48
PNAMES = {33: "SA", 34: "KE", 35: "IDi", 36: "IDr", 37: "CERT", 38: "CERTREQ", 39: "AUTH",
          40: "Nonce", 41: "Notify", 42: "Delete", 43: "VendorID", 44: "TSi", 45: "TSr",
          46: "SK", 47: "CP", 48: "EAP"}
NOTIFY_NAMES = {
    7: "INVALID_SYNTAX", 14: "NO_PROPOSAL_CHOSEN", 17: "INVALID_KE_PAYLOAD",
    24: "AUTHENTICATION_FAILED", 34: "SINGLE_PAIR_REQUIRED", 35: "NO_ADDITIONAL_SAS",
    36: "INTERNAL_ADDRESS_FAILURE", 37: "FAILED_CP_REQUIRED", 38: "TS_UNACCEPTABLE",
    16388: "NAT_DETECTION_SOURCE_IP", 16389: "NAT_DETECTION_DESTINATION_IP",
    16390: "COOKIE", 16404: "MULTIPLE_AUTH_SUPPORTED", 16430: "SIGNATURE_HASH_ALGORITHMS",
    # 3GPP errors (TS 24.302)
    8192: "PDN_CONNECTION_REJECTION", 8193: "MAX_CONNECTION_REACHED",
    8241: "SEMANTIC_ERROR_IN_THE_TFT_OPERATION", 9000: "NETWORK_FAILURE",
    9001: "USER_UNKNOWN", 9002: "NO_APN_SUBSCRIPTION", 9003: "AUTHORIZATION_REJECTED",
    9006: "ILLEGAL_ME", 10500: "NETWORK_FAILURE", 11001: "RAT_TYPE_NOT_ALLOWED",
    11005: "IMEI_NOT_ACCEPTED", 11011: "PLMN_NOT_ALLOWED", 11055: "UNAUTHENTICATED_EMERGENCY_NOT_SUPPORTED",
}


# ---------------------------------------------------------------------------
# Privacy: redact identifiers (IMSI, MSISDN, phone numbers) in the logs.
# On by default; set VOWIFI_PRIVACY=0 for raw logs when debugging locally.
# ---------------------------------------------------------------------------
import re as _re
_PRIVACY = os.environ.get("VOWIFI_PRIVACY", "1") != "0"
_SECRETS = []  # [(cleartext_value, label)]

def register_secret(val, tag="<MASQUE>"):
    v = str(val or "").strip()
    if len(v) >= 4 and all(v != s for s, _ in _SECRETS):
        _SECRETS.append((v, tag))

_RE_E164 = _re.compile(r"\+\d{9,15}\b")
_RE_IMSI = _re.compile(r"\b\d{14,16}\b")

def _redact(msg):
    for plain, tag in _SECRETS:
        if plain in msg:
            msg = msg.replace(plain, tag)
    msg = _RE_E164.sub("<MSISDN>", msg)
    msg = _RE_IMSI.sub("<IMSI>", msg)
    return msg

# MSISDN known at startup (config/env) -> registered for exact redaction
register_secret(os.environ.get("VOWIFI_MSISDN", ""), "<MSISDN>")


def say(msg):
    if _PRIVACY:
        msg = _redact(msg)
    print(">>> " + msg, flush=True)


def fail(msg):
    say("FAILURE: " + msg)
    sys.exit(1)


# ================================================================ ENGINE: states + events
class State:
    """VoWiFi engine states (state machine driven by UI + bearer events)."""
    IDLE = "IDLE"              # nothing brought up
    TUNNEL_UP = "TUNNEL_UP"    # ePDG tunnel established, not registered yet
    REGISTERED = "REGISTERED"  # registered to the IMS, listening
    IN_CALL = "IN_CALL"        # call in progress


class Listener:
    """Engine event interface. A front-end (CLI, D-Bus, Telepathy) subclasses it.
    Names map 1:1 onto Telepathy: on_incoming_call ~ NewChannel(Call),
    on_sms ~ Channel.Type.Text, on_registration ~ Connection status."""
    def on_state(self, state): pass
    def on_registration(self, registered, identity=None): pass
    def on_incoming_call(self, call): pass          # call: IncomingCall (.number/.id/.answer()/.reject())
    def on_call_state(self, call_id, call_state): pass   # "ringing" | "active" | "ended"
    def on_sms(self, sender, text): pass
    def on_bearer(self, up, ip=None): pass


class CliListener(Listener):
    """Default implementation: reproduces the current terminal output."""
    def on_state(self, state):
        say(f"   [state] -> {state}")
    def on_registration(self, registered, identity=None):
        say(f"   [register] {'OK ' + str(identity) if registered else 'lost'}")
    def on_incoming_call(self, call):
        say("")
        say(f"   ================  INCOMING CALL from {call.number}  ================")
    def on_call_state(self, call_id, call_state):
        say(f"   [call] {call_state}")
    def on_sms(self, sender, text):
        say(f"   >>> incoming SMS from {sender}: {text[:300]}")
    def on_bearer(self, up, ip=None):
        say(f"   [bearer] {'up ' + str(ip) if up else 'down'}")


class DbusListener(CliListener):
    """Logs like CliListener AND emits the events as D-Bus signals.
    Callbacks come from the engine thread -> marshalled onto the GLib loop."""
    def __init__(self, service):
        self.svc = service

    def _emit(self, signal, *args):
        try:
            from gi.repository import GLib
            GLib.idle_add(lambda: bool(signal(*args)) and False or False)
        except Exception:
            try:
                signal(*args)
            except Exception:
                pass

    def on_state(self, state):
        super().on_state(state)
        self._emit(self.svc.StateChanged, state)

    def on_registration(self, registered, identity=None):
        super().on_registration(registered, identity)
        self._emit(self.svc.RegistrationChanged, bool(registered), identity or "")

    def on_incoming_call(self, call):
        super().on_incoming_call(call)
        self._emit(self.svc.IncomingCall, call.number or "", call.id or "")

    def on_call_state(self, call_id, call_state):
        super().on_call_state(call_id, call_state)
        self._emit(self.svc.CallStateChanged, call_id or "", call_state)

    def on_sms(self, sender, text):
        super().on_sms(sender, text)
        self._emit(self.svc.SmsReceived, sender or "", text or "")

    def on_bearer(self, up, ip=None):
        super().on_bearer(up, ip)
        self._emit(self.svc.BearerChanged, bool(up), ip or "")


class IncomingCall:
    """Incoming call awaiting a decision. answer()/reject() trigger the
    closures provided by the handler (send 200 OK + media, or reject)."""
    def __init__(self, number, call_id, do_answer, do_reject):
        import threading as _th
        self.number = number
        self.id = call_id
        self._do_answer = do_answer
        self._do_reject = do_reject
        self._settled = _th.Event()
        self._lock = _th.Lock()
    def answer(self):
        with self._lock:
            if self._settled.is_set():
                return
            self._settled.set()
        self._do_answer()
    def reject(self):
        with self._lock:
            if self._settled.is_set():
                return
            self._settled.set()
        self._do_reject()
    def cancel(self):
        """Caller hung up during ringing (CANCEL): close without answering."""
        with self._lock:
            self._settled.set()
    def settled(self):
        return self._settled.is_set()


class VowifiEngine:
    """Single control surface of the VoWiFi engine, drivable by a front-end
    (D-Bus, Telepathy, UI). The network processing lives in daemon_loop, which
    binds its closures to this instance via _bind() at startup. The public
    methods map onto Telepathy: answer/reject/hangup ~ Channel.Call,
    send_sms ~ Channel.Text, get_state ~ Connection status."""
    def __init__(self, listener=None):
        self.listener = listener or CliListener()
        self._hooks = None

    def _bind(self, **hooks):
        """Called by daemon_loop: provides the closures bound to the network context."""
        self._hooks = hooks

    def _hook(self, name):
        if not self._hooks or name not in self._hooks:
            raise RuntimeError("engine not started (daemon_loop not bound yet)")
        return self._hooks[name]

    # --- public surface ---
    def get_state(self):
        return self._hook("get_state")()

    def answer(self):
        """Answer the ringing incoming call."""
        self._hook("answer")()

    def reject(self):
        """Reject the incoming call (603 Decline)."""
        self._hook("reject")()

    def hangup(self):
        """Hang up the active call (stop the media + send BYE)."""
        self._hook("hangup")()

    def send_sms(self, to, text):
        """Send an SMS (SIP MESSAGE) to 'to'."""
        return self._hook("send_sms")(to, text)

    def deregister(self):
        """Clean de-registration (REGISTER Expires:0) -- do it while the bearer still holds."""
        return self._hook("deregister")()

    def dial(self, number):
        """Outgoing call to 'number' (event-driven INVITE in the loop)."""
        return self._hook("dial")(number)

    def send_dtmf(self, digits):
        """Send DTMF digits (RFC 2833) during the active call."""
        return self._hook("send_dtmf")(digits)

    # --- audio controls (PulseAudio settings, valid during a call) ---
    def set_mute(self, on):
        """Mute/unmute the microphone (the peer hears nothing while muted)."""
        _phablet_run(["pactl", "set-source-mute", "@DEFAULT_SOURCE@", "1" if on else "0"])
        say(f"   [audio] microphone {'muted' if on else 'unmuted'}")
        return True

    def set_audio_route(self, route):
        """Toggle speaker <-> earpiece."""
        substr = "earpiece" if str(route) == "earpiece" else "speaker"
        port = _pa_find_port(substr)
        if not port:
            say(f"   [audio] no '{substr}' port found")
            return False
        _phablet_run(["pactl", "set-sink-port", "@DEFAULT_SINK@", port])
        say(f"   [audio] output -> {substr} ({port})")
        return True

    def set_volume(self, pct):
        """Set output volume as a percentage (0-150)."""
        p = max(0, min(150, int(pct)))
        _phablet_run(["pactl", "set-sink-volume", "@DEFAULT_SINK@", f"{p}%"])
        say(f"   [audio] volume -> {p}%")
        return True

    # --- lifecycle ---
    def run(self):
        """Full bring-up (SIM -> tunnel -> registration -> listen), blocking.
        Injects self so daemon_loop binds the control surface to this engine."""
        main(engine=self)

    def run_in_thread(self):
        """Run run() in a background thread (to coexist with a D-Bus loop).
        Any bring-up exception is logged (otherwise a fail()/crash in a
        thread dies silently -> one would wrongly think the daemon is listening)."""
        import threading as _th
        import traceback as _tb

        import time as _t

        def _wrapped():
            # RESILIENCE: retry the bring-up until it succeeds.
            # self.run() blocks forever once listening; it only RETURNS if
            # the bring-up fails (SIM/tunnel/registration KO) -> retry with backoff.
            delay = 5
            # "not ready yet" errors (boot, WiFi/DNS, oFono): expected,
            # retry without spewing a traceback.
            transient = ("UnknownObject", "ServiceUnknown", "Name or service not known",
                         "oFono", "DNS", "Network is unreachable", "No route to host",
                         "Temporary failure in name resolution", "no modem")
            while True:
                try:
                    self.run()
                    say(f"   [resilience] bring-up did not complete -- retry in {delay}s")
                except SystemExit as e:
                    say(f"   [resilience] bring-up interrupted (exit {e.code}) "
                        f"-- retry in {delay}s")
                except KeyboardInterrupt:
                    raise
                except BaseException as e:
                    msg = f"{e.__class__.__name__}: {e}"
                    quiet = any(tok in msg for tok in transient)
                    say(f"   [resilience] {'retry' if quiet else 'crash'}: {msg} "
                        f"-- retry in {delay}s")
                    if not quiet:   # full traceback only for the unexpected
                        for ln in _tb.format_exc().splitlines():
                            say("   | " + ln)
                _t.sleep(delay)
                delay = min(delay * 2, 30)   # backoff 5,10,20,30,30... (fast recovery)

        t = _th.Thread(target=_wrapped, name="vowifi-engine", daemon=True)
        t.start()
        return t


class BearerMonitor:
    """Monitors the IP bearer (WiFi/cellular) and emits switch events.
    v1: polls the primary outbound IP (the one that would reach the ePDG).
    ip_source: function () -> (ip, iface) | None, injectable for tests.
    Events: on_up(ip, iface), on_down(), on_changed(old_ip, new_ip, iface)."""
    def __init__(self, on_up=None, on_down=None, on_changed=None,
                 interval=5.0, ip_source=None):
        import threading as _th
        self.on_up = on_up or (lambda ip, iface: None)
        self.on_down = on_down or (lambda: None)
        self.on_changed = on_changed or (lambda old, new, iface: None)
        self.interval = interval
        self.ip_source = ip_source or self._primary_ip
        self._cur = None               # current (ip, iface), or None
        self._stop = _th.Event()
        self._thr = None

    @staticmethod
    def _primary_ip():
        """Primary outbound IP (without sending a packet). None if no route."""
        for target in (("8.8.8.8", 53), ("1.1.1.1", 53)):
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.settimeout(1.0)
                s.connect(target)
                ip = s.getsockname()[0]
                s.close()
                return (ip, BearerMonitor._iface_for_ip(ip))
            except OSError:
                continue
        return None

    @staticmethod
    def _iface_for_ip(ip):
        try:
            out = subprocess.run(["ip", "-o", "-4", "addr", "show"],
                                 capture_output=True, text=True).stdout
            for line in out.splitlines():
                p = line.split()
                if len(p) >= 4 and p[3].split("/")[0] == ip:
                    return p[1]
        except Exception:
            pass
        return "?"

    def prime(self):
        """Set the initial state (bearer already up at registration) without emitting."""
        self._cur = self.ip_source()
        return self._cur

    def poll_once(self):
        """One detection cycle: emits the appropriate event. Returns the current state."""
        new = self.ip_source()
        old = self._cur
        if new is None and old is not None:
            self._cur = None
            self.on_down()
        elif new is not None and old is None:
            self._cur = new
            self.on_up(new[0], new[1])
        elif new is not None and old is not None and new[0] != old[0]:
            self._cur = new
            self.on_changed(old[0], new[0], new[1])
        return self._cur

    def start(self):
        import threading as _th
        if self._thr is not None:
            return
        self._thr = _th.Thread(target=self._run, daemon=True)
        self._thr.start()

    def _run(self):
        while not self._stop.wait(self.interval):
            try:
                self.poll_once()
            except Exception:
                pass

    def stop(self):
        self._stop.set()


# ---------------------------------------------------------------- SIM / oFono
def wait_for_sim_ready(timeout=None):
    """Wait until oFono is online and the SIM is read (IMSI available) BEFORE bring-up.

    Fixes the startup race: at boot the daemon (systemd) often starts before
    oFono has finished enumerating the modem -> GetProperties raises UnknownObject
    and we used to crash in a loop with a backoff climbing to 60s. Here we wait
    cleanly (gentle poll every 2s), auto-power the modem if nobody did, and only
    return once the IMSI is read. Updates the global MODEM if the real path
    differs from /ril_0."""
    bus = dbus.SystemBus()
    t0 = time.time()
    last = "startup"
    prev_last, hinted = None, False
    sched = iter([10, 30, 60, 120, 300, 900])
    next_log = 0
    next_power = 15
    i = 0
    while True:
        waited = time.time() - t0
        try:
            mgr = dbus.Interface(bus.get_object("org.ofono", "/"), "org.ofono.Manager")
            modems = mgr.GetModems()                       # [(path, props), ...]
            path, mprops = None, {}
            for p, pr in modems:                           # prefer /ril_0
                if str(p) == MODEM:
                    path, mprops = str(p), pr
                    break
            if path is None and modems:                    # otherwise 1st available modem
                path, mprops = str(modems[0][0]), modems[0][1]
            if path is None:
                raise RuntimeError("no modem")

            powered = bool(mprops.get("Powered", False))
            online = bool(mprops.get("Online", False))
            # auto-repair: if the modem is not online, power it ourselves
            # (root on the system bus) and RETRY periodically -- the RIL may
            # refuse early at boot then accept later. Without retry we waited
            # passively for the modem to come up on its own (sometimes several minutes).
            if (not powered or not online) and waited >= next_power:
                try:
                    m = dbus.Interface(bus.get_object("org.ofono", path), "org.ofono.Modem")
                    if not powered:
                        m.SetProperty("Powered", dbus.Boolean(True), timeout=25)
                    if not online:
                        m.SetProperty("Online", dbus.Boolean(True), timeout=25)
                    say(f"   [oFono] modem {path}: power-on requested by the daemon")
                except Exception as e:
                    say(f"   [oFono] power-on failed ({e}) -- retry later")
                next_power = waited + 30

            sm = dbus.Interface(bus.get_object("org.ofono", path), "org.ofono.SimManager")
            sp = sm.GetProperties()
            present = bool(sp.get("Present", True))
            imsi = str(sp.get("SubscriberIdentity", "") or "")
            if present and imsi:
                globals()["MODEM"] = path
                say(f"   [oFono] ready after {waited:.0f}s (modem {path}, SIM read)")
                return
            if not powered:
                last = "modem not powered yet"
            elif not online:
                last = "modem not online yet"
            elif not present:
                last = "SIM absent/locked"
            else:
                last = "IMSI not read yet"
        except dbus.exceptions.DBusException as e:
            nm = ""
            try:
                nm = e.get_dbus_name() or ""
            except Exception:
                pass
            last = (nm.rsplit(".", 1)[-1] or str(e)) + " (oFono not ready yet)"
        except Exception as e:
            last = str(e)

        if timeout is not None and waited >= timeout:
            fail(f"oFono/SIM unavailable after {timeout:.0f}s -- {last}")
        # sparse log: on every state change, then 10s, 30s, 1, 2, 5 min,
        # then one line every 15 min (an absent SIM can last for days)
        if last != prev_last or waited >= next_log:
            say(f"   [oFono] waiting for the SIM... ({last}, {waited:.0f}s)")
            prev_last = last
            while next_log <= waited:
                next_log = next(sched, next_log + 900)
        if last.startswith("SIM absent") and waited > 30 and not hinted:
            say("   [oFono] no SIM detected: check that it is properly inserted. "
                "A SIM reinserted while the phone is on is often only seen after a reboot.")
            hinted = True
        i += 1
        time.sleep(2)


def resolve_epdg(timeout=120):
    """Resolve the ePDG, retrying while DNS/WiFi is not ready (cold boot).
    Avoids a 'Name or service not known' crash right after power-on."""
    t0 = time.time()
    while True:
        try:
            return socket.gethostbyname(EPDG)
        except OSError as e:
            if time.time() - t0 >= timeout:
                fail(f"ePDG resolution failed after {timeout:.0f}s ({EPDG}): {e}")
            say(f"   [dns] {EPDG} not resolved yet -- retry in 3s")
            time.sleep(3)


class Sim:
    def __init__(self):
        self.bus = dbus.SystemBus()
        mgr = dbus.Interface(self.bus.get_object("org.ofono", MODEM), "org.ofono.SimManager")
        props = mgr.GetProperties()
        self.imsi = str(props.get("SubscriberIdentity", ""))
        global SIM_IMSI, SIM_OBJ, MCC, MNC, EPDG
        SIM_IMSI = self.imsi
        register_secret(self.imsi, "<IMSI>")
        SIM_OBJ = self
        if not self.imsi:
            fail("IMSI not found (SIM absent or locked?)")
        # MCC/MNC from the SIM (HPLMN) -> makes the code multi-operator
        mcc = str(props.get("MobileCountryCode", "") or "")
        mnc = str(props.get("MobileNetworkCode", "") or "")
        if mcc and mnc:
            # 3GPP domains: MNC on 3 digits (mnc020), MCC on 3 (mcc208)
            MCC, MNC = mcc, mnc.zfill(3)
            EPDG = f"epdg.epc.mnc{MNC}.mcc{MCC}.pub.3gppnetwork.org"
            say(f"   operator: MCC={MCC} MNC={MNC}  ePDG={EPDG}")
        self.app = None
        if not self._resolve_app():
            fail("USIM application not found")

    def _resolve_app(self):
        """(Re)discover the USimApplication object path (Type=Umts).
        oFono may re-enumerate it along the way: we must be able to
        refresh it, otherwise a later re-auth fails on a stale path."""
        try:
            auth = dbus.Interface(self.bus.get_object("org.ofono", MODEM),
                                  "org.ofono.SimAuthentication")
            for path, p in auth.GetApplications().items():
                if str(p.get("Type", "")) == "Umts":
                    self.app = str(path)
                    return self.app
        except dbus.DBusException as e:
            say(f"   [sim] GetApplications failed: {e.get_dbus_name()}")
        return None

    def nai(self):
        return f"0{self.imsi}@nai.epc.mnc{MNC}.mcc{MCC}.3gppnetwork.org"

    def umts_auth(self, rand, autn):
        arr = lambda b: dbus.Array([dbus.Byte(x) for x in b], signature="y")

        def _call():
            usim = dbus.Interface(self.bus.get_object("org.ofono", self.app),
                                  "org.ofono.USimApplication")
            return usim.UmtsAuthenticate(arr(rand), arr(autn), timeout=30)

        try:
            reply = _call()
        except dbus.DBusException as e:
            # The USIM object may have vanished/changed (oFono re-enumerates): this
            # is the cause of the re-REGISTER that died around ~10 min ('UmtsAuthenticate
            # doesn't exist'). We re-discover the path and retry ONCE
            # rather than giving up (which rebuilt the whole tunnel).
            say(f"   [sim] UmtsAuthenticate failed ({e.get_dbus_name()}) -> re-discovering USIM")
            if self._resolve_app():
                reply = _call()
            else:
                raise
        out = {}
        items = reply if isinstance(reply, (list, dbus.Array)) else [reply]
        for d in items:
            for k, v in dict(d).items():
                out[str(k)] = bytes(bytearray(v))
        return out


# ---------------------------------------------------------------- IKE helpers
def payload(nxt, body, critical=0):
    return struct.pack("!BBH", nxt, critical, 4 + len(body)) + body


def chain(items):
    """items = [(type, body), ...] -> (type of the first, chained bytes)"""
    out = b""
    for i, (t, body) in enumerate(items):
        nxt = items[i + 1][0] if i + 1 < len(items) else 0
        out += payload(nxt, body)
    return (items[0][0] if items else 0), out


def transform(ttype, tid, keylen=None, last=False):
    attrs = struct.pack("!HH", 0x800E, keylen) if keylen else b""
    return struct.pack("!BBHBBH", 0 if last else 3, 0, 8 + len(attrs), ttype, 0, tid) + attrs


def proposal(num, proto, spi, specs, last=True):
    tb = b"".join(transform(t, i, k, last=(n == len(specs) - 1)) for n, (t, i, k) in enumerate(specs))
    return struct.pack("!BBHBBBB", 0 if last else 2, 0, 8 + len(spi) + len(tb), num, proto, len(spi), len(specs)) + spi + tb


def notify(ntype, data=b"", proto=0, spi=b""):
    return struct.pack("!BBH", proto, len(spi), ntype) + spi + data


def parse_payloads(first, data):
    out, t, off = [], first, 0
    while t and off + 4 <= len(data):
        nxt, _, plen = struct.unpack("!BBH", data[off:off + 4])
        if plen < 4:
            break
        out.append((t, data[off + 4:off + plen]))
        t, off = nxt, off + plen
    return out


def prf(key, data):
    return hmac.new(key, data, hashlib.sha256).digest()


def prf_plus(key, seed, length):
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = prf(key, t + seed + bytes([i]))
        out += t
        i += 1
    return out[:length]


def describe(payloads):
    for t, body in payloads:
        if t == NOTIFY:
            ntype = struct.unpack("!H", body[2:4])[0]
            say(f"   Notify {NOTIFY_NAMES.get(ntype, ntype)}")
        else:
            say(f"   {PNAMES.get(t, t)} ({len(body)} bytes)")


# ---------------------------------------------------------------- IKE session
class Ike:
    def __init__(self, ip):
        self.ip = ip
        self.port = 500
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("0.0.0.0", 0))
        self.sock.settimeout(5)
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.connect((ip, 500))
        self.local_ip = probe.getsockname()[0]
        probe.close()
        self.spi_i = os.urandom(8)
        self.spi_r = b"\0" * 8
        self.msg_id = 0

    def send_recv(self, pkt, tries=3):
        marker = b"\0\0\0\0" if self.port == 4500 else b""
        for n in range(tries):
            self.sock.sendto(marker + pkt, (self.ip, self.port))
            try:
                while True:
                    data, src = self.sock.recvfrom(65535)
                    if src[0] != self.ip:
                        continue
                    if marker and data.startswith(marker):
                        data = data[4:]
                    if len(data) >= 28 and data[:8] == self.spi_i:
                        # (exchange, flags, msg_id) of the returned packet -- diagnostic only
                        self.last_hdr = (data[18], data[19], struct.unpack("!I", data[20:24])[0])
                        return data
            except socket.timeout:
                say(f"   no response (attempt {n + 1}/{tries})")
        fail("the ePDG no longer responds")

    def header(self, nxt, exch, length, flags=0x08):
        return struct.pack("!8s8sBBBBII", self.spi_i, self.spi_r, nxt, 0x20, exch, flags, self.msg_id, length)

    # ---- IKE_SA_INIT
    def sa_init(self):
        self.x = secrets.randbits(512) | 1
        gx = pow(2, self.x, P14).to_bytes(256, "big")
        self.ni = os.urandom(32)
        laddr, lport = self.local_ip, self.sock.getsockname()[1]
        nat_src = hashlib.sha1(self.spi_i + b"\0" * 8 + socket.inet_aton(laddr) + struct.pack("!H", lport)).digest()
        nat_dst = hashlib.sha1(self.spi_i + b"\0" * 8 + socket.inet_aton(self.ip) + struct.pack("!H", 500)).digest()
        sa = proposal(1, 1, b"", [(1, 12, 256), (2, 5, None), (3, 12, None), (4, 14, None)])
        first, body = chain([(SA, sa), (KE, struct.pack("!HH", 14, 0) + gx), (NONCE, self.ni),
                             (NOTIFY, notify(16388, nat_src)), (NOTIFY, notify(16389, nat_dst))])
        pkt = self.header(first, 34, 28 + len(body)) + body
        self.init_req = pkt
        resp = self.send_recv(pkt)
        self.init_resp = resp
        self.spi_r = resp[8:16]
        nxt = resp[16]
        pls = parse_payloads(nxt, resp[28:])
        gy = nr = None
        nat = False
        for t, b in pls:
            if t == KE:
                gy = int.from_bytes(b[4:], "big")
            elif t == NONCE:
                nr = b
            elif t == NOTIFY:
                ntype = struct.unpack("!H", b[2:4])[0]
                if ntype in (14, 17, 7):
                    describe(pls)
                    fail(f"IKE_SA_INIT refused: {NOTIFY_NAMES.get(ntype)}")
                if ntype == 16389:  # hash of OUR address as seen by the ePDG
                    nat = nat or (b[4:] != nat_src)
        if gy is None or nr is None:
            describe(pls)
            fail("incomplete IKE_SA_INIT response")
        self.nr = nr
        shared = pow(gy, self.x, P14).to_bytes(256, "big")
        skeyseed = prf(self.ni + nr, shared)
        keys = prf_plus(skeyseed, self.ni + nr + self.spi_i + self.spi_r, 32 * 7)
        (self.sk_d, self.sk_ai, self.sk_ar, self.sk_ei, self.sk_er,
         self.sk_pi, self.sk_pr) = [keys[i * 32:(i + 1) * 32] for i in range(7)]
        self.port = 4500  # NAT-T: switch to 4500 (allowed by RFC 7296 2.23)
        say(f"   IKE_SA_INIT OK (NAT detected: {'yes' if nat else 'no'}), switching to port 4500")

    # ---- encrypted messages
    def encrypted(self, exch, items):
        self.msg_id += 1
        first, plain = chain(items)
        padlen = (16 - (len(plain) + 1) % 16) % 16
        plain += b"\0" * padlen + bytes([padlen])
        iv = os.urandom(16)
        enc = Cipher(algorithms.AES(self.sk_ei), modes.CBC(iv)).encryptor()
        ct = enc.update(plain) + enc.finalize()
        sk_len = 4 + 16 + len(ct) + 16
        hdr = self.header(SK, exch, 28 + sk_len)
        msg = hdr + struct.pack("!BBH", first, 0, sk_len) + iv + ct
        msg += hmac.new(self.sk_ai, msg, hashlib.sha256).digest()[:16]
        resp = self.send_recv(msg)
        return self.decrypt(resp)

    def decrypt(self, resp):
        nxt = resp[16]
        if nxt != SK:
            pls = parse_payloads(nxt, resp[28:])
            describe(pls)
            fail("unexpected unencrypted response")
        first, _, sk_len = struct.unpack("!BBH", resp[28:32])
        icv = resp[-16:]
        if hmac.new(self.sk_ar, resp[:-16], hashlib.sha256).digest()[:16] != icv:
            fail("response integrity check failed")
        iv = resp[32:48]
        ct = resp[48:-16]
        dec = Cipher(algorithms.AES(self.sk_er), modes.CBC(iv)).decryptor()
        plain = dec.update(ct) + dec.finalize()
        plain = plain[:len(plain) - plain[-1] - 1]
        return parse_payloads(first, plain)


# ---------------------------------------------------------------- EAP-AKA
def eap_attrs(data):
    out, off = {}, 0
    while off + 2 <= len(data):
        t, l = data[off], data[off + 1] * 4
        if l == 0:
            break
        out[t] = data[off + 2:off + l]
        off += l
    return out


def eap_aka_identity_response(ident, identity):
    idb = identity.encode()
    padded = idb + b"\0" * ((4 - len(idb) % 4) % 4)
    attr = struct.pack("!BBH", 14, (4 + len(padded)) // 4, len(idb)) + padded
    body = struct.pack("!BBH", 23, 5, 0) + attr
    return struct.pack("!BBH", 2, ident, 4 + len(body)) + body


# ---------------------------------------------------------------- EAP-AKA: keys (RFC 4187 §7)
def _rotl(v, n):
    return ((v << n) | (v >> (32 - n))) & 0xffffffff


def sha1_block(block20):
    """Single-block SHA-1 compression (FIPS 186-2 G), without length padding."""
    H = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
    blk = block20 + b"\x00" * (64 - len(block20))
    w = list(struct.unpack(">16I", blk))
    for i in range(16, 80):
        w.append(_rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1))
    a, b, c, d, e = H
    for i in range(80):
        if i < 20:
            f = (b & c) | ((~b & 0xffffffff) & d); k = 0x5A827999
        elif i < 40:
            f = b ^ c ^ d; k = 0x6ED9EBA1
        elif i < 60:
            f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC
        else:
            f = b ^ c ^ d; k = 0xCA62C1D6
        t = (_rotl(a, 5) + f + e + k + w[i]) & 0xffffffff
        e = d; d = c; c = _rotl(b, 30); b = a; a = t
    return struct.pack(">5I", (H[0] + a) & 0xffffffff, (H[1] + b) & 0xffffffff,
                       (H[2] + c) & 0xffffffff, (H[3] + d) & 0xffffffff, (H[4] + e) & 0xffffffff)


def fips186_2_prf(seed, xlen):
    xkey = bytearray(seed)
    out = b""
    while len(out) < xlen:
        w = sha1_block(bytes(xkey))
        out += w
        v = (1 + int.from_bytes(xkey, "big") + int.from_bytes(w, "big")) & ((1 << 160) - 1)
        xkey = bytearray(v.to_bytes(20, "big"))
    return out[:xlen]


def eap_aka_keys(identity, ik, ck):
    """Returns (k_encr, k_aut, msk, emsk)."""
    mk = hashlib.sha1(identity.encode() + ik + ck).digest()
    o = fips186_2_prf(mk, 160)
    return o[0:16], o[16:32], o[32:96], o[96:160]


def at_res(res):
    pad = (-len(res)) % 4
    val = res + b"\x00" * pad
    return struct.pack("!BBH", 3, (4 + len(val)) // 4, len(res) * 8) + val


def eap_aka_challenge_response(ident, res, k_aut):
    at_mac = struct.pack("!BBH", 11, 5, 0) + b"\x00" * 16   # MAC zeroed for the computation
    body = struct.pack("!BBH", 23, 1, 0) + at_res(res) + at_mac   # type 23, subtype 1 (Challenge)
    pkt = struct.pack("!BBH", 2, ident, 4 + len(body)) + body     # EAP Response
    mac = hmac.new(k_aut, pkt, hashlib.sha1).digest()[:16]
    return pkt[:-16] + mac


def find_eap(pls):
    return next((b for t, b in pls if t == EAP), None)


def find_payload(pls, ptype):
    return next((b for t, b in pls if t == ptype), None)


# ---------------------------------------------------------------- IKE AUTH (MSK) + CHILD_SA
def compute_auth(shared_key, signed_octets):
    inner = prf(shared_key, b"Key Pad for IKEv2")
    return prf(inner, signed_octets)


CFG_NAMES = {1: "IP4-inner", 3: "DNS4", 8: "IP6-inner", 10: "DNS6",
             20: "P-CSCF(IP4)", 21: "P-CSCF(IP6)"}


def parse_cp(cp):
    """CFG payload -> dict {type: [values]}"""
    out = {}
    if not cp or len(cp) < 4:
        return out
    off = 4  # CFG type (1) + reserved (3)
    while off + 4 <= len(cp):
        atype = struct.unpack("!H", cp[off:off + 2])[0] & 0x7fff
        alen = struct.unpack("!H", cp[off + 2:off + 4])[0]
        val = cp[off + 4:off + 4 + alen]
        out.setdefault(atype, []).append(val)
        off += 4 + alen
    return out


ENCR_NAMES = {12: "AES-CBC", 20: "AES-GCM-16"}
INTEG_NAMES = {2: "HMAC-SHA1-96", 5: "AES-XCBC-96", 12: "HMAC-SHA256-128",
               13: "HMAC-SHA384-192", 14: "HMAC-SHA512-256"}
INTEG_KEYLEN = {2: 20, 5: 16, 12: 32, 13: 48, 14: 64}


def parse_sa_esp(sa):
    """Returns (spi_resp, encr_id, encr_keylen_bytes, integ_id)."""
    # first proposal
    _, _, plen, num, proto, spisize, ntrans = struct.unpack("!BBHBBBB", sa[:8])
    spi = sa[8:8 + spisize]
    off = 8 + spisize
    encr_id = encr_kl = integ_id = None
    for _ in range(ntrans):
        last, _, tlen, ttype, _, tid = struct.unpack("!BBHBBH", sa[off:off + 8])
        if ttype == 1:
            encr_id = tid
            if tlen > 8:
                encr_kl = struct.unpack("!H", sa[off + 10:off + 12])[0] // 8
        elif ttype == 3:
            integ_id = tid
        off += tlen
    return spi, encr_id, encr_kl, integ_id


# ================================================================ D-Bus service
VOWIFI_BUS_NAME = "org.vowifi.Engine"
VOWIFI_OBJ_PATH = "/org/vowifi/Engine"
VOWIFI_IFACE = "org.vowifi.Engine1"


def _ensure_session_bus_addr():
    """Point root at phablet's session bus if it is not already set.
    The session bus (per-user) is where Telepathy lives: no writable
    rootfs nor system policy file required."""
    if os.environ.get("DBUS_SESSION_BUS_ADDRESS"):
        return
    try:
        import pwd
        uid = pwd.getpwnam("phablet").pw_uid
    except Exception:
        uid = os.environ.get("SUDO_UID") or 32011
    path = f"/run/user/{uid}/bus"
    os.environ["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={path}"
    say(f"   DBUS_SESSION_BUS_ADDRESS = unix:path={path}")


def run_dbus():
    """Expose the engine on D-Bus (methods + signals). The engine runs in a
    background thread; the GLib loop serves the D-Bus calls. Run as root:
        sudo -E python3 vowifi_daemon.py --dbus
    Default: SESSION bus (Telepathy's, no rootfs write required).
    VOWIFI_DBUS_BUS=system -> system bus (then provide a policy file)."""
    import dbus
    import dbus.service
    import dbus.bus
    from dbus.mainloop.glib import DBusGMainLoop
    from gi.repository import GLib

    # IMPORTANT: the GLib loop is NOT installed as the default loop.
    # Only the service connection uses it. This way the oFono reads (synchronous
    # SystemBus, in the engine thread) keep the classic blocking dispatch
    # and are not captured by the GLib loop -> no more NoReply deadlock.
    # RESILIENCE: kill any old daemon BEFORE requesting the D-Bus name, otherwise
    # the old one keeps 'org.vowifi.Engine' and the app keeps talking to it (it
    # lacks the recent methods -> "SetMute is not a valid method").
    _kill_rivals()

    glib_ml = DBusGMainLoop()
    bus_kind = os.environ.get("VOWIFI_DBUS_BUS", "session")
    addr = None
    try:
        if bus_kind == "system":
            say("   [dbus] connecting to the system bus...")
            bus = dbus.bus.BusConnection(dbus.bus.BusConnection.TYPE_SYSTEM, mainloop=glib_ml)
        else:
            _ensure_session_bus_addr()
            addr = os.environ.get("DBUS_SESSION_BUS_ADDRESS")
            say(f"   [dbus] connecting to the session bus: {addr}")
            bus = dbus.bus.BusConnection(addr, mainloop=glib_ml)
        say(f"   [dbus] connected, unique name = {bus.get_unique_name()}")
        say(f"   [dbus] requesting name {VOWIFI_BUS_NAME} (replacement mode)...")
        # replace_existing + allow_replacement: take over the name even if an
        # old daemon is still around; do_not_queue: don't stay queued.
        busname = dbus.service.BusName(VOWIFI_BUS_NAME, bus,
                                       allow_replacement=True,
                                       replace_existing=True,
                                       do_not_queue=True)
        say("   [dbus] name acquired")
    except dbus.DBusException as e:
        say(f"   !! D-Bus setup failed on {bus_kind} ({addr}): "
            f"{e.get_dbus_name()} {e.get_dbus_message()}")
        say("   Hint: from a 'phablet' terminal (not sudo) get the real address:")
        say("     echo $DBUS_SESSION_BUS_ADDRESS")
        say("     (or: systemctl --user show-environment | grep DBUS)")
        say("   then relaunch with:  DBUS_SESSION_BUS_ADDRESS='...' sudo -E python3 ... --dbus")
        return
    loop = GLib.MainLoop()

    class VowifiService(dbus.service.Object):
        def __init__(self):
            super().__init__(busname, VOWIFI_OBJ_PATH)
            self.engine = VowifiEngine(DbusListener(self))

        # -------- methods (control surface) --------
        @dbus.service.method(VOWIFI_IFACE, in_signature="", out_signature="s")
        def GetState(self):
            try:
                return self.engine.get_state()
            except Exception:
                return State.IDLE

        @dbus.service.method(VOWIFI_IFACE, in_signature="", out_signature="")
        def Answer(self):
            self.engine.answer()

        @dbus.service.method(VOWIFI_IFACE, in_signature="", out_signature="")
        def Reject(self):
            self.engine.reject()

        @dbus.service.method(VOWIFI_IFACE, in_signature="", out_signature="")
        def Hangup(self):
            self.engine.hangup()

        @dbus.service.method(VOWIFI_IFACE, in_signature="ss", out_signature="b")
        def SendSms(self, to, text):
            return bool(self.engine.send_sms(str(to), str(text)))

        @dbus.service.method(VOWIFI_IFACE, in_signature="", out_signature="b")
        def Deregister(self):
            return bool(self.engine.deregister())

        @dbus.service.method(VOWIFI_IFACE, in_signature="s", out_signature="b")
        def Dial(self, number):
            return bool(self.engine.dial(str(number)))

        @dbus.service.method(VOWIFI_IFACE, in_signature="s", out_signature="b")
        def SendDtmf(self, digits):
            return bool(self.engine.send_dtmf(str(digits)))

        @dbus.service.method(VOWIFI_IFACE, in_signature="b", out_signature="b")
        def SetMute(self, on):
            return bool(self.engine.set_mute(bool(on)))

        @dbus.service.method(VOWIFI_IFACE, in_signature="s", out_signature="b")
        def SetAudioRoute(self, route):
            return bool(self.engine.set_audio_route(str(route)))

        @dbus.service.method(VOWIFI_IFACE, in_signature="i", out_signature="b")
        def SetVolume(self, pct):
            return bool(self.engine.set_volume(int(pct)))

        # -------- signals (events, mapped to Telepathy) --------
        @dbus.service.signal(VOWIFI_IFACE, signature="ss")
        def IncomingCall(self, number, call_id):
            pass

        @dbus.service.signal(VOWIFI_IFACE, signature="bs")
        def RegistrationChanged(self, registered, identity):
            pass

        @dbus.service.signal(VOWIFI_IFACE, signature="ss")
        def CallStateChanged(self, call_id, state):
            pass

        @dbus.service.signal(VOWIFI_IFACE, signature="ss")
        def SmsReceived(self, sender, text):
            pass

        @dbus.service.signal(VOWIFI_IFACE, signature="bs")
        def BearerChanged(self, up, ip):
            pass

        @dbus.service.signal(VOWIFI_IFACE, signature="s")
        def StateChanged(self, state):
            pass

    svc = VowifiService()
    say(f"   D-Bus service [{bus_kind}]: {VOWIFI_BUS_NAME} {VOWIFI_OBJ_PATH} ({VOWIFI_IFACE})")
    svc.engine.run_in_thread()   # bring-up (SIM/tunnel/registration) in the background
    try:
        loop.run()
    except KeyboardInterrupt:
        say("interrupted")


def _kill_rivals():
    """RESILIENCE -- single instance.
    Terminate any other vowifi_daemon.py process still alive: two daemons
    sharing the same SIM/IMSI steal each other's IPsec SAs and IMS registration
    (duplicate bindings -> incoming calls lost). Keep only
    this process (and its possible parent, e.g. a wrapper/launcher)."""
    me, parent = os.getpid(), os.getppid()
    try:
        out = subprocess.run(["pgrep", "-f", "vowifi_daemon.py"],
                             capture_output=True, text=True, timeout=5).stdout
    except Exception as e:
        say(f"   [resilience] pgrep unavailable ({e}) -- no single-instance check")
        return
    rivals = []
    for line in out.split():
        try:
            pid = int(line)
        except ValueError:
            continue
        if pid in (me, parent):
            continue
        rivals.append(pid)
    for pid in rivals:
        try:
            os.kill(pid, signal.SIGTERM)
            say(f"   [resilience] rival instance pid={pid} terminated (SIGTERM)")
        except ProcessLookupError:
            pass
        except PermissionError:
            say(f"   [resilience] pid={pid} not killable (permissions) -- ignored")
        except Exception as e:
            say(f"   [resilience] failed to kill pid={pid}: {e}")
    if rivals:
        time.sleep(1.0)   # let rivals release xfrm/sockets before we bring up the tunnel


def main(engine=None):
    _kill_rivals()
    say("1/8 Reading the SIM via oFono")
    wait_for_sim_ready()          # wait for oFono+SIM (fixes the boot race)
    sim = Sim()
    say(f"   SIM OK ({sim.app.split('/')[-1][:10]}...)")

    say(f"2/8 Resolving the ePDG {EPDG}")
    ip = resolve_epdg()           # retry if DNS/WiFi not ready yet
    say(f"   -> {ip}")
    ike = Ike(ip)

    say("3/8 IKE_SA_INIT")
    ike.sa_init()

    say("4/8 IKE_AUTH: EAP-AKA identity")
    idi = struct.pack("!BBH", 3, 0, 0) + sim.nai().encode()
    idr = struct.pack("!BBH", 2, 0, 0) + APN.encode()
    cp_req = struct.pack("!BBH", 1, 0, 0) + b"".join(struct.pack("!HH", a, 0) for a in (1, 3, 8, 10, 20, 21))
    esp_spi = os.urandom(4)
    child = proposal(1, 3, esp_spi, [(1, 12, 128), (1, 12, 256), (3, 2, None), (3, 12, None), (5, 0, None)])
    ts4 = struct.pack("!BBHHH", 7, 0, 16, 0, 65535) + socket.inet_aton("0.0.0.0") + socket.inet_aton("255.255.255.255")
    ts6 = struct.pack("!BBHHH", 8, 0, 40, 0, 65535) + b"\0" * 16 + b"\xff" * 16
    ts = struct.pack("!BBBB", 2, 0, 0, 0) + ts4 + ts6
    pls = ike.encrypted(35, [(IDI, idi), (IDR, idr), (CP, cp_req), (SA, child), (TSI, ts), (TSR, ts)])

    idr_body = find_payload(pls, IDR)   # to verify the ePDG AUTH

    # ---- EAP loop
    ident = None
    res = ck = ik = None
    for _ in range(4):
        eap = find_eap(pls)
        if eap is None:
            describe(pls); fail("no EAP message")
        code, ident = eap[0], eap[1]
        if code == 4:
            fail("EAP-Failure before the challenge")
        if code != 1 or eap[4] != 23:
            fail(f"unexpected EAP (code {code})")
        subtype = eap[5]
        attrs = eap_attrs(eap[8:])
        if subtype == 5:
            say("   identity requested again, sending")
            pls = ike.encrypted(35, [(EAP, eap_aka_identity_response(ident, sim.nai()))]); continue
        if subtype == 1:
            rand, autn = attrs.get(1, b"")[2:18], attrs.get(2, b"")[2:18]
            if len(rand) != 16 or len(autn) != 16:
                fail("incomplete challenge")
            say("5/8 Challenge received, computing on the SIM")
            r = sim.umts_auth(rand, autn)
            if "AUTS" in r and "RES" not in r:
                fail("resynchronization (AUTS) required - not handled")
            res, ck, ik = r.get("RES"), r.get("CK"), r.get("IK")
            if not (res and ck and ik):
                fail(f"incomplete SIM response: {list(r.keys())}")
            say(f"   SIM OK: RES {len(res)} B")
            break
        fail(f"unexpected subtype: {subtype}")
    else:
        fail("too many exchanges before the challenge")

    say("6/8 EAP-AKA response and EAP-Success")
    k_encr, k_aut, msk, emsk = eap_aka_keys(sim.nai(), ik, ck)
    pls = ike.encrypted(35, [(EAP, eap_aka_challenge_response(ident, res, k_aut))])
    for _ in range(3):
        eap = find_eap(pls)
        if eap is None:
            describe(pls); fail("no EAP response after the challenge")
        if eap[0] == 3:
            say("   EAP-Success")
            break
        if eap[0] == 4:
            fail("EAP-Failure (MAC/RES rejected)")
        if eap[0] == 1 and len(eap) > 5 and eap[4] == 23 and eap[5] == 12:
            say("   AKA-Notification, acknowledging")
            pls = ike.encrypted(35, [(EAP, struct.pack("!BBH", 2, eap[1], 8) + struct.pack("!BBH", 23, 12, 0))]); continue
        fail(f"unexpected EAP after the challenge (code {eap[0]})")
    else:
        fail("no EAP-Success")

    say("7/8 Final IKE_AUTH: AUTH payload (from the MSK)")
    signed_i = ike.init_req + ike.nr + prf(ike.sk_pi, idi)
    auth_i = compute_auth(msk, signed_i)
    auth_payload = struct.pack("!B3x", 2) + auth_i   # method 2 = Shared Key MIC
    pls = ike.encrypted(35, [(AUTH, auth_payload)])

    # possible errors
    for t, b in pls:
        if t == NOTIFY:
            nt = struct.unpack("!H", b[2:4])[0]
            if nt < 16384:
                describe(pls); fail(f"the ePDG refused: {NOTIFY_NAMES.get(nt, nt)}")

    # verify the ePDG AUTH (optional)
    auth_r = find_payload(pls, AUTH)
    if auth_r and idr_body:
        signed_r = ike.init_resp + ike.ni + prf(ike.sk_pr, idr_body)
        ok = compute_auth(msk, signed_r) == auth_r[4:4 + 32]
        say(f"   ePDG AUTH: {'verified' if ok else 'NOT verified (info)'}")

    say("8/8 Tunnel negotiated: configuration and CHILD_SA")
    cfg = parse_cp(find_payload(pls, CP))
    inner_ip = None
    for atype, vals in cfg.items():
        for val in vals:
            if atype in (1, 3, 20) and len(val) == 4:
                txt = socket.inet_ntoa(val)
            elif atype in (10, 21) and len(val) == 16:
                txt = socket.inet_ntop(socket.AF_INET6, val)
            elif atype == 8 and len(val) >= 16:   # INTERNAL_IP6_ADDRESS (16 + prefix)
                txt = socket.inet_ntop(socket.AF_INET6, val[:16]) + (f"/{val[16]}" if len(val) > 16 else "")
            else:
                txt = val.hex()
            say(f"   {CFG_NAMES.get(atype, atype)} = {txt}")
            if atype == 1 and len(val) == 4:
                inner_ip = ("ip4", socket.inet_ntoa(val))
            elif atype == 8 and len(val) >= 16 and inner_ip is None:
                inner_ip = ("ip6", socket.inet_ntop(socket.AF_INET6, val[:16]))
    sa_r = find_payload(pls, SA)
    if not (inner_ip and sa_r):
        describe(pls); fail("no inner IP or CHILD_SA in the response")
    spi_r, encr_id, encr_kl, integ_id = parse_sa_esp(sa_r)
    if encr_kl is None:
        encr_kl = 16
    ak = INTEG_KEYLEN.get(integ_id, 20)
    say(f"   inner IP assigned ({inner_ip[0]}): {inner_ip[1]}")
    say(f"   ESP selected: {ENCR_NAMES.get(encr_id, encr_id)}-{encr_kl*8} / {INTEG_NAMES.get(integ_id, integ_id)}")
    say(f"   ESP SPI: us=0x{esp_spi.hex()}  ePDG=0x{spi_r.hex()}")

    # KEYMAT = prf+(SK_d, Ni | Nr) -> encr_i, integ_i, encr_r, integ_r
    need = 2 * (encr_kl + ak)
    km = prf_plus(ike.sk_d, ike.ni + ike.nr, need)
    encr_i, integ_i = km[0:encr_kl], km[encr_kl:encr_kl + ak]
    encr_r, integ_r = km[encr_kl + ak:2 * encr_kl + ak], km[2 * encr_kl + ak:]
    say(f"   KEYMAT derived: {need} bytes")

    # Inner-addressing family selector (#21). The ePDG assigns either an inner
    # IPv6 IP (Bouygues, Orange...) or IPv4 (common elsewhere). The whole
    # downstream data plane (XFRM, routes, transport SA, SIP sockets, SDP and
    # SIP header formatting with [v6] brackets) is wired for IPv6 for now.
    fam = inner_ip[0]
    has_v4_pcscf = any(len(v) == 4 for v in cfg.get(20, []))
    has_v6_pcscf = any(len(v) == 16 for v in cfg.get(21, []))
    say(f"   [family] inner IP = {fam} ; P-CSCF offered: "
        f"IPv6={'yes' if has_v6_pcscf else 'no'} IPv4={'yes' if has_v4_pcscf else 'no'}")
    if fam == "ip6":
        install_tunnel(ike, ip, spi_r, esp_spi, encr_i, integ_i, encr_r, integ_r,
                       inner_ip[1], cfg, engine=engine)
    else:
        # IPv4 branch: detected and scoped, but the IPv4 data plane is
        # not yet implemented/validated. We stop cleanly with a clear
        # diagnostic rather than bringing up a half-tunnel that would break silently.
        fail("inner IPv4 detected: the tunnel negotiates, but the IPv4 data "
             "plane (XFRM/routes/SA/sockets/SDP/SIP headers) still has to be "
             "implemented and validated on an IPv4 operator. IPv6 path unchanged.")


# ---------------------------------------------------------------- Step 4: kernel
IF = "ipsec0"
IFID = "1"
_cleanup = []


def runip(args, check=True):
    cmd = ["ip"] + args
    r = subprocess.run(cmd, capture_output=True, text=True)
    tag = "OK" if r.returncode == 0 else f"ERR({r.returncode})"
    say(f"   [{tag}] ip {' '.join(args)}" + (f"  -> {r.stderr.strip()}" if r.stderr.strip() else ""))
    if check and r.returncode != 0:
        raise RuntimeError(f"ip {' '.join(args)} : {r.stderr.strip()}")
    return r


def cleanup():
    for args in reversed(_cleanup):
        subprocess.run(["ip"] + args, capture_output=True, text=True)


def install_tunnel(ike, epdg_v4, spi_out, spi_in, enc_o, auth_o, enc_i, auth_i, inner6, cfg,
                   engine=None):
    if os.geteuid() != 0:
        fail("this step must be run as root (sudo python3 ...)")
    atexit.register(cleanup)

    local_v4 = ike.local_ip
    lport = ike.sock.getsockname()[1]

    # keep the IKE socket open in ESP-in-UDP encapsulation mode (to receive the ESP)
    UDP_ENCAP, ESPINUDP = 100, 2
    try:
        ike.sock.setsockopt(socket.SOL_UDP, UDP_ENCAP, ESPINUDP)
        say("   IKE socket switched to ESP-in-UDP encapsulation")
    except OSError as e:
        say(f"   (UDP_ENCAP not applied: {e})")

    # physical interface toward the ePDG
    r = subprocess.run(["ip", "-o", "-4", "route", "get", epdg_v4], capture_output=True, text=True)
    dev = r.stdout.split("dev")[1].split()[0] if "dev" in r.stdout else "wlan0"
    say(f"   physical interface: {dev}  (local {local_v4}:{lport} -> ePDG {epdg_v4}:4500)")

    sx = lambda k: "0x" + k.hex()

    say("--- XFRM installation ---")
    # Clean up any residual state (previous run interrupted)
    subprocess.run(["ip", "link", "del", IF], capture_output=True, text=True)
    subprocess.run(["ip", "xfrm", "state", "flush"], capture_output=True, text=True)
    subprocess.run(["ip", "xfrm", "policy", "flush"], capture_output=True, text=True)
    # xfrm tunnel interface
    runip(["link", "add", IF, "type", "xfrm", "dev", dev, "if_id", IFID])
    _cleanup.append(["link", "del", IF])
    runip(["link", "set", IF, "up"])
    runip(["-6", "addr", "add", inner6 + "/128", "dev", IF])

    # ESP states (SA), tunnel mode, NAT-T
    # sel src ::/0 dst ::/0: forces inner_mode.family = IPv6 (IPv6-in-IPv4 tunnel),
    # otherwise inbound decapsulation reads an IPv4 header -> XfrmInStateModeError.
    runip(["xfrm", "state", "add", "src", local_v4, "dst", epdg_v4, "proto", "esp",
           "spi", hex(int.from_bytes(spi_out, "big")), "mode", "tunnel", "if_id", IFID,
           "enc", "cbc(aes)", sx(enc_o), "auth-trunc", "hmac(sha256)", sx(auth_o), "128",
           "encap", "espinudp", str(lport), "4500", "0.0.0.0",
           "sel", "src", "::/0", "dst", "::/0"])
    _cleanup.append(["xfrm", "state", "deleteall"])
    runip(["xfrm", "state", "add", "src", epdg_v4, "dst", local_v4, "proto", "esp",
           "spi", hex(int.from_bytes(spi_in, "big")), "mode", "tunnel", "if_id", IFID,
           "enc", "cbc(aes)", sx(enc_i), "auth-trunc", "hmac(sha256)", sx(auth_i), "128",
           "encap", "espinudp", "4500", str(lport), "0.0.0.0",
           "sel", "src", "::/0", "dst", "::/0"])

    # Policies (per if_id): all ipsec0 traffic goes through the tunnel
    for d in ("out", "in", "fwd"):
        s_src, s_dst = (local_v4, epdg_v4) if d == "out" else (epdg_v4, local_v4)
        runip(["-6", "xfrm", "policy", "add", "dir", d, "if_id", IFID,
               "tmpl", "src", s_src, "dst", s_dst, "proto", "esp", "mode", "tunnel"])
        _cleanup.append(["-6", "xfrm", "policy", "deleteall"])

    # Route the P-CSCFs through the tunnel
    pcscf = []
    for val in cfg.get(21, []):
        if len(val) == 16:
            a = socket.inet_ntop(socket.AF_INET6, val)
            pcscf.append(a)
            runip(["-6", "route", "add", a + "/128", "dev", IF, "src", inner6], check=False)

    say("--- Connectivity test inside the tunnel ---")
    if pcscf:
        tgt = pcscf[0]
        say(f"   ping6 of P-CSCF {tgt} via {IF}...")
        r = subprocess.run(["ping", "-6", "-c", "3", "-W", "3", "-I", inner6, tgt],
                           capture_output=True, text=True)
        say("   " + (r.stdout.strip().replace(chr(10), chr(10) + "   ") or r.stderr.strip()))

    # SA statistics: inbound/outbound packets = proof the tunnel carries traffic
    st = subprocess.run(["ip", "-s", "xfrm", "state"], capture_output=True, text=True).stdout
    say("--- XFRM counters (excerpt) ---")
    for line in st.splitlines():
        if "bytes" in line or "packets" in line or "spi" in line.lower():
            say("   " + line.strip())

    say("")
    say("   ================  TUNNEL INSTALLED  ================")
    spi_out_hex = "0x%08x" % int.from_bytes(spi_out, "big")
    spi_in_hex = "0x%08x" % int.from_bytes(spi_in, "big")
    if pcscf:
        sip_401(inner6, pcscf, SIM_IMSI, spi_out_hex, spi_in_hex, ike=ike, epdg_v4=epdg_v4,
                engine=engine)
    say("")
    say("   The tunnel stays active. Ctrl+C to close and clean up.")
    try:
        while True:
            ike.sock.sendto(b"\xff", (epdg_v4, 4500))  # NAT-T keepalive
            __import__("time").sleep(_NAT_KEEPALIVE)
    except KeyboardInterrupt:
        say("   closing, cleaning up...")



# ---------------------------------------------------------------- Step 5: SIP / IMS
def sa_packets(spi_hex):
    """Number of packets processed by the SA with this SPI (or None)."""
    st = subprocess.run(["ip", "-s", "xfrm", "state"], capture_output=True, text=True).stdout
    for blk in st.split("\nsrc "):
        if spi_hex in blk:
            for line in blk.splitlines():
                line = line.strip()
                if line.endswith("(packets)") and "limit" not in line:
                    try:
                        return int(line.split(",")[1].strip().split("(")[0])
                    except Exception:
                        pass
    return None


def xfrm_stat():
    """Dict of /proc/net/xfrm_stat counters (XFRM drops named by the kernel)."""
    d = {}
    try:
        for ln in open("/proc/net/xfrm_stat"):
            p = ln.split()
            if len(p) == 2:
                d[p[0]] = int(p[1])
    except Exception:
        pass
    return d


def sip_parse(resp):
    text = resp.decode("utf-8", "replace")
    lines = text.split("\r\n")
    hdrs = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            hdrs.setdefault(k.strip().lower(), []).append(v.strip())
    return lines[0], hdrs


def build_register(inner6, lport, imsi, transport, with_secagree=True):
    home = f"ims.mnc{MNC}.mcc{MCC}.3gppnetwork.org"
    impi = f"{imsi}@{home}"
    impu = f"sip:{imsi}@{home}"
    uuid = secrets.token_hex(16)
    spi_c, spi_s = (secrets.randbits(31) | (1 << 30)), (secrets.randbits(31) | (1 << 30))
    h = [
        f"REGISTER sip:{home} SIP/2.0",
        f"Via: SIP/2.0/{transport} [{inner6}]:{lport};branch=z9hG4bK{secrets.token_hex(8)};rport",
        "Max-Forwards: 70",
        f"From: <{impu}>;tag={secrets.token_hex(6)}",
        f"To: <{impu}>",
        f"Call-ID: {secrets.token_hex(12)}",
        "CSeq: 1 REGISTER",
        f'Contact: <sip:{imsi}@[{inner6}]:{lport}>;+sip.instance="<urn:uuid:{uuid}>";+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel"',
        f'Authorization: Digest username="{impi}",realm="{home}",nonce="",uri="sip:{home}",response="",algorithm=AKAv1-MD5',
    ]
    if with_secagree:
        h += [
            f"Security-Client: ipsec-3gpp;alg=hmac-sha-1-96;ealg=aes-cbc;spi-c={spi_c};spi-s={spi_s};port-c=6000;port-s=6001",
            "Require: sec-agree",
            "Proxy-Require: sec-agree",
        ]
    h += [
        "Supported: path,gruu" + (",sec-agree" if with_secagree else ""),
        "P-Access-Network-Info: IEEE-802.11;i-wlan-node-id=000000000000",
        "Expires: 600000",
        "Content-Length: 0",
        "", "",
    ]
    return "\r\n".join(h).encode()



def parse_auth_params(value):
    """Split a Digest/Security-* style header into a dict key->value."""
    out = {}
    # split on , and ; while respecting quotes
    tok, cur, q = [], "", False
    for ch in value:
        if ch == '"':
            q = not q; cur += ch
        elif ch in ",;" and not q:
            tok.append(cur); cur = ""
        else:
            cur += ch
    tok.append(cur)
    for t in tok:
        if "=" in t:
            k, v = t.split("=", 1)
            out[k.strip().lower()] = v.strip().strip('"')
    return out


def compute_digest_aka(username, realm, res_bytes, nonce, uri, method, nc, cnonce, qop):
    """Digest-AKAv1-MD5 response (RFC 3310): the password is RES (raw bytes)."""
    import hashlib
    a1 = username.encode() + b":" + realm.encode() + b":" + res_bytes
    ha1 = hashlib.md5(a1).hexdigest()
    ha2 = hashlib.md5(f"{method}:{uri}".encode()).hexdigest()
    resp = hashlib.md5(f"{ha1}:{nonce}:{nc}:{cnonce}:{qop}:{ha2}".encode()).hexdigest()
    return resp


def install_sip_sas(inner6, pcscf, ue, srv, ck, ik):
    """Bring up the 4 transport IPsec SAs UE<->P-CSCF (TS 33.203) + if_id 0 policies.

    ue  = {spi_c, spi_s, port_c, port_s}  (our SPIs/ports, announced in Security-Client)
    srv = {spi_c, spi_s, port_c, port_s}  (the P-CSCF's, received in Security-Server)
    Keys: encryption = CK (aes-cbc-128); integrity = IK||0000 (hmac-sha-1-96, 20B).
    """
    sx = lambda k: "0x" + k.hex()
    ik_esp = ik + b"\x00\x00\x00\x00"          # 160 bits for HMAC-SHA-1-96
    ck_esp = ck                                 # 128 bits for AES-CBC
    ek, ak = sx(ck_esp), sx(ik_esp)
    enc = ["enc", "cbc(aes)", ek]
    auth = ["auth-trunc", "hmac(sha1)", ak, "96"]

    puc, pus = ue["port_c"], ue["port_s"]       # UE ports (client/server)
    ppc, pps = srv["port_c"], srv["port_s"]     # P-CSCF ports (client/server)

    # (name, src, dst, spi, reqid, sport, dport)  -- UDP selectors with ports
    sas = [
        ("OUT1 req UE",  inner6, pcscf, srv["spi_s"], 0x211, puc, pps),  # UE:puc -> P-CSCF:pps
        ("IN2  rsp UE",  pcscf, inner6, ue["spi_c"],  0x212, pps, puc),  # P-CSCF:pps -> UE:puc
        ("OUT4 rsp UE",  inner6, pcscf, srv["spi_c"], 0x213, pus, ppc),  # UE:pus -> P-CSCF:ppc
        ("IN3  req PC",  pcscf, inner6, ue["spi_s"],  0x214, ppc, pus),  # P-CSCF:ppc -> UE:pus
    ]
    # All SAs have a wide selector (::/0): they carry both UDP AND TCP.
    # Bouygues' terminating INVITE arrives over TCP (large message > 1300 B), the
    # OPTIONS/responses over UDP: both must be covered.
    for name, s, d, spi, rq, sp, dp in sas:
        runip(["xfrm", "state", "add", "src", s, "dst", d, "proto", "esp",
               "spi", hex(spi), "mode", "transport", "reqid", hex(rq)]
              + enc + auth + ["sel", "src", "::/0", "dst", "::/0"], check=False)

    # Outbound policies (UDP + TCP): per port, to select the right SA.
    for proto in ("udp", "tcp"):
        for d, s, dst, sp, dp, rq in [("out", inner6, pcscf, puc, pps, 0x211),
                                      ("out", inner6, pcscf, pus, ppc, 0x213)]:
            runip(["-6", "xfrm", "policy", "add", "dir", d,
                   "src", s + "/128", "dst", dst + "/128", "proto", proto,
                   "sport", str(sp), "dport", str(dp),
                   "tmpl", "src", s, "dst", dst, "proto", "esp", "mode", "transport",
                   "reqid", hex(rq)], check=False)
    # Permissive inbound policy: all traffic (UDP + TCP) from the P-CSCF to us,
    # transport-protected, regardless of ports and SA.
    runip(["-6", "xfrm", "policy", "add", "dir", "in",
           "src", pcscf + "/128", "dst", inner6 + "/128",
           "tmpl", "src", pcscf, "dst", inner6, "proto", "esp", "mode", "transport"],
          check=False)


# ---- SMS over IP: registration tag + size guard -------------------------------
# The +g.3gpp.smsip tag in the Contact asks the network to deliver SMS as
# SIP MESSAGE (otherwise they go over CS and never arrive here).
# GUARD: a protected REGISTER crosses TWO ESP layers (sec-agree transport
# + IKE tunnel), each with AES padding in 16-byte blocks. Beyond 1334 B of
# SIP, the packet exceeds 1492 B on the wire (PPPoE MTU of FR boxes) -> fragmented ->
# dropped by Bouygues -> no registration at all. We never take that risk.
SMSIP_TAG = ";+g.3gpp.smsip"
SAFE_REG_MAX = 1334


def _smsip_on():
    return os.environ.get("VOWIFI_SMSIP", "1") == "1"


def build_reg(inner6, lport, imsi, call_id, from_tag, cseq, ue, auth_hdr=None, secverify=None,
              expires=600000):
    """Build a REGISTER. auth_hdr/secverify present = protected message (SM7).
    expires=0 -> de-registration. Adds +g.3gpp.smsip if the size allows it."""
    if _smsip_on():
        msg = _build_reg(inner6, lport, imsi, call_id, from_tag, cseq, ue, auth_hdr,
                         secverify, expires, smsip=True)
        if len(msg) <= SAFE_REG_MAX:
            return msg
        say(f"   [sms] REGISTER {len(msg)} B > {SAFE_REG_MAX} with +g.3gpp.smsip "
            f"-> tag removed to avoid fragmentation (IMS SMS unavailable this cycle)")
    return _build_reg(inner6, lport, imsi, call_id, from_tag, cseq, ue, auth_hdr,
                      secverify, expires, smsip=False)


def _build_reg(inner6, lport, imsi, call_id, from_tag, cseq, ue, auth_hdr, secverify,
               expires, smsip):
    home = f"ims.mnc{MNC}.mcc{MCC}.3gppnetwork.org"
    impi = f"{imsi}@{home}"
    impu = f"sip:{imsi}@{home}"
    # STABLE +sip.instance (derived from the IMSI): on re-registration (after WiFi
    # reconnection / reboot), the network recognizes the same device and REPLACES the old
    # dead binding instead of accumulating a new one beside it -> incoming calls
    # reach the new registration.
    uuid = hashlib.sha1(("vowifi-instance:" + imsi).encode()).hexdigest()[:32]
    a = auth_hdr or (f'Digest username="{impi}",realm="{home}",nonce="",'
                     f'uri="sip:{home}",response="",algorithm=AKAv1-MD5')
    h = [
        f"REGISTER sip:{home} SIP/2.0",
        # short branch (32 random bits, enough): -8 B to make room for the SMS tag
        f"Via: SIP/2.0/UDP [{inner6}]:{lport};branch=z9hG4bK{secrets.token_hex(4)};rport",
        "Max-Forwards: 70",
        f"From: <{impu}>;tag={from_tag}",
        f"To: <{impu}>",
        f"Call-ID: {call_id}",
        f"CSeq: {cseq} REGISTER",
        (f'Contact: <sip:{imsi}@[{inner6}]:{lport}>;+sip.instance="<urn:uuid:{uuid}>";'
         '+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel"'
         + (SMSIP_TAG if smsip else "")),
        f"Authorization: {a}",
        (f"Security-Client: ipsec-3gpp;alg=hmac-sha-1-96;ealg=aes-cbc;"
         f'spi-c={ue["spi_c"]};spi-s={ue["spi_s"]};port-c={ue["port_c"]};port-s={ue["port_s"]}'),
    ]
    if secverify:
        h.append(f"Security-Verify: {secverify}")
    h += ["Require: sec-agree", "Proxy-Require: sec-agree"]
    h += [
        "Supported: path,gruu,sec-agree",
        "P-Access-Network-Info: IEEE-802.11",
        f"Expires: {expires}",
        "Content-Length: 0",
        "", "",
    ]
    return "\r\n".join(h).encode()


# ============================================================================
#  SMS over IP (3GPP TS 24.341): TPDU codec (TS 23.040) + RP layer (TS 24.011)
#  An IMS SMS is NOT text/plain: it is a SIP MESSAGE
#  'application/vnd.3gpp.sms' carrying a binary RP-DATA that holds the TPDU.
# ============================================================================
SMS_CT = "application/vnd.3gpp.sms"

# default GSM 03.38 alphabet (index = septet value)
_GSM7 = ("@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞ\x1bÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?"
         "¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà")
_GSM7_EXT = {0x0A: "\f", 0x14: "^", 0x28: "{", 0x29: "}", 0x2F: "\\",
             0x3C: "[", 0x3D: "~", 0x3E: "]", 0x40: "|", 0x65: "€"}
_GSM7_REV = {c: i for i, c in enumerate(_GSM7) if i != 0x1B}
_GSM7_EXT_REV = {c: i for i, c in _GSM7_EXT.items()}

# common RP-ERROR causes (TS 24.011 table 8.4) -> readable in the logs
RP_CAUSES = {1: "unallocated number", 8: "operator barred", 10: "call barred",
             21: "SM transfer rejected", 27: "destination out of service",
             28: "unidentified subscriber", 29: "service refused", 30: "unknown subscriber",
             38: "network out of service", 41: "temporary failure", 42: "congestion",
             47: "resources unavailable", 50: "service not subscribed",
             69: "not implemented", 95: "invalid message", 96: "invalid mandatory info",
             111: "protocol error", 127: "interworking"}


def gsm7_encodable(text):
    return all(c in _GSM7_REV or c in _GSM7_EXT_REV for c in text)


def gsm7_encode(text):
    """Text -> septets (an extension character = ESC + code, i.e. 2 septets)."""
    out = []
    for c in text:
        if c in _GSM7_REV:
            out.append(_GSM7_REV[c])
        else:
            out += [0x1B, _GSM7_EXT_REV[c]]
    return out


def gsm7_decode(septets):
    out, esc = [], False
    for s in septets:
        if esc:
            out.append(_GSM7_EXT.get(s, " ")); esc = False
        elif s == 0x1B:
            esc = True
        else:
            out.append(_GSM7[s & 0x7F])
    return "".join(out)


def _bits(data):
    """Bytes -> list of bits, least significant first (GSM 7-bit order)."""
    return [(b >> k) & 1 for b in data for k in range(8)]


def _unbits(bits):
    bits = bits + [0] * (-len(bits) % 8)
    return bytes(sum(bits[i + k] << k for k in range(8)) for i in range(0, len(bits), 8))


def _gsm7_ud(septets, udh=b""):
    """Build the GSM 7-bit TP-UD (with optional UDH). Returns (udl, ud)."""
    bits = _bits(udh)
    if udh:
        bits += [0] * ((7 - len(bits) % 7) % 7)        # pad up to the septet
    hdr_septets = len(bits) // 7
    for s in septets:
        bits += [(s >> k) & 1 for k in range(7)]
    return hdr_septets + len(septets), _unbits(bits)


def _gsm7_read(ud, udl, start_bit=0):
    bits = _bits(ud)
    n = udl - start_bit // 7
    return [sum(bits[start_bit + 7 * i + k] << k for k in range(7))
            for i in range(max(n, 0)) if start_bit + 7 * i + 7 <= len(bits)]


def _norm_number(number):
    """'+33 6 12..', '0033..', '06..' or short code -> (TON/NPI, digits)."""
    n = "".join(c for c in str(number) if c.isdigit() or c in "+*#")
    if n.startswith("+"):
        return 0x91, n[1:]
    if n.startswith("00"):
        return 0x91, n[2:]
    return 0x81, n          # national / short code: the SMSC applies the numbering


def _bcd(digits):
    out = bytearray()
    val = {**{str(i): i for i in range(10)}, "*": 0xA, "#": 0xB}
    for i in range(0, len(digits), 2):
        lo = val[digits[i]]
        hi = val[digits[i + 1]] if i + 1 < len(digits) else 0xF
        out.append((hi << 4) | lo)
    return bytes(out)


def _unbcd(data, ndigits=None):
    nib = []
    for b in data:
        nib += [b & 0xF, b >> 4]
    if ndigits is not None:
        nib = nib[:ndigits]
    return "".join("0123456789*#abc"[d] for d in nib if d != 0xF)


def _dcs_alphabet(dcs):
    """TS 23.038: 'gsm7', '8bit' or 'ucs2'."""
    if dcs & 0x80 == 0:                       # groups 00xx / 01xx (general coding)
        return {0: "gsm7", 1: "8bit", 2: "ucs2"}.get((dcs >> 2) & 0x03, "gsm7")
    g = dcs & 0xF0
    if g == 0xF0:
        return "8bit" if dcs & 0x04 else "gsm7"
    if g == 0xE0:
        return "ucs2"
    return "gsm7"                             # 0xC0/0xD0 (message-waiting indication)


def sms_submit_tpdus(dest, text, mr0, ref):
    """Text -> list of SMS-SUBMIT TPDUs (concatenated if long). GSM 7-bit if possible,
    otherwise UCS-2. TP-MR = mr0, mr0+1, ...; ref = concatenation reference."""
    ton, digits = _norm_number(dest)
    da = bytes([len(digits), ton]) + _bcd(digits)
    if gsm7_encodable(text):
        dcs, sept = 0x00, gsm7_encode(text)
        if len(sept) <= 160:
            chunks = [sept]
        else:                                  # 153 septets/part, split PER CHARACTER
            chunks, cur = [], []               # (an ESC+code is never split in two)
            for c in text:
                cs = gsm7_encode(c)
                if len(cur) + len(cs) > 153:
                    chunks.append(cur); cur = []
                cur += cs
            if cur:
                chunks.append(cur)
    else:
        dcs = 0x08
        raw = text.encode("utf-16-be")
        if len(raw) <= 140:
            chunks = [raw]
        else:                                  # 134 bytes/part, without splitting a pair
            chunks, i = [], 0
            while i < len(raw):
                j = min(i + 134, len(raw))
                if j < len(raw) and 0xD8 <= raw[j - 2] <= 0xDB:   # high surrogate
                    j -= 2
                chunks.append(raw[i:j]); i = j
    total = len(chunks)
    tpdus = []
    for k, chunk in enumerate(chunks):
        udh = bytes([0x05, 0x00, 0x03, ref & 0xFF, total, k + 1]) if total > 1 else b""
        if dcs == 0x00:
            udl, ud = _gsm7_ud(chunk, udh)
        else:
            ud = udh + chunk; udl = len(ud)
        first = 0x11 | (0x40 if udh else 0)    # SMS-SUBMIT, relative VP, UDHI
        tpdus.append(bytes([first, (mr0 + k) & 0xFF]) + da +
                     bytes([0x00, dcs, 0xA7, udl]) + ud)   # PID, DCS, VP=24h, UDL
    return tpdus


def sms_deliver_decode(tpdu):
    """SMS-DELIVER TPDU -> {sender, text, concat:(ref,total,seq)|None,
    port: destination application port|None, data: raw bytes (8-bit)}.
    port 2948 = WAP Push (MMS notification). None if not an SMS-DELIVER."""
    if not tpdu or tpdu[0] & 0x03 != 0x00:
        return None
    first, i = tpdu[0], 1
    oa_len, oa_ton = tpdu[i], tpdu[i + 1]; i += 2
    oa_raw = tpdu[i:i + (oa_len + 1) // 2]; i += (oa_len + 1) // 2
    if oa_ton & 0x70 == 0x50:                  # alphanumeric sender ("Bouygues")
        sender = gsm7_decode(_gsm7_read(oa_raw, (oa_len * 4) // 7))
    else:
        sender = ("+" if oa_ton & 0x70 == 0x10 else "") + _unbcd(oa_raw, oa_len)
    dcs = tpdu[i + 1]; i += 2 + 7              # PID, DCS, SCTS(7)
    udl = tpdu[i]; ud = tpdu[i + 1:]
    concat, start, port = None, 0, None
    if first & 0x40 and ud:                    # UDH present
        udhl = ud[0]; udh = ud[1:1 + udhl]; j = 0
        while j + 1 < len(udh):
            iei, ln = udh[j], udh[j + 1]; d = udh[j + 2:j + 2 + ln]
            if iei == 0x00 and ln == 3:
                concat = (d[0], d[1], d[2])
            elif iei == 0x08 and ln == 4:
                concat = ((d[0] << 8) | d[1], d[2], d[3])
            elif iei == 0x05 and ln == 4:      # 16-bit application ports (dest, orig)
                port = (d[0] << 8) | d[1]
            elif iei == 0x04 and ln == 2:      # 8-bit application ports
                port = d[0]
            j += 2 + ln
        start = udhl + 1
    alpha = _dcs_alphabet(dcs)
    data = b""
    if alpha == "gsm7":
        sb = start * 8
        if start:
            sb += (7 - sb % 7) % 7
        text = gsm7_decode(_gsm7_read(ud, udl, sb))
    else:
        body = ud[:udl][start:]
        data = bytes(body)
        text = body.decode("utf-16-be", "replace") if alpha == "ucs2" else body.decode("latin-1")
    return {"sender": sender, "text": text, "concat": concat, "port": port, "data": data}


# ---------------- MMS notification (WAP Push -> m-notification-ind) ------------
WAP_PUSH_PORT = 2948


def _uintvar(b, i):
    v = 0
    while i < len(b):
        c = b[i]; i += 1
        v = (v << 7) | (c & 0x7F)
        if not c & 0x80:
            break
    return v, i


def _mms_value(b, i):
    """Read a generic MMS/WSP header value -> (raw bytes, next i)."""
    c = b[i]
    if c >= 0x80:                              # short-integer
        return b[i:i + 1], i + 1
    if c <= 30:                                # short value-length
        return b[i + 1:i + 1 + c], i + 1 + c
    if c == 31:                                # long value-length (uintvar)
        n, j = _uintvar(b, i + 1)
        return b[j:j + n], j + n
    end = b.find(b"\x00", i)                   # NUL-terminated text-string
    end = len(b) if end < 0 else end
    s = b[i:end]
    return (s[1:] if s[:1] == b"\x7f" else s), end + 1


def _mms_text(v):
    """Encoded-string-value: plain text, or value-length + charset + text."""
    if not v:
        return ""
    if v[0] <= 31:                             # value-length form (not yet consumed)
        if v[0] == 31:
            _, k = _uintvar(v, 1); v = v[k:]
        else:
            v = v[1:]
        if v and v[0] <= 30:                   # charset long-integer
            v = v[1 + v[0]:]
    if v and v[0] >= 0x80:                     # charset short-integer (0xEA = utf-8)
        v = v[1:]
    if v[:1] == b"\x7f":
        v = v[1:]
    return v.split(b"\x00")[0].decode("utf-8", "replace")


def mms_notification_decode(push):
    """WAP Push body (connectionless WSP) -> MMS notification info.
    Returns {type, location, transaction, from, size, subject} or None."""
    try:
        if len(push) < 3 or push[1] != 0x06:       # TID, PDU type 0x06 = Push
            return None
        hlen, i = _uintvar(push, 2)
        b = push[i + hlen:]                        # body = MMS PDU
        info, j = {}, 0
        while j < len(b):
            f = b[j]; j += 1
            if f < 0x80:
                break                              # non-standard header -> stop
            v, j = _mms_value(b, j)
            f &= 0x7F
            if f == 0x0C:                          # X-Mms-Message-Type
                info["type"] = v[0] if v else None
            elif f == 0x03:                        # X-Mms-Content-Location
                info["location"] = v.decode("utf-8", "replace")
            elif f == 0x18:                        # X-Mms-Transaction-Id
                info["transaction"] = v.decode("utf-8", "replace")
            elif f == 0x09 and v:                  # From : 0x80 adresse + chaine
                info["from"] = (_mms_text(v[1:]) if v[0] == 0x80 else "unknown").split("/TYPE=")[0]
            elif f == 0x0E and v:                  # X-Mms-Message-Size
                info["size"] = (v[0] & 0x7F) if len(v) == 1 and v[0] >= 0x80 \
                    else int.from_bytes(v, "big")
            elif f == 0x16:                        # Subject
                info["subject"] = _mms_text(v)
        return info if info.get("type") == 0x82 or "location" in info else None
    except (IndexError, ValueError):
        return None


def rp_data_mo(mr, smsc, tpdu):
    """RP-DATA (MS->network): empty originator, destination = SMSC, user-data = TPDU."""
    ton, digits = _norm_number(smsc)
    da = bytes([ton]) + _bcd(digits)
    return bytes([0x00, mr & 0xFF, 0x00, len(da)]) + da + bytes([len(tpdu)]) + tpdu


def rp_ack_mo(mr):
    """RP-ACK (MS->network) + RP-User-Data = minimal SMS-DELIVER-REPORT (IEI 0x41)."""
    return bytes([0x02, mr & 0xFF, 0x41, 0x02, 0x00, 0x00])


def rp_decode(body):
    """vnd.3gpp.sms body -> {mti, mr, tpdu?, smsc?, cause?}.
    mti: 1 = RP-DATA (incoming SMS), 3 = RP-ACK (our SMS accepted), 5 = RP-ERROR."""
    if not body or len(body) < 2:
        return None
    mti, mr, i = body[0] & 0x07, body[1], 2
    out = {"mti": mti, "mr": mr}
    try:
        if mti in (0x00, 0x01):
            ol = body[i]; oa = body[i + 1:i + 1 + ol]; i += 1 + ol
            dl = body[i]; i += 1 + dl
            ul = body[i]; out["tpdu"] = body[i + 1:i + 1 + ul]
            if ol:
                out["smsc"] = ("+" if oa[0] & 0x70 == 0x10 else "") + _unbcd(oa[1:])
        elif mti in (0x04, 0x05):
            cl = body[i]
            out["cause"] = (body[i + 1] & 0x7F) if cl else None
    except IndexError:
        out["truncated"] = True
    return out


def audio_probe():
    """Inventory of the audio/codec tools available on the phone."""
    import shutil
    say("   --- Phone audio inventory ---")
    for tool in ("gst-launch-1.0", "gst-inspect-1.0", "pactl", "parec", "pacat",
                 "pulseaudio", "ffmpeg", "arecord", "aplay", "paplay"):
        p = shutil.which(tool)
        say(f"     {'[x]' if p else '[ ]'} {tool}" + (f"  ({p})" if p else ""))
    gi = shutil.which("gst-inspect-1.0")
    if gi:
        for plug in ("amrnbenc", "amrnbdec", "amrwbenc", "amrwbdec",
                     "rtpamrpay", "rtpamrdepay", "opusenc", "pulsesrc", "pulsesink"):
            r = subprocess.run([gi, plug], capture_output=True, text=True)
            say(f"     gst:{plug}: {'present' if r.returncode == 0 else 'absent'}")


def parse_sdp(body):
    """Extract connection + media (port, codecs) from an SDP body."""
    conn = None
    medias = []
    cur = None
    for raw in body.replace("\r\n", "\n").split("\n"):
        if raw.startswith("c=") and conn is None:
            conn = raw[2:].strip()
        elif raw.startswith("c=") and cur is not None:
            cur["conn"] = raw[2:].strip()
        elif raw.startswith("m="):
            parts = raw[2:].split()
            cur = {"type": parts[0], "port": int(parts[1]), "proto": parts[2],
                   "fmts": parts[3:], "rtpmap": {}, "conn": None}
            medias.append(cur)
        elif raw.startswith("a=rtpmap:") and cur is not None:
            v = raw[len("a=rtpmap:"):]
            pt, desc = v.split(" ", 1)
            cur["rtpmap"][pt] = desc.strip()
    return conn, medias


def build_sdp(inner6, rtp_port, local_curr="none", sid=None,
              preconditions=False, profile="RTP/AVP", g711=False, only=None):
    """only: list of payload types to offer (otherwise the default set)."""
    import time as _t
    if sid is None:
        sid = int(_t.time())
    # codec catalogue
    cat = {
        97: ("AMR-WB/16000/1", "octet-align=1"),
        96: ("AMR/8000/1", "octet-align=1"),
        8:  ("PCMA/8000", None),
        0:  ("PCMU/8000", None),
        101: ("telephone-event/8000", "0-15"),
        98: ("telephone-event/16000", "0-15"),
    }
    if only is not None:
        pts = only
    elif g711:
        pts = [97, 96, 8, 0, 101]
    else:
        pts = [97, 98]
    L = [
        "v=0",
        f"o=- {sid} {sid} IN IP6 {inner6}",
        "s=-",
        f"c=IN IP6 {inner6}",
        "t=0 0",
        f"m=audio {rtp_port} {profile} " + " ".join(str(p) for p in pts),
    ]
    for p in pts:
        name, fmtp = cat[p]
        L.append(f"a=rtpmap:{p} {name}")
        if fmtp:
            L.append(f"a=fmtp:{p} {fmtp}")
    L += ["a=ptime:20", "a=maxptime:240"]
    if profile == "RTP/AVPF":
        L.append("a=rtcp-fb:* trr-int 1000")
    if preconditions:
        L += [
            "a=curr:qos local " + local_curr,
            "a=curr:qos remote none",
            "a=des:qos mandatory local sendrecv",
            "a=des:qos mandatory remote sendrecv",
        ]
    L += ["a=sendrecv", ""]
    return "\r\n".join(L).encode()


def build_invite(inner6, lport, imsi, my_tel, callee, call_id, from_tag, route, sdp, srv_raw,
                 id_sip=True, with_route=True, supported="100rel,precondition,timer,gruu",
                 lean=False, branch=None, extra=None):
    home = f"ims.mnc{MNC}.mcc{MCC}.3gppnetwork.org"
    uuid = secrets.token_hex(16)
    ruri = f"sip:{callee}@{home};user=phone"
    sip_uri = f"sip:{my_tel}@{home}" if my_tel else f"sip:{imsi}@{home}"
    tel_uri = f"tel:{my_tel}" if my_tel else sip_uri
    me = sip_uri if id_sip else tel_uri
    contact = (f'Contact: <sip:{imsi}@[{inner6}]:{lport}>' if lean else
               f'Contact: <sip:{imsi}@[{inner6}]:{lport}>;'
               '+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel"')
    branch = branch or ("z9hG4bK" + secrets.token_hex(8))
    h = [
        f"INVITE {ruri} SIP/2.0",
        f"Via: SIP/2.0/UDP [{inner6}]:{lport};branch={branch};rport",
        "Max-Forwards: 70",
    ]
    if route and with_route:
        h.append(f"Route: {route}")
    h += [
        f"From: <{me}>;tag={from_tag}",
        f"To: <{ruri}>",
        f"Call-ID: {call_id}",
        "CSeq: 1 INVITE",
        contact,
        "Allow: INVITE,ACK,CANCEL,BYE,UPDATE,PRACK",
        f"Supported: {supported}",
        f"P-Preferred-Identity: <{sip_uri}>",
    ]
    if not lean:
        h.append(f"P-Preferred-Identity: <{tel_uri}>")
    h += [
        "P-Access-Network-Info: IEEE-802.11;i-wlan-node-id=000000000000",
        f"Security-Verify: {srv_raw}",
    ]
    if extra:
        h += extra
    if sdp:
        h += ["Content-Type: application/sdp", f"Content-Length: {len(sdp)}", "", ""]
        return "\r\n".join(h).encode() + sdp
    h += ["Content-Length: 0", "", ""]
    return "\r\n".join(h).encode()


def build_followup(method, ruri, inner6, lport, me, callee_hdr, call_id, from_tag,
                   to_hdr, cseq, route, extra=None, rack=None, body=None, srv_raw=None,
                   content_type="application/sdp"):
    home = f"ims.mnc{MNC}.mcc{MCC}.3gppnetwork.org"
    body = body or b""
    h = [
        f"{method} {ruri} SIP/2.0",
        f"Via: SIP/2.0/UDP [{inner6}]:{lport};branch=z9hG4bK{secrets.token_hex(8)};rport",
        "Max-Forwards: 70",
    ]
    if route:
        h.append(f"Route: {route}")
    h += [
        f"From: <{me}>;tag={from_tag}",
        f"To: {to_hdr}",
        f"Call-ID: {call_id}",
        f"CSeq: {cseq} {method}",
    ]
    if rack:
        h.append(f"RAck: {rack}")
    if srv_raw:
        h.append(f"Security-Verify: {srv_raw}")
    if extra:
        h += extra
    if body:
        h += [f"Content-Type: {content_type}", f"Content-Length: {len(body)}", "", ""]
        return "\r\n".join(h).encode() + body
    h += ["Content-Length: 0", "", ""]
    return "\r\n".join(h).encode()


def _recv_sip(socks, call_id, pcscf, timeout):
    """Collect SIP messages for this Call-ID for timeout seconds (traces the raw)."""
    import select as _sel, time as _t, struct as _st
    s, s_srv, raw_udp = socks
    t0 = _t.time(); out = []
    while _t.time() - t0 < timeout:
        r, _, _ = _sel.select([s, s_srv, raw_udp], [], [], 0.4)
        for so in r:
            try:
                d, _f = so.recvfrom(65535)
            except BlockingIOError:
                continue
            if so is raw_udp:
                if _f[0] == pcscf and len(d) >= 8:
                    sp, dp = _st.unpack("!HH", d[:4])
                    say(f"      [raw] UDP P-CSCF {sp}->{dp} ({len(d)-8}B)")
                continue
            if call_id in d.decode("utf-8", "replace"):
                out.append(d)
        if out:
            return out
    return out


def normalize_callee(c):
    c = c.strip().replace(" ", "")
    if c.startswith("+"):
        return c
    if c.startswith("00"):
        return "+" + c[2:]
    if c.isdigit() and len(c) == 10 and c.startswith("0"):
        return "+33" + c[1:]
    return c  # short code (660, 123...) left as-is


def _cseq_method(hd):
    cs = hd.get("cseq", [""])[0].split()
    return cs[1].upper() if len(cs) >= 2 else ""


_ULAW_TABLE = None
def _ulaw_decode_table():
    """G.711 mu-law decode table -> signed 16-bit PCM (little-endian)."""
    global _ULAW_TABLE
    if _ULAW_TABLE is not None:
        return _ULAW_TABLE
    t = bytearray()
    for i in range(256):
        u = ~i & 0xFF
        sign = u & 0x80
        exp = (u >> 4) & 0x07
        mant = u & 0x0F
        mag = ((mant << 3) + 0x84) << exp
        mag -= 0x84
        val = -mag if sign else mag
        val = max(-32768, min(32767, val))
        t += struct.pack("<h", val)
    tbl = bytes(t)
    _ULAW_TABLE = tbl
    return tbl


def ulaw_to_pcm(data):
    try:
        import audioop
        return audioop.ulaw2lin(data, 2)
    except Exception:
        tbl = _ulaw_decode_table()
        out = bytearray()
        for b in data:
            out += tbl[b * 2:b * 2 + 2]
        return bytes(out)


def pcm_to_ulaw(data):
    try:
        import audioop
        return audioop.lin2ulaw(data, 2)
    except Exception:
        # standalone mu-law encoder (RFC + 0x84 bias)
        out = bytearray()
        for i in range(0, len(data) - 1, 2):
            s = struct.unpack_from("<h", data, i)[0]
            sign = 0x80 if s < 0 else 0
            if s < 0:
                s = -s
            s = min(s + 0x84, 0x7FFF)
            exp = 7
            mask = 0x4000
            while exp > 0 and not (s & mask):
                exp -= 1; mask >>= 1
            mant = (s >> (exp + 3)) & 0x0F
            out.append(~(sign | (exp << 4) | mant) & 0xFF)
        return bytes(out)


def _phablet_spawn(cmd):
    """Run an audio command as the phablet user (PulseAudio access)."""
    import pwd
    try:
        pw = pwd.getpwnam("phablet"); uid, gid = pw.pw_uid, pw.pw_gid
    except KeyError:
        uid = gid = 32011
    rt = f"/run/user/{uid}"
    env = dict(os.environ)
    env["XDG_RUNTIME_DIR"] = rt
    env["PULSE_SERVER"] = f"unix:{rt}/pulse/native"
    env["HOME"] = "/home/phablet"
    def demote():
        os.setgid(gid); os.setuid(uid)
    return subprocess.Popen(cmd, env=env, preexec_fn=demote,
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, bufsize=0)


def _phablet_run(cmd):
    """Run a short command (pactl...) as phablet and wait for it to finish."""
    import pwd
    try:
        pw = pwd.getpwnam("phablet"); uid, gid = pw.pw_uid, pw.pw_gid
    except KeyError:
        uid = gid = 32011
    rt = f"/run/user/{uid}"
    env = dict(os.environ)
    env["XDG_RUNTIME_DIR"] = rt
    env["PULSE_SERVER"] = f"unix:{rt}/pulse/native"
    env["HOME"] = "/home/phablet"
    def demote():
        os.setgid(gid); os.setuid(uid)
    try:
        subprocess.run(cmd, env=env, preexec_fn=demote,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=4)
    except Exception:
        pass


def _phablet_out(cmd):
    """Like _phablet_run but returns standard output (to parse pactl)."""
    import pwd
    try:
        pw = pwd.getpwnam("phablet"); uid, gid = pw.pw_uid, pw.pw_gid
    except KeyError:
        uid = gid = 32011
    rt = f"/run/user/{uid}"
    env = dict(os.environ)
    env["XDG_RUNTIME_DIR"] = rt
    env["PULSE_SERVER"] = f"unix:{rt}/pulse/native"
    env["HOME"] = "/home/phablet"
    def demote():
        os.setgid(gid); os.setuid(uid)
    try:
        r = subprocess.run(cmd, env=env, preexec_fn=demote,
                           capture_output=True, text=True, timeout=4)
        return r.stdout or ""
    except Exception:
        return ""


def _pa_find_port(substr):
    """Find the PulseAudio port name of the sink whose label/name contains
    'substr' (e.g. 'speaker' or 'earpiece'). Names vary per port
    (droid), so we discover them instead of hard-coding them."""
    import re
    out = _phablet_out(["pactl", "list", "sinks"])
    for line in out.splitlines():
        m = re.match(r"\s+([\w\-\.]+):\s+(.*)", line)
        if not m:
            continue
        name, desc = m.group(1), m.group(2)
        low = (name + " " + desc).lower()
        if "priorit" in desc.lower() and substr in low:   # real port line
            return name
    return None


def _pa_find_source():
    """Pick a REAL microphone source. Excludes .monitor (they capture the output)
    and the droid layer's bogus sources (fake / .sco / null). Logs the
    candidates for diagnosis, then prefers a name suggesting a real mic."""
    out = _phablet_out(["pactl", "list", "sources", "short"])
    cands = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 2:
            name = parts[1]
            low = name.lower()
            if ".monitor" in low or "fake" in low or low.endswith(".sco") or "null" in low:
                continue
            cands.append(name)
    if cands:
        say(f"   --- candidate mic sources: {cands} ---")
    else:
        say("   --- no real mic source (see: pactl list sources / cards) ---")
    for kw in ("voice", "primary", "builtin", "mic", "capture", "input"):
        for n in cands:
            if kw in n.lower():
                return n
    return cands[0] if cands else None


def _pa_find_source_port(substr):
    """Input (mic) port of a source, discovered dynamically (droid)."""
    import re
    out = _phablet_out(["pactl", "list", "sources"])
    for line in out.splitlines():
        m = re.match(r"\s+([\w\-\.]+):\s+(.*)", line)
        if m and "priorit" in m.group(2).lower() \
                and substr in (m.group(1) + " " + m.group(2)).lower():
            return m.group(1)
    return None


# "snap decision" helper run AS the phablet user (the daemon is root and
# dbus-broker refuses root on the session bus). It sends an answerable
# notification over the lock screen (Lomiri/Canonical hints) and writes
# the decision to stdout: "accept" / "reject" / "closed" / "timeout" / "nobus".
# A SIGTERM closes the notification cleanly (call answered/rejected elsewhere).
_NOTIFY_HELPER = r'''
import os, sys, signal
os.environ.setdefault("DBUS_SESSION_BUS_ADDRESS",
                      "unix:path=%s/bus" % os.environ.get("XDG_RUNTIME_DIR", "/run/user/32011"))
try:
    import dbus
    from dbus.mainloop.glib import DBusGMainLoop
    from gi.repository import GLib
except Exception:
    print("nobus"); sys.exit(0)
DBusGMainLoop(set_as_default=True)
try:
    bus = dbus.SessionBus()
    obj = bus.get_object("org.freedesktop.Notifications", "/org/freedesktop/Notifications")
    notify = dbus.Interface(obj, "org.freedesktop.Notifications")
except Exception:
    print("nobus"); sys.exit(0)
number = sys.argv[1] if len(sys.argv) > 1 else "Incoming call"
actions = ["accept", "Answer", "reject", "Decline"]
hints = {
    "x-lomiri-snap-decisions": dbus.Boolean(True),
    "x-lomiri-private-affirmative-tint": "true",
    "x-lomiri-private-rejection-tint": "true",
    "x-lomiri-non-shaped-icon": dbus.Boolean(True),
    "x-canonical-snap-decisions": dbus.Boolean(True),
    "x-canonical-private-affirmative-tint": "true",
    "x-canonical-private-rejection-tint": "true",
    "urgency": dbus.Byte(2),
}
try:
    nid = notify.Notify("VoWiFi", dbus.UInt32(0), "incoming-call",
                        "Incoming call", number, actions, hints, dbus.Int32(0))
except Exception:
    print("nobus"); sys.exit(0)
res = {"v": None}
loop = GLib.MainLoop()
def on_action(i, key):
    if int(i) == int(nid):
        res["v"] = str(key); loop.quit()
def on_closed(i, reason):
    if int(i) == int(nid) and res["v"] is None:
        res["v"] = "closed"; loop.quit()
bus.add_signal_receiver(on_action, "ActionInvoked", "org.freedesktop.Notifications")
bus.add_signal_receiver(on_closed, "NotificationClosed", "org.freedesktop.Notifications")
def _term(*a):
    try:
        notify.CloseNotification(nid)
    except Exception:
        pass
    loop.quit()
signal.signal(signal.SIGTERM, _term)
GLib.timeout_add_seconds(45, loop.quit)
loop.run()
sys.stdout.write((res["v"] or "timeout") + "\n")
sys.stdout.flush()
'''


def rtp_session(inner6, media_ip, media_port, local_rtp_port, duration=18, duplex=True,
                stop_event=None, tx_pt=0, rx_pts=(0, 8), tevent_pt=None, dtmf_queue=None,
                codec="g711"):
    """Bidirectional audio call.
    tx_pt: transmitted payload type (0=PCMU mu-law, 8=PCMA A-law).
    rx_pts: audio PTs accepted on receive (we decode according to the real PT).
    stop_event: set by the main loop when a BYE arrives -> immediate end.
    tevent_pt: negotiated telephone-event RTP PT (RFC 2833) for sending DTMF.
    dtmf_queue: collections.deque where the UI pushes keys ('1','#',...); sent
                in the sending thread (sole socket writer -> no race).
    """
    import threading, time as _t, wave
    try:
        import audioop
    except Exception:
        audioop = None

    # Codec: g711 (8 kHz, audioop) or amrwb (16 kHz wideband, ctypes libvo/libopencore).
    _amr = None
    if codec == "amrwb":
        try:
            _amr = AmrWbCodec(mode=int(os.environ.get("VOWIFI_AMRWB_MODE", "8") or 8))
            say("   [codec] AMR-WB (wideband 16 kHz) active")
        except Exception as e:
            say(f"   [codec] AMR-WB unavailable ({e}) -> G.711 fallback")
            codec = "g711"
    PCM_RATE    = 16000 if codec == "amrwb" else 8000
    FRAME_BYTES = 640   if codec == "amrwb" else 320   # PCM S16LE over 20 ms
    TS_STEP     = 320   if codec == "amrwb" else 160   # RTP timestamp step / 20 ms

    runip(["-6", "route", "add", media_ip + "/128", "dev", IF, "src", inner6], check=False)
    sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    # SO_REUSEADDR: avoids 'Address already in use' when two calls follow
    # each other quickly (the previous RTP port is still being released).
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((inner6, local_rtp_port))
    sock.settimeout(0.4)

    ssrc = int.from_bytes(os.urandom(4), "big")
    st = {"seq": 0, "ts": 0}
    def mk_rtp(payload):
        hdr = struct.pack("!BBHII", 0x80, tx_pt & 0x7f, st["seq"] & 0xffff,
                          st["ts"] & 0xffffffff, ssrc)
        st["seq"] += 1; st["ts"] = (st["ts"] + TS_STEP) & 0xffffffff
        return hdr + payload

    def enc(pcm):
        if _amr is not None:
            return _amr.encode(pcm) or b""
        if tx_pt == 8 and audioop:
            return audioop.lin2alaw(pcm, 2)
        return pcm_to_ulaw(pcm)
    def dec(pt, payload):
        if _amr is not None:
            return _amr.decode(payload)
        if pt == 8 and audioop:
            return audioop.alaw2lin(payload, 2)
        return ulaw_to_pcm(payload)

    # --- receive AGC: raise a weak level and cap the peaks --------------------
    # Target symptom: "it's low and clips a bit". We aim for a target peak
    # (headroom preserved); fast attack to kill saturation, slow release
    # to avoid "pumping"; and a HARD per-frame ceiling that guarantees no
    # clipping whatever the smoothing.
    _agc = {"g": 1.0}
    AGC_TARGET = 18000   # target peak (~0.55 of int16 full scale)
    AGC_CEIL   = 30000   # hard ceiling -> never clips
    AGC_GMAX, AGC_GMIN = 4.0, 0.5
    AGC_RISE   = 0.15    # max gain rise per frame (slow release, anti-pumping)
    def agc(pcm):
        if not audioop or not pcm:
            return pcm
        try:
            peak = audioop.max(pcm, 2) or 1
        except Exception:
            return pcm
        desired = AGC_TARGET / peak
        if desired > AGC_GMAX: desired = AGC_GMAX
        elif desired < AGC_GMIN: desired = AGC_GMIN
        cap = AGC_CEIL / peak
        if desired > cap: desired = cap     # already capped target: no clipping possible
        g0 = _agc["g"]
        if desired <= g0:
            # Fast ATTACK: drop immediately (the click is masked by
            # the loud level that triggered the drop). No clipping: g=desired<=cap.
            _agc["g"] = desired
            return audioop.mul(pcm, 2, desired)
        # Slow RELEASE: gentle rising ramp OVER the frame -> no gain jump
        # at the boundary (= no more "crackle" on level rises).
        g_end = min(desired, g0 + AGC_RISE)
        out = bytearray()
        off = 0
        i = 0
        nb = max(1, len(pcm) // 64)
        while off < len(pcm):
            chunk = pcm[off:off + 64]            # 64 B = 16 samples = 2 ms
            frac = min(1.0, (i + 1) / nb)
            out += audioop.mul(chunk, 2, g0 + (g_end - g0) * frac)
            off += 64; i += 1
        _agc["g"] = g_end
        return bytes(out)

    # playback (speaker) and capture (mic) as phablet
    player = recorder = None
    if duplex:
        try:
            # wider playback buffer (200 ms): absorbs Wi-Fi jitter and
            # avoids pacat underruns (source of the crackle).
            # PLAYBACK (earpiece): NORMAL media stream (NOT media.role=phone) otherwise
            # the droid HAL routes it to the voice downlink (modem) = silent for us.
            player = _phablet_spawn(["pacat", f"--rate={PCM_RATE}", "--channels=1",
                                     "--format=s16le", "--latency-msec=200"])
            # MIC: media.role=phone switches the HAL into communication mode (enables
            # mic capture). So we set it ONLY on the capture.
            mic_src = _pa_find_source()
            rec_cmd = ["parec", f"--rate={PCM_RATE}", "--channels=1",
                       "--format=s16le", "--latency-msec=120",
                       "--property=media.role=phone"]
            if mic_src:
                rec_cmd += ["-d", mic_src]
            recorder = _phablet_spawn(rec_cmd)
            # known output level: avoids "it's low" without exceeding 100%
            # (above that, PulseAudio amplifies past 0 dB and it clips).
            _phablet_run(["pactl", "set-sink-volume", "@DEFAULT_SINK@", "100%"])
            _phablet_run(["pactl", "set-sink-mute", "@DEFAULT_SINK@", "0"])
            # MIC: unmute + volume + input port (symmetric to the sink, which
            # was done; the source was not -> mic silent on the remote side).
            try:
                _phablet_run(["pactl", "set-source-mute", "@DEFAULT_SOURCE@", "0"])
                _phablet_run(["pactl", "set-source-volume", "@DEFAULT_SOURCE@", "100%"])
                if mic_src:
                    _phablet_run(["pactl", "set-source-mute", mic_src, "0"])
                    _phablet_run(["pactl", "set-source-volume", mic_src, "100%"])
                    _mp = _pa_find_source_port("mic") or _pa_find_source_port("input")
                    if _mp:
                        _phablet_run(["pactl", "set-source-port", mic_src, _mp])
                    say(f"   --- mic: source={mic_src} ---")
                else:
                    say("   --- mic: @DEFAULT_SOURCE@ (no non-monitor source found) ---")
            except Exception as _e:
                say(f"   (mic setup failed: {_e})")
            # default route: EARPIECE (like a normal phone call);
            # the app's speaker button then switches to the loudspeaker.
            _ep = _pa_find_port("earpiece")
            if _ep:
                _phablet_run(["pactl", "set-sink-port", "@DEFAULT_SINK@", _ep])
                say(f"   --- duplex audio: earpiece by default ({_ep}) ---")
            else:
                say("   --- duplex audio: pacat (speaker) + parec (mic) started ---")
        except Exception as e:
            say(f"   (live audio unavailable: {e} -- WAV capture only)")
            player = recorder = None

    # ---- DTMF RFC 2833 (telephone-event) -------------------------------------
    # Sent IN the sending thread: one event = N packets at a FROZEN timestamp
    # (event start), increasing duration, then 3 end packets (E bit).
    _DTMF_EV = {**{str(i): i for i in range(10)}, "*": 10, "#": 11,
                "A": 12, "B": 13, "C": 14, "D": 15, "a": 12, "b": 13, "c": 14, "d": 15}
    def send_dtmf(ch):
        ev = _DTMF_EV.get(ch)
        if ev is None or tevent_pt is None:
            return
        ts_ev = st["ts"] & 0xffffffff        # frozen timestamp = event start
        vol = 10                              # -10 dBm0
        n = 8                                 # ~160 ms of tone (8 x 20 ms)
        def ev_pkt(seq, marker, end, dur):
            b2 = ((1 if marker else 0) << 7) | (tevent_pt & 0x7f)
            hdr = struct.pack("!BBHII", 0x80, b2, seq & 0xffff, ts_ev, ssrc)
            body = struct.pack("!BBH", ev, ((1 if end else 0) << 7) | (vol & 0x3f), dur & 0xffff)
            return hdr + body
        try:
            for i in range(n):               # event packets (E=0), increasing duration
                sock.sendto(ev_pkt(st["seq"], i == 0, False, (i + 1) * 160), (media_ip, media_port))
                st["seq"] = (st["seq"] + 1) & 0xffff
                _t.sleep(0.02)
            for _ in range(3):               # 3 end packets (E=1), total duration
                sock.sendto(ev_pkt(st["seq"], False, True, n * 160), (media_ip, media_port))
                st["seq"] = (st["seq"] + 1) & 0xffff
                _t.sleep(0.02)
        except OSError:
            pass
        st["ts"] = (ts_ev + n * 160) & 0xffffffff   # audio resumes after the event duration
        say(f"   [dtmf] '{ch}' sent (event={ev}, PT={tevent_pt})")

    stop = stop_event or threading.Event()
    def sender():
        silence = enc(b"\x00" * FRAME_BYTES)
        while not stop.is_set():
            # DTMF key pending? we send it here (brief audio pause) -> no race
            if dtmf_queue is not None and dtmf_queue:
                try:
                    ch = dtmf_queue.popleft()
                except IndexError:
                    ch = None
                if ch is not None:
                    send_dtmf(str(ch))
                    continue
            if recorder and recorder.stdout:
                pcm = recorder.stdout.read(FRAME_BYTES)   # 20 ms of 16-bit PCM
                payload = enc(pcm) if pcm and len(pcm) == FRAME_BYTES else silence
            else:
                payload = silence; _t.sleep(0.02)
            try:
                sock.sendto(mk_rtp(payload), (media_ip, media_port))
            except OSError:
                pass
    th = threading.Thread(target=sender, daemon=True); th.start()

    # Optional recording of the received audio (debug). NEVER fatal: if the
    # file cannot be opened, the call continues without recording.
    # Enabled by VOWIFI_RECORD; folder via VOWIFI_RECORD_DIR (default /tmp).
    wav = None
    rec_path = None
    if os.environ.get("VOWIFI_RECORD"):
        rec_path = os.path.join(os.environ.get("VOWIFI_RECORD_DIR", "/tmp"),
                                "vowifi_rx.wav")
        try:
            wav = wave.open(rec_path, "wb")
            wav.setnchannels(1); wav.setsampwidth(2); wav.setframerate(PCM_RATE)
        except Exception as e:
            say(f"   (recording disabled: {e})")
            wav = None

    mode = "DUPLEX (speak, you are heard)" if (player or recorder) else "receive-only"
    say(f"   --- CALL ACTIVE (max {duration}s) [{mode}] -- TX PT={tx_pt}, RX {list(rx_pts)} ---")
    pkts = 0          # decoded audio packets
    pkts_any = 0      # ALL received RTP packets (whatever the codec)
    seen_pt = {}
    first_logged = False
    rx_timeout = 20.0   # guard: no more RTP for this delay -> the other party hung up
    ended_by_silence = False
    last_rx = _t.time()
    t0 = _t.time()
    while not stop.is_set() and _t.time() - t0 < duration:
        try:
            d, _f = sock.recvfrom(2048)
        except socket.timeout:
            # G.711 arrives continuously (no DTX): prolonged silence = call ended
            if first_logged and _t.time() - last_rx > rx_timeout:
                ended_by_silence = True
                say(f"   (no more RTP for {rx_timeout:g}s -- the other party hung up)")
                break
            continue
        if len(d) < 12:
            continue
        pt = d[1] & 0x7f
        pkts_any += 1
        last_rx = _t.time()
        seen_pt[pt] = seen_pt.get(pt, 0) + 1
        if not first_logged:
            say(f"   >>> first RTP received from [{_f[0]}]:{_f[1]}  PT={pt}  ({len(d)}B)")
            first_logged = True
        if pt not in rx_pts:
            continue
        pcm = agc(dec(pt, d[12:]))
        pkts += 1
        if wav:
            wav.writeframes(pcm)
        if player and player.stdin:
            try:
                player.stdin.write(pcm)
            except Exception:
                pass
    stop.set()
    if wav:
        try:
            wav.close()
        except Exception:
            pass
    for p in (player, recorder):
        if p:
            try:
                p.terminate()
            except Exception:
                pass
    if pkts_any:
        say(f"   --- call end: {pkts_any} RTP received ({pkts} decoded); PTs seen = {seen_pt} ---")
        if pkts:
            say("   [OK] Audio received!" + (f" (WAV: {rec_path})" if wav else ""))
        else:
            say(f"   (!) RTP received but unsupported codec {list(seen_pt)} -- likely AMR")
    else:
        say("   --- call end: 0 RTP received (no media packet arrives) ---")
        say("   (media routing/latching to check)")
    sock.close()
    return ended_by_silence


def ims_call(inner6, pcscf, ue, srv, s, s_srv, service_route, imsi, my_tel, callee,
             tun_out_hex=None, tun_in_hex=None):
    """STEP 6a: VoLTE call with preconditions (INVITE/183/PRACK/UPDATE/180/200)."""
    import time as _t
    home = f"ims.mnc{MNC}.mcc{MCC}.3gppnetwork.org"
    me = f"sip:{my_tel}@{home}" if my_tel else f"sip:{imsi}@{home}"
    callee = normalize_callee(callee)
    ruri = f"sip:{callee}@{home};user=phone"
    call_id = secrets.token_hex(12)
    from_tag = secrets.token_hex(6)
    rtp_port = 50004
    sid = int(_t.time())
    route = service_route
    srv_raw = srv["raw"]
    LP = ue["port_c"]

    raw_udp = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_UDP)
    raw_udp.setblocking(False)
    socks = (s, s_srv, raw_udp)

    cseq = [1]  # INVITE = 1; next_cseq() -> 2,3,...
    def nxt():
        cseq[0] += 1
        return cseq[0]

    # --- OPTIONS PROBE: does a tiny non-REGISTER get a response? ---
    say("")
    say(f"   ========== STEP 6a: CALL to {callee} ==========")
    opt_cid = secrets.token_hex(12); opt_tag = secrets.token_hex(6)
    opt = build_followup("OPTIONS", f"sip:{home}", inner6, LP, me, None, opt_cid, opt_tag,
                         f"<sip:{home}>", 1, route, srv_raw=srv_raw)
    say(f"   --- OPTIONS probe ({len(opt)}B) to [{pcscf}]:{srv['port_s']} ---")
    tio0 = sa_packets(tun_in_hex) if tun_in_hex else None
    s.sendto(opt, (pcscf, srv["port_s"]))
    om = _recv_sip(socks, opt_cid, pcscf, 6)
    tio1 = sa_packets(tun_in_hex) if tun_in_hex else None
    ddo = (tio1 - tio0) if (tio0 is not None and tio1 is not None) else "?"
    if om:
        for d in om:
            st, _h = sip_parse(d); say(f"      <<< OPTIONS: {st}")
        say(f"      => non-REGISTERs work (inbound tunnel +{ddo}): issue on the INVITE/SDP side")
    else:
        say(f"      (OPTIONS also silent, inbound tunnel +{ddo}): non-REGISTER routing/identity issue")

    # --- search for the accepted SDP form ---
    # lean mini-offers (lean=True) to stay CLEARLY below the fragmentation threshold
    _pref_amrwb = os.environ.get("VOWIFI_CODEC", "g711").lower() == "amrwb"
    if _pref_amrwb:
        # AMR-WB offered FIRST (telephone-event/16000 = PT 98). We keep G.711
        # fallbacks if the peer refuses AMR-WB, to never break the call.
        # AMR-WB prioritized BUT G.711 present in the same offer: the peer
        # chooses, the call always completes (no failure if AMR-WB is refused).
        sdp_variants = [
            ("AMR-WB/PCMU/PCMA + precond", build_sdp(inner6, rtp_port, sid=sid, only=[97, 0, 8, 98, 101], preconditions=True), "100rel,precondition,timer", True),
            ("G711 (fallback) + precond", build_sdp(inner6, rtp_port, sid=sid, only=[0, 8, 101], preconditions=True), "100rel,precondition,timer", True),
            ("PCMU only (no precond)", build_sdp(inner6, rtp_port, sid=sid, only=[0, 101]), "100rel,timer", True),
            ("no SDP (deferred offer)", None, "100rel,precondition,timer", False),
        ]
    else:
        sdp_variants = [
            ("PCMU/PCMA/AMR-WB + precond", build_sdp(inner6, rtp_port, sid=sid, only=[0, 8, 97, 101], preconditions=True), "100rel,precondition,timer", True),
            ("G711 (PCMU/PCMA) + precond", build_sdp(inner6, rtp_port, sid=sid, only=[0, 8, 101], preconditions=True), "100rel,precondition,timer", True),
            ("PCMU only (no precond)", build_sdp(inner6, rtp_port, sid=sid, only=[0, 101]), "100rel,timer", True),
            ("no SDP (deferred offer)", None, "100rel,precondition,timer", False),
        ]
    winner = None
    for vname, vsdp, vsup, vlean in sdp_variants:
        vcid = secrets.token_hex(12); vtag = secrets.token_hex(6)
        vinv = build_invite(inner6, LP, imsi, my_tel, callee, vcid, vtag,
                            route, vsdp, srv_raw, id_sip=True, with_route=True,
                            supported=vsup, lean=vlean)
        say(f"   --- INVITE [{vname}] {len(vinv)}B ---")
        vt0 = sa_packets(tun_in_hex) if tun_in_hex else None
        s.sendto(vinv, (pcscf, srv["port_s"]))
        vm = _recv_sip(socks, vcid, pcscf, 7)
        vt1 = sa_packets(tun_in_hex) if tun_in_hex else None
        vdd = (vt1 - vt0) if (vt0 is not None and vt1 is not None) else "?"
        if vm:
            for d in vm:
                st, _h = sip_parse(d); say(f"      <<< {st}")
            say(f"      >>> RESPONSE with [{vname}] (inbound tunnel +{vdd})")
            winner = (vname, vcid, vtag, vsdp, vsup, vm)
            break
        else:
            say(f"      (silence, inbound tunnel +{vdd})")

    if not winner:
        say("   All SDP forms are silent.")
        say("   -> next lead: codec (AMR narrowband 8000), or missing media header.")
        raw_udp.close(); return

    vname, call_id, from_tag, sdp, _vsup, first = winner
    say(f"   === continuing the call with [{vname}] ===")
    to_hdr = f"<{ruri}>"
    pracked = set()
    sent_update = False
    answered = None
    final = None
    established = False

    seeded = list(first)
    t0 = _t.time()
    while _t.time() - t0 < 45:
        msgs = seeded or _recv_sip(socks, call_id, pcscf, 2)
        seeded = []
        for d in msgs:
            txt = d.decode("utf-8", "replace")
            st, hd = sip_parse(d)
            cm = _cseq_method(hd)
            say(f"   <<< {st}   (CSeq {cm})")
            tohl = hd.get("to", [])
            if tohl and "tag=" in tohl[0]:
                to_hdr = tohl[0]
            # SDP body (183/200) -> remote endpoint + codec
            if "\r\n\r\n" in txt:
                body = txt.split("\r\n\r\n", 1)[1]
                if body.strip().startswith("v=0"):
                    conn, medias = parse_sdp(body)
                    for m in medias:
                        if m["type"] == "audio":
                            cmn = m["conn"] or conn
                            say(f"      remote SDP: audio port {m['port']} @ {cmn}")
                            for pt, desc in m["rtpmap"].items():
                                say(f"           codec {pt} = {desc}")
                            answered = (cmn, m["port"], m["rtpmap"])
            # PRACK for any reliable provisional response
            rel = any("100rel" in x for x in hd.get("require", [])) or hd.get("rseq")
            rseq = (hd.get("rseq", [""])[0]).strip()
            if st.startswith("SIP/2.0 1") and rel and rseq and rseq not in pracked:
                pracked.add(rseq)
                pr = build_followup("PRACK", ruri, inner6, LP, me, None, call_id,
                                    from_tag, to_hdr, nxt(), route,
                                    rack=f"{rseq} 1 INVITE", srv_raw=srv_raw)
                s.sendto(pr, (pcscf, srv["port_s"]))
                say(f"      -> PRACK (RSeq {rseq})")
            # after the 1st 183, our resources are ready -> UPDATE
            if st.startswith("SIP/2.0 183") and not sent_update:
                sent_update = True
                up_sdp = build_sdp(inner6, rtp_port, local_curr="sendrecv", sid=sid)
                up = build_followup("UPDATE", ruri, inner6, LP, me, None, call_id,
                                    from_tag, to_hdr, nxt(), route,
                                    body=up_sdp, srv_raw=srv_raw)
                s.sendto(up, (pcscf, srv["port_s"]))
                say("      -> UPDATE (curr qos local sendrecv)")
            # final response to the INVITE
            if st.startswith("SIP/2.0 2") and cm == "INVITE":
                # ACK of 2xx: URI = remote Contact, route = Record-Route
                rr = hd.get("record-route", [])
                ack_route = (", ".join(rr)) if rr else route
                ct = hd.get("contact", [])
                ack_ruri = ruri
                if ct and "<" in ct[0]:
                    ack_ruri = ct[0].split("<", 1)[1].split(">", 1)[0]
                ack_body = None
                # deferred offer: our SDP answer goes in the ACK (pick PCMU if possible)
                if sdp is None and answered:
                    offered = set(answered[2].keys())
                    pick = next((p for p in ("0", "8", "97", "96") if p in offered), None)
                    if pick:
                        tel = "101" if "101" in offered else None
                        pts = [int(pick)] + ([int(tel)] if tel else [])
                        ack_body = build_sdp(inner6, rtp_port, sid=sid, only=pts)
                        say(f"      (SDP answer in the ACK: codec {pick}, port {rtp_port})")
                ack = build_followup("ACK", ack_ruri, inner6, LP, me, None, call_id,
                                     from_tag, to_hdr, 1, ack_route, srv_raw=srv_raw,
                                     body=ack_body)
                s.sendto(ack, (pcscf, srv["port_s"]))
                say(f"   >>> 200 OK INVITE -> ACK sent (URI {ack_ruri[:40]}): CALL ESTABLISHED")
                established = True; final = ("200", hd, to_hdr, ack_route); break
            if st[:9] in ("SIP/2.0 4", "SIP/2.0 5", "SIP/2.0 6") and cm == "INVITE":
                final = (st.split()[1], hd, to_hdr, route); break
        if final:
            break

    if not final:
        say("   no final response -> CANCEL")
        cx = build_followup("CANCEL", ruri, inner6, LP, me, None, call_id,
                            from_tag, to_hdr, 1, route, srv_raw=srv_raw)
        s.sendto(cx, (pcscf, srv["port_s"]))
        raw_udp.close(); return

    code = final[0]
    if established:
        to_hdr, ack_route = final[2], final[3]
        if answered and answered[1]:
            mip = (answered[0] or "").replace("IN IP6 ", "").replace("IN IP4 ", "").strip()
            say(f"   >>> MEDIA: codec {list(answered[2].keys())}  remote [{mip}]:{answered[1]}")
            _rmap = answered[2] or {}
            if _pref_amrwb and "97" in _rmap and "AMR-WB" in str(_rmap.get("97", "")).upper():
                _tev = 98 if "98" in _rmap else None
                say("   >>> selected codec: AMR-WB (wideband)")
                rtp_session(inner6, mip, answered[1], rtp_port, duration=30,
                            tx_pt=97, rx_pts=(97,), tevent_pt=_tev, codec="amrwb")
            else:
                rtp_session(inner6, mip, answered[1], rtp_port, duration=30)
        else:
            say("   (no usable media endpoint)")
        say("   --- BYE ---")
        bye = build_followup("BYE", ruri, inner6, LP, me, None, call_id,
                            from_tag, to_hdr, nxt(), ack_route, srv_raw=srv_raw)
        s.sendto(bye, (pcscf, srv["port_s"]))
        say("   BYE sent.")
    else:
        say(f"   final response: {code}")
    raw_udp.close()


def sip_401(inner6, pcscf_list, imsi, tun_out_hex=None, tun_in_hex=None, ike=None, epdg_v4=None,
            engine=None):
    """Full sequence: SM1 -> 401 -> SIM auth -> IPsec SA -> protected SM7 -> 200."""
    import base64, hashlib
    home = f"ims.mnc{MNC}.mcc{MCC}.3gppnetwork.org"
    impi = f"{imsi}@{home}"
    pcscf = pcscf_list[0]

    # UE parameters (SPI >= 256, protected ports) chosen once for the whole sequence
    ue = {"spi_c": secrets.randbits(31) | (1 << 30),
          "spi_s": secrets.randbits(31) | (1 << 30),
          "port_c": 6000, "port_s": 6001}
    call_id = secrets.token_hex(8)    # 16 hex (64 bits): -8 B per REGISTER (MTU margin)
    from_tag = secrets.token_hex(6)

    # ---------- SM1: initial REGISTER (unprotected), from port_c ----------
    # retries + switch across each P-CSCF (an instance may not respond)
    u = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    u.bind((inner6, ue["port_c"]))
    u.settimeout(3)
    reg1 = build_reg(inner6, ue["port_c"], imsi, call_id, from_tag, 1, ue)
    data = None
    for cand in pcscf_list:
        for attempt in range(2):
            say(f"   === SM1: REGISTER to [{cand}]:5060 (attempt {attempt + 1}) ===")
            u.sendto(reg1, (cand, 5060))
            try:
                data, _ = u.recvfrom(65535); break
            except socket.timeout:
                continue
        if data:
            pcscf = cand; break
    u.close()
    if not data:
        say("   (no P-CSCF answered the REGISTER -- retry the script)"); return

    text = data.decode("utf-8", "replace")
    try:
        open("Documents/sip_401.txt", "w").write(text.replace(imsi, "<IMSI>"))
    except Exception:
        pass
    status, hdrs = sip_parse(data)
    say(f"   received: {status}")
    wa = hdrs.get("www-authenticate", [None])[0]
    ss = hdrs.get("security-server", [])
    if not wa or not ss:
        say("   !! 401 without WWW-Authenticate or Security-Server"); return
    ap = parse_auth_params(wa)
    nonce_b64 = ap.get("nonce", "")
    realm = ap.get("realm", home)
    nonce = base64.b64decode(nonce_b64 + "=" * (-len(nonce_b64) % 4))
    rand, autn = nonce[:16], nonce[16:32]
    say(f"   RAND={rand.hex()}  AUTN={autn.hex()}")

    # Security-Server -> P-CSCF parameters (take the 1st ipsec-3gpp mechanism)
    srv = None
    for one in ss:
        sp = parse_auth_params(one)
        if "spi-s" in sp and "port-s" in sp:
            srv = {"spi_c": int(sp["spi-c"]), "spi_s": int(sp["spi-s"]),
                   "port_c": int(sp["port-c"]), "port_s": int(sp["port-s"]),
                   "raw": one.strip(), "alg": sp.get("alg"), "ealg": sp.get("ealg")}
            break
    if not srv:
        say("   !! Security-Server unreadable"); return
    say(f"   P-CSCF: spi-c={srv['spi_c']} spi-s={srv['spi_s']} "
        f"port-c={srv['port_c']} port-s={srv['port_s']} alg={srv['alg']} ealg={srv['ealg']}")

    # ---------- IMS-AKA auth on the SIM ----------
    res = SIM_OBJ.umts_auth(rand, autn)
    rk = {k.upper(): v for k, v in res.items()}
    if "AUTS" in rk or not rk.get("RES"):
        say(f"   !! AKA failure (SQN resync?) keys={list(res.keys())}"); return
    RES, CK, IK = rk["RES"], rk["CK"], rk["IK"]
    say(f"   SIM: RES={RES.hex()}  (CK/IK 16B OK)")

    # ---------- bringing up the 4 transport IPsec SAs ----------
    say("   --- Bringing up the SIP IPsec SAs (UE<->P-CSCF) ---")
    xs0 = xfrm_stat()
    install_sip_sas(inner6, pcscf, ue, srv, CK, IK)

    # ---------- SM7: protected REGISTER with Digest-AKA response ----------
    import select as _sel, time as _t
    nc, cnonce, qop = "00000001", secrets.token_hex(8), ap.get("qop", "auth")
    uri = f"sip:{home}"
    resp = compute_digest_aka(impi, realm, RES, nonce_b64, uri, "REGISTER", nc, cnonce, qop)
    auth_hdr = (f'Digest username="{impi}",realm="{realm}",nonce="{nonce_b64}",'
                f'uri="{uri}",response="{resp}",algorithm=AKAv1-MD5,'
                f'cnonce="{cnonce}",qop={qop},nc={nc}')
    secverify = srv["raw"]
    sa1_hex = "0x%08x" % srv["spi_s"]   # outbound SA (our requests)
    sa2_hex = "0x%08x" % ue["spi_c"]    # inbound SA (responses to the UE)

    # raw sockets to see ANY return (protected or not, any port)
    raw_udp = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_UDP)
    raw_udp.setblocking(False)

    say(f"   === SM7: protected REGISTER [{inner6}]:{ue['port_c']} -> [{pcscf}]:{srv['port_s']} ===")
    # send socket on port_c (6000)
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((inner6, ue["port_c"]))
    # receive socket on port_s (6001): Bouygues replies on 7807->6001
    s_srv = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s_srv.bind((inner6, ue["port_s"]))
    reg2 = build_reg(inner6, ue["port_c"], imsi, call_id, from_tag, 2, ue, auth_hdr, secverify)

    t_out0 = sa_packets(tun_out_hex) if tun_out_hex else None
    t_in0 = sa_packets(tun_in_hex) if tun_in_hex else None
    xs0 = xfrm_stat()
    try:
        s.sendto(reg2, (pcscf, srv["port_s"]))
        say(f"   SM7 sent ({len(reg2)}B)")
    except OSError as e:
        say(f"   !! SM7 send failed: {e}")

    got = None; got_from = None
    t0 = _t.time()
    while _t.time() - t0 < 8:
        r, _, _ = _sel.select([s, s_srv, raw_udp], [], [], 0.5)
        for so in r:
            try:
                d, frm = so.recvfrom(65535)
            except BlockingIOError:
                continue
            if so is s:
                got = d; got_from = f"port {ue['port_c']}"
            elif so is s_srv:
                got = d; got_from = f"port {ue['port_s']}"
            else:  # raw_udp: trace any return from the P-CSCF
                if frm[0] == pcscf and len(d) >= 8:
                    import struct as _st
                    sp, dp = _st.unpack("!HH", d[:4])
                    say(f"   [raw] UDP from P-CSCF port {sp}->{dp} ({len(d)-8}B payload)")
        if got:
            break

    registered = False; service_route = None; my_tel = None; reg_expires = 3600
    if got:
        st2, hd2 = sip_parse(got)
        say(f"   <<< SM7 response ({got_from}): {st2}")
        for ln in got.decode('utf-8', 'replace').replace(imsi, '<IMSI>').split('\r\n'):
            say("   | " + ln)
        if st2.startswith("SIP/2.0 200"):
            registered = True
            say("")
            say("   =====  IMS REGISTRATION SUCCEEDED (200 OK)  =====")
            sr = hd2.get("service-route", [])
            service_route = sr[0] if sr else None
            for pau in hd2.get("p-associated-uri", []):
                if "tel:" in pau:
                    my_tel = pau.strip().strip("<>").split("tel:")[1].split(">")[0]
            reg_expires = _granted_expires(hd2) or 3600
            say(f"   identity = tel:{my_tel}   service-route = {service_route}")
            say(f"   granted expiry = {reg_expires}s")
        elif st2.startswith("SIP/2.0 4") or st2.startswith("SIP/2.0 5"):
            say("")
            say(f"   (the P-CSCF replied {st2.split(' ',2)[1]}: the reason will be analyzed)")
    else:
        say("   (no SIP response to SM7)")

    # ---- counter summary: where did the packet get lost? ----
    t_out1 = sa_packets(tun_out_hex) if tun_out_hex else None
    t_in1 = sa_packets(tun_in_hex) if tun_in_hex else None
    d = lambda a, b: (b - a) if (a is not None and b is not None) else "?"
    say(f"   TUNNEL (outer): outbound +{d(t_out0,t_out1)}  inbound +{d(t_in0,t_in1)}")
    say(f"   outbound transport SA (req): {sa_packets(sa1_hex)} pkts")
    say(f"   inbound transport SA (resp): {sa_packets(sa2_hex)} pkts")
    xs1 = xfrm_stat()
    drops = [(k, xs1[k] - xs0.get(k, 0)) for k in xs1 if xs1[k] - xs0.get(k, 0) > 0]
    if drops:
        say("   XFRM DROPS during SM7:")
        for k, v in drops:
            say(f"     {k} +{v}")
    else:
        say("   (no XFRM drops)")
    raw_udp.close()

    # ---------- registered: outgoing call OR daemon mode ----------
    if registered:
        # number to call from the env or the 1st NON-option argument (not "--dbus" etc.).
        # In service mode (D-Bus listener), argv is ignored: calls go through Dial().
        callee = os.environ.get("CALLEE")
        if not callee and not isinstance(getattr(engine, "listener", None), DbusListener):
            args = [a for a in sys.argv[1:] if not a.startswith("-")]
            callee = args[0] if args else None
        try:
            if callee:
                audio_probe()
                ims_call(inner6, pcscf, ue, srv, s, s_srv, service_route, imsi, my_tel, callee,
                         tun_out_hex, tun_in_hex)
            else:
                # auth context for the periodic re-registration
                auth_ctx = {
                    "impi": impi, "realm": realm, "nonce_b64": nonce_b64, "res": RES,
                    "uri": uri, "qop": qop, "call_id": call_id, "from_tag": from_tag,
                    "cseq": 2, "nc": 1, "secverify": secverify, "expires": reg_expires,
                }
                # no number: stay registered and listen for incoming calls/SMS
                daemon_loop(inner6, pcscf, ue, srv, s, s_srv, service_route, imsi, my_tel,
                            ike=ike, epdg_v4=epdg_v4, tun_in_hex=tun_in_hex,
                            auth_ctx=auth_ctx, engine=engine)
        except KeyboardInterrupt:
            say("   (stop requested)")
        except Exception as e:
            import traceback
            say(f"   !! error: {e}")
            say(traceback.format_exc())
    s.close(); s_srv.close()


def sip_response(req_hd, status, to_tag=None, contact=None, body=None, extra=None):
    """Build a SIP response (UAS) echoing Via/Record-Route/From/To/Call-ID/CSeq."""
    lines = [f"SIP/2.0 {status}"]
    for v in req_hd.get("via", []):
        lines.append(f"Via: {v}")
    for rr in req_hd.get("record-route", []):
        lines.append(f"Record-Route: {rr}")
    to = req_hd.get("to", [""])[0]
    if to_tag and "tag=" not in to:
        to = to + f";tag={to_tag}"
    lines += [
        f"From: {req_hd.get('from', [''])[0]}",
        f"To: {to}",
        f"Call-ID: {req_hd.get('call-id', [''])[0]}",
        f"CSeq: {req_hd.get('cseq', [''])[0]}",
    ]
    if contact:
        lines.append(f"Contact: {contact}")
    if extra:
        lines += extra
    if body:
        lines += ["Content-Type: application/sdp", f"Content-Length: {len(body)}"]
        return "\r\n".join(lines).encode() + b"\r\n\r\n" + body
    lines.append("Content-Length: 0")
    return "\r\n".join(lines).encode() + b"\r\n\r\n"


def _granted_expires(hd):
    """Read the expiry granted by the network: Contact ;expires=NNN or Expires header."""
    import re as _re
    for c in hd.get("contact", []):
        m = _re.search(r"expires=(\d+)", c)
        if m:
            return int(m.group(1))
    for ex in hd.get("expires", []):
        try:
            return int(ex.strip())
        except ValueError:
            pass
    return None


def reasm_stats():
    """Kernel IP/IPv6 reassembly counters (detects lost fragments)."""
    out = {}
    try:
        lines = open("/proc/net/snmp").read().splitlines()
        for i in range(len(lines) - 1):
            if lines[i].startswith("Ip: ") and lines[i + 1].startswith("Ip: "):
                keys = lines[i].split()[1:]; vals = lines[i + 1].split()[1:]
                d = dict(zip(keys, vals))
                out["v4_ReasmReqds"] = int(d.get("ReasmReqds", 0))
                out["v4_ReasmFails"] = int(d.get("ReasmFails", 0))
                break
    except Exception:
        pass
    try:
        for ln in open("/proc/net/snmp6"):
            p = ln.split()
            if len(p) == 2 and p[0] in ("Ip6ReasmReqds", "Ip6ReasmOKs", "Ip6ReasmFails", "Ip6InDiscards"):
                out[p[0]] = int(p[1])
    except Exception:
        pass
    return out


def _hget(hd, *names):
    """First header value among several names (long then compact RFC 3261 form:
    c=Content-Type, l=Content-Length, i=Call-ID, f=From)."""
    for n in names:
        v = hd.get(n)
        if v:
            return v[0]
    return ""


def _hdr_uri(value):
    """URI from a header (P-Asserted-Identity, From...). Extract from within <...> first,
    to avoid splitting on an inner ';' (e.g. <sip:+33..@ims;user=phone>)."""
    v = value.strip()
    if "<" in v and ">" in v:
        return v.split("<", 1)[1].split(">", 1)[0]
    return v.split(";")[0].strip()


# French operators' SMS centers (fallback if the SIM does not provide it), by MNC (MCC 208)
_SMSC_FR = {1: "+33689004000",    # Orange
            10: "+33609001390",   # SFR
            15: "+33695000695",   # Free
            20: "+33660003000"}   # Bouygues Telecom


def _clean_smsc(raw):
    """Normalize an SMSC number. oFono may return it in raw AT format:
    '"+33660003000",145' (number in quotes, then address type;
    145 = international). Returns '+33660003000', or None if unusable."""
    s = str(raw or "").strip()
    if not s:
        return None
    num, _, typ = s.partition(",")
    num = num.strip().strip('"').strip("'").replace(" ", "")
    typ = typ.strip()
    if typ == "145" and num and not num.startswith("+"):
        num = "+" + num
    digits = num.lstrip("+")
    return num if digits.isdigit() and len(digits) >= 3 else None


def read_smsc():
    """SMS center number, in order: VOWIFI_SMSC, the SIM via oFono
    (MessageManager.ServiceCenterAddress), then the operator table (MCC/MNC)."""
    env = _clean_smsc(os.environ.get("VOWIFI_SMSC", ""))
    if env:
        return env
    try:
        mm = dbus.Interface(dbus.SystemBus().get_object("org.ofono", MODEM),
                            "org.ofono.MessageManager")
        raw = mm.GetProperties().get("ServiceCenterAddress", "")
        sca = _clean_smsc(raw)
        if sca:
            return sca
        if raw:
            say(f"   [sms] oFono SMSC unreadable ({str(raw)!r}) -> operator table")
    except Exception as e:
        say(f"   [sms] SMSC unreadable via oFono ({e.__class__.__name__})")
    try:
        if MCC == "208" and int(MNC) in _SMSC_FR:
            return _SMSC_FR[int(MNC)]
    except ValueError:
        pass
    return None


def _hdr_display_name(value):
    """Extract a readable number/URI from a From header."""
    v = value.split(";")[0].strip()
    if "<" in v:
        v = v.split("<", 1)[1].split(">", 1)[0]
    for p in ("tel:", "sip:"):
        if v.startswith(p):
            v = v[len(p):]
    return v.split("@")[0]


def extract_sip(buf):
    """Extract a complete SIP message from a TCP stream (headers + Content-Length)."""
    i = buf.find(b"\r\n\r\n")
    if i < 0:
        return None, buf
    cl = 0
    for line in buf[:i].split(b"\r\n"):
        if line.lower().startswith(b"content-length:"):
            try:
                cl = int(line.split(b":", 1)[1].strip())
            except Exception:
                cl = 0
    total = i + 4 + cl
    if len(buf) < total:
        return None, buf
    return bytes(buf[:total]), buf[total:]


def _tcp_send(conn, data):
    try:
        conn.sendall(data)
    except OSError:
        pass


def daemon_loop(inner6, pcscf, ue, srv, s, s_srv, service_route, imsi, my_tel,
                rtp_port=50004, minutes=0, ike=None, epdg_v4=None, tun_in_hex=None,
                auth_ctx=None, listener=None, engine=None):
    """Stay registered and process incoming requests (calls, SMS).
    minutes=0 -> runs forever. auth_ctx -> automatic re-registration.
    engine: VowifiEngine to bind (control surface); otherwise one is created.
    listener: Listener receiving the events (default CliListener)."""
    import select as _sel, time as _t, struct as _st, threading
    import base64 as _b64
    if engine is None:
        engine = VowifiEngine(listener)
    listener = engine.listener
    # engine state + current call (pending = ringing, stop = media thread active)
    estate = {"state": State.REGISTERED}
    def set_state(new):
        if estate["state"] != new:
            estate["state"] = new
            listener.on_state(new)
    active_call = {"stop": None, "callid": None, "pending": None, "dialog": None,
                   "outbound": None, "notify_proc": None}

    def _close_ring():
        """Close the 'snap decision' notification (call answered/rejected/ended)."""
        p = active_call.get("notify_proc")
        active_call["notify_proc"] = None
        if p:
            try:
                p.terminate()   # SIGTERM -> the helper calls CloseNotification
            except Exception:
                pass
    home = f"ims.mnc{MNC}.mcc{MCC}.3gppnetwork.org"
    me = f"sip:{my_tel}@{home}" if my_tel else f"sip:{imsi}@{home}"
    contact = f"<sip:{imsi}@[{inner6}]:{ue['port_s']}>"
    # Contact declaring the MMTEL voice capability (so the network routes calls to us)
    mmtel_contact = (f'<sip:{imsi}@[{inner6}]:{ue["port_s"]}>;'
                     '+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel"')
    ALLOW = "Allow: INVITE, ACK, CANCEL, BYE, UPDATE, PRACK, MESSAGE, OPTIONS, NOTIFY, REFER, INFO"
    P7807 = srv["port_c"]   # P-CSCF port for our replies (it talks to us from 7807)

    # Debug mode (VOWIFI_DEBUG=1): raw probes + tunnel/XFRM counters, very verbose.
    DEBUG = bool(os.environ.get("VOWIFI_DEBUG"))
    # raw sockets: see ALL inbound (UDP/TCP/ICMPv6) -- debug only
    raw_udp = raw_icmp = raw_tcp = None
    if DEBUG:
        raw_udp = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_UDP)
        raw_udp.setblocking(False)
        raw_icmp = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
        raw_icmp.setblocking(False)
        raw_tcp = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_TCP)
        raw_tcp.setblocking(False)
    # TCP LISTENER on the protected port 6001: that is where Bouygues delivers the INVITE
    s_tcp = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s_tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s_tcp.bind((inner6, ue["port_s"]))
    s_tcp.listen(8)
    s_tcp.setblocking(False)
    tcp_conns = {}   # TCP connection -> byte buffer

    # reply to the actual SOURCE of the request (the P-CSCF may have several addresses)
    def reply(req_hd, status, dest=None, **kw):
        s_srv.sendto(sip_response(req_hd, status, **kw), dest or (pcscf, P7807))

    def _build_auth_hdr(method):
        """Recompute the Digest-AKA Authorization header (nc incremented, fresh cnonce)."""
        auth_ctx["nc"] += 1
        nc = "%08x" % auth_ctx["nc"]
        cnonce = secrets.token_hex(8)
        resp = compute_digest_aka(auth_ctx["impi"], auth_ctx["realm"], auth_ctx["res"],
                                  auth_ctx["nonce_b64"], auth_ctx["uri"], method,
                                  nc, cnonce, auth_ctx["qop"])
        return (f'Digest username="{auth_ctx["impi"]}",realm="{auth_ctx["realm"]}",'
                f'nonce="{auth_ctx["nonce_b64"]}",uri="{auth_ctx["uri"]}",'
                f'response="{resp}",algorithm=AKAv1-MD5,'
                f'cnonce="{cnonce}",qop={auth_ctx["qop"]},nc={nc}')

    def _wait_reg_reply(timeout=6):
        """Wait for the reply to our REGISTER on s/s_srv (briefly ignores the rest).
        #24 instrumentation: logs any received packet not recognized as a REGISTER
        response, to distinguish 'P-CSCF silent' from 'response arrived but filtered'."""
        t0 = _t.time()
        seen = 0
        while _t.time() - t0 < timeout:
            rr, _, _ = _sel.select([s, s_srv], [], [], 0.4)
            for so in rr:
                try:
                    d, _f = so.recvfrom(65535)
                except OSError:
                    continue
                seen += 1
                st, hd = sip_parse(d)
                if st.startswith("SIP/2.0") and "REGISTER" in (hd.get("cseq", [""])[0] or ""):
                    return st, hd
                first = (st or d[:48].decode("latin1", "replace")).split("\r")[0]
                say(f"   [reg] packet ignored while waiting (:{_f[1]}): {first[:60]!r}")
        if seen == 0:
            say("   [reg] no packet received while waiting")
        return None

    def refresh_register():
        """Periodic protected re-REGISTER. Handles a possible 401 re-challenge."""
        if auth_ctx is None:
            return None
        auth_ctx["cseq"] += 1
        ah = _build_auth_hdr("REGISTER")
        reg = build_reg(inner6, ue["port_c"], imsi, auth_ctx["call_id"],
                        auth_ctx["from_tag"], auth_ctx["cseq"], ue, ah, auth_ctx["secverify"])
        in0 = sa_packets(tun_in_hex) if tun_in_hex else None
        t_send = _t.time()
        try:
            s.sendto(reg, (pcscf, srv["port_s"]))
        except OSError as e:
            say(f"   [reg] re-REGISTER send failed: {e}")
            return None
        rep = _wait_reg_reply()
        if not rep:
            dt = _t.time() - t_send
            in1 = sa_packets(tun_in_hex) if tun_in_hex else None
            din = (in1 - in0) if (in0 is not None and in1 is not None) else "?"
            say(f"   [reg] NO response in {dt:.1f}s (inbound tunnel +{din})")
            if din == 0:
                say("   [reg] -> nothing came back through the tunnel: P-CSCF silent "
                    "or NAT/SA mapping dropped (insufficient keepalive?)")
            elif isinstance(din, int) and din > 0:
                say("   [reg] -> traffic DID come back but not the REGISTER response "
                    "(see 'packet ignored' above)")
            return None
        st, hd = rep
        if st.startswith("SIP/2.0 200"):
            exp = _granted_expires(hd) or auth_ctx["expires"]
            auth_ctx["expires"] = exp
            say(f"   [reg] re-registration OK (expires in {exp}s)")
            return exp
        if st.startswith("SIP/2.0 401"):
            # re-challenge: new nonce -> new AKA auth on the SIM (SAs unchanged)
            say("   [reg] 401: re-authentication (new AKA challenge)")
            wa = hd.get("www-authenticate", [None])[0]
            if not wa:
                return None
            ap = parse_auth_params(wa)
            nb = ap.get("nonce", "")
            try:
                nonce = _b64.b64decode(nb + "=" * (-len(nb) % 4))
                res = SIM_OBJ.umts_auth(nonce[:16], nonce[16:32])
                rk = {k.upper(): v for k, v in res.items()}
                if not rk.get("RES"):
                    say("   [reg] AKA failure on re-challenge"); return None
                auth_ctx["nonce_b64"] = nb
                auth_ctx["realm"] = ap.get("realm", auth_ctx["realm"])
                auth_ctx["qop"] = ap.get("qop", auth_ctx["qop"])
                auth_ctx["res"] = rk["RES"]
                auth_ctx["nc"] = 0
            except Exception as e:
                say(f"   [reg] re-challenge error: {e}"); return None
            auth_ctx["cseq"] += 1
            ah2 = _build_auth_hdr("REGISTER")
            reg2 = build_reg(inner6, ue["port_c"], imsi, auth_ctx["call_id"],
                             auth_ctx["from_tag"], auth_ctx["cseq"], ue, ah2, auth_ctx["secverify"])
            try:
                s.sendto(reg2, (pcscf, srv["port_s"]))
            except OSError:
                return None
            rep2 = _wait_reg_reply()
            if rep2 and rep2[0].startswith("SIP/2.0 200"):
                exp = _granted_expires(rep2[1]) or auth_ctx["expires"]
                auth_ctx["expires"] = exp
                say(f"   [reg] re-authenticated OK (expires in {exp}s)")
                return exp
            say(f"   [reg] re-auth failed: {rep2[0] if rep2 else 'no response'}")
            return None
        say(f"   [reg] unexpected response to re-REGISTER: {st}")
        return None

    # Common UDP/TCP handling of a request. send(status, **kw) sends a response.
    def handle_request(hd, txt, send, raw=b""):
        """raw = raw message bytes: essential for binary bodies
        (SMS vnd.3gpp.sms), which the utf-8 decoding of txt would corrupt."""
        method = txt.split(" ", 1)[0].upper()
        if method.startswith("SIP/2.0"):
            # response (to our MESSAGE, re-REGISTER, outgoing INVITE, etc.)
            status = txt.split("\r\n", 1)[0]
            cseq = (hd.get("cseq", [""]) or [""])[0].strip()
            say(f"   <<< {status}   (CSeq {cseq})")
            ob = active_call.get("outbound")
            callid = (hd.get("call-id", [""]) or [""])[0]
            if ob and callid == ob["call_id"] and cseq.endswith("INVITE"):
                _on_invite_response(hd, txt, status)
            return
        if method == "MESSAGE":
            ctype = _hget(hd, "content-type", "c").split(";")[0].strip().lower()
            if ctype == SMS_CT:
                # SMS over IP: acknowledge the SIP transaction, then process the RP
                send("200 OK")
                try:
                    _on_sms_ip(hd, raw)
                except Exception as e:
                    say(f"   !! [sms] MESSAGE handling: {e.__class__.__name__}: {e}")
            else:
                # plain text (SIP-SIP / page-mode): legacy behavior
                body = txt.split("\r\n\r\n", 1)[1] if "\r\n\r\n" in txt else ""
                frm = _hdr_display_name(hd.get("from", [""])[0])
                listener.on_sms(frm, body.strip())
                send("200 OK")
        elif method == "OPTIONS":
            send("200 OK", contact=mmtel_contact,
                 extra=[ALLOW, "Accept: application/sdp",
                        'Accept-Contact: *;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel"'])
        elif method in ("BYE", "CANCEL"):
            pend = active_call.get("pending")
            if pend is not None and not pend.settled():
                # caller hangs up during ringing
                _close_ring()
                pend.cancel()
                active_call["pending"] = None
                listener.on_call_state(pend.id, "ended")
                set_state(State.REGISTERED)
                say("   >>> call cancelled by the caller")
            elif active_call.get("stop") is not None:
                active_call["stop"].set()
                active_call["stop"] = None
                cid = active_call.get("callid")
                active_call["callid"] = None
                if cid:
                    listener.on_call_state(cid, "ended")
                set_state(State.REGISTERED)
                say("   >>> call ended (BYE from the network) -- media stopped")
            else:
                say("   >>> BYE/CANCEL (no active call)")
            send("200 OK")
        elif method == "ACK":
            pass
        elif method == "INVITE":
            # stop any previous call still active / ringing
            if active_call.get("stop") is not None:
                active_call["stop"].set()
                active_call["stop"] = None
            if active_call.get("pending") is not None:
                _close_ring()
                active_call["pending"].cancel()
                active_call["pending"] = None
            frm = _hdr_display_name(hd.get("from", [""])[0])
            call_id = (hd.get("call-id", [""]) or [""])[0]
            # --- parse the SDP offer: media address + offered codecs ---
            media_ip = media_port = None
            offer_pts = []
            rtpmap = {}
            if "\r\n\r\n" in txt:
                csdp, medias = parse_sdp(txt.split("\r\n\r\n", 1)[1])
                for m in medias:
                    if m["type"] == "audio" and m["port"]:
                        cm = (m["conn"] or csdp or "").replace("IN IP6 ", "").replace("IN IP4 ", "").strip()
                        media_ip, media_port = cm, m["port"]
                        offer_pts = m["fmts"]
                        rtpmap = m["rtpmap"]
            offer_ints = []
            for f in offer_pts:
                try:
                    offer_ints.append(int(f))
                except ValueError:
                    pass
            # pick a codec we can encode/decode: PCMU(0) then PCMA(8)
            tx_pt = 0 if 0 in offer_ints else (8 if 8 in offer_ints else None)
            tevent = 101 if 101 in offer_ints else (98 if 98 in offer_ints else None)
            if tx_pt is None:
                tx_pt = 0  # no G.711 in the offer (AMR?): try PCMU
            answer_pts = [tx_pt] + ([tevent] if tevent else [])
            to_tag = secrets.token_hex(6)
            # immediate provisional responses (prevents the P-CSCF from giving up)
            send("100 Trying")
            send("180 Ringing", to_tag=to_tag, contact=mmtel_contact, extra=[ALLOW])

            # ---- deferred decision: answer() / reject() (no more unconditional auto-answer) ----
            def _uri_of(hdrval):
                v = hdrval.split(";")[0].strip()
                if "<" in v:
                    v = v.split("<", 1)[1].split(">", 1)[0]
                return v

            def do_answer(mip=media_ip, mport=media_port, txp=tx_pt, apts=answer_pts, cid=call_id, tev=tevent):
                _close_ring()
                ans = build_sdp(inner6, rtp_port, sid=int(_t.time()), only=apts)
                send("200 OK", to_tag=to_tag, contact=mmtel_contact, body=ans, extra=[ALLOW])
                active_call["pending"] = None
                active_call["callid"] = cid
                # dialog state for a BYE from our side (local hang-up)
                caller_from = hd.get("from", [""])[0]
                contact = hd.get("contact", [""])
                rr = hd.get("record-route", [])
                active_call["dialog"] = {
                    "call_id": cid,
                    "local_tag": to_tag,                       # our tag (UAS side)
                    "to_hdr": caller_from,                      # the caller + their tag
                    "ruri": _uri_of(contact[0]) if contact and contact[0] else _uri_of(caller_from),
                    "route": rr[0] if rr else service_route,
                    "cseq": 1,
                }
                set_state(State.IN_CALL)
                listener.on_call_state(cid, "active")
                say(f"   >>> ANSWERED (200 OK, codec PT={txp})")
                if not (mip and mport):
                    say("   (no media endpoint in the INVITE)")
                    return
                stop_ev = threading.Event()
                active_call["stop"] = stop_ev
                dtmf_q = deque()
                active_call["dtmf_q"] = dtmf_q

                def run_call(tev=tev):
                    say(f"   >>> MEDIA: [{mip}]:{mport} -- speak!")
                    by_silence = False
                    try:
                        by_silence = rtp_session(inner6, mip, mport, rtp_port, duration=600,
                                                 stop_event=stop_ev, tx_pt=txp, rx_pts=(0, 8),
                                                 tevent_pt=tev, dtmf_queue=dtmf_q)
                    except Exception as e:
                        say(f"   !! media error: {e}")
                    # ended by silence (network BYE missing): we notify the network ourselves
                    dlg = active_call.get("dialog")
                    if by_silence and dlg:
                        dlg["cseq"] += 1
                        _sv, _rq = _secagree()
                        bye = build_followup("BYE", dlg["ruri"], inner6, ue["port_c"], me, None,
                                             dlg["call_id"], dlg["local_tag"], dlg["to_hdr"],
                                             dlg["cseq"], dlg["route"], srv_raw=_sv, extra=_rq)
                        try:
                            s.sendto(bye, (pcscf, srv["port_s"]))
                            say("   >>> BYE sent (ended by silence)")
                        except OSError:
                            pass
                    if active_call.get("stop") is stop_ev:
                        active_call["stop"] = None
                        active_call["callid"] = None
                        active_call["dialog"] = None
                        listener.on_call_state(cid, "ended")
                        set_state(State.REGISTERED)
                    say("   --- call ended, back to listening ---")

                threading.Thread(target=run_call, daemon=True).start()

            def do_reject(cid=call_id):
                _close_ring()
                send("603 Decline", to_tag=to_tag)
                active_call["pending"] = None
                listener.on_call_state(cid, "ended")
                set_state(State.REGISTERED)
                say("   >>> call rejected (603 Decline)")

            call = IncomingCall(frm, call_id, do_answer, do_reject)
            active_call["pending"] = call
            listener.on_incoming_call(call)
            say(f"   codecs offered: {offer_pts}  {rtpmap}  -> answer PT={tx_pt}")
            listener.on_call_state(call_id, "ringing")

            # ---- "snap decision" notification: answer even on a locked screen ----
            # A helper (demoted to phablet) shows the notification and returns the decision.
            # Disabled when going through the Telepathy integration (the CM + telephony-service
            # already show the native snap decision): VOWIFI_SUPPRESS_NOTIFY=1.
            if os.environ.get("VOWIFI_SUPPRESS_NOTIFY") == "1":
                say("   (engine notification disabled -> native snap decision via Telepathy)")
            else:
              try:
                _np = _phablet_spawn(["python3", "-c", _NOTIFY_HELPER, str(frm)])
                active_call["notify_proc"] = _np
                def _ring_reader(c=call, p=_np):
                    line = ""
                    try:
                        raw = p.stdout.readline()
                        line = raw.decode(errors="ignore").strip() if raw else ""
                    except Exception:
                        line = ""
                    if line == "accept":
                        say("   >>> answered via notification (snap decision)")
                        c.answer()
                    elif line == "reject":
                        say("   >>> rejected via notification (snap decision)")
                        if not c.settled():
                            c.reject()
                    # closed/timeout/nobus/"": the app or the 30s auto-reject takes over
                threading.Thread(target=_ring_reader, name="vowifi-ring", daemon=True).start()
                say("   (answerable notification shown)")
              except Exception as _e:
                say(f"   (snap-decision unavailable: {_e})")

            # policy: MANUAL by default (the app shows Answer/Decline).
            # VOWIFI_AUTOANSWER=1 -> auto-answer (handy for a test without UI).
            auto = os.environ.get("VOWIFI_AUTOANSWER", "0") == "1"
            if auto:
                delay = float(os.environ.get("VOWIFI_AUTOANSWER_DELAY", "1"))
                say(f"   (auto-answer in {delay:g}s; VOWIFI_AUTOANSWER=0 for manual mode)")
                threading.Timer(delay, call.answer).start()
            else:
                # manual mode: automatic reject after 30s if nobody answers
                say("   (manual mode: waiting for Answer/Decline from the app, 30s max)")
                threading.Timer(30.0, lambda: (not call.settled()) and call.reject()).start()

    # ---- control surface exposed to the engine (external control: D-Bus/UI) ----
    def _secagree():
        """Returns (Security-Verify, [Require/Proxy-Require sec-agree]) for every
        outgoing request: the P-CSCF requires it (otherwise 494 Security Agreement Required)."""
        sv = auth_ctx.get("secverify") if auth_ctx else None
        return sv, (["Require: sec-agree", "Proxy-Require: sec-agree"] if sv else [])

    def _ctl_answer():
        c = active_call.get("pending")
        if c is not None:
            c.answer()

    def _ctl_reject():
        c = active_call.get("pending")
        if c is not None:
            c.reject()

    def _ctl_hangup():
        say(f"   [ctl] Hangup received (outbound={bool(active_call.get('outbound'))} "
            f"stop={active_call.get('stop') is not None} "
            f"dialog={active_call.get('dialog') is not None} "
            f"callid={bool(active_call.get('callid'))})")
        # OUTGOING still ringing (no 200 OK) -> CANCEL + release the state.
        # Without this, active_call["outbound"] stays set and blocks all subsequent
        # calls ("[dial] a call is already in progress").
        ob = active_call.get("outbound")
        if ob and not ob.get("answered"):
            sv, _rq = _secagree()
            try:
                cx = build_followup("CANCEL", ob["ruri"], inner6, ue["port_c"], me, None,
                                    ob["call_id"], ob["from_tag"], ob.get("to_hdr"),
                                    ob["cseq"], ob["route"], srv_raw=sv)
                s.sendto(cx, (pcscf, srv["port_s"]))
                say("   >>> CANCEL sent (outgoing hung up while ringing)")
            except Exception as e:
                say(f"   !! CANCEL failed: {e}")
            active_call["outbound"] = None
            listener.on_call_state(ob["call_id"], "ended")
            set_state(State.REGISTERED)
            return
        # stop the local media
        if active_call.get("stop") is not None:
            active_call["stop"].set()
            active_call["stop"] = None
        # send a BYE if we have the dialog state (UAS side)
        dlg = active_call.get("dialog")
        if dlg:
            dlg["cseq"] += 1
            sv, reqhdrs = _secagree()
            bye = build_followup("BYE", dlg["ruri"], inner6, ue["port_c"], me, None,
                                 dlg["call_id"], dlg["local_tag"], dlg["to_hdr"],
                                 dlg["cseq"], dlg["route"], srv_raw=sv, extra=reqhdrs)
            try:
                s.sendto(bye, (pcscf, srv["port_s"]))
                say("   >>> BYE sent (local hang-up)")
            except OSError as e:
                say(f"   !! BYE failed: {e}")
        cid = active_call.get("callid")
        active_call["callid"] = None
        active_call["dialog"] = None
        if cid:
            listener.on_call_state(cid, "ended")
        set_state(State.REGISTERED)

    # ---------------- SMS over IP (TS 24.341) ----------------
    sms_state = {"mr": secrets.randbelow(256), "tp_mr": secrets.randbelow(256),
                 "ref": secrets.randbelow(256), "pending": {}, "parts": {},
                 "smsc": read_smsc(), "mms": []}
    say(f"   [sms] SMSC: {sms_state['smsc'] or 'UNKNOWN (set VOWIFI_SMSC)'}"
        f" | SMS over IP: {'active' if _smsip_on() else 'disabled (VOWIFI_SMSIP=0)'}")

    def _sms_send_raw(ruri, to_uri, body, extra=None):
        """Send a SIP MESSAGE 'application/vnd.3gpp.sms' (binary RP body)."""
        cid = secrets.token_hex(12)
        ftag = secrets.token_hex(6)
        sv, reqhdrs = _secagree()
        msg = build_followup("MESSAGE", ruri, inner6, ue["port_c"], me, None, cid, ftag,
                             f"<{to_uri}>", 1, service_route, body=body,
                             content_type=SMS_CT, srv_raw=sv,
                             extra=list(reqhdrs or []) + list(extra or []))
        try:
            s.sendto(msg, (pcscf, srv["port_s"]))
            return True
        except OSError as e:
            say(f"   !! SMS MESSAGE send: {e}")
            return False

    def _smsc():
        if not sms_state["smsc"]:
            sms_state["smsc"] = read_smsc()
        return sms_state["smsc"]

    def _ctl_send_sms(to, text):
        """Outgoing SMS: SMS-SUBMIT TPDU (concatenated if long) inside an RP-DATA,
        sent to the SMSC. The ack (RP-ACK/RP-ERROR) comes back as an incoming MESSAGE."""
        to, text = str(to), str(text)
        smsc = _smsc()
        if not smsc:
            say("   !! SMSC unknown (oFono silent, VOWIFI_SMSC empty) -> SMS not sent")
            return False
        sms_state["ref"] = (sms_state["ref"] + 1) & 0xFF
        tpdus = sms_submit_tpdus(to, text, sms_state["tp_mr"], sms_state["ref"])
        sms_state["tp_mr"] = (sms_state["tp_mr"] + len(tpdus)) & 0xFF
        # R-URI to the SMSC (TS 24.341): sip:...;user=phone (default) or tel: if refused
        ruri = (f"tel:{smsc}" if os.environ.get("VOWIFI_SMS_RURI", "sip") == "tel"
                else f"sip:{smsc}@{home};user=phone")
        ok = True
        for tp in tpdus:
            mr = sms_state["mr"] = (sms_state["mr"] + 1) & 0xFF
            sms_state["pending"][mr] = to
            ok = _sms_send_raw(ruri, f"tel:{smsc}", rp_data_mo(mr, smsc, tp)) and ok
        say(f"   >>> SMS to {to}: {len(tpdus)} part(s), {len(text)} chars "
            f"({'GSM7' if gsm7_encodable(text) else 'UCS2'}) via SMSC {smsc}")
        return ok

    def _sms_ack(hd, mr):
        """RP-ACK to the network sender (P-Asserted-Identity), In-Reply-To = Call-ID."""
        src = _hget(hd, "p-asserted-identity", "from", "f")
        uri = _hdr_uri(src)
        if not uri:
            say("   !! [sms] no address for the RP-ACK"); return
        ruri = f"sip:{uri[4:]}@{home};user=phone" if uri.startswith("tel:") else uri
        cid = _hget(hd, "call-id", "i")
        _sms_send_raw(ruri, uri, rp_ack_mo(mr), extra=[f"In-Reply-To: {cid}"])
        say(f"   [sms] RP-ACK sent (MR={mr}) -> {uri}")

    def _on_sms_ip(hd, raw):
        """MESSAGE vnd.3gpp.sms received: incoming SMS, or ack of our outgoing SMS."""
        body = raw.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in raw else b""
        try:
            clen = int(_hget(hd, "content-length", "l") or "0")
            if 0 < clen <= len(body):
                body = body[:clen]
        except ValueError:
            pass
        rp = rp_decode(body)
        if not rp:
            say(f"   !! [sms] unreadable vnd.3gpp.sms body ({body[:24].hex()})"); return
        mti = rp["mti"]
        if mti == 1:                                        # RP-DATA: incoming SMS
            dec = sms_deliver_decode(rp.get("tpdu", b""))
            _sms_ack(hd, rp["mr"])                          # acknowledge in all cases
            if not dec:
                say(f"   [sms] non SMS-DELIVER TPDU (status report?): "
                    f"{rp.get('tpdu', b'')[:16].hex()}"); return
            wap = dec["port"] == WAP_PUSH_PORT
            # reassemble the text (SMS) or the raw bytes (binary WAP Push)
            piece = dec["data"] if wap else dec["text"]
            if dec["concat"]:
                ref, total, seq = dec["concat"]
                key = (dec["sender"], ref, wap)
                ent = sms_state["parts"].setdefault(key, {"total": total, "p": {}, "t": time.time()})
                ent["p"][seq] = piece
                say(f"   [sms] part {seq}/{total} from {dec['sender']} (ref {ref}"
                    f"{', WAP Push' if wap else ''})")
                if len(ent["p"]) < total:
                    return
                parts = [ent["p"][k] for k in sorted(ent["p"])]
                piece = b"".join(parts) if wap else "".join(parts)
                del sms_state["parts"][key]
            # cleanup: orphan parts older than 15 min
            for k in [k for k, v in sms_state["parts"].items() if time.time() - v["t"] > 900]:
                sms_state["parts"].pop(k, None)
            if wap:
                # MMS notification: do NOT show it as an SMS (it would be unreadable binary)
                n = mms_notification_decode(piece)
                if n:
                    say(f"   <<< MMS announced by {n.get('from') or dec['sender']}: "
                        f"{n.get('size') or '?'} B, subject {n.get('subject') or '-'!r}")
                    say(f"   [mms] content to fetch: {n.get('location', '?')} "
                        f"(transaction {n.get('transaction', '?')})")
                    sms_state["mms"].append(n)
                else:
                    say(f"   [mms] unrecognized WAP Push ({len(piece)} B): {piece[:32].hex()}")
                return
            if dec["port"] is not None:
                # application SMS (port): not forwarded to the Messages app, but we show
                # the text -- useful for a verification code (e.g. RCS config).
                extrait = piece if isinstance(piece, str) else piece[:64].hex()
                say(f"   [sms] application SMS port {dec['port']} from {dec['sender']}: {extrait!r}")
                return
            say(f"   <<< SMS from {dec['sender']} ({len(piece)} chars)")
            listener.on_sms(dec["sender"], piece)
        elif mti == 3:                                      # RP-ACK: our SMS accepted
            to = sms_state["pending"].pop(rp["mr"], "?")
            say(f"   [sms] SMS to {to} ACCEPTED by the SMSC (RP-ACK, MR={rp['mr']})")
        elif mti == 5:                                      # RP-ERROR: refused
            to = sms_state["pending"].pop(rp["mr"], "?")
            c = rp.get("cause")
            say(f"   !! SMS to {to} REFUSED: cause {c} ({RP_CAUSES.get(c, 'unknown')})")
        else:
            say(f"   [sms] RP message mti={mti} ignored")

    def _ctl_dtmf(digits):
        """Push one or more DTMF keys into the active call's queue.
        The RTP sending thread emits them as RFC 2833 (telephone-event)."""
        q = active_call.get("dtmf_q")
        if active_call.get("stop") is None or q is None:
            say("   [dtmf] no active call -> ignored")
            return False
        n = 0
        for ch in str(digits):
            if ch in "0123456789*#ABCDabcd":
                q.append(ch); n += 1
        say(f"   [dtmf] {n} key(s) queued: {digits!r}")
        return n > 0

    def _ctl_deregister():
        # clean de-registration: REGISTER Expires:0 (do it while the bearer still holds)
        if auth_ctx is None:
            say("   [reg] no auth context: de-registration impossible")
            return False
        auth_ctx["cseq"] += 1
        ah = _build_auth_hdr("REGISTER")
        reg = build_reg(inner6, ue["port_c"], imsi, auth_ctx["call_id"],
                        auth_ctx["from_tag"], auth_ctx["cseq"], ue, ah,
                        auth_ctx["secverify"], expires=0)
        try:
            s.sendto(reg, (pcscf, srv["port_s"]))
            say("   [reg] de-registration sent (Expires:0)")
            listener.on_registration(False)
            set_state(State.TUNNEL_UP)
            return True
        except OSError as e:
            say(f"   [reg] de-registration failed: {e}")
            return False

    # ---------- outgoing call (event-driven, controlled by the select loop) ----------
    def _uri_in(hdrval):
        v = (hdrval or "").split(";")[0].strip()
        if "<" in v:
            v = v.split("<", 1)[1].split(">", 1)[0]
        return v

    def _send_ack(ob, to_hdr, branch, route):
        ack = [
            f"ACK {ob['ruri']} SIP/2.0",
            f"Via: SIP/2.0/UDP [{inner6}]:{ue['port_c']};branch={branch};rport",
            "Max-Forwards: 70",
        ]
        if route:
            ack.append(f"Route: {route}")
        ack += [
            f"From: <{me}>;tag={ob['from_tag']}",
            f"To: {to_hdr}",
            f"Call-ID: {ob['call_id']}",
            f"CSeq: {ob['cseq']} ACK",
            "Content-Length: 0", "", "",
        ]
        try:
            s.sendto("\r\n".join(ack).encode(), (pcscf, srv["port_s"]))
        except OSError:
            pass

    def _ctl_dial(number):
        if active_call.get("stop") or active_call.get("pending") or active_call.get("outbound"):
            say("   [dial] a call is already in progress")
            return False
        callee = normalize_callee(str(number))
        home = f"ims.mnc{MNC}.mcc{MCC}.3gppnetwork.org"
        call_id = secrets.token_hex(12)
        from_tag = secrets.token_hex(6)
        branch = "z9hG4bK" + secrets.token_hex(8)
        # AMR-WB prioritized if requested (VOWIFI_CODEC=amrwb), with G.711 fallback.
        # Deliberately lean offer ([97,8,101]) to stay below ~1340 B (above that,
        # Bouygues fragments and drops the INVITE).
        _amrwb_pref = os.environ.get("VOWIFI_CODEC", "g711").lower() == "amrwb"
        _offer_pts = [97, 8, 101] if _amrwb_pref else [8, 0, 101]
        sdp = build_sdp(inner6, rtp_port, sid=int(_t.time()), only=_offer_pts)
        sv, reqhdrs = _secagree()
        # lean=True: compact INVITE (~1272 B) to stay below Bouygues'
        # fragmentation threshold (~1340 B), otherwise the packet is dropped without a response.
        inv = build_invite(inner6, ue["port_c"], imsi, my_tel, callee, call_id, from_tag,
                           service_route, sdp, sv, supported="100rel,timer,gruu",
                           branch=branch, extra=reqhdrs, lean=True)
        say(f"   [dial] outgoing INVITE = {len(inv)} bytes (Bouygues drops above ~1340)")
        say(f"   [dial] codecs offered = {_offer_pts}"
            + ("  (AMR-WB prioritized)" if _amrwb_pref else "  (G.711)"))
        active_call["outbound"] = {
            "call_id": call_id, "from_tag": from_tag, "cseq": 1, "branch": branch,
            "ruri": f"sip:{callee}@{home};user=phone", "route": service_route,
            "rtp_port": rtp_port, "number": callee, "to_hdr": None, "answered": False,
            "heard": False,   # did we receive AT LEAST one response (100/180/...)?
        }
        try:
            s.sendto(inv, (pcscf, srv["port_s"]))
        except OSError as e:
            say(f"   [dial] INVITE send failed: {e}")
            active_call["outbound"] = None
            return False
        listener.on_call_state(call_id, "calling")
        say(f"   >>> OUTGOING CALL to {callee}")

        # guard: if no final response (no 200/4xx) within the delay,
        # release the state otherwise it blocks subsequent calls.
        def _out_timeout(cid=call_id):
            ob2 = active_call.get("outbound")
            if ob2 and ob2.get("call_id") == cid and not ob2.get("answered"):
                heard = ob2.get("heard")
                say("   >>> outgoing without final response (timeout) -> giving up")
                active_call["outbound"] = None
                listener.on_call_state(cid, "ended")
                set_state(State.REGISTERED)
                if not heard:
                    # NO response from the P-CSCF -> IMS link probably dead: rebuild
                    say("   [resilience] INVITE with no response at all -> rebuilding the tunnel")
                    _restart_engine("outgoing INVITE with no response (dead IMS link)")
        threading.Timer(45.0, _out_timeout).start()
        return True

    def _on_invite_response(hd, txt, status):
        ob = active_call.get("outbound")
        if not ob:
            return
        ob["heard"] = True   # the P-CSCF responds -> the IMS link is alive
        try:
            code = int(status.split()[1])
        except (IndexError, ValueError):
            return
        to = (hd.get("to", [""]) or [""])[0]
        if ";tag=" in to:
            ob["to_hdr"] = to
        rr = hd.get("record-route", [])
        route = rr[0] if rr else ob["route"]
        if code < 180:
            return                                  # 100 Trying
        if code < 200:
            listener.on_call_state(ob["call_id"], "ringing")
            say("   >>> ringing (callee)")
            return
        if 200 <= code < 300:
            if ob["answered"]:
                return
            ob["answered"] = True
            # ACK 2xx: new transaction (new branch), end-to-end
            _send_ack(ob, ob["to_hdr"] or to, "z9hG4bK" + secrets.token_hex(8), route)
            # answer SDP -> media endpoint + codec
            mip = mport = None
            apt = 8
            codec_sel = "g711"
            otev = None       # telephone-event PT (RFC 2833) accepted by the callee
            if "\r\n\r\n" in txt:
                csdp, medias = parse_sdp(txt.split("\r\n\r\n", 1)[1])
                for m in medias:
                    if m["type"] == "audio" and m["port"]:
                        cm = (m["conn"] or csdp or "").replace("IN IP6 ", "").replace("IN IP4 ", "").strip()
                        mip, mport = cm, m["port"]
                        pts = [int(x) for x in m["fmts"] if x.isdigit()]
                        rmap = m.get("rtpmap") or {}
                        _amrwb_desc = str(rmap.get("97") or rmap.get(97) or "").upper()
                        if (os.environ.get("VOWIFI_CODEC", "g711").lower() == "amrwb"
                                and 97 in pts and "AMR-WB" in _amrwb_desc):
                            apt = 97; codec_sel = "amrwb"
                        else:
                            apt = 0 if 0 in pts else (8 if 8 in pts else (pts[0] if pts else 8))
                        for _pt, _nm in rmap.items():
                            if "telephone-event" in str(_nm):
                                try:
                                    otev = int(_pt)
                                except (TypeError, ValueError):
                                    pass
                                break
                        if otev is None:   # fallback: 101 if present in the fmts
                            otev = 101 if 101 in pts else (98 if 98 in pts else None)
            active_call["callid"] = ob["call_id"]
            active_call["dialog"] = {              # for the BYE (UAC side)
                "call_id": ob["call_id"], "local_tag": ob["from_tag"],
                "to_hdr": ob["to_hdr"] or to, "ruri": _uri_in(ob["to_hdr"] or to),
                "route": route, "cseq": ob["cseq"],
            }
            set_state(State.IN_CALL)
            listener.on_call_state(ob["call_id"], "active")
            say(f"   >>> call established (codec PT={apt})")
            if mip and mport:
                stop_ev = threading.Event()
                active_call["stop"] = stop_ev
                cid = ob["call_id"]
                dtmf_q = deque()
                active_call["dtmf_q"] = dtmf_q

                def run_out(mip=mip, mport=mport, apt=apt, cid=cid, ev=stop_ev, tev=otev, dq=dtmf_q, cod=codec_sel):
                    say(f"   >>> MEDIA: [{mip}]:{mport} -- speak!"
                        + ("  (AMR-WB)" if cod == "amrwb" else ""))
                    by_silence = False
                    try:
                        by_silence = rtp_session(inner6, mip, mport, rtp_port, duration=600,
                                                 stop_event=ev, tx_pt=apt,
                                                 rx_pts=((97,) if cod == "amrwb" else (0, 8)),
                                                 tevent_pt=tev, dtmf_queue=dq, codec=cod)
                    except Exception as e:
                        say(f"   !! media error: {e}")
                    dlg = active_call.get("dialog")
                    if by_silence and dlg:
                        dlg["cseq"] += 1
                        _sv, _rq = _secagree()
                        bye = build_followup("BYE", dlg["ruri"], inner6, ue["port_c"], me, None,
                                             dlg["call_id"], dlg["local_tag"], dlg["to_hdr"],
                                             dlg["cseq"], dlg["route"], srv_raw=_sv, extra=_rq)
                        try:
                            s.sendto(bye, (pcscf, srv["port_s"]))
                            say("   >>> BYE sent (ended by silence)")
                        except OSError:
                            pass
                    if active_call.get("stop") is ev:
                        active_call["stop"] = None
                        active_call["callid"] = None
                        active_call["dialog"] = None
                        listener.on_call_state(cid, "ended")
                        set_state(State.REGISTERED)
                    say("   --- call ended, back to listening ---")

                threading.Thread(target=run_out, daemon=True).start()
            active_call["outbound"] = None
            return
        # >= 300: failure. Hop-by-hop ACK in the SAME transaction (same branch)
        _send_ack(ob, ob["to_hdr"] or to, ob["branch"], route)
        listener.on_call_state(ob["call_id"], "ended")
        set_state(State.REGISTERED)
        active_call["outbound"] = None
        say(f"   >>> outgoing call failed ({code})")

    engine._bind(get_state=lambda: estate["state"],
                 answer=_ctl_answer, reject=_ctl_reject,
                 hangup=_ctl_hangup, send_sms=_ctl_send_sms,
                 deregister=_ctl_deregister, dial=_ctl_dial, send_dtmf=_ctl_dtmf)

    # ---- bearer monitor: detects WiFi up/down/IP change ----
    def _restart_engine(reason):
        # full rebuild: install_tunnel cleans the dead tunnel (flush xfrm
        # + del ipsec0) then rebuilds. We re-exec the process to start clean.
        say("")
        say(f"   ===========  RECONNECTION ({reason}): restarting the engine  ===========")
        try:
            listener.on_registration(False)
            set_state(State.IDLE)
            bearer_mon.stop()
        except Exception:
            pass
        _t.sleep(3)                      # let the network stabilize
        try:
            os.execv(sys.executable, [sys.executable] + sys.argv)
        except Exception as e:
            say(f"   !! restart failed: {e}")

    def _bearer_up(ip, iface):
        listener.on_bearer(True, ip)
        say(f"   [bearer] restored: {ip} ({iface})")
        _restart_engine(f"WiFi back {ip}")

    def _bearer_down():
        listener.on_bearer(False)
        # the tunnel is dead: we are no longer registered -> reflect the real state
        if active_call.get("stop") is None and active_call.get("pending") is None:
            listener.on_registration(False)
            set_state(State.IDLE)
        say("   [bearer] lost (WiFi down) -- OFFLINE, no longer registered")

    def _bearer_changed(old, new, iface):
        listener.on_bearer(True, new)
        say(f"   [bearer] IP changed {old} -> {new} ({iface})")
        _restart_engine(f"IP changed -> {new}")

    bearer_mon = BearerMonitor(on_up=_bearer_up, on_down=_bearer_down,
                               on_changed=_bearer_changed, interval=5.0)
    bearer_mon.prime()   # bearer already up at registration: silent initial state
    bearer_mon.start()
    say(f"   [bearer] monitoring active (start: {bearer_mon._cur})")

    say(f"   registration P-CSCF = {pcscf}  (we reply to the real source of each request)")

    # re-registration schedule: at ~50% of the expiry, bounded [5 min, 1 h]
    def _refresh_delay():
        # re-REGISTER at half the expiry, bounded 5-10 min: this keeps
        # the registration fresh AND detects a dead link in <=10 min (instead of 30).
        exp = (auth_ctx or {}).get("expires", 3600)
        return min(max(int(exp * 0.5), 300), 600)

    say("")
    say("   ================  VoWiFi DAEMON: LISTENING  ================")
    # startup events for the front-end (the engine is already registered here)
    listener.on_registration(True, f"tel:{my_tel}" if my_tel else f"sip:{imsi}")
    listener.on_state(State.REGISTERED)
    say(f"   Registered as tel:{my_tel}")
    say(f"   Call/text this number from another phone to test.")
    if auth_ctx is not None:
        say(f"   Auto re-registration every {_refresh_delay()}s "
            f"(granted expiry {auth_ctx['expires']}s)")
    if minutes > 0:
        say(f"   (window {minutes} min; Ctrl+C to stop)")
    else:
        say(f"   (runs continuously; Ctrl+C to stop)")
    say("")

    end = _t.time() + minutes * 60 if minutes > 0 else None
    last_ka = 0
    last_sipka = 0         # SIP keepalive (CRLF) to the P-CSCF
    last_poll = 0
    reg_fails = 0          # consecutive re-REGISTERs without response -> rebuild
    next_refresh = _t.time() + _refresh_delay() if auth_ctx is not None else None
    tin = sa_packets(tun_in_hex) if tun_in_hex else None
    reasm0 = reasm_stats()
    xfrm0 = xfrm_stat()
    dbg_socks = [x for x in (raw_udp, raw_icmp, raw_tcp) if x is not None]
    base_socks = [s, s_srv, s_tcp] + dbg_socks
    while end is None or _t.time() < end:
        # Adaptive timeout (#25 battery life): sleep until the next periodic
        # event (keepalive / re-REGISTER), bounded [0.2s, 5s]. Incoming traffic
        # (INVITE, SMS, BYE) wakes select() immediately anyway, so
        # lengthening this timeout outside a call saves CPU wakeups without
        # delaying anything. Before: a wakeup every 1s permanently.
        _now = _t.time()
        _waits = [_NAT_KEEPALIVE - (_now - last_ka)]
        if active_call.get("stop") is None:
            _waits.append(30 - (_now - last_sipka))
            if next_refresh is not None:
                _waits.append(next_refresh - _now)
        if DEBUG:
            _waits.append(1 - (_now - last_poll))
        _to = max(0.2, min([5.0] + _waits))
        r, _, _ = _sel.select(base_socks + list(tcp_conns), [], [], _to)
        # periodic re-registration (except during an active call, to avoid blocking)
        if (next_refresh is not None and _t.time() >= next_refresh
                and active_call.get("stop") is None):
            if refresh_register():
                reg_fails = 0
                next_refresh = _t.time() + _refresh_delay()
            else:
                reg_fails += 1
                if reg_fails >= 3:
                    say(f"   [resilience] {reg_fails} re-REGISTERs without response "
                        f"-> dead IMS link, rebuilding the tunnel")
                    _restart_engine("re-REGISTER without response (dead IMS link)")
                else:
                    say(f"   [resilience] re-REGISTER failed ({reg_fails}/3) "
                        f"-- retry in 30s")
                    next_refresh = _t.time() + 30
        # tunnel NAT-T keepalive (ESP-in-UDP on 4500), configurable period
        if _t.time() - last_ka > _NAT_KEEPALIVE:
            if ike is not None and epdg_v4 is not None:
                try:
                    ike.sock.sendto(b"\xff", (epdg_v4, 4500))
                except OSError:
                    pass
            last_ka = _t.time()
        # SIP keepalive (CRLF, RFC 5626) to the P-CSCF every ~30s, OUTSIDE a call:
        # real signaling traffic in the tunnel -> keeps the ESP port's NAT mapping
        # alive AND the P-CSCF state (otherwise the re-REGISTER ends without a response).
        if _t.time() - last_sipka > 30 and active_call.get("stop") is None:
            try:
                s.sendto(b"\r\n\r\n", (pcscf, srv["port_s"]))
            except OSError:
                pass
            last_sipka = _t.time()
        # tunnel + reassembly monitoring every ~1s (debug only)
        if DEBUG and _t.time() - last_poll > 1:
            last_poll = _t.time()
            if tun_in_hex:
                now = sa_packets(tun_in_hex)
                if now is not None and tin is not None and now != tin:
                    say(f"   [tunnel] inbound {tin} -> {now}")
                    tin = now
            r2 = reasm_stats()
            diff = {k: r2[k] - reasm0.get(k, 0) for k in r2 if r2[k] != reasm0.get(k, 0)}
            if diff:
                say(f"   [reassembly] {diff}")
                reasm0 = r2
            x2 = xfrm_stat()
            xdiff = {k: x2[k] - xfrm0.get(k, 0) for k in x2 if x2[k] - xfrm0.get(k, 0) > 0}
            if xdiff:
                say(f"   [XFRM drops] {xdiff}")
                xfrm0 = x2
        for so in r:
            # --- new incoming TCP connection (INVITE delivery) ---
            # IMPORTANT: handle s_tcp BEFORE any recvfrom(); recvfrom() on a
            # listening socket raises OSError and we would miss the accept().
            if so is s_tcp:
                try:
                    conn, caddr = s_tcp.accept()
                    conn.setblocking(False)
                    tcp_conns[conn] = bytearray()
                    say(f"   [TCP] connection from {caddr[0]}:{caddr[1]}")
                except OSError:
                    pass
                continue
            # --- data on an established TCP connection ---
            if so in tcp_conns:
                try:
                    chunk = so.recv(65535)
                except OSError:
                    chunk = b""
                if not chunk:
                    try:
                        so.close()
                    except OSError:
                        pass
                    tcp_conns.pop(so, None)
                    continue
                buf = tcp_conns[so]; buf += chunk
                while True:
                    msg, rest = extract_sip(buf)
                    if msg is None:
                        break
                    tcp_conns[so] = buf = bytearray(rest)
                    txt = msg.decode("utf-8", "replace")
                    first = txt.split("\r\n", 1)[0]
                    _, hd = sip_parse(msg)
                    say(f"   [TCP recv] {first}")
                    handle_request(hd, txt, (lambda c: (lambda status, **kw:
                        _tcp_send(c, sip_response(hd, status, **kw))))(so), raw=bytes(msg))
                continue
            # --- datagram sockets (raw + UDP) ---
            try:
                data, _frm = so.recvfrom(65535)
            except OSError:
                continue
            if so is raw_tcp:
                src = _frm[0]
                if src.startswith(("2001:860", "2001:863")) and len(data) >= 14:
                    sp, dp = _st.unpack("!HH", data[:4])
                    fl = data[13]
                    names = "".join(n for b, n in ((0x02, "S"), (0x10, "A"), (0x01, "F"),
                                                    (0x04, "R"), (0x08, "P")) if fl & b)
                    body = data[((data[12] >> 4) * 4):][:40].decode("latin1").split("\r")[0]
                    say(f"   [TCP] {src} {sp}->{dp} [{names}] {body}")
                continue
            if so is raw_icmp:
                src = _frm[0]
                if not src.startswith("fe80") and len(data) >= 2 and not (133 <= data[0] <= 137):
                    say(f"   [icmpv6] from {src} type={data[0]} code={data[1]}")
                continue
            if so is raw_udp:
                # raw trace restricted to the Bouygues IMS network (no personal DNS/mail)
                src = _frm[0]
                if src.startswith(("2001:860", "2001:863")) and len(data) >= 8:
                    sp, dp = _st.unpack("!HH", data[:4])
                    head = data[8:8 + 60].decode("latin1").split("\r")[0]
                    say(f"   [raw] {src} {sp}->{dp}: {head}")
                continue
            # --- UDP request (OPTIONS/MESSAGE/BYE...) ---
            txt = data.decode("utf-8", "replace")
            first = txt.split("\r\n", 1)[0]
            st, hd = sip_parse(data)
            src_dest = (_frm[0], _frm[1])
            flag = "" if _frm[0] == pcscf else f"  !! source != P-CSCF ({pcscf})"
            say(f"   [recv UDP:{so.getsockname()[1]} from {_frm[0]}:{_frm[1]}] {first}{flag}")
            handle_request(hd, txt, lambda status, **kw: reply(hd, status, dest=src_dest, **kw),
                           raw=bytes(data))
    for c in list(tcp_conns):
        try:
            c.close()
        except OSError:
            pass
    bearer_mon.stop()
    s_tcp.close()
    for sk in (raw_udp, raw_icmp, raw_tcp):
        if sk is not None:
            sk.close()
    say("   ================  window ended, stopping the daemon  ================")


def sip_capture(inner6, pcscf_list, imsi, spi_out_hex, spi_in_hex):
    """Send a REGISTER and listen to ALL inbound UDP + ICMPv6 via raw sockets.

    AF_PACKET does not see an xfrm interface on this kernel: so we use
    SOCK_RAW sockets that receive a copy of all inbound UDP and ICMPv6,
    whatever the destination port. This catches the return packet
    (inbound ESP +1), whether it is a SIP response or a 'port unreachable' error.
    """
    import struct as _st, select as _sel, time as _t
    # raw UDP socket: receives a copy of all inbound UDP (UDP header included,
    #                 IPv6 header removed by the kernel for AF_INET6 raw)
    raw_udp = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_UDP)
    # raw ICMPv6 socket: 'destination unreachable' errors, etc.
    raw_icmp = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
    raw_udp.setblocking(False); raw_icmp.setblocking(False)

    def show_udp(data, addr, idx):
        src = addr[0]
        if len(data) < 8:
            return
        sp, dp, ln, _c = _st.unpack("!HHHH", data[:8])
        body = data[8:]
        say(f"   [{idx}] UDP RESPONSE  from [{src}]  port {sp} -> {dp}  ({len(body)}B)")
        head = body[:80].decode('latin1').replace(chr(13), ' ').replace(chr(10), ' ').strip()
        if head:
            say('        ' + chr(34) + head + chr(34))

    def show_icmp(data, addr, idx):
        src = addr[0]
        if len(data) < 2:
            return
        typ, code = data[0], data[1]
        if 133 <= typ <= 137:
            return  # NDP (LAN IPv6 neighbor discovery): noise, ignored
        label = {1: "destination unreachable", 3: "time exceeded", 2: "packet too big"}.get(typ, f"type {typ}")
        extra = "  <<< PORT UNREACHABLE (P-CSCF not listening on this port/UDP)" if (typ == 1 and code == 4) else ""
        say(f"   [{idx}] ICMPv6 from [{src}]: {label} (type={typ} code={code}){extra}")
        # the ICMPv6 error embeds the original packet: IPv6(40) + UDP(8)
        emb = data[8:]
        if len(emb) >= 48 and emb[6] == 17:
            osp, odp = _st.unpack("!HH", emb[40:44])
            say(f"        -> concerned our UDP to port {odp}")

    # --- One-time dump: inner address, route to self, inbound policies ---
    say("   --- Tunnel internal config ---")
    for cmd in (["ip", "-6", "addr", "show", "dev", IF],
                ["ip", "-6", "route", "get", inner6]):
        o = subprocess.run(cmd, capture_output=True, text=True).stdout.strip()
        for l in o.splitlines():
            say("     " + l.strip())
    pol = subprocess.run(["ip", "xfrm", "policy"], capture_output=True, text=True).stdout
    say("   --- XFRM policies (dir in/fwd) ---")
    blk = []
    for l in pol.splitlines():
        if l.startswith("src "):
            if blk and any("dir in" in x or "dir fwd" in x for x in blk):
                for x in blk: say("     " + x.strip())
            blk = [l]
        else:
            blk.append(l)
    if blk and any("dir in" in x or "dir fwd" in x for x in blk):
        for x in blk: say("     " + x.strip())

    for pcscf in pcscf_list:
        pc_bytes = socket.inet_pton(socket.AF_INET6, pcscf)
        for tag, secagree in (("with sec-agree", True), ("without sec-agree", False)):
            say(f"   === REGISTER to [{pcscf}]:5060 ({tag}) ===")
            u = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            try:
                u.bind((inner6, 5060)); lport = 5060
            except OSError:
                u.bind((inner6, 0)); lport = u.getsockname()[1]
            u.setblocking(False)
            # drain the raw sockets before sending
            for s in (raw_udp, raw_icmp):
                try:
                    while True:
                        s.recvfrom(65535)
                except BlockingIOError:
                    pass
            out0, in0 = sa_packets(spi_out_hex), sa_packets(spi_in_hex)
            xs0 = xfrm_stat()
            reg = build_register(inner6, lport, imsi, "UDP", secagree)
            u.sendto(reg, (pcscf, 5060))
            say(f"   REGISTER sent ({len(reg)}B) from port {lport}")
            t0 = _t.time(); idx = 0
            while _t.time() - t0 < 5:
                r, _, _ = _sel.select([raw_udp, raw_icmp, u], [], [], 0.5)
                for s in r:
                    try:
                        data, addr = s.recvfrom(65535)
                    except BlockingIOError:
                        continue
                    # keep only what comes from the targeted P-CSCF
                    if s is raw_icmp:
                        if len(data) >= 1 and 133 <= data[0] <= 137:
                            continue  # NDP: LAN noise
                        idx += 1; show_icmp(data, addr, idx)
                    elif s is raw_udp:
                        if addr[0] == pcscf or socket.inet_pton(socket.AF_INET6, addr[0]) == pc_bytes:
                            idx += 1; show_udp(data, addr, idx)
                    else:  # our SIP socket received the response directly
                        idx += 1
                        head = data[:80].decode('latin1').replace(chr(13), ' ').replace(chr(10), ' ').strip()
                        say(f"   [{idx}] !!! our SIP socket received {len(data)}B: {chr(34)}{head}{chr(34)}")
            u.close()
            out1, in1 = sa_packets(spi_out_hex), sa_packets(spi_in_hex)
            dout = (out1 - out0) if (out0 is not None and out1 is not None) else "?"
            din = (in1 - in0) if (in0 is not None and in1 is not None) else "?"
            say(f"   ESP delta: outbound +{dout}  inbound +{din}")
            xs1 = xfrm_stat()
            drops = [(k, xs1[k] - xs0.get(k, 0)) for k in xs1 if xs1[k] - xs0.get(k, 0) > 0]
            if drops:
                say("   XFRM DROPS during this REGISTER:")
                for k, v in drops:
                    say(f"     {k} +{v}")
            if idx == 0:
                say("   (no UDP or ICMPv6 return seen by the raw sockets)")
    raw_udp.close(); raw_icmp.close()


def sip_diag(inner6, pcscf_list, imsi, spi_out, spi_in):
    home = f"ims.mnc{MNC}.mcc{MCC}.3gppnetwork.org"
    say(f"   SIP: identity {imsi[:3]}...@{home}")
    # variants: (with sec-agree), (without sec-agree)
    variants = [("with sec-agree", True), ("without sec-agree", False)]
    for pcscf in pcscf_list:
        for label, sa in variants:
            say(f"   --- UDP [{pcscf}]:5060  ({label})")
            sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            try:
                sock.bind((inner6, 5060))
            except OSError:
                sock.bind((inner6, 0))
            lport = sock.getsockname()[1]
            sock.settimeout(10)
            out0, in0 = sa_packets(spi_out), sa_packets(spi_in)
            sock.sendto(build_register(inner6, lport, imsi, "UDP", sa), (pcscf, 5060))
            import time as _t; _t.sleep(0.4)
            out1, in1 = sa_packets(spi_out), sa_packets(spi_in)
            say(f"      ESP  outbound {out0}->{out1}   inbound {in0}->{in1}")
            try:
                resp, src = sock.recvfrom(65535)
                status, hdrs = sip_parse(resp)
                say(f"      <<< {status}")
                if "401" in status:
                    say("      ========  401 UNAUTHORIZED (IMS-AKA challenge)!  ========")
                    wa = (hdrs.get("www-authenticate") or [""])[0]
                    say(f"      WWW-Authenticate: {wa[:120]}")
                    ss = (hdrs.get("security-server") or [""])[0]
                    if ss:
                        say(f"      Security-Server: {ss[:120]}")
                    sock.close()
                    return
                else:
                    say(f"      (non-401 response, headers: {list(hdrs)[:6]})")
            except socket.timeout:
                say("      (no SIP response)")
            finally:
                sock.close()
    say("")
    say("   Summary: if 'ESP outbound' grows on every attempt, the REGISTER does leave")
    say("   through the tunnel; if 'ESP inbound' never grows, the P-CSCF does not")
    say("   answer us (content/port to refine). If 'outbound' does not grow, the")
    say("   packet does not take ipsec0 (routing).")



# ================================================================ APN PROBE (diagnostic)
MMS_APN = "mmsbouygtel.com"
MMS_PROXY = ("62.201.129.226", 8080)


NOTIFY_NAMES.update({
    40961: "REACTIVATION_REQUESTED_CAUSE", 41041: "BACKOFF_TIMER",
    41101: "DEVICE_IDENTITY", 41134: "EMERGENCY_CALL_NUMBERS", 16393: "ADDITIONAL_TS_POSSIBLE",
    16384: "INITIAL_CONTACT", 16408: "AUTH_LIFETIME", 16417: "EAP_ONLY_AUTHENTICATION",
})


_EXCH = {34: "IKE_SA_INIT", 35: "IKE_AUTH", 36: "CREATE_CHILD_SA", 37: "INFORMATIONAL"}


def _hdr_txt(h):
    exch, flags, mid = h
    return (f"{_EXCH.get(exch, exch)} {'response' if flags & 0x20 else 'REQUEST from the ePDG'}"
            f" msg_id={mid}")


def _real_response(ike, pls, wait=12):
    """Check that the returned packet is indeed the RESPONSE to our last message
    (IKE_AUTH, response flag, same msg_id). Otherwise flag it and wait
    for the real response on the socket, without resending our message."""
    h = getattr(ike, "last_hdr", None)
    if h is None:
        return pls
    say(f"   packet received: {_hdr_txt(h)} (expected: IKE_AUTH response msg_id={ike.msg_id})")
    if h[0] == 35 and h[1] & 0x20 and h[2] == ike.msg_id:
        return pls
    say(f"   -> this is NOT our response; content: ")
    _dump(pls)
    t_end = time.time() + wait
    ike.sock.settimeout(1)
    try:
        while time.time() < t_end:
            try:
                data, src = ike.sock.recvfrom(65535)
            except socket.timeout:
                continue
            if src[0] != ike.ip:
                continue
            if data.startswith(b"\0\0\0\0"):
                data = data[4:]
            if len(data) < 28 or data[:8] != ike.spi_i:
                continue
            h = (data[18], data[19], struct.unpack("!I", data[20:24])[0])
            say(f"   next packet: {_hdr_txt(h)}")
            try:
                p = ike.decrypt(data)
            except SystemExit:
                say("   (undecryptable)"); continue
            if h[0] == 35 and h[1] & 0x20 and h[2] == ike.msg_id:
                return p
            _dump(p)
        say(f"   no real IKE_AUTH response in {wait}s")
        return []
    finally:
        ike.sock.settimeout(5)


def _all_notify(pls):
    return [struct.unpack("!H", b[2:4])[0] for t, b in pls if t == NOTIFY and len(b) >= 4]


def _dump(pls):
    """Raw detail of each payload (diagnostic): type, size, notify + data, EAP."""
    if not pls:
        say("      (no payload)")
    for t, b in pls:
        if t == NOTIFY and len(b) >= 4:
            n = struct.unpack("!H", b[2:4])[0]
            data = b[4 + b[1]:]                       # after the optional SPI
            say(f"      Notify {n} {NOTIFY_NAMES.get(n, '')} data={data[:24].hex() or '-'}")
        elif t == EAP and len(b) >= 4:
            say(f"      EAP code={b[0]} id={b[1]} len={struct.unpack('!H', b[2:4])[0]}"
                + (f" type={b[4]} subtype={b[5]}" if len(b) > 5 else ""))
        else:
            say(f"      {PNAMES.get(t, t)} ({len(b)} B) {b[:16].hex()}")


def _ts_ranges(body):
    """TS payload -> list of readable ranges."""
    out = []
    if not body or len(body) < 4:
        return out
    n, i = body[0], 4
    for _ in range(n):
        ttype, proto, ln = struct.unpack("!BBH", body[i:i + 4])
        sp, ep = struct.unpack("!HH", body[i + 4:i + 8])
        a = body[i + 8:i + ln]
        if ttype == 7 and len(a) == 8:
            out.append(f"{socket.inet_ntoa(a[:4])} - {socket.inet_ntoa(a[4:])}")
        elif ttype == 8 and len(a) == 32:
            out.append(f"{socket.inet_ntop(socket.AF_INET6, a[:16])} - "
                       f"{socket.inet_ntop(socket.AF_INET6, a[16:])}")
        else:
            out.append(f"type {ttype} ({a.hex()})")
        i += ln
    return out


def _ip_in_ranges(ip, ranges):
    v = int.from_bytes(socket.inet_aton(ip), "big")
    for r in ranges:
        try:
            lo, hi = [int.from_bytes(socket.inet_aton(x.strip()), "big") for x in r.split(" - ")]
        except OSError:
            continue
        if lo <= v <= hi:
            return True
    return False


def probe_apn(apn=MMS_APN):
    """Attempt a 2nd IKEv2/EAP-AKA session to the ePDG with another APN, WITHOUT
    installing anything in the kernel, print the verdict, then delete the session (DELETE).
    Does not touch the current IMS tunnel (separate socket and SPI)."""
    say(f"===== APN PROBE '{apn}' to the ePDG {EPDG} =====")
    verdict, ike = "unknown", None
    try:
        wait_for_sim_ready(timeout=60)
        sim = Sim()
        ip = resolve_epdg(timeout=30)
        say(f"   ePDG -> {ip}")
        ike = Ike(ip)
        ike.sa_init()

        idi = struct.pack("!BBH", 3, 0, 0) + sim.nai().encode()
        idr = struct.pack("!BBH", 2, 0, 0) + apn.encode()
        cp_req = struct.pack("!BBH", 1, 0, 0) + b"".join(
            struct.pack("!HH", a, 0) for a in (1, 3, 8, 10, 20, 21))
        esp_spi = os.urandom(4)
        child = proposal(1, 3, esp_spi, [(1, 12, 128), (1, 12, 256), (3, 2, None),
                                         (3, 12, None), (5, 0, None)])
        ts4 = struct.pack("!BBHHH", 7, 0, 16, 0, 65535) + socket.inet_aton("0.0.0.0") \
            + socket.inet_aton("255.255.255.255")
        ts6 = struct.pack("!BBHHH", 8, 0, 40, 0, 65535) + b"\0" * 16 + b"\xff" * 16
        ts = struct.pack("!BBBB", 2, 0, 0, 0) + ts4 + ts6
        say(f"   IKE_AUTH with IDr = '{apn}'")
        pls = ike.encrypted(35, [(IDI, idi), (IDR, idr), (CP, cp_req), (SA, child),
                                 (TSI, ts), (TSR, ts)])

        def _errors(pl):
            return [struct.unpack("!H", b[2:4])[0] for t, b in pl
                    if t == NOTIFY and struct.unpack("!H", b[2:4])[0] < 16384]

        errs = _errors(pls)
        if errs:
            verdict = "REFUSED at the request: " + ", ".join(NOTIFY_NAMES.get(e, str(e)) for e in errs)
            return verdict

        ident, res, ck, ik = None, None, None, None
        for _ in range(4):
            eap = find_eap(pls)
            if eap is None:
                describe(pls)
                verdict = "REFUSED: no EAP (" + ", ".join(
                    NOTIFY_NAMES.get(e, str(e)) for e in _errors(pls)) + ")"
                return verdict
            code, ident = eap[0], eap[1]
            if code == 4:
                verdict = "REFUSED: EAP-Failure before the challenge (APN probably not allowed)"
                return verdict
            subtype = eap[5]
            if subtype == 5:
                pls = ike.encrypted(35, [(EAP, eap_aka_identity_response(ident, sim.nai()))])
                continue
            if subtype == 1:
                a = eap_attrs(eap[8:])
                r = sim.umts_auth(a.get(1, b"")[2:18], a.get(2, b"")[2:18])
                res, ck, ik = r.get("RES"), r.get("CK"), r.get("IK")
                break
        if not (res and ck and ik):
            verdict = "FAILURE: AKA challenge not obtained / SIM silent"
            return verdict
        say("   AKA challenge computed by the SIM")

        k_encr, k_aut, msk, emsk = eap_aka_keys(sim.nai(), ik, ck)
        pls = ike.encrypted(35, [(EAP, eap_aka_challenge_response(ident, res, k_aut))])
        pls = _real_response(ike, pls)
        for _ in range(3):
            say(f"   ePDG response after the challenge ({len(pls)} payload(s)):")
            _dump(pls)
            eap = find_eap(pls)
            if eap is not None and eap[0] == 1 and len(eap) > 5 and eap[4] == 23 and eap[5] == 12:
                say("   AKA-Notification received, acknowledging (like the engine)")
                pls = ike.encrypted(35, [(EAP, struct.pack("!BBH", 2, eap[1], 8)
                                          + struct.pack("!BBH", 23, 12, 0))])
                continue
            break
        if eap is None or eap[0] != 3:
            notes = [NOTIFY_NAMES.get(n, str(n)) for n in _all_notify(pls)]
            verdict = ("REFUSED after authentication: "
                       + (("EAP code %d" % eap[0]) if eap else "no EAP-Success")
                       + (" | notify: " + ", ".join(notes) if notes else " | no notify"))
            return verdict
        say("   EAP-Success")

        signed_i = ike.init_req + ike.nr + prf(ike.sk_pi, idi)
        pls = ike.encrypted(35, [(AUTH, struct.pack("!B3x", 2) + compute_auth(msk, signed_i))])
        errs = _errors(pls)
        if errs:
            verdict = "REFUSED at session creation: " + ", ".join(
                NOTIFY_NAMES.get(e, str(e)) for e in errs)
            return verdict

        # ---- accepted: detail what the network offers
        cfg = parse_cp(find_payload(pls, CP))
        say("   >>> SESSION ACCEPTED for this APN <<<")
        for atype, vals in cfg.items():
            for val in vals:
                if len(val) == 4:
                    txt = socket.inet_ntoa(val)
                elif len(val) >= 16:
                    txt = socket.inet_ntop(socket.AF_INET6, val[:16])
                else:
                    txt = val.hex()
                say(f"   {CFG_NAMES.get(atype, atype)} = {txt}")
        tsr = _ts_ranges(find_payload(pls, TSR))
        say(f"   allowed destinations (TSr): {tsr or '?'}")
        reach = _ip_in_ranges(MMS_PROXY[0], tsr) if tsr else False
        say(f"   MMS proxy {MMS_PROXY[0]} in the destinations: {'YES' if reach else 'NO / unknown'}")
        verdict = ("ACCEPTED" + (" (MMS proxy covered)" if reach else " (MMS proxy not covered by TSr)"))
        return verdict
    except SystemExit:
        verdict = "FAILURE (see the FAILURE lines above)"
        return verdict
    except Exception as e:
        verdict = f"ERROR {e.__class__.__name__}: {e}"
        return verdict
    finally:
        if ike is not None and getattr(ike, "sk_ei", None) is not None:
            try:                                   # clean deletion of the probed session
                ike.sock.settimeout(3)
                ike.encrypted(37, [(DELETE, struct.pack("!BBH", 1, 0, 0))])
                say("   probe session deleted (INFORMATIONAL DELETE)")
            except BaseException:
                say("   (probe session deletion got no response -- it will expire)")
        say(f"===== VERDICT '{apn}': {verdict} =====")


def _rcs_default_acs():
    """Operator config server. For Bouygues (208/20), the jibecloud.net URL
    from the Apple carrier profile; otherwise the standard RCC.14 derived name."""
    if MCC == "208" and MNC == "020":
        return f"https://config.rcs.mnc{MNC}.mcc{MCC}.jibecloud.net"
    return f"https://config.rcs.mnc{MNC}.mcc{MCC}.pub.3gppnetwork.org/"


def probe_rcs(acs=None, msisdn=None, token=None):
    """RCS probe (GSMA RCC.14 configuration) to the operator ACS, over the internet.
    Honest client identity (no imitation of a Google client). We read the response
    and classify it per the RCC.14 grid. Goal: find out whether the ACS answers a
    non-Google client and by what means it authenticates. Provisions nothing, installs nothing."""
    import ssl as _ssl
    import urllib.request as _ur
    import urllib.parse as _up
    import re as _re
    import http.cookiejar as _cj

    say("===== RCS PROBE (GSMA RCC.14 configuration) =====")
    try:
        wait_for_sim_ready(timeout=60)
        sim = Sim()
    except SystemExit:
        say("   SIM unavailable -- probe cancelled")
        return
    imsi = sim.imsi
    if not msisdn:
        msisdn = os.environ.get("VOWIFI_MSISDN", "").strip()
    if not msisdn:
        try:
            mm = dbus.Interface(dbus.SystemBus().get_object("org.ofono", MODEM),
                                "org.ofono.SimManager")
            nums = mm.GetProperties().get("SubscriberNumbers", []) or []
            msisdn = str(nums[0]) if nums else ""
        except Exception:
            msisdn = ""
    say(f"   IMSI read, MSISDN = {'(provided)' if msisdn else 'UNKNOWN -> set VOWIFI_MSISDN'}")
    fqdn = acs or _rcs_default_acs()
    base = fqdn if fqdn.startswith("http") else f"https://{fqdn}/"
    if "?" not in base and base.count("/") <= 2:   # https://host -> https://host/
        base += "/"

    def mask(s):
        return s.replace(imsi, "<IMSI>").replace(msisdn or "\0", "<MSISDN>")

    ctx = _ssl.create_default_context()
    cookies = _cj.CookieJar()

    class _NoRedirect(_ur.HTTPRedirectHandler):   # we WANT to see the 3xx, not follow them
        def redirect_request(self, *a, **k):
            return None
    opener = _ur.build_opener(_NoRedirect, _ur.HTTPSHandler(context=ctx),
                              _ur.HTTPCookieProcessor(cookies))

    def fetch(extra):
        params = {
            "vers": "0", "IMSI": imsi,
            "rcs_version": os.environ.get("VOWIFI_RCS_VERSION", "14.0"),
            "rcs_profile": os.environ.get("VOWIFI_RCS_PROFILE", "UP_T"),
            "client_vendor": "UBPT", "client_version": "VoWiFi-RCSprobe-0.1",
            "terminal_vendor": "OnePlus", "terminal_model": "billie",
            "terminal_sw_version": "UbuntuTouch-24.04",
            "default_sms_app": "1", "provisioning_version": "0",
        }
        if msisdn:
            params["msisdn"] = msisdn
        # SMS_port: trigger of the non-3GPP OTP flow (RCC.14 §2.6.1). The client
        # announces the OTP SMS listening port; the server then replies 200 + cookie
        # and sends the code. "0" or empty = normal readable SMS (OTP typed by hand).
        sp = os.environ.get("VOWIFI_SMS_PORT", "")
        if sp:
            params["SMS_port"] = sp
        if token:
            params["token"] = token
        params.update(extra)
        sep = "&" if "?" in base else "?"
        url = base + sep + _up.urlencode({k: v for k, v in params.items() if v})
        say(f"   GET {mask(url)}")
        req = _ur.Request(url, headers={
            "User-Agent": "VoWiFi-RCSprobe/0.1 (UBports; open-source; interop test)",
            "Accept": "application/xml, text/xml, */*",
        })
        try:
            r = opener.open(req, timeout=20)
            return r.status, r.read(), r.headers, None
        except _ur.HTTPError as e:
            return e.code, (e.read() if hasattr(e, "read") else b""), e.headers, None
        except _ssl.SSLError as e:
            return None, b"", None, f"TLS: {e}"
        except Exception as e:
            return None, b"", None, f"{e.__class__.__name__}: {e}"

    def dump(status, body, hdrs):
        say(f"   HTTP response: {status}")
        if hdrs:
            for h in hdrs.keys():
                say(f"      {h}: {str(hdrs.get(h))[:160]}")
        txt = body.decode("utf-8", "replace") if body else ""
        if txt.strip():
            say("   --- body (start) ---")
            for line in txt[:1500].splitlines():
                say("   | " + mask(line))
        return txt

    say(f"   target server: {base}")
    status, body, hdrs, neterr = fetch({})
    if neterr:
        say(f"   network FAILURE: {neterr}")
        if "known" in neterr.lower() or "resol" in neterr.lower():
            say("   -> does not resolve in public DNS: server reachable only on")
            say("      mobile data, or different address (--probe-rcs <url>)")
        say("===== RCS VERDICT: no response from the ACS =====")
        return
    txt = dump(status, body, hdrs)
    low = txt.lower()

    # 426: the standard asks to enable the authenticity proof -> retry with the parameter
    if status == 426 or "client_authenticity" in low or "upgrade" in (
            str(hdrs.get("Upgrade", "")).lower() if hdrs else ""):
        say("   -> the ACS requests 'Client Authenticity' support: retrying with the parameter")
        status2, body2, hdrs2, ne2 = fetch({"client_authenticity_support": "1"})
        if not ne2:
            txt2 = dump(status2, body2, hdrs2)
            if "<?xml" in txt2 or "characteristic" in txt2.lower():
                say("   -> the ACS returned an authenticity CHALLENGE: this is the crux")
                say("      (requested method + platform to analyze -- phase 2)")
            status, txt = status2, txt2

    # VERS/version value of the document (RCC.14): -1/-2 = RCS disabled, 0 = to authenticate, >0 = valid config
    mver = _re.search(r'type="VERS".*?name="version"\s+value="(-?\d+)"', txt, _re.S)
    vers_val = mver.group(1) if mver else None
    if vers_val is not None:
        sens = {"0": "recognized but NOT provisioned -> authentication required",
                "-1": "RCS DISABLED for this line (retry possible)",
                "-2": "RCS DISABLED, do not retry"}.get(
                    vers_val, "VALID configuration (client provisioned!)" if int(vers_val) > 0 else "?")
        say(f"   >>> config version = {vers_val}: {sens}")

    # RCC.14 reading grid
    has_xml = "<?xml" in txt or "wap-provisioningdoc" in txt.lower() or "characteristic" in txt.lower()
    wants_otp = bool(_re.search(r'name="?[Tt]oken"?', txt)) or "otp" in txt.lower() or "<messageid" in txt.lower()
    if status in (401, 403):
        v = f"ACCESS DENIED (HTTP {status})"
        if any(k in low for k in ("droidguard", "attest", "integrity", "safetynet")):
            v += " -- Android-style attestation cited"
        else:
            v += " -- identity/method/policy refusal (NOT necessarily DroidGuard)"
    elif status == 426:
        v = "426: client authenticity proof MANDATORY (Client Authenticity mechanism)"
    elif status == 511 or "network authentication" in low:
        v = "511: network authentication required -- OTP-by-SMS flow likely"
    elif 300 <= status < 400:
        v = f"REDIRECTION ({status}) to {hdrs.get('Location', '?') if hdrs else '?'}"
    elif status in (200, 202):
        if has_xml and wants_otp:
            v = "ACS RESPONDS + verification requested (token/OTP by SMS) -- phase 2 possible"
        elif has_xml:
            v = "ACS RESPONDS with a configuration document -- to analyze (phase 2)"
        elif not txt.strip():
            v = "HTTP 200 empty body -- verification flow likely"
        else:
            v = "HTTP 200, unrecognized content -- see the body"
    else:
        v = f"unexpected response (HTTP {status})"
    say(f"===== RCS VERDICT: {v} =====")
    if cookies:
        say(f"   ({len(cookies)} cookie(s) received -- session open on the server side)")
    say("   (if a code SMS arrives, relaunch: --probe-rcs-token <code>)")


# ---------------------------------------------------------------------------
# AMR-WB (wideband) codec via ctypes over the system libs libvo-amrwbenc
# (encoder E_IF_*) and libopencore-amrwb (decoder D_IF_*). No GStreamer
# dependency (absent from the UT image). RTP packetization is octet-aligned, one
# frame per packet (RFC 4867 4.4.2): CMR(0xF0) + ToC + speech bits.
# ---------------------------------------------------------------------------
import ctypes as _ct

# Speech bytes per AMR-WB Frame Type (0..8 = modes 6.60..23.85; 9 = SID).
_AMRWB_LEN = [17, 23, 32, 36, 40, 46, 50, 58, 60, 5, 0, 0, 0, 0, 0, 0]
_amrwb_libs = None


def _load_amrwb():
    """Load (once) the AMR-WB libs. Returns (enc, dec) or False."""
    global _amrwb_libs
    if _amrwb_libs is not None:
        return _amrwb_libs
    try:
        enc = _ct.CDLL("libvo-amrwbenc.so.0")
        dec = _ct.CDLL("libopencore-amrwb.so.0")
    except OSError as e:
        say(f"   [amrwb] libs not found: {e}")
        _amrwb_libs = False
        return False
    enc.E_IF_init.restype = _ct.c_void_p
    enc.E_IF_init.argtypes = []
    enc.E_IF_encode.restype = _ct.c_int
    enc.E_IF_encode.argtypes = [_ct.c_void_p, _ct.c_int16,
                                _ct.POINTER(_ct.c_int16),
                                _ct.POINTER(_ct.c_ubyte), _ct.c_int16]
    enc.E_IF_exit.argtypes = [_ct.c_void_p]
    dec.D_IF_init.restype = _ct.c_void_p
    dec.D_IF_init.argtypes = []
    dec.D_IF_decode.restype = None
    dec.D_IF_decode.argtypes = [_ct.c_void_p, _ct.POINTER(_ct.c_ubyte),
                                _ct.POINTER(_ct.c_int16), _ct.c_int]
    dec.D_IF_exit.argtypes = [_ct.c_void_p]
    _amrwb_libs = (enc, dec)
    return _amrwb_libs


class AmrWbCodec:
    """One encoder state + one decoder state. 20 ms frames = 320 samples @16 kHz
    (640 B PCM S16LE). mode 0..8; 8 = 23.85 kbps (best quality)."""

    def __init__(self, mode=8):
        libs = _load_amrwb()
        if not libs:
            raise RuntimeError("AMR-WB libs absent")
        self.enc, self.dec = libs
        self.es = self.enc.E_IF_init()
        self.ds = self.dec.D_IF_init()
        self.mode = mode

    def encode(self, pcm640):
        """640 B PCM 16 kHz -> octet-aligned AMR-WB RTP payload (1 frame)."""
        if len(pcm640) < 640:
            pcm640 = pcm640 + b"\x00" * (640 - len(pcm640))
        speech = (_ct.c_int16 * 320).from_buffer_copy(pcm640[:640])
        out = (_ct.c_ubyte * 64)()
        n = self.enc.E_IF_encode(self.es, self.mode, speech, out, 0)
        if n <= 0:
            return None
        frame = bytes(out[:n])          # frame[0] = ToC (FT<<3|Q<<2), frame[1:] = speech
        return b"\xf0" + frame          # CMR(0xF0) + ToC + speech

    def decode(self, payload):
        """Octet-aligned AMR-WB RTP payload -> 640 B PCM 16 kHz."""
        if len(payload) < 2:
            return b"\x00" * 640
        toc = payload[1]
        ft = (toc >> 3) & 0x0f
        ln = _AMRWB_LEN[ft] if ft < len(_AMRWB_LEN) else 0
        frame = payload[1:2 + ln]       # ToC + speech bits (storage format)
        buf = (_ct.c_ubyte * len(frame)).from_buffer_copy(frame)
        out = (_ct.c_int16 * 320)()
        self.dec.D_IF_decode(self.ds, buf, out, 0)
        return bytes(out)               # 640 B

    def close(self):
        try:
            self.enc.E_IF_exit(self.es)
        except Exception:
            pass
        try:
            self.dec.D_IF_exit(self.ds)
        except Exception:
            pass


def probe_amrwb():
    """AMR-WB probe: encode->decode round-trip via ctypes, without real sound."""
    import math
    say(">>> ===== AMR-WB PROBE (ctypes libopencore / libvo-amrwbenc) =====")
    try:
        codec = AmrWbCodec(mode=8)
    except Exception as e:
        say(f">>>    unavailable: {e}")
        say(">>> ===== end AMR-WB probe =====")
        return
    pcm = b"".join(struct.pack("<h", int(8000 * math.sin(2 * math.pi * 440 * i / 16000)))
                   for i in range(320))             # 20 ms of 440 Hz sine
    payload = codec.encode(pcm)
    if not payload:
        say(">>>    [FAILURE] the encoder returns an empty frame")
        codec.close(); say(">>> ===== end AMR-WB probe ====="); return
    toc = payload[1]; ft = (toc >> 3) & 0x0f
    say(f">>>    [OK] encode: {len(pcm)} B PCM -> {len(payload)} B RTP "
        f"(CMR=0x{payload[0]:02x}, ToC=0x{toc:02x}, FT={ft}, mode={codec.mode})")
    out = codec.decode(payload)
    try:
        import audioop as _ao
        rms = _ao.rms(out, 2)
    except Exception:
        rms = -1
    say(f">>>    [OK] decode: {len(payload)} B RTP -> {len(out)} B PCM (RMS={rms})")
    if len(out) == 640 and rms and rms > 0:
        say(">>>    [VERDICT] AMR-WB round-trip works -> the call can be wired")
    else:
        say(">>>    [WARNING] unexpected output (size/RMS) -- verify before wiring")
    codec.close()
    say(">>> ===== fin sonde AMR-WB =====")


if __name__ == "__main__":
    if "--probe-rcs" in sys.argv or "--probe-rcs-token" in sys.argv:
        tok = None
        acs = None
        # The two options are independent: an explicit URL AND a token can be
        # given in the same command. The URL is no longer swallowed by the token.
        if "--probe-rcs" in sys.argv:
            k = sys.argv.index("--probe-rcs")
            if k + 1 < len(sys.argv) and not sys.argv[k + 1].startswith("-"):
                acs = sys.argv[k + 1]
        if "--probe-rcs-token" in sys.argv:
            k = sys.argv.index("--probe-rcs-token")
            tok = sys.argv[k + 1] if k + 1 < len(sys.argv) else None
        probe_rcs(acs=acs, token=tok)
        sys.exit(0)
    if "--probe-apn" in sys.argv:
        k = sys.argv.index("--probe-apn")
        arg = sys.argv[k + 1] if k + 1 < len(sys.argv) and not sys.argv[k + 1].startswith("-") else MMS_APN
        probe_apn(arg)
        sys.exit(0)
    if "--probe-amrwb" in sys.argv:
        probe_amrwb()
        sys.exit(0)
    try:
        if "--dbus" in sys.argv or os.environ.get("VOWIFI_DBUS"):
            run_dbus()
        else:
            main()
    except KeyboardInterrupt:
        say("interrupted")
    except dbus.DBusException as e:
        fail(f"D-Bus: {e.get_dbus_name()} {e.get_dbus_message()}")
