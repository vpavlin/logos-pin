#!/usr/bin/env python3
"""logos-pin v1.1 hub: a public cache for published documents (spec: PIN-HUB.md).

Listens on Logos Delivery for signed pin requests and keeps the Logos Storage datasets they name
on this machine's Storage node, for allow-listed keys and (v1.1) for anyone whose LNS name lists
their key in its `logos-pin.key` text entry, within small limits. IPFS roots are not kept (this
hub runs no IPFS). Answers on the status topic, signed with the hub's own ed25519 key.

Delivery goes through a logosctl session (delivery_module 0.4.0, RLN per hub.json "rln", see "RLN" below: with it on, every
status message costs RLN budget, so status is sent on changes only). Storage goes through the
node's REST API. LNS names resolve on the LEZ network named in hub.json (lns).

Files (all under HUB_DIR):
  hub.json     config: allow-list {key_hex: {"name", "quotaBytes"}}, storageApi, and
               "lns": {"network", "rpc", "registry", "quotaBytes", "maxDatasets",
               "maxDatasetBytes", "maxLookupsPerMinute"} (no "lns": allow-list only)
  hub-key      the hub's ed25519 secret (32 bytes hex, mode 600), made on first run
  state.json   pins, per-key usage, seen request ids
"""
import base64, hashlib, ipaddress, json, os, queue, re, subprocess, sys, threading, time, traceback
import urllib.parse, urllib.request

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

HUB_DIR = os.environ.get("PIN_HUB_DIR", "/root/pin-hub")
CTL = os.path.join(HUB_DIR, "ctl.sh")
REQ_TOPIC = "/logos-pin/1/requests/json"
STATUS_TOPIC = "/logos-pin/1/status/json"
TAG_REQ = b"logos-pin/v1\n"
TAG_STATUS = b"logos-pin/v1/status\n"
DAY_MS = 86400 * 1000
RETAIN_MS = 30 * DAY_MS
FETCH_WINDOW_S = 30 * 60
MAX_CIDS = 64
SKEW_MS = 10 * 60 * 1000

HEX = re.compile(r"^[0-9a-f]+$")
CID = re.compile(r"^[A-Za-z0-9]{20,120}$")
PEER = re.compile(r"^[A-Za-z0-9]{20,80}$")

lock = threading.RLock()
jobs = queue.PriorityQueue()   # (-at, seq, job): newest requests first
seq = [0]
REFUSED_AT = {}   # key -> when it was last sent a refusal
REFUSED_IDS = {}  # request id -> when it was refused (relays deliver a message several times)


def log(*a):
    print(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), *a, flush=True)


def now_ms():
    return int(time.time() * 1000)


# ── config and state ─────────────────────────────────────────────────────────

def load_json(name, default):
    try:
        with open(os.path.join(HUB_DIR, name)) as f:
            return json.load(f)
    except FileNotFoundError:
        return default


CFG = load_json("hub.json", {})
CFG.setdefault("allow", {})
CFG.setdefault("storageApi", "http://127.0.0.1:8080/api/storage/v1")   # set the real one in hub.json

STATE = load_json("state.json", {"pins": {}, "usage": {}, "seen": {}})


def save_state():
    with lock:
        tmp = os.path.join(HUB_DIR, "state.json.tmp")
        with open(tmp, "w") as f:
            json.dump(STATE, f)
        os.replace(tmp, os.path.join(HUB_DIR, "state.json"))


def reload_cfg():
    global CFG
    c = load_json("hub.json", None)
    if isinstance(c, dict):
        c.setdefault("allow", {})
        c.setdefault("storageApi", CFG["storageApi"])
        CFG = c


def hub_key():
    p = os.path.join(HUB_DIR, "hub-key")
    if not os.path.exists(p):
        k = Ed25519PrivateKey.generate()
        raw = k.private_bytes_raw()
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, (raw.hex() + "\n").encode())
        os.close(fd)
    with open(p) as f:
        return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(f.read().strip()))


KEY = hub_key()
KEY_HEX = KEY.public_key().public_bytes_raw().hex()


# ── signing (JCS, RFC 8785, for the v1 subset: strings, integers, arrays, objects) ──

def jcs(v):
    if isinstance(v, bool) or v is None:
        raise ValueError("only strings, integers, arrays and objects")
    if isinstance(v, float):
        raise ValueError("no floats in v1")
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def signing_bytes(tag, msg):
    body = {k: v for k, v in msg.items() if k != "sig"}
    return tag + jcs(body)


def check_types(v, depth=0):
    if depth > 4:
        return False
    if isinstance(v, bool) or v is None or isinstance(v, float):
        return False
    if isinstance(v, (str, int)):
        return True
    if isinstance(v, list):
        return all(check_types(x, depth + 1) for x in v)
    if isinstance(v, dict):
        return all(isinstance(k, str) and check_types(x, depth + 1) for k, x in v.items())
    return False


# ── Delivery through logosctl ────────────────────────────────────────────────

def ctl(*args, timeout=60):
    try:
        r = subprocess.run([CTL, "-j", *args], capture_output=True, text=True, timeout=timeout)
        line = (r.stdout.strip().splitlines() or [""])[-1]
        return json.loads(line) if line else {}
    except Exception as e:
        return {"status": "error", "message": str(e)}


def delivery_ok(reply):
    res = reply.get("result")
    if isinstance(res, str):
        try:
            res = json.loads(res)
        except Exception:
            pass
    if isinstance(res, dict) and "success" in res:
        return bool(res.get("success")), res
    return reply.get("status") == "ok", res


# ── RLN ─────────────────────────────────────────────────────────────────────
# hub.json "rln": true = every message this node sends carries an RLN proof, if rln_module holds an
# active membership. The node is shared (drand_core, WhisperBox), so a chain outage must not silence it:
# when nothing gets out for a while, the hub restarts everything with RLN off and tries again later.

RLN_REGISTRY = "logos:testnet:e72240617cdefc92c4f7ec302bbc0127e74ea426ec5680fcea4ba3058071c834"
RLN_IDENTIFIER = "5e269b6a19fce081f5808b13442dcbc3522197638dd38df5a28bc4e55236b977"
RLN_CONFIG = "GZFUHLEcsGeQFXHeKJGGGWXU1meq385vXGYqnQttW26P"
RLN_ACTIVE_SECONDS = 90 * 86400      # the registry's active_duration
RLN_RETRY_SECONDS = 12 * 3600        # how long RLN stays off after a fallback
RLN_CHAIN_RETRY_SECONDS = 3600       # the same when the chain was down at start
RLN = {"on": False, "since": 0, "lastOut": 0, "want": None}
COUNTS = {"propagated": 0, "sent": 0, "error": 0}


def rln_silent_limit():
    return int(CFG.get("rlnSilentSeconds", 600))


def call_json(*args, timeout=90):
    """The module's own JSON answer (a string inside the reply), or {}."""
    r = ctl("call", *args, timeout=timeout).get("result")
    if isinstance(r, str):
        try:
            r = json.loads(r)
        except Exception:
            return {}
    return r if isinstance(r, dict) else {}


def rln_membership():
    for m in call_json("rln_module", "get_memberships", "str:" + RLN_REGISTRY).get("memberships") or []:
        if m.get("state") == "active":
            return m
    return None


def want_rln():
    if RLN["want"] is None:          # decided once a run: the node keeps the mode it was made with
        RLN["want"] = decide_rln()
    return RLN["want"]


def rln_off_for(seconds, why):
    with open(os.path.join(HUB_DIR, "rln-fallback.json"), "w") as f:
        json.dump({"until": int(time.time()) + int(seconds), "why": why, "at": int(time.time())}, f)


def decide_rln():
    if CFG.get("rln") is not True:
        return False
    fb = load_json("rln-fallback.json", None)
    if fb and time.time() < fb.get("until", 0):
        log("RLN off until", time.strftime("%FT%TZ", time.gmtime(fb["until"])), "-", fb.get("why"))
        return False
    ctl("call", "rln_lez_module", "use_network", "str:testnet")
    # Started while the chain is down, rln_module says Ready but can't make proofs and nothing gets out
    # (tested 2026-12-03). A chain that goes down later is fine: the node works from what it has cached.
    for i in range(4):
        if call_json("rln_lez_module", "check_registry", "str:" + RLN_CONFIG, timeout=30).get("status") == "ok":
            break
        time.sleep(5)
    else:
        rln_off_for(RLN_CHAIN_RETRY_SECONDS, "the LEZ chain didn't answer at start")
        log("ALERT RLN off: the LEZ chain didn't answer at start")
        return False
    for _ in range(6):
        m = rln_membership()
        if m:
            log("RLN on: membership leaf", m.get("leaf_index"), "rate", m.get("rate_limit"))
            return True
        time.sleep(5)
    log("RLN off: no active membership found")
    return False


def restart_all(why):
    """Stop the daemon with the node in it and exit; systemd starts the hub again (drand-relay reloads its module)."""
    log("restarting the session:", why)
    ctl("daemon", "stop", timeout=40)
    os._exit(1)


def rln_fall_back(why):
    rln_off_for(CFG.get("rlnRetrySeconds", RLN_RETRY_SECONDS), why)
    log("ALERT RLN fallback:", why)
    restart_all("RLN off")


def count_loop():
    """Counts what the node gets out, for every module that shares it."""
    while True:
        try:
            p = subprocess.Popen([CTL, "watch", "delivery_module"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            for line in p.stdout:
                for ev, k in (("messagePropagated", "propagated"), ("messageSent", "sent"), ("messageError", "error")):
                    if '"event":"%s"' % ev in line:
                        COUNTS[k] += 1
                        if k != "error":
                            RLN["lastOut"] = time.time()
                        elif COUNTS[k] % 20 == 1:
                            log("send error", line[:300].strip())
            p.wait()
        except Exception:
            traceback.print_exc()
        time.sleep(5)


def rln_silent(now, rln, connected, limit):
    """True when RLN is on and nothing got out for `limit` seconds although the node has peers.
    drand_core sends every 9 s, so silence means sends fail (or drand's sources do: falling back is harmless)."""
    return rln["on"] and connected and now - max(rln["since"], rln["lastOut"]) > limit


def rln_loop():
    ticks = 0
    while True:
        time.sleep(30)
        ticks += 1
        try:
            if ticks % 20 == 0:
                q = call_json("rln_module", "get_epoch_quota", "str:" + RLN_REGISTRY, "str:" + RLN_IDENTIFIER, "str:%d" % time.time()) if RLN["on"] else {}
                log("out since start:", json.dumps(COUNTS), "rln", "on" if RLN["on"] else "off", json.dumps(q.get("value", q))[:200] if q else "")
                m = rln_membership() if CFG.get("rln") is True and ticks % 2880 == 20 else None
                if m and m.get("submitted_at") and m["submitted_at"] + RLN_ACTIVE_SECONDS - time.time() < 14 * 86400:
                    log("ALERT the RLN membership ends on", time.strftime("%F", time.gmtime(m["submitted_at"] + RLN_ACTIVE_SECONDS)), "- renew it")
            if RLN["on"]:
                ok, res = delivery_ok(ctl("call", "delivery_module", "getConnectionStatus"))
                if rln_silent(time.time(), RLN, ok and (res or {}).get("value") == "Connected", rln_silent_limit()):
                    rln_fall_back("nothing got out for %d s" % rln_silent_limit())
            elif CFG.get("rln") is True:
                fb = load_json("rln-fallback.json", None)
                if fb and time.time() > fb.get("until", 0) and ticks % 20 == 0:
                    if call_json("rln_lez_module", "check_registry", "str:" + RLN_CONFIG).get("status") == "ok" and rln_membership():
                        restart_all("trying RLN again")
        except Exception:
            traceback.print_exc()


def bring_up():
    st = ctl("status")
    if (st.get("daemon") or {}).get("status") != "running":
        log("starting the logosctl daemon")
        subprocess.Popen([CTL, "daemon", "start"], stdout=open(os.path.join(HUB_DIR, "daemon.log"), "a"),
                         stderr=subprocess.STDOUT, start_new_session=True)
        for _ in range(30):
            time.sleep(2)
            if (ctl("status").get("daemon") or {}).get("status") == "running":
                break
    ctl("module", "load", "delivery_module", timeout=120)
    # With RLN, the network's preset (it names the registry); Mix stays off, it needs the chain just to
    # start. Without, the same network spelled out with RLN off, as loam_core 0.8.0 does.
    entry = json.load(open("/root/delivery-entry-nodes.json"))
    rln = want_rln()
    cfg = {"mode": "Core", "tcpPort": 0, "discv5UdpPort": 0, "logLevel": "ERROR", "entryNodes": entry}
    if rln:
        cfg.update({"preset": "logos.test", "mix": False})
    else:
        cfg.update({"preset": "", "clusterId": 2, "numShardsInNetwork": 8, "maxMessageSize": "150KiB",
                    "discv5Discovery": True, "enableKadDiscovery": True, "reliabilityEnabled": True})
    cfg = json.dumps(cfg)
    ok, _ = delivery_ok(ctl("call", "delivery_module", "createNode", "str:" + cfg))
    if ok:   # a node that already runs keeps the RLN mode it was made with
        RLN.update(on=rln, since=time.time())
    ctl("call", "delivery_module", "start", timeout=60)
    for t in (REQ_TOPIC, STATUS_TOPIC):
        ok, res = delivery_ok(ctl("call", "delivery_module", "subscribe", "str:" + t))
        if not ok:
            log("subscribe failed", t, res)
            return False
    log("Delivery up, subscribed")
    return True


def send_status(msg):
    msg = dict(msg, v=1, key=KEY_HEX, at=now_ms())
    msg.pop("sig", None)
    msg["sig"] = KEY.sign(signing_bytes(TAG_STATUS, msg)).hex()
    body = base64.b64encode(json.dumps(msg, separators=(",", ":")).encode()).decode()
    for attempt in range(8):
        ok, res = delivery_ok(ctl("call", "delivery_module", "send", "str:" + STATUS_TOPIC,
                                  "json:" + json.dumps({"_bytes": body})))
        if ok:
            log("status", msg["id"], msg["state"], msg.get("why", ""), len(msg.get("kept", [])))
            return True
        log("status send failed", res)
        time.sleep(min(30, 5 * (attempt + 1)))
    return False


def watch_loop(inbox):
    while True:
        try:
            p = subprocess.Popen([CTL, "watch", "delivery_module", "--event", "messageReceived"],
                                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            for line in p.stdout:
                try:
                    ev = json.loads(line)
                    d = ev.get("data") or {}
                    if d.get("arg1") != REQ_TOPIC:
                        continue
                    payload = d.get("arg2")
                    raw = None
                    if isinstance(payload, dict) and isinstance(payload.get("_bytes"), str):
                        b = payload["_bytes"]
                        raw = base64.b64decode(b + "=" * (-len(b) % 4), altchars=b"-_" if ("-" in b or "_" in b) else None)
                    elif isinstance(payload, str):
                        raw = payload.encode()
                    if raw and len(raw) <= 150 * 1024:
                        inbox.put((d.get("arg0"), raw, d.get("arg3")))
                except Exception:
                    log("bad event line", line[:200])
            p.wait()
        except Exception:
            traceback.print_exc()
        log("watch ended, restarting")
        time.sleep(5)


# ── Storage ─────────────────────────────────────────────────────────────────

def http(method, url, timeout=60, data=None):
    req = urllib.request.Request(url, method=method, data=data)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status, r.read()


def storage(method, path, timeout=60):
    return http(method, CFG["storageApi"] + path, timeout)


def public_addr(ma):
    """True for a multiaddr whose IP is public (not private, mesh, CGNAT, ULA, link-local, loopback)."""
    m = re.match(r"^/(ip4|ip6)/([^/]+)/(tcp|udp)/\d{1,5}(/.*)?$", ma)
    if not m:
        return False
    try:
        ip = ipaddress.ip_address(m.group(2))
    except ValueError:
        return False
    bad4 = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "198.18.0.0/15",
            "127.0.0.0/8", "169.254.0.0/16", "0.0.0.0/8", "224.0.0.0/4", "240.0.0.0/4"]
    bad6 = ["fc00::/7", "fe80::/10", "::1/128", "::/128", "ff00::/8", "::ffff:0:0/96"]
    for n in (bad4 if ip.version == 4 else bad6):
        if ip in ipaddress.ip_network(n):
            return False
    return True


def connect(frm):
    peer = frm.get("storagePeer") if isinstance(frm, dict) else None
    addrs = [a for a in (frm.get("addrs") or []) if isinstance(a, str) and public_addr(a)][:8] if isinstance(frm, dict) else []
    if not peer or not PEER.match(peer) or not addrs:
        return False
    q = "&".join("addrs=" + urllib.parse.quote(a, safe="") for a in addrs)
    try:
        st, _ = storage("GET", "/connect/" + peer + "?" + q, timeout=30)
        return st == 200
    except Exception:
        return False


def manifest_size(cid):
    try:
        st, body = storage("GET", "/data/" + cid + "/network/manifest", timeout=60)
        if st == 200:
            return int(json.loads(body)["manifest"]["datasetSize"])
    except Exception:
        pass
    return None


def local_size(cid):
    """The size of the dataset when every byte is on this node, else None (reads it locally)."""
    try:
        req = urllib.request.Request(CFG["storageApi"] + "/data/" + cid)
        n = 0
        with urllib.request.urlopen(req, timeout=600) as r:
            while True:
                b = r.read(1 << 20)
                if not b:
                    break
                n += len(b)
        return n
    except Exception:
        return None


def keep_storage(cid, frm, deadline):
    """Fetch one Storage dataset onto this node. Returns (size, None) or (None, why)."""
    size = None
    while time.time() < deadline:
        connect(frm)
        size = manifest_size(cid)
        if size is not None:
            break
        time.sleep(30)
    if size is None:
        return None, "manifest not reachable"
    try:
        st, body = storage("POST", "/data/" + cid + "/network", timeout=120)
        dl = json.loads(body).get("downloadId")
    except Exception as e:
        dl = None
    while time.time() < deadline:
        if dl is not None:
            try:
                _, b = storage("GET", "/data/" + cid + "/network/progress/" + str(dl), timeout=30)
                p = json.loads(b)
                if p.get("active"):
                    time.sleep(10)
                    continue
            except Exception:
                pass
        got = local_size(cid)
        if got == size:
            return size, None
        connect(frm)
        try:
            _, body = storage("POST", "/data/" + cid + "/network", timeout=120)
            dl = json.loads(body).get("downloadId")
        except Exception:
            dl = None
        time.sleep(20)
    return None, "could not fetch within 30 minutes"


# ── requests ─────────────────────────────────────────────────────────────────

def usage(owner, now):
    u = [e for e in STATE["usage"].get(owner, []) if now - e[0] < RETAIN_MS]
    STATE["usage"][owner] = u
    return sum(e[1] for e in u), len(u)


# ── LNS (v1.1): anyone whose LNS name lists their key in the text entry logos-pin.key ──

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
NAME = re.compile(r"^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$")
LNS_CACHE = {}          # name -> (when, network tag, result)
LNS_NEW_BY_KEY = {}     # key -> when it last caused a new lookup
LNS_NEW_TIMES = []      # when new lookups happened (global cap)
LNS_GRACE_MS = 30 * DAY_MS


def b58d(s):
    n = 0
    for c in s:
        n = n * 58 + B58.index(c)
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return b"\0" * (len(s) - len(s.lstrip("1"))) + b


def b58e(b):
    n, s = int.from_bytes(b, "big"), ""
    while n:
        n, r = divmod(n, 58)
        s = B58[r] + s
    return "1" * (len(b) - len(b.lstrip(b"\0"))) + s


def lns_cfg():
    c = CFG.get("lns") or {}
    return c if c.get("rpc") and c.get("registry") else None


def lns_derive(name):
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
    m = Argon2id(salt=b"logos-names/v5", length=32, iterations=3, lanes=1, memory_cost=65536).derive(name.encode())
    return hashlib.sha256(b"logos-names/v5/id" + m).digest(), hashlib.sha256(b"logos-names/v5/key" + m).digest()


class Borsh:
    def __init__(self, b):
        self.b, self.i = b, 0

    def take(self, n):
        if self.i + n > len(self.b):
            raise ValueError("short")
        v = self.b[self.i:self.i + n]
        self.i += n
        return v

    def u8(self):
        return self.take(1)[0]

    def u32(self):
        return int.from_bytes(self.take(4), "little")

    def u64(self):
        return int.from_bytes(self.take(8), "little")

    def vec(self):
        return self.take(self.u32())

    def string(self):
        return self.vec().decode()

    def opt(self, n):
        return self.take(n) if self.u8() else None


def lns_lookup(name):
    """('ok', [keys]) | ('refuse', why) | ('error', why). Reads the name's record and opens it."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    c = lns_cfg()
    nid, nkey = lns_derive(name)
    program = b58d(c["registry"])
    seed = hashlib.sha256(b"logos-names/v5/name/" + nid).digest()
    acct = hashlib.sha256(b"/LEE/v0.2/AccountId/PDA/".ljust(32, b"\0") + program + seed).digest()
    req = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "getAccountView",
                      "params": [{"account_id": b58e(acct), "program_account_id": c["registry"]}]}).encode()
    try:
        r = urllib.request.urlopen(urllib.request.Request(c["rpc"], data=req, headers={"Content-Type": "application/json"}), timeout=20)
        res = json.loads(r.read(1 << 20)).get("result")
    except Exception as e:
        return "error", "name lookup failed"
    if not res:
        return "refuse", "unknown name"
    data = res.get("data") or {}
    states = data.get("actor_states") or data.get("shards") or {}
    raw = states.get(c["registry"])
    if not raw:
        return "refuse", "unknown name"
    try:
        d = Borsh(bytes(raw))
        version, _owner, expires, sealed = d.u8(), d.take(32), d.u64(), d.vec()
    except Exception:
        return "refuse", "unknown name"
    if now_ms() >= expires + LNS_GRACE_MS:
        return "refuse", "unknown name"
    if not sealed:
        return "refuse", "name has no logos-pin.key"
    try:
        plain = AESGCM(nkey).decrypt(sealed[:12], sealed[12:], b"logos-names/v5/record")
        p = Borsh(plain)
        if p.string() != name:
            return "refuse", "name has no logos-pin.key"
        p.opt(32)
        p.opt(32)
        p.vec()
        texts = {}
        for _ in range(min(p.u32(), 64)):
            k, v = p.string(), p.string()
            texts[k] = v
    except Exception:
        return "refuse", "name has no logos-pin.key"
    v = texts.get("logos-pin.key")
    if not v:
        return "refuse", "name has no logos-pin.key"
    keys = [k for k in re.split(r"[\s,]+", v.strip().lower()) if re.match(r"^[0-9a-f]{64}$", k)]
    return ("ok", keys) if keys else ("refuse", "name has no logos-pin.key")


def lns_keys(name, key):
    """Cached lookup with the derivation limits. Same return shape as lns_lookup."""
    c = lns_cfg()
    tag = c["rpc"] + "|" + c["registry"]
    now = time.time()
    with lock:
        hit = LNS_CACHE.get(name)
        if hit and hit[1] == tag and now - hit[0] < LNS_CACHE_S:
            return hit[2]
        # A new derivation: one per key per minute, and a global cap.
        if now - LNS_NEW_BY_KEY.get(key, 0) < 60:
            return "error", "name lookup failed"
        LNS_NEW_TIMES[:] = [t for t in LNS_NEW_TIMES if now - t < 60]
        if len(LNS_NEW_TIMES) >= int(c.get("maxLookupsPerMinute", 20)):
            return "error", "name lookup failed"
        LNS_NEW_BY_KEY[key] = now
        LNS_NEW_TIMES.append(now)
    res = lns_lookup(name)
    if res[0] != "error":
        with lock:
            LNS_CACHE[name] = (now, tag, res)
            if len(LNS_CACHE) > 5000:
                LNS_CACHE.clear()
    log("lns", name, res[0], res[1] if res[0] != "ok" else len(res[1]))
    return res


LNS_CACHE_S = 600


def tier_for(msg):
    """Who may this request act as? ({owner, quota, maxCount, maxSize}, None) or (None, why)."""
    key = msg["key"]
    if key in CFG["allow"]:
        return {"owner": key, "quota": int(CFG["allow"][key].get("quotaBytes", 0)),
                "maxCount": None, "maxSize": None}, None
    name = msg.get("name")
    if name is None:
        return None, "unknown key"
    if not isinstance(name, str) or not NAME.match(name) or len(name) > 32:
        return None, "unknown name"
    c = lns_cfg()
    if not c:
        return None, "unknown key"
    st, val = lns_keys(name, key)
    if st != "ok":
        return None, val
    if key not in val:
        return None, "key not on name"
    return {"owner": "lns:" + name, "quota": int(c.get("quotaBytes", 50 * 1000 * 1000)),
            "maxCount": int(c.get("maxDatasets", 100)), "maxSize": int(c.get("maxDatasetBytes", 1000 * 1000))}, None


def validate(msg):
    """Returns (ok, why). Checks shape, signature and freshness (who may use the hub: tier_for)."""
    if not isinstance(msg, dict) or msg.get("v") != 1 or not check_types(msg):
        return False, "not a v1 request"
    if msg.get("type") not in ("pin", "unpin"):
        return False, "bad type"
    for f in ("id", "key", "sig"):
        if not isinstance(msg.get(f), str) or not HEX.match(msg[f]):
            return False, "bad " + f
    if len(msg["id"]) != 32 or len(msg["key"]) != 64 or len(msg["sig"]) != 128:
        return False, "bad id/key/sig length"
    s, i = msg.get("storage", []), msg.get("ipfs", [])
    if not isinstance(s, list) or not isinstance(i, list) or not all(isinstance(c, str) and CID.match(c) for c in s + i):
        return False, "bad CIDs"
    if len(s) + len(i) == 0:
        return False, "no CIDs"
    if not isinstance(msg.get("at"), int):
        return False, "bad at"
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(msg["key"])).verify(
            bytes.fromhex(msg["sig"]), signing_bytes(TAG_REQ, msg))
    except (InvalidSignature, ValueError):
        return False, "bad signature"
    # Signature checked: from here on the sender gets an answer.
    if len(s) + len(i) > MAX_CIDS:
        return False, "too many CIDs"
    if abs(now_ms() - msg["at"]) > SKEW_MS:
        return False, "stale"
    return True, ""


def refuse(msg, why):
    # At most one refusal per key per 5 minutes: each answer costs RLN budget.
    with lock:
        if time.time() - REFUSED_AT.get(msg["key"], 0) < 300:
            log("refusal not sent (rate limit)", why)
            return
        REFUSED_AT[msg["key"]] = time.time()
    send_status({"id": msg["id"], "state": "refused", "why": why, "kept": []})


def handle(raw, source):
    try:
        msg = json.loads(raw)
    except Exception:
        return
    ok, why = validate(msg)
    if not ok:
        # Unsigned junk gets no answer (it would cost RLN budget); a signed request is told why.
        if why in ("too many CIDs", "stale"):
            if why == "stale" and source == "history":
                return   # old requests replayed from the Store are not news
            refuse(msg, why)
        else:
            log("dropped", why)
        return
    key, rid = msg["key"], msg["id"]
    with lock:
        if rid in STATE["seen"].get(key, {}) or rid in REFUSED_IDS:
            return   # a duplicate delivery
    tier, why = tier_for(msg)
    if not tier:
        log("refused", rid, why, msg.get("name", ""))
        with lock:
            now = time.time()
            REFUSED_IDS[rid] = now
            if len(REFUSED_IDS) > 10000:
                for k in [k for k, t in REFUSED_IDS.items() if now - t > 3600]:
                    REFUSED_IDS.pop(k, None)
        refuse(msg, why)
        return
    with lock:
        seen = STATE["seen"].setdefault(key, {})
        seen[rid] = msg["at"]
        cut = now_ms() - DAY_MS
        STATE["seen"][key] = {k: v for k, v in seen.items() if v > cut}
        save_state()
    if msg["type"] == "unpin":
        unpin(msg, tier)
        return
    seq[0] += 1
    jobs.put((-msg["at"], seq[0], (msg, tier)))
    if jobs.qsize() > 3:
        send_status({"id": rid, "state": "queued", "why": "", "kept": []})


def unpin(msg, tier):
    owner, dropped = tier["owner"], []
    with lock:
        for c in msg.get("storage", []):
            p = STATE["pins"].get("storage:" + c)
            if p and owner in p["owners"]:
                del p["owners"][owner]
                dropped.append(c)
        save_state()
    sweep()
    send_status({"id": msg["id"], "state": "kept", "why": "unpinned", "kept": dropped, "until": now_ms()})


def work():
    while True:
        _, _, (msg, tier) = jobs.get()
        try:
            process(msg, tier)
        except Exception:
            traceback.print_exc()
            send_status({"id": msg["id"], "state": "failed", "why": "hub error", "kept": []})


def process(msg, tier):
    """Keeps the request's Storage datasets (IPFS roots are not kept: this hub runs no IPFS)."""
    owner, now = tier["owner"], now_ms()
    deadline = time.time() + FETCH_WINDOW_S
    until = now + RETAIN_MS
    kept, failed, refused = [], [], []

    def fits(size):
        b, n = usage(owner, now)
        if tier["maxSize"] is not None and size > tier["maxSize"]:
            return "too large"
        if b + size > tier["quota"] or (tier["maxCount"] is not None and n + 1 > tier["maxCount"]):
            return "quota"
        return None

    for c in msg.get("storage", []):
        pid = "storage:" + c
        with lock:
            p = STATE["pins"].get(pid)
        if p and p.get("size") is not None:
            # Already here: a repeat pin renews (and is charged again).
            with lock:
                why = fits(p["size"])
                if why:
                    refused.append((c, why))
                    continue
                STATE["usage"].setdefault(owner, []).append([now, p["size"]])
                p["owners"][owner] = until
                save_state()
            kept.append(c)
            continue
        connect(msg.get("from"))
        size = manifest_size(c)
        if size is not None:
            with lock:
                why = fits(size)
            if why:
                refused.append((c, why))
                continue
        size, why = keep_storage(c, msg.get("from"), deadline)
        if size is None:
            failed.append(c)
            log("failed", pid, why)
            continue
        with lock:
            why = fits(size)
            if why:
                # Bigger than its manifest said before fetching: drop it again.
                refused.append((c, why))
                try:
                    storage("DELETE", "/data/" + c, timeout=120)
                except Exception:
                    pass
                continue
            STATE["usage"].setdefault(owner, []).append([now, size])
            STATE["pins"][pid] = {"size": size, "owners": {owner: until}, "app": str(msg.get("app", ""))[:32]}
            save_state()
        kept.append(c)
        log("kept", pid, size, owner[:24])
    notes = []
    if msg.get("ipfs"):
        notes.append("ipfs not kept")
    if failed:
        send_status({"id": msg["id"], "state": "failed",
                     "why": "; ".join(["could not fetch " + str(len(failed)) + " of them"] + notes),
                     "kept": kept, "until": until})
    elif refused and not kept:
        send_status({"id": msg["id"], "state": "refused", "why": refused[0][1], "kept": []})
    elif not kept and notes:
        send_status({"id": msg["id"], "state": "refused", "why": "ipfs not kept", "kept": []})
    else:
        why = "; ".join(([refused[0][1]] if refused else []) + notes)
        send_status({"id": msg["id"], "state": "kept", "why": why, "kept": kept, "until": until})


def sweep():
    """Drops what no owner keeps any more (expired or unpinned)."""
    now = now_ms()
    gone = []
    with lock:
        for pid, p in list(STATE["pins"].items()):
            p["owners"] = {k: u for k, u in p["owners"].items() if u > now}
            if not p["owners"]:
                gone.append(pid)
    for pid in gone:
        kind, c = pid.split(":", 1)
        try:
            if kind == "storage":
                storage("DELETE", "/data/" + c, timeout=120)
            with lock:
                STATE["pins"].pop(pid, None)
            log("dropped", pid)
        except Exception as e:
            log("drop failed", pid, e)
    with lock:
        save_state()


def housekeeping():
    while True:
        time.sleep(600)
        try:
            reload_cfg()
            sweep()
            # Keep Delivery up: re-subscribe if the node went away.
            ok, _ = delivery_ok(ctl("call", "delivery_module", "subscribe", "str:" + REQ_TOPIC))
            if not ok:
                bring_up()
        except Exception:
            traceback.print_exc()


def main():
    log("logos-pin hub, key", KEY_HEX)
    tries = 0
    while not bring_up():
        tries += 1
        if RLN["on"] and tries >= 6:
            rln_fall_back("the node didn't start with RLN")
        time.sleep(30)
    threading.Thread(target=count_loop, daemon=True).start()
    threading.Thread(target=rln_loop, daemon=True).start()
    inbox = queue.Queue()
    threading.Thread(target=watch_loop, args=(inbox,), daemon=True).start()
    for _ in range(2):
        threading.Thread(target=work, daemon=True).start()
    threading.Thread(target=housekeeping, daemon=True).start()
    while True:
        _, raw, source = inbox.get()
        try:
            handle(raw, source)
        except Exception:
            traceback.print_exc()


if __name__ == "__main__":
    main()
