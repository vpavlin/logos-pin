#!/usr/bin/env python3
"""logos-pin v1 hub: a public cache for published documents (spec: PIN-HUB.md).

Listens on Logos Delivery for signed pin requests, keeps what allowed keys ask for on this
machine's Logos Storage node (and the IPFS roots on Kubo), and answers on the status topic,
signed with the hub's own ed25519 key.

Delivery goes through a logosctl session (delivery_module 0.3.3 with an RLN membership: every
status message costs RLN budget, so status is sent on changes only). Storage goes through the
node's REST API, Kubo through its local RPC API.

Files (all under HUB_DIR):
  hub.json     config: allow-list {key_hex: {"name", "quotaBytes"}}, endpoints, limits
  hub-key      the hub's ed25519 secret (32 bytes hex, mode 600), made on first run
  state.json   pins, per-key usage, seen request ids
"""
import base64, ipaddress, json, os, queue, re, subprocess, sys, threading, time, traceback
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
CFG.setdefault("kuboApi", "http://127.0.0.1:5001/api/v0")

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
        c.setdefault("kuboApi", CFG["kuboApi"])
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
    ctl("call", "liblogos_lez_rln_module", "use_network", "str:testnet")
    cfg = json.dumps({"mode": "Core", "preset": "logos.test", "messagingOverrides": {"logLevel": "ERROR"}})
    ok, _ = delivery_ok(ctl("call", "delivery_module", "createNode", "str:" + cfg))
    if not ok:
        ctl("call", "delivery_module", "getNodeInfo", "str:Version")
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
    for attempt in range(3):
        ok, res = delivery_ok(ctl("call", "delivery_module", "send", "str:" + STATUS_TOPIC,
                                  "json:" + json.dumps({"_bytes": body})))
        if ok:
            log("status", msg["id"], msg["state"], msg.get("why", ""), len(msg.get("kept", [])))
            return True
        log("status send failed", res)
        time.sleep(5 * (attempt + 1))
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


# ── Storage and Kubo ─────────────────────────────────────────────────────────

def http(method, url, timeout=60, data=None):
    req = urllib.request.Request(url, method=method, data=data)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status, r.read()


def storage(method, path, timeout=60):
    return http(method, CFG["storageApi"] + path, timeout)


def kubo(path, timeout=60):
    return http("POST", CFG["kuboApi"] + path, timeout)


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


def keep_ipfs(cid, deadline):
    try:
        left = max(60, int(deadline - time.time()))
        st, _ = kubo("/pin/add?arg=" + urllib.parse.quote(cid) + "&recursive=true", timeout=left)
        if st != 200:
            return None, "pin failed"
        st, body = kubo("/dag/stat?arg=" + urllib.parse.quote(cid) + "&progress=false", timeout=300)
        s = json.loads(body.splitlines()[-1]) if body else {}
        return int(s.get("Size") or s.get("TotalSize") or 0), None
    except Exception as e:
        return None, "pin failed: " + str(e)[:80]


# ── requests ─────────────────────────────────────────────────────────────────

def usage(key, now):
    u = [e for e in STATE["usage"].get(key, []) if now - e[0] < RETAIN_MS]
    STATE["usage"][key] = u
    return sum(e[1] for e in u)


def validate(msg):
    """Returns (ok, why). Checks shape, signature, freshness and the allow-list."""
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
    if msg["key"] not in CFG["allow"]:
        return False, "unknown key"
    return True, ""


def handle(raw, source):
    try:
        msg = json.loads(raw)
    except Exception:
        return
    ok, why = validate(msg)
    if not ok:
        # Unsigned junk gets no answer (it would cost RLN budget); a signed request is told why.
        if why in ("too many CIDs", "stale", "unknown key"):
            if why == "stale" and source == "history":
                return   # old requests replayed from the Store are not news
            # At most one refusal per key per 5 minutes: each answer costs RLN budget.
            with lock:
                last = REFUSED_AT.get(msg["key"], 0)
                if time.time() - last < 300:
                    log("refusal not sent (rate limit)", why)
                    return
                REFUSED_AT[msg["key"]] = time.time()
            send_status({"id": msg["id"], "state": "refused", "why": why, "kept": []})
        else:
            log("dropped", why)
        return
    key, rid = msg["key"], msg["id"]
    with lock:
        seen = STATE["seen"].setdefault(key, {})
        if rid in seen:
            return
        seen[rid] = msg["at"]
        cut = now_ms() - DAY_MS
        STATE["seen"][key] = {k: v for k, v in seen.items() if v > cut}
        save_state()
    if msg["type"] == "unpin":
        unpin(msg)
        return
    seq[0] += 1
    jobs.put((-msg["at"], seq[0], msg))
    if jobs.qsize() > 3:
        send_status({"id": rid, "state": "queued", "why": "", "kept": []})


def unpin(msg):
    key, dropped = msg["key"], []
    with lock:
        for kind, cids in (("storage", msg.get("storage", [])), ("ipfs", msg.get("ipfs", []))):
            for c in cids:
                p = STATE["pins"].get(kind + ":" + c)
                if p and key in p["owners"]:
                    del p["owners"][key]
                    dropped.append(c)
        save_state()
    sweep()
    send_status({"id": msg["id"], "state": "kept", "why": "unpinned", "kept": dropped, "until": now_ms()})


def work():
    while True:
        _, _, msg = jobs.get()
        try:
            process(msg)
        except Exception:
            traceback.print_exc()
            send_status({"id": msg["id"], "state": "failed", "why": "hub error", "kept": []})


def process(msg):
    key, now = msg["key"], now_ms()
    quota = int(CFG["allow"].get(key, {}).get("quotaBytes", 0))
    deadline = time.time() + FETCH_WINDOW_S
    until = now + RETAIN_MS
    kept, failed, refused = [], [], []
    for kind, cids in (("storage", msg.get("storage", [])), ("ipfs", msg.get("ipfs", []))):
        for c in cids:
            pid = kind + ":" + c
            with lock:
                p = STATE["pins"].get(pid)
            if p and p.get("size") is not None:
                # Already here: a repeat pin renews (and is charged again).
                with lock:
                    if usage(key, now) + p["size"] > quota:
                        refused.append(c)
                        continue
                    STATE["usage"].setdefault(key, []).append([now, p["size"]])
                    p["owners"][key] = until
                    save_state()
                kept.append(c)
                continue
            if kind == "storage":
                connect(msg.get("from"))
                size = manifest_size(c)
                with lock:
                    if size is not None and usage(key, now) + size > quota:
                        refused.append(c)
                        continue
                size, why = keep_storage(c, msg.get("from"), deadline)
            else:
                size, why = keep_ipfs(c, deadline)
                with lock:
                    if size is not None and usage(key, now) + size > quota:
                        try:
                            kubo("/pin/rm?arg=" + urllib.parse.quote(c))
                        except Exception:
                            pass
                        refused.append(c)
                        continue
            if size is None:
                failed.append(c)
                log("failed", pid, why)
                continue
            with lock:
                STATE["usage"].setdefault(key, []).append([now, size])
                STATE["pins"][pid] = {"size": size, "owners": {key: until}, "app": str(msg.get("app", ""))[:32]}
                save_state()
            kept.append(c)
            log("kept", pid, size)
    if failed:
        send_status({"id": msg["id"], "state": "failed", "why": "could not fetch " + str(len(failed)) + " of them",
                     "kept": kept, "until": until})
    elif refused and not kept:
        send_status({"id": msg["id"], "state": "refused", "why": "quota", "kept": []})
    else:
        st = {"id": msg["id"], "state": "kept", "why": "quota" if refused else "", "kept": kept, "until": until}
        send_status(st)


def sweep():
    """Drops what no allowed key keeps any more (expired or unpinned)."""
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
            else:
                kubo("/pin/rm?arg=" + urllib.parse.quote(c))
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
    while not bring_up():
        time.sleep(30)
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
