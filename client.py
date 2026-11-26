#!/usr/bin/env python3
"""Test client for the logos-pin hub: makes a key, signs a v1 request, prints it as JSON.

  client.py key KEYFILE                          make an ed25519 key, print its public key
  client.py pin|unpin KEYFILE APP STORAGE_CIDS IPFS_CIDS PEER ADDRS [LNS_NAME]   (lists comma-separated, "-" = none)
  client.py check-status HUBKEY_HEX < status.json   verify a hub status message
"""
import json, os, sys, time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def jcs(v):
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def load(path):
    with open(path) as f:
        return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(f.read().strip()))


def lst(s):
    return [] if s == "-" else [x for x in s.split(",") if x]


cmd = sys.argv[1]
if cmd == "key":
    k = Ed25519PrivateKey.generate()
    fd = os.open(sys.argv[2], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.write(fd, k.private_bytes_raw().hex().encode())
    os.close(fd)
    print(k.public_key().public_bytes_raw().hex())
elif cmd in ("pin", "unpin"):
    k = load(sys.argv[2])
    msg = {"v": 1, "type": cmd, "id": os.urandom(16).hex(), "app": sys.argv[3],
           "storage": lst(sys.argv[4]), "ipfs": lst(sys.argv[5]),
           "from": {"storagePeer": sys.argv[6], "addrs": lst(sys.argv[7])},
           "at": int(time.time() * 1000), "key": k.public_key().public_bytes_raw().hex()}
    if len(sys.argv) > 8:
        msg["name"] = sys.argv[8]
    msg["sig"] = k.sign(b"logos-pin/v1\n" + jcs(msg)).hex()
    print(json.dumps(msg, separators=(",", ":")))
elif cmd == "check-status":
    m = json.load(sys.stdin)
    body = {k: v for k, v in m.items() if k != "sig"}
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(sys.argv[2])).verify(
        bytes.fromhex(m["sig"]), b"logos-pin/v1/status\n" + jcs(body))
    print("status signature OK:", m["state"], m.get("why", ""), m.get("kept"))
