# logos-pin hub (VPS)

A public cache for published documents, speaking logos-pin v1 (see `PIN-HUB.md`, the frozen spec).
Any app may use it; Fileverse is the first client.

## Connect to it

| What | Value |
|---|---|
| Status key (ed25519, checks every status message) | `cabe0c212fee03b007dc0057a7e98c45340dfddbf37d4abd22b93d1125c8ba2d` |
| Logos Storage peer | `16Uiu2HAmKRRjSxvkNWM7iHbXuSANCrrLmopXWtQshSDuFQ4YqHuG` |
| Logos Storage address | `/ip4/128.140.55.128/tcp/8499` |
| IPFS (Kubo) peer | `12D3KooWC6fTPiToL8mf6k5z8R1i6Rm1U9aGRvCfLuy9mdNiXfn4` at `/ip4/128.140.55.128/tcp/4001` and `/ip4/128.140.55.128/udp/4001/quic-v1` |
| Requests topic | `/logos-pin/1/requests/json` |
| Status topic | `/logos-pin/1/status/json` |

Readers `connect()` to the Storage peer before fetching (a node announces only ~500 CIDs in the DHT).

## Getting on the allow-list

Send the hub's owner your installation's ed25519 public key (64 hex). Each key gets a quota in bytes
per 30 days. Unknown keys get one signed `refused` / `unknown key` (at most one refusal per key per
5 minutes; every message costs the hub RLN budget).

## Behaviour notes for clients (beyond the spec)

- Status messages can arrive several times (relay duplicates): dedupe by `id` + `state`.
- A request with a bad signature, or not a v1 request at all, gets no answer.
- `unpin` is answered with `state: "kept"`, `why: "unpinned"`, `kept` = the CIDs dropped and
  `until` = now. Data a key no longer keeps (unpinned or past `until`) is deleted within 10 minutes.
- A repeat `pin` of a CID already kept renews it (`until` = now + 30 days) and is charged again.
- `queued` is sent only when more than 3 requests wait.
- Old requests replayed from the Delivery Store come back `stale` and are ignored silently.

## Running it (on the VPS)

- `pin-hub.service`: `python3 /root/pin-hub/hub.py`, log `/root/pin-hub/hub.log`, config
  `/root/pin-hub/hub.json` (allow-list, re-read every 10 minutes), state `/root/pin-hub/state.json`,
  key `/root/pin-hub/hub-key` (mode 600).
- Delivery: the logosctl session in `/root/pin-hub` (`ctl.sh`), delivery_module 0.3.3 with RLN
  membership #25. Do not run `/root/bubble-player` at the same time (same membership).
- Storage: `storage-gateway-node.service` (REST on the mesh only, block TTL 100 years: the hub owns
  expiry and deletes after `until`).
- IPFS: `pin-hub-kubo.service` (podman, kubo v0.36.0, API and gateway on 127.0.0.1 only, swarm 4001,
  StorageMax 40GB, data `/var/lib/pin-hub/kubo`).
- Test client: `client.py` (`key`, `pin`, `unpin`, `check-status`).

Tested 2026-11-26:
- A 3 MB Storage dataset from another public node, plus an IPFS root: both kept. The bytes on the hub are identical, and the signed status verifies.
- An unknown key got one signed refusal; three duplicates were held back by the rate limit.
- A tampered signature was dropped.
- Unpin deleted the data from Storage and unpinned it from Kubo.

## Licence

MIT or Apache-2.0, at your option. `PIN-HUB.md` is the logos-pin v1 spec written with the Fileverse
Basecamp project.
