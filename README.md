# logos-pin hub (VPS)

A public cache for published documents, speaking logos-pin v1.1 (see `PIN-HUB.md`, the frozen spec).
Any app may use it; Fileverse is the first client. It keeps **Logos Storage** datasets only: IPFS
roots in a request are skipped (the status says `ipfs not kept`).

## Connect to it

| What | Value |
|---|---|
| Status key (ed25519, checks every status message) | `cabe0c212fee03b007dc0057a7e98c45340dfddbf37d4abd22b93d1125c8ba2d` |
| Logos Storage peer | `16Uiu2HAmKRRjSxvkNWM7iHbXuSANCrrLmopXWtQshSDuFQ4YqHuG` |
| Logos Storage address | `/ip4/128.140.55.128/tcp/8499` |
| LNS network (v1.1) | **Logos public LEZ testnet v0.3**: RPC `https://testnet.lez.logos.co/`, LNS registry `38jEfVV1RCyMzu1FGbYcCn5FqxCxKyY58VgzjruAh2gq`. Register your name there |
| Requests topic | `/logos-pin/1/requests/json` |
| Status topic | `/logos-pin/1/status/json` |

Readers `connect()` to the Storage peer before fetching (a node announces only ~500 CIDs in the DHT).

## Who may use it

- **Anyone with an LNS name** (v1.1): set your name's text entry `logos-pin.key` to your
  installation's ed25519 public key (64 hex; several keys separated by spaces or commas) and send
  requests with `"name"`. Limits per name: each dataset at most 1 MB, 50 MB and 100 datasets per
  30 days (renewals count too), shared by every key the name lists.
- **Allow-listed keys** (v1): send the hub's owner your public key; each gets a quota in bytes per
  30 days and no per-dataset limit.
- Refusals (`why`): `unknown key`, `unknown name`, `name has no logos-pin.key`, `key not on name`,
  `too large`, `quota`, `name lookup failed` (try again later), `stale`, `too many CIDs`. One
  signed refusal per key per 5 minutes; every message costs the hub RLN budget.
- Name answers are cached 10 minutes (negative ones too). A key may cause one new name lookup a
  minute (an Argon2id derivation, 64 MiB), at most 20 a minute in all.

## Behaviour notes for clients (beyond the spec)

- Status messages can arrive several times (relay duplicates): dedupe by `id` + `state`.
- A request with a bad signature, or not a v1 request at all, gets no answer.
- `unpin` is answered with `state: "kept"`, `why: "unpinned"`, `kept` = the CIDs dropped and
  `until` = now. Data a key no longer keeps (unpinned or past `until`) is deleted within 10 minutes.
- A repeat `pin` of a CID already kept renews it (`until` = now + 30 days) and is charged again.
- `queued` is sent only when more than 3 requests wait.
- A request with some datasets refused (too large, quota) still keeps the rest: `kept` lists what
  was kept and `why` says what wasn't.
- Old requests replayed from the Delivery Store come back `stale` and are ignored silently.

## Running it (on the VPS)

- `pin-hub.service`: `python3 /root/pin-hub/hub.py`, log `/root/pin-hub/hub.log`, config
  `/root/pin-hub/hub.json` (allow-list, re-read every 10 minutes), state `/root/pin-hub/state.json`,
  key `/root/pin-hub/hub-key` (mode 600).
- Delivery: the logosctl session in `/root/pin-hub` (`ctl.sh`), delivery_module 0.4.0. Other modules on
  the host share its one node. `"rln": true` in hub.json sends with RLN proofs from the session's
  membership (rate 600 per 10 minutes). If the chain is down at start, the hub starts with RLN off for an
  hour; if nothing gets out for 10 minutes it falls back to RLN off for 12 hours, then tries again.
  The network's entry nodes come from `/root/delivery-entry-nodes.json`
- Storage: `storage-gateway-node.service` (REST on the mesh only, block TTL 100 years: the hub owns
  expiry and deletes after `until`).
- Test client: `client.py` (`key`, `pin`, `unpin` with an optional LNS name, `check-status`).
- `hub.json` `"lns"` sets the network (`rpc`, `registry`, `network` label) and the tier limits;
  remove it to run allow-list only.

Tested 2026-11-26 (v1):
- A 3 MB Storage dataset from another public node, plus an IPFS root: both kept. The bytes on the hub are identical, and the signed status verifies.
- An unknown key got one signed refusal; three duplicates were held back by the rate limit.
- A tampered signature was dropped.
- Unpin deleted the data from Storage (and, then, from Kubo; IPFS was removed later the same day).

Tested 2026-11-26 (v1.1):
- LNS derivation and record addresses match the spec's test vectors; real testnet records read
  (`jef` → `name has no logos-pin.key`, an unregistered name → `unknown name`, each one signed
  refusal, duplicates dropped).
- The full tier against a fake RPC holding one name with `logos-pin.key`: a 0.5 MB dataset kept
  for `lns:pintest`, a 1.5 MB one refused `too large`, an IPFS root skipped, all in one signed
  `kept` ("too large; ipfs not kept"); unpin by the name dropped it.
- Faked chain answers: listed / not listed / no entry / lapsed / record that doesn't open for the
  name / unregistered / RPC down, the cache and the per-key lookup limit.

## Licence

MIT or Apache-2.0, at your option. `PIN-HUB.md` is the logos-pin v1 spec written with the Fileverse
Basecamp project.
