# Bramwell C2SP Transparency Log

Append-only public transparency log implementing the standard **C2SP Transparency Log** specification (`c2sp.org/tlog-checkpoint` + `c2sp.org/tlog-tiles` + `c2sp.org/signed-note` over RFC 6962 Merkle trees), with multi-calendar OpenTimestamps Bitcoin anchoring on top.

- **Log Origin:** `bramwell.ai/tlog/v1`
- **Production Ed25519 JWKS:** https://bramwell.ai/.well-known/jwks.json
- **Live C2SP Checkpoint:** https://bramwell-collector-production.up.railway.app/tlog/checkpoint
- **Live C2SP Verification Key (`vkey`):** https://bramwell-collector-production.up.railway.app/tlog/vkey
- **Online Verifier:** https://bramwell.ai/verify/
- **Engine & Route Change Log:** https://machinerelations.ai/index/engine-changes
- **Independence & Conflicts Disclosure:** https://bramwell.ai/conflicts/

## Standard C2SP Format & External Witness Cosigning

Bramwell emits standard C2SP checkpoints and static tiles (`tile/0/...`, `tile/1/...`, `tile/entries/...`) with mathematical RFC 6962 inclusion and consistency proofs so:

1. Any off-the-shelf C2SP / `sumdb` / `note` verifier can prove inclusion and append-only consistency independently.
2. Third-party witnesses can cosign Bramwell's checkpoints using `c2sp.org/tlog-cosignature`.
3. Every synced checkpoint root is anchored across **all four** independent OpenTimestamps Bitcoin calendars (`alice.btc.calendar.opentimestamps.org`, `bob.btc.calendar.opentimestamps.org`, `finney.calendar.eternitywall.com`, `ots.btc.catallaxy.com`).

## Privacy & Non-Leakage Boundary

- **Public records** (Machine Relations Index releases, Engine & Route Change Log snapshots, commit-only `bramwell_receipt_v3` calibration commitments, and signed supersession notices) commit hashes and counts only — never raw search queries, cited URLs, or private MRI question text.
- **Private & paid customer records** (`att_...`, `wit_...`, `hist_...`, Private Mode runs) are committed exclusively via **salted opaque SHA-256 commitments** (`SHA-256(payload_sha256 || ":" || salt)`), allowing the holder of a private receipt to prove inclusion against the public C2SP root without revealing customer identity, query text, or domain names.

## Genesis Archive Honesty Rule

`genesis/archive-2026-12-18.json` anchors all historical Machine Relations Index releases (`2026-07-13` through `2026-12-18`) into the C2SP log and Bitcoin on **2026-12-18**.

- **What the Bitcoin anchor proves:** These exact release hashes existed **no later than 2026-12-18**.
- **What it never claims:** Bramwell never claims a Bitcoin anchor date prior to `2026-12-17`. For each historical release prior to `2026-12-17`, the archive cites its **earliest independent outside witness** (GitHub commit push record, Vercel deployment record, and/or Wayback Machine capture where available).

## Directory Layout

```text
tlog/
  vkey                       # c2sp.org/signed-note Ed25519 verification key
  checkpoint                 # Latest signed c2sp.org/tlog-checkpoint note
  checkpoint.ots             # Multi-calendar OpenTimestamps proof over checkpoint root
  checkpoints/
    tree-<N>.txt             # Immutable historical checkpoint snapshots
    tree-<N>.ots             # Immutable historical Bitcoin .ots proofs
  tile/
    0/...                    # Level-0 RFC 6962 hash tiles (256 x 32-byte hashes per full tile)
    1/...                    # Level-1 RFC 6962 hash tiles
    entries/...              # Canonical leaf data tiles
genesis/
  archive-2026-12-18.json    # Complete historical MRI release archive + earliest outside witnesses
daily/
  YYYY-MM-DD.json            # Append-only signed daily transparency checkpoint (never overwritten)
  YYYY-MM-DD.ots             # Multi-calendar OpenTimestamps Bitcoin proof
verify-c2sp.mjs              # Zero-dependency Node.js offline verifier for the entire log
```

## Verify Locally (Zero Dependencies)

```bash
# 1. Verify C2SP vkey, checkpoint Ed25519 signature, every tile leaf hash, and exact RFC 6962 Merkle root:
node verify-c2sp.mjs

# 2. Verify Bitcoin OpenTimestamps proof against a checkpoint root digest:
ots verify -d <64_hex_root_hash> tlog/checkpoint.ots
# or for a historical daily root:
ots verify -d <64_hex_daily_merkle_root> daily/2026-12-17.ots
```

## License

MIT — Copyright (c) 2026 Bramwell, Inc.
