# Bramwell Daily Transparency Log

Append-only public log of daily Ed25519-signed Merkle root checkpoints and OpenTimestamps proofs anchored to Bitcoin.

- **Production JWKS:** https://bramwell.ai/.well-known/jwks.json
- **Online Verifier:** https://bramwell.ai/verify/
- **Engine & Route Change Log:** https://machinerelations.ai/index/engine-changes
- **Independence & Conflicts Disclosure:** https://bramwell.ai/conflicts/

## Privacy boundary: daily roots only (zero private hashes)

Each daily checkpoint (`daily/YYYY-MM-DD.json`) commits ONLY to that day's public records:

- Public calibration observation receipts
- Public Machine Relations Index (MRI) release manifests
- Public Engine & Route Change Log snapshots

**This repository never contains per-receipt hashes, prompt text, domain lists, or customer identifiers from Private Mode or commissioned runs.** Daily roots over public records only — zero private hashes.

## Directory & file schema

```text
daily/
  YYYY-MM-DD.json   # Signed daily transparency checkpoint (bramwell_transparency_checkpoint_v1)
  YYYY-MM-DD.ots    # OpenTimestamps proof anchoring daily/YYYY-MM-DD.json to Bitcoin
```

Each `daily/YYYY-MM-DD.json` follows the `bramwell_transparency_checkpoint_v1` envelope:

```json
{
  "schema": "bramwell_transparency_checkpoint_v1",
  "checkpoint_id": "chk_YYYY-MM-DD",
  "verify_url": "https://bramwell.ai/verify/chk_YYYY-MM-DD",
  "jwks_url": "https://bramwell.ai/.well-known/jwks.json",
  "payload_sha256": "<sha256-of-canonical-checkpoint>",
  "signature": {
    "alg": "EdDSA",
    "typ": "bramwell-transparency-checkpoint+jws",
    "kid": "MXsdJ3GSu-_05tNk7Viqne",
    "jws": "<header>.<payload>.<signature>",
    "signed_at": "YYYY-MM-DDTHH:MM:SSZ"
  },
  "checkpoint": {
    "checkpoint_id": "chk_YYYY-MM-DD",
    "date": "YYYY-MM-DD",
    "merkle_root_sha256": "<64-hex-sha256-merkle-root>",
    "included_count": 12,
    "scope": "public_records_only"
  }
}
```

## Verify Ed25519 signatures against `/.well-known/jwks.json`

### Online

Open `https://bramwell.ai/verify/chk_YYYY-MM-DD` (or `GET https://bramwell.ai/api/verify/chk_YYYY-MM-DD`).

### Offline with Node.js (zero dependencies)

```bash
node -e '
const fs = require("node:fs");
const crypto = require("node:crypto");

(async () => {
  const file = process.argv[1];
  const doc = JSON.parse(fs.readFileSync(file, "utf8"));
  const jwks = await (await fetch("https://bramwell.ai/.well-known/jwks.json")).json();
  const [headerB64, payloadB64, sigB64] = doc.signature.jws.split(".");
  const header = JSON.parse(Buffer.from(headerB64, "base64url").toString("utf8"));
  const jwk = jwks.keys.find((k) => k.kid === header.kid);
  if (!jwk) throw new Error(`Unknown kid: ${header.kid}`);
  const pub = crypto.createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: jwk.x }, format: "jwk" });
  const ok = crypto.verify(null, Buffer.from(`${headerB64}.${payloadB64}`), pub, Buffer.from(sigB64, "base64url"));
  if (!ok) throw new Error("Ed25519 signature verification FAILED");
  const payload = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf8"));
  console.log("VERIFIED:", { kid: header.kid, checkpoint_id: payload.checkpoint_id, merkle_root_sha256: payload.merkle_root_sha256 });
})();
' daily/YYYY-MM-DD.json
```

## Verify OpenTimestamps proofs (`ots verify`)

Install the OpenTimestamps client (`pip install opentimestamps-client` or `brew install opentimestamps-client`):

```bash
# Upgrade a pending calendar attestation once confirmed in a Bitcoin block
ots upgrade daily/YYYY-MM-DD.ots

# Verify that daily/YYYY-MM-DD.json existed prior to the anchored Bitcoin block
ots verify daily/YYYY-MM-DD.ots daily/YYYY-MM-DD.json
```

What OpenTimestamps proves: the exact bytes of `daily/YYYY-MM-DD.json` (and therefore its signed `merkle_root_sha256`) existed no later than the timestamp of the anchored Bitcoin block, preventing silent backdating or retroactive rewriting of committed public records.

## License

MIT — Copyright (c) 2026 Bramwell, Inc.
