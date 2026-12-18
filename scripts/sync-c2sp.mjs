#!/usr/bin/env node
/**
 * scripts/sync-c2sp.mjs — Append-only C2SP Transparency Log + Daily Checkpoint Syncer.
 *
 * Security invariants (strictly enforced):
 *   1. Verifies Bramwell's Ed25519 public key against https://bramwell.ai/.well-known/jwks.json.
 *   2. Verifies standard c2sp.org/signed-note Ed25519 signature on fetched tlog/checkpoint.
 *   3. NEVER allows tree_size to shrink or equivocate (if tree_size grew, verifies mathematical
 *      RFC 6962 consistency proof linking the previously committed checkpoint root to the new root!).
 *   4. NEVER overwrites any existing full C2SP tile or existing daily/YYYY-MM-DD.{json,ots} file!
 */

import { createHash, createPublicKey, verify as cryptoVerify } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

const COLLECTOR_BASE = (process.env.COLLECTOR_BASE || 'https://bramwell-collector-production.up.railway.app').replace(/\/+$/, '');
const JWKS_URL = process.env.JWKS_URL || 'https://bramwell.ai/.well-known/jwks.json';
const TILE_WIDTH = 256;

const OTS_HEADER_MAGIC = Buffer.from([
  0x00, 0x4f, 0x70, 0x65, 0x6e, 0x54, 0x69, 0x6d, 0x65, 0x73, 0x74, 0x61, 0x6d, 0x70, 0x73, 0x00,
  0x00, 0x50, 0x72, 0x6f, 0x6f, 0x66, 0x00, 0xbf, 0x89, 0xe2, 0xe8, 0x84, 0xe8, 0x92, 0x94,
]);
const ALL_FOUR_OTS_CALENDARS = [
  'https://alice.btc.calendar.opentimestamps.org/digest',
  'https://bob.btc.calendar.opentimestamps.org/digest',
  'https://finney.calendar.eternitywall.com/digest',
  'https://ots.btc.catallaxy.com/digest',
];

async function stampAllFourCalendars(digestBuf) {
  const results = await Promise.allSettled(
    ALL_FOUR_OTS_CALENDARS.map(async (url) => {
      const r = await fetch(url, {
        method: 'POST',
        headers: {
          Accept: 'application/vnd.opentimestamps.v1',
          'Content-Type': 'application/x-www-form-urlencoded',
          'User-Agent': 'bramwell-transparency-log/3.0',
        },
        body: digestBuf,
      });
      if (!r.ok) return null;
      const bytes = Buffer.from(await r.arrayBuffer());
      return bytes.length > 0 ? { url, bytes } : null;
    }),
  );
  const seen = new Set();
  const stamps = [];
  for (const res of results) {
    if (res.status !== 'fulfilled' || !res.value) continue;
    const uri = res.value.bytes.toString('latin1').match(/https?:\/\/[a-z0-9._/-]+/i)?.[0]?.toLowerCase() || res.value.url;
    if (seen.has(uri)) continue;
    seen.add(uri);
    stamps.push(res.value.bytes);
  }
  if (stamps.length === 0) return null;
  const parts = [OTS_HEADER_MAGIC, Buffer.from([0x01]), Buffer.from([0x08]), digestBuf];
  for (let i = 0; i < stamps.length; i++) {
    if (i < stamps.length - 1) parts.push(Buffer.from([0xff]));
    parts.push(stamps[i]);
  }
  return { buf: Buffer.concat(parts), calendarCount: stamps.length };
}

function sha256(buf) {
  return createHash('sha256').update(buf).digest();
}

function rfc6962LeafHash(buf) {
  return sha256(Buffer.concat([Buffer.from([0x00]), buf]));
}

function rfc6962NodeHash(l, r) {
  return sha256(Buffer.concat([Buffer.from([0x01]), l, r]));
}

function computeRfc6962Root(hashes) {
  function sub(lo, hi) {
    const n = hi - lo;
    if (n === 0) return sha256(Buffer.alloc(0));
    if (n === 1) return hashes[lo];
    let k = 1;
    while ((k << 1) < n) k <<= 1;
    return rfc6962NodeHash(sub(lo, lo + k), sub(lo + k, hi));
  }
  return sub(0, hashes.length);
}

/** Standard RFC 6962 Section 2.1.2 Consistency Proof Verifier. */
function verifyConsistencyProof({ oldSize, newSize, oldRootBuf, newRootBuf, proofBufs }) {
  if (oldSize === 0) return true;
  if (oldSize === newSize) return oldRootBuf.equals(newRootBuf) && proofBufs.length === 0;
  if (oldSize > newSize || proofBufs.length === 0) return false;

  const isPowerOf2 = (n) => n > 0 && (n & (n - 1)) === 0;
  const proof = isPowerOf2(oldSize) ? [oldRootBuf, ...proofBufs] : [...proofBufs];
  let fn = oldSize - 1;
  let sn = newSize - 1;
  while ((fn & 1) === 1) {
    fn >>= 1;
    sn >>= 1;
  }
  let fr = proof[0];
  let sr = proof[0];
  for (let i = 1; i < proof.length; i++) {
    const c = proof[i];
    if (sn === 0) return false;
    if ((fn & 1) === 1 || fn === sn) {
      fr = rfc6962NodeHash(c, fr);
      sr = rfc6962NodeHash(c, sr);
      while ((fn & 1) === 0 && fn !== 0) {
        fn >>= 1;
        sn >>= 1;
      }
    } else {
      sr = rfc6962NodeHash(sr, c);
    }
    fn >>= 1;
    sn >>= 1;
  }
  return sn === 0 && fr.equals(oldRootBuf) && sr.equals(newRootBuf);
}

function formatTileIndex(index) {
  const parts = [];
  let n = index;
  do {
    parts.push(String(n % 1000).padStart(3, '0'));
    n = Math.floor(n / 1000);
  } while (n > 0);
  parts.reverse();
  return parts.map((p, i) => (i < parts.length - 1 ? `x${p}` : p)).join('/');
}

function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map((v) => (v === undefined ? 'null' : canonicalJson(v))).join(',') + ']';
  return '{' + Object.keys(value).filter((k) => value[k] !== undefined).sort().map((k) => JSON.stringify(k) + ':' + canonicalJson(value[k])).join(',') + '}';
}

function verifyJws(jws, jwks, expectedPayload) {
  const parts = String(jws || '').split('.');
  if (parts.length !== 3) throw new Error('invalid JWS structure');
  const [hB64, pB64, sB64] = parts;
  const header = JSON.parse(Buffer.from(hB64, 'base64url').toString('utf8'));
  const payload = JSON.parse(Buffer.from(pB64, 'base64url').toString('utf8'));
  if (header.alg !== 'EdDSA') throw new Error(`unexpected alg ${header.alg}`);
  const jwk = (jwks.keys || []).find((k) => k.kid === header.kid && k.kty === 'OKP' && k.crv === 'Ed25519');
  if (!jwk) throw new Error(`unknown kid ${header.kid}`);
  const pub = createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: jwk.x }, format: 'jwk' });
  const ok = cryptoVerify(null, Buffer.from(`${hB64}.${pB64}`, 'utf8'), pub, Buffer.from(sB64, 'base64url'));
  if (!ok) throw new Error('Ed25519 signature verification failed');
  if (canonicalJson(payload) !== canonicalJson(expectedPayload)) throw new Error('JWS payload mismatch');
  return header.kid;
}

function verifyC2spNoteWithJwks(checkpointText, vkeyStr, jwks) {
  const [name, keyIdHex, keyB64] = vkeyStr.trim().split('+');
  const decodedKey = Buffer.from(keyB64, 'base64');
  if (decodedKey.length !== 33 || decodedKey[0] !== 0x01) throw new Error('Invalid vkey');
  const rawPub = decodedKey.subarray(1);
  const expectedX = rawPub.toString('base64url');
  const jwkMatch = (jwks.keys || []).find((k) => k.kty === 'OKP' && k.crv === 'Ed25519' && k.x === expectedX);
  if (!jwkMatch) throw new Error('C2SP vkey public key does NOT match bramwell.ai JWKS!');

  const pubKey = createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: expectedX }, format: 'jwk' });
  const keyHash4 = sha256(Buffer.concat([Buffer.from(`${name}\n`, 'utf8'), Buffer.from([0x01]), rawPub])).subarray(0, 4);
  if (keyHash4.toString('hex') !== keyIdHex.toLowerCase()) throw new Error('vkey hash mismatch');

  const idx = checkpointText.indexOf('\n\n');
  if (idx < 0) throw new Error('Invalid signed note');
  const bodyText = checkpointText.slice(0, idx + 1);
  const sigLines = checkpointText.slice(idx + 2).trim().split('\n').filter(Boolean);
  const [origin, sizeStr, rootB64] = bodyText.trimEnd().split('\n');
  const treeSize = Number(sizeStr);
  if (origin !== name || !Number.isInteger(treeSize) || treeSize < 0) throw new Error('Invalid checkpoint body');

  let valid = false;
  for (const sl of sigLines) {
    const m = sl.match(/^\u2014 (\S+) ([A-Za-z0-9+/=]+)$/);
    if (!m || m[1] !== origin) continue;
    const dec = Buffer.from(m[2], 'base64');
    if (dec.length === 68 && dec.subarray(0, 4).equals(keyHash4)) {
      if (cryptoVerify(null, Buffer.from(bodyText, 'utf8'), pubKey, dec.subarray(4))) {
        valid = true;
        break;
      }
    }
  }
  if (!valid) throw new Error('C2SP checkpoint signature failed');
  return { origin, treeSize, rootHashBuf: Buffer.from(rootB64, 'base64'), rootHashHex: Buffer.from(rootB64, 'base64').toString('hex') };
}

function writeChecked(filePath, buf, { immutable = false } = {}) {
  mkdirSync(dirname(filePath), { recursive: true });
  if (immutable && existsSync(filePath)) {
    const existing = readFileSync(filePath);
    if (!existing.equals(buf)) {
      throw new Error(`APPEND-ONLY VIOLATION: refusing to overwrite immutable file ${filePath}`);
    }
    return;
  }
  writeFileSync(filePath, buf);
}

async function main() {
  const jwksRes = await fetch(JWKS_URL);
  if (!jwksRes.ok) throw new Error(`JWKS fetch failed: HTTP ${jwksRes.status}`);
  const jwks = await jwksRes.json();

  // 1. Sync Standard C2SP Transparency Log (vkey, checkpoint, tiles, append-only consistency proof!)
  const vkeyText = (await (await fetch(`${COLLECTOR_BASE}/tlog/vkey`)).text()).trim();
  const chkText = await (await fetch(`${COLLECTOR_BASE}/tlog/checkpoint`)).text();
  const nextChk = verifyC2spNoteWithJwks(chkText, vkeyText, jwks);

  const localChkPath = join('tlog', 'checkpoint');
  if (existsSync(localChkPath)) {
    const prevChkText = readFileSync(localChkPath, 'utf8');
    const prevChk = verifyC2spNoteWithJwks(prevChkText, vkeyText, jwks);
    if (nextChk.treeSize < prevChk.treeSize) {
      throw new Error(`APPEND-ONLY VIOLATION: tree_size shrunk from ${prevChk.treeSize} to ${nextChk.treeSize}`);
    }
    if (nextChk.treeSize === prevChk.treeSize && !nextChk.rootHashBuf.equals(prevChk.rootHashBuf)) {
      throw new Error(`EQUIVOCATION DETECTED at tree_size=${nextChk.treeSize}`);
    }
    if (nextChk.treeSize > prevChk.treeSize && prevChk.treeSize > 0) {
      const consRes = await fetch(`${COLLECTOR_BASE}/tlog/consistency?old=${prevChk.treeSize}&new=${nextChk.treeSize}`);
      if (!consRes.ok) throw new Error(`Consistency proof fetch failed: HTTP ${consRes.status}`);
      const cons = await consRes.json();
      const consOk = verifyConsistencyProof({
        oldSize: prevChk.treeSize,
        newSize: nextChk.treeSize,
        oldRootBuf: prevChk.rootHashBuf,
        newRootBuf: nextChk.rootHashBuf,
        proofBufs: (cons.proof_hashes_hex || []).map((h) => Buffer.from(h, 'hex')),
      });
      if (!consOk) {
        throw new Error(`RFC 6962 CONSISTENCY PROOF FAILED between ${prevChk.treeSize} and ${nextChk.treeSize}`);
      }
      console.log(`[consistency-verified] tree_size ${prevChk.treeSize} -> ${nextChk.treeSize}`);
    }
  }

  // Sync all C2SP level-0 hash tiles & data tiles and independently verify root matches checkpoint!
  const numTiles = Math.ceil(nextChk.treeSize / TILE_WIDTH);
  const allLeafHashes = [];
  for (let t = 0; t < numTiles; t++) {
    const start = t * TILE_WIDTH;
    const w = Math.min(TILE_WIDTH, nextChk.treeSize - start);
    const isFull = w === TILE_WIDTH;
    const idxPath = formatTileIndex(t);
    const suffix = isFull ? '' : `.p/${w}`;

    const hashRel = `0/${idxPath}${suffix}`;
    const dataRel = `entries/${idxPath}${suffix}`;
    const hashBuf = Buffer.from(await (await fetch(`${COLLECTOR_BASE}/tlog/tile/${hashRel}`)).arrayBuffer());
    const dataBuf = Buffer.from(await (await fetch(`${COLLECTOR_BASE}/tlog/tile/${dataRel}`)).arrayBuffer());
    if (hashBuf.length !== w * 32) throw new Error(`Invalid hash tile ${hashRel} size`);
    const lines = dataBuf.toString('utf8').split('\n').filter((l) => l.trim());
    if (lines.length !== w) throw new Error(`Invalid data tile ${dataRel} line count`);
    for (let i = 0; i < w; i++) {
      const leafHash = rfc6962LeafHash(Buffer.from(lines[i], 'utf8'));
      if (!leafHash.equals(hashBuf.subarray(i * 32, (i + 1) * 32))) {
        throw new Error(`Tile leaf hash mismatch at index ${start + i}`);
      }
      allLeafHashes.push(leafHash);
    }
    writeChecked(join('tlog', 'tile', hashRel), hashBuf, { immutable: isFull });
    writeChecked(join('tlog', 'tile', dataRel), dataBuf, { immutable: isFull });
  }

  // Sync upper hash tile levels if treeSize > 256
  let levelCount = Math.ceil(nextChk.treeSize / TILE_WIDTH);
  let level = 1;
  while (levelCount > 0 && nextChk.treeSize > TILE_WIDTH) {
    const upperTiles = Math.ceil(levelCount / TILE_WIDTH);
    for (let t = 0; t < upperTiles; t++) {
      const start = t * TILE_WIDTH;
      const w = Math.min(TILE_WIDTH, levelCount - start);
      const isFull = w === TILE_WIDTH;
      const idxPath = formatTileIndex(t);
      const suffix = isFull ? '' : `.p/${w}`;
      const rel = `${level}/${idxPath}${suffix}`;
      const r = await fetch(`${COLLECTOR_BASE}/tlog/tile/${rel}`);
      if (r.ok) {
        writeChecked(join('tlog', 'tile', rel), Buffer.from(await r.arrayBuffer()), { immutable: isFull });
      }
    }
    if (levelCount <= TILE_WIDTH) break;
    levelCount = Math.ceil(levelCount / TILE_WIDTH);
    level += 1;
  }

  const recomputedRoot = computeRfc6962Root(allLeafHashes);
  if (!recomputedRoot.equals(nextChk.rootHashBuf)) {
    throw new Error(`Recomputed RFC 6962 root ${recomputedRoot.toString('hex')} != checkpoint ${nextChk.rootHashHex}`);
  }

  writeChecked(join('tlog', 'vkey'), Buffer.from(vkeyText + '\n', 'utf8'));
  writeChecked(localChkPath, Buffer.from(chkText, 'utf8'));
  // Immutable per-tree-size snapshot + OTS proof
  const snapTxtPath = join('tlog', 'checkpoints', `tree-${nextChk.treeSize}.txt`);
  if (!existsSync(snapTxtPath)) {
    writeChecked(snapTxtPath, Buffer.from(chkText, 'utf8'), { immutable: true });
  }
  const tlogOtsRes = await fetch(`${COLLECTOR_BASE}/tlog/checkpoint.ots`);
  let otsBuf = null;
  if (tlogOtsRes.ok) {
    const candidate = Buffer.from(await tlogOtsRes.arrayBuffer());
    if (candidate.subarray(0, 15).toString('latin1') === '\x00OpenTimestamps') {
      otsBuf = candidate;
    }
  }
  // Ensure all 4 independent Bitcoin calendars (alice, bob, finney, catallaxy) attest the exact C2SP root
  const existingCalendarMatches = otsBuf ? (otsBuf.toString('latin1').match(/https?:\/\/[a-z0-9._/-]+/gi) || []).length : 0;
  if (existingCalendarMatches < 4) {
    const fourCal = await stampAllFourCalendars(nextChk.rootHashBuf);
    if (fourCal && fourCal.calendarCount >= existingCalendarMatches) {
      otsBuf = fourCal.buf;
      console.log(`[ots-4cal] anchored root ${nextChk.rootHashHex} across ${fourCal.calendarCount}/4 independent calendars`);
    }
  }
  if (otsBuf) {
    // Save immutable snapshot for this tree size if not already saved
    const snapOtsPath = join('tlog', 'checkpoints', `tree-${nextChk.treeSize}.ots`);
    if (!existsSync(snapOtsPath)) {
      writeChecked(snapOtsPath, otsBuf, { immutable: true });
    }
    // Update top-level tlog/checkpoint.ots only when digest changes (never clobber upgraded proof for same root)
    const topOtsPath = join('tlog', 'checkpoint.ots');
    const sameDigest =
      existsSync(topOtsPath) &&
      readFileSync(topOtsPath).subarray(33, 65).equals(otsBuf.subarray(33, 65));
    if (!sameDigest) {
      writeChecked(topOtsPath, otsBuf);
    }
  }
  console.log(`[c2sp-verified] origin=${nextChk.origin} tree_size=${nextChk.treeSize} root=${nextChk.rootHashHex}`);

  // 2. Append-only Daily Checkpoint Sync (NEVER overwrite existing daily/YYYY-MM-DD.json or .ots!)
  const now = new Date();
  const today = now.toISOString().slice(0, 10);
  const yesterday = new Date(now.getTime() - 86400000).toISOString().slice(0, 10);
  const dates = process.env.TARGET_DATE ? [process.env.TARGET_DATE] : [yesterday, today];

  mkdirSync('daily', { recursive: true });
  for (const date of dates) {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) continue;
    const jsonPath = join('daily', `${date}.json`);
    const otsPath = join('daily', `${date}.ots`);
    if (existsSync(jsonPath)) {
      console.log(`[append-only-preserve] daily/${date}.json already committed — skipping overwrite`);
      continue;
    }
    const chkRes = await fetch(`${COLLECTOR_BASE}/transparency/${date}`);
    if (chkRes.status === 404) {
      console.log(`[skip] ${date}: no daily checkpoint published yet`);
      continue;
    }
    if (!chkRes.ok) throw new Error(`Checkpoint fetch failed for ${date}: HTTP ${chkRes.status}`);
    const chk = await chkRes.json();
    const kid = verifyJws(chk?.signature?.jws, jwks, chk?.checkpoint);
    writeChecked(jsonPath, Buffer.from(JSON.stringify(chk, null, 2) + '\n', 'utf8'), { immutable: true });
    console.log(`[verified-new] daily/${date}.json (kid=${kid}, leaves=${chk.checkpoint.leaf_count}, root=${chk.checkpoint.merkle_root_sha256})`);

    if (!existsSync(otsPath)) {
      const otsRes = await fetch(`${COLLECTOR_BASE}/transparency/${date}.ots`);
      if (otsRes.ok) {
        const buf = Buffer.from(await otsRes.arrayBuffer());
        if (buf.subarray(0, 15).toString('latin1') !== '\x00OpenTimestamps') {
          throw new Error(`Invalid OTS magic header for ${date}`);
        }
        writeChecked(otsPath, buf, { immutable: true });
        console.log(`[saved-new] daily/${date}.ots (${buf.length} bytes)`);
      }
    }
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
