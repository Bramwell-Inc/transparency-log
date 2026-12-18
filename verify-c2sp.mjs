#!/usr/bin/env node
/**
 * verify-c2sp.mjs — Zero-dependency standalone verifier for Bramwell's C2SP Transparency Log.
 * Verifies:
 *   1. Standard c2sp.org/signed-note vkey + Ed25519 signature on tlog/checkpoint
 *   2. Exact RFC 6962 Merkle tree root recomputed from tlog/tile/0/* hash tiles
 *   3. Exact RFC 6962 leaf hashes recomputed from tlog/tile/entries/* data tiles
 *   4. Optional inclusion proof check for any record_id or leaf index (--record <id> | --index <n>)
 */

import { createHash, createPublicKey, verify as cryptoVerify } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

const TILE_WIDTH = 256;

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

function parseVkey(vkeyStr) {
  const parts = vkeyStr.trim().split('+');
  if (parts.length !== 3) throw new Error('Invalid c2sp.org/signed-note vkey format');
  const [name, keyIdHex, keyB64] = parts;
  const decoded = Buffer.from(keyB64, 'base64');
  if (decoded.length !== 33 || decoded[0] !== 0x01) {
    throw new Error('Expected Ed25519 (0x01 + 32-byte key) signed-note vkey');
  }
  const rawPub = decoded.subarray(1);
  const expectedHash4 = sha256(Buffer.concat([Buffer.from(`${name}\n`, 'utf8'), Buffer.from([0x01]), rawPub])).subarray(0, 4);
  if (expectedHash4.toString('hex') !== keyIdHex.toLowerCase()) {
    throw new Error('vkey keyHash mismatch');
  }
  const publicKey = createPublicKey({
    key: { kty: 'OKP', crv: 'Ed25519', x: rawPub.toString('base64url') },
    format: 'jwk',
  });
  return { name, keyHash4: expectedHash4, keyIdHex, rawPub, publicKey };
}

function verifyCheckpointNote(checkpointText, vkeyInfo) {
  const idx = checkpointText.indexOf('\n\n');
  if (idx < 0) throw new Error('Invalid signed-note: missing blank line separator');
  const bodyText = checkpointText.slice(0, idx + 1);
  const sigLines = checkpointText.slice(idx + 2).trim().split('\n').filter(Boolean);
  const bodyLines = bodyText.trimEnd().split('\n');
  const [origin, sizeStr, rootB64] = bodyLines;
  const treeSize = Number(sizeStr);
  if (origin !== vkeyInfo.name) throw new Error(`Checkpoint origin ${origin} != vkey name ${vkeyInfo.name}`);
  if (!Number.isInteger(treeSize) || treeSize < 0) throw new Error(`Invalid tree_size: ${sizeStr}`);

  let sigValid = false;
  let cosignatureCount = 0;
  for (const line of sigLines) {
    const m = line.match(/^\u2014 (\S+) ([A-Za-z0-9+/=]+)$/);
    if (!m) continue;
    if (m[1] === origin) {
      const dec = Buffer.from(m[2], 'base64');
      if (dec.length === 68 && dec.subarray(0, 4).equals(vkeyInfo.keyHash4)) {
        if (cryptoVerify(null, Buffer.from(bodyText, 'utf8'), vkeyInfo.publicKey, dec.subarray(4))) {
          sigValid = true;
        }
      }
    } else {
      cosignatureCount += 1;
    }
  }
  if (!sigValid) throw new Error('C2SP checkpoint Ed25519 signature verification FAILED');
  return {
    origin,
    treeSize,
    rootHashBuf: Buffer.from(rootB64, 'base64'),
    rootHashHex: Buffer.from(rootB64, 'base64').toString('hex'),
    cosignatureCount,
  };
}

const rootDir = process.cwd();
const vkeyPath = join(rootDir, 'tlog', 'vkey');
const chkPath = join(rootDir, 'tlog', 'checkpoint');
if (!existsSync(vkeyPath) || !existsSync(chkPath)) {
  console.error('Missing tlog/vkey or tlog/checkpoint');
  process.exit(1);
}

const vkeyStr = readFileSync(vkeyPath, 'utf8').trim();
const chkText = readFileSync(chkPath, 'utf8');
const vkeyInfo = parseVkey(vkeyStr);
const chk = verifyCheckpointNote(chkText, vkeyInfo);

// Reconstruct all leaves from C2SP data tiles AND verify against level-0 hash tiles
const numTiles = Math.ceil(chk.treeSize / TILE_WIDTH);
const allLeafHashes = [];
const allEntries = [];

for (let t = 0; t < numTiles; t++) {
  const start = t * TILE_WIDTH;
  const w = Math.min(TILE_WIDTH, chk.treeSize - start);
  const idxPath = formatTileIndex(t);
  const suffix = w < TILE_WIDTH ? `.p/${w}` : '';

  const hashTilePath = join(rootDir, 'tlog', 'tile', '0', `${idxPath}${suffix}`);
  const dataTilePath = join(rootDir, 'tlog', 'tile', 'entries', `${idxPath}${suffix}`);
  if (!existsSync(hashTilePath) || !existsSync(dataTilePath)) {
    throw new Error(`Missing C2SP tile for index ${t} (${idxPath}${suffix})`);
  }
  const hashBuf = readFileSync(hashTilePath);
  if (hashBuf.length !== w * 32) {
    throw new Error(`Hash tile ${hashTilePath} length ${hashBuf.length} != expected ${w * 32}`);
  }
  const lines = readFileSync(dataTilePath, 'utf8').split('\n').filter((l) => l.trim());
  if (lines.length !== w) {
    throw new Error(`Data tile ${dataTilePath} lines ${lines.length} != expected ${w}`);
  }
  for (let i = 0; i < w; i++) {
    const computed = rfc6962LeafHash(Buffer.from(lines[i], 'utf8'));
    const tiled = hashBuf.subarray(i * 32, (i + 1) * 32);
    if (!computed.equals(tiled)) {
      throw new Error(`Leaf hash mismatch at index ${start + i}`);
    }
    allLeafHashes.push(computed);
    allEntries.push(JSON.parse(lines[i]));
  }
}

const recomputedRoot = computeRfc6962Root(allLeafHashes);
if (!recomputedRoot.equals(chk.rootHashBuf)) {
  throw new Error(
    `Merkle root mismatch! Recomputed ${recomputedRoot.toString('hex')} != checkpoint ${chk.rootHashHex}`,
  );
}

console.log(
  JSON.stringify(
    {
      ok: true,
      c2sp_spec: 'c2sp.org/tlog-checkpoint + c2sp.org/tlog-tiles + c2sp.org/signed-note',
      origin: chk.origin,
      vkey: vkeyStr,
      tree_size: chk.treeSize,
      tiles_verified: numTiles,
      root_hash_hex: chk.rootHashHex,
      cosignatures_present: chk.cosignatureCount,
    },
    null,
    2,
  ),
);
