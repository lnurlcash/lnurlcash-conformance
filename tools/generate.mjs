// Generates the LNURLcash conformance vectors.
//
// Deliberately written against @noble/@scure directly rather than against
// any lnurlcash library: these vectors exist to catch an implementation
// disagreeing with the spec, which they cannot do if they were produced by
// one of the implementations under test. Every value here is derived from
// the LUD-25 draft text and the LUD-01/03/06/16/21 primitives it builds on.
//
// Deterministic by construction - fixed keys, fixed secrets, no randomness -
// so regenerating produces a byte-identical tree and a diff means a real
// change.

import {writeFileSync, mkdirSync} from 'node:fs'
import {dirname, join} from 'node:path'
import {fileURLToPath} from 'node:url'
import {bech32, bech32m, base64urlnopad, createBase58check} from '@scure/base'
import {sha256, sha512} from '@noble/hashes/sha2.js'
import {schnorr, secp256k1} from '@noble/curves/secp256k1.js'
import {hmac} from '@noble/hashes/hmac.js'
import {bytesToHex, hexToBytes, utf8ToBytes} from '@noble/hashes/utils.js'
import {mnemonicToSeedSync} from '@scure/bip39'

const HERE = dirname(fileURLToPath(import.meta.url))
const OUT = join(HERE, '..', 'vectors')
mkdirSync(OUT, {recursive: true})

const VERSION = 1
const SPEC = 'LUD-25 draft (lnurl/luds#301)'

const write = (name, body) => {
  const path = join(OUT, name)
  writeFileSync(path, JSON.stringify(body, null, 2) + '\n')
  return name
}

// ---- fixed test material -------------------------------------------------

// a mint's identity key. Fixed, obviously not secret, and never to be used
// for anything but producing these vectors.
const MINT_PRIV = hexToBytes(
  '1111111111111111111111111111111111111111111111111111111111111111'
)
const MINT_PUB = bytesToHex(secp256k1.getPublicKey(MINT_PRIV, true))

const K1_A = 'a'.repeat(64)
const K1_B = 'b'.repeat(64)
const K1_C = '0f'.repeat(32)

const noteId = k1 => bytesToHex(sha256(hexToBytes(k1)))

// The two standard BIP39 test mnemonics, so a reader can sanity-check the
// seed half of a vector against any BIP39 implementation before trusting
// the derivation half.
const MNEMONIC_A =
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about'
const MNEMONIC_B =
  'legal winner thank year wave sausage worth useful legal winner thank yellow'

const seedOf = mnemonic => mnemonicToSeedSync(mnemonic)

// ---- vectors: cash derivation (LUD-25's own m/139' scheme) ----------------

// The scheme LUD-25's "Seed-recoverable note secrets" section actually
// specifies, as opposed to the HMAC one above, which predates it and is kept
// only so notes minted under it stay findable:
//
//   cashHashingKey   = derive(masterKey, m/139'/0)
//   domainMaterial   = hmacSha256(cashHashingKey, full SERVICE domain)
//   (d1, d2, d3, d4) = first 16 bytes of domainMaterial as 4 uint32
//   secret_i         = derive(masterKey, m/139'/d1/d2/d3/d4/i')
//
// The one thing that has to be pinned, and the reason `hardened` is spelled
// out per case below: d1..d4 are RAW uint32, and BIP-32 already reads any
// index >= 2^31 as hardened. They are used exactly as they fall - nothing
// masked, nothing forced - so which levels are hardened is decided by the
// mint's own host name. That is "exactly as LUD-05" and it is what the
// reference wallet does. An implementation that masks the top bit, or that
// hardens all four, derives a different tree and restores nothing.
//
// BIP-32 is implemented here from its own primitives rather than pulled in,
// for the reason at the top of this file: a vector produced by the same
// library an implementation uses proves nothing. `bip32Vector1` below is
// BIP-32's own published test vector, so the primitive is checkable before
// any of the LUD-25 values are.

const HARDENED = 0x80000000
const CURVE_N = secp256k1.Point.Fn.ORDER
const bytesToNumber = bytes => BigInt(`0x${bytesToHex(bytes)}`)
const numberTo32 = value => hexToBytes(value.toString(16).padStart(64, '0'))

const ckdPriv = ({privateKey, chainCode}, index) => {
  const data = new Uint8Array(37)
  if (index >= HARDENED) {
    data.set(privateKey, 1)
  } else {
    data.set(secp256k1.Point.BASE.multiply(bytesToNumber(privateKey)).toBytes(true), 0)
  }
  new DataView(data.buffer).setUint32(33, index, false)
  const material = hmac(sha512, chainCode, data)
  const left = bytesToNumber(material.subarray(0, 32))
  const key = (left + bytesToNumber(privateKey)) % CURVE_N
  if (left >= CURVE_N || key === 0n) throw new Error(`invalid child at ${index}`)
  return {privateKey: numberTo32(key), chainCode: material.slice(32)}
}

const masterOf = seed => {
  const material = hmac(sha512, utf8ToBytes('Bitcoin seed'), seed)
  return {privateKey: material.slice(0, 32), chainCode: material.slice(32)}
}

const nodeHex = node => bytesToHex(node.privateKey) + bytesToHex(node.chainCode)

const cashRootOf = seed => ckdPriv(masterOf(seed), 139 + HARDENED)

const readUint32BE = (bytes, offset) =>
  new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(offset, false)

const cashDomainIndices = (cashRoot, host) => {
  const material = hmac(sha256, ckdPriv(cashRoot, 0).privateKey, utf8ToBytes(host))
  return [0, 4, 8, 12].map(offset => readUint32BE(material, offset))
}

const cashDomainNode = (cashRoot, host) =>
  cashDomainIndices(cashRoot, host).reduce(ckdPriv, cashRoot)

const cashCase = (name, mnemonic, host, index) => {
  const seed = seedOf(mnemonic)
  const cashRoot = cashRootOf(seed)
  const indices = cashDomainIndices(cashRoot, host)
  const k1 = bytesToHex(
    ckdPriv(cashDomainNode(cashRoot, host), index + HARDENED).privateKey
  )
  return {
    name,
    mnemonic,
    seedHex: bytesToHex(seed),
    host,
    index,
    cashRoot: nodeHex(cashRoot),
    domainIndices: indices,
    hardened: indices.map(i => i >= HARDENED),
    domainNode: nodeHex(cashDomainNode(cashRoot, host)),
    k1,
    noteId: noteId(k1)
  }
}

// BIP-32 test vector 1, chain m -> m/0' -> m/0'/1 -> ... Included so an
// implementation can prove its CKDpriv before blaming the LUD-25 path for a
// mismatch, and because the chain alternates hardened and unhardened, which
// is exactly the pair of legs the domain levels can land on.
const bip32Vector1 = () => {
  let node = masterOf(hexToBytes('000102030405060708090a0b0c0d0e0f'))
  const steps = [{index: null, node: nodeHex(node)}]
  for (const index of [HARDENED, 1, HARDENED + 2, 2, 1000000000]) {
    node = ckdPriv(node, index)
    steps.push({index, hardened: index >= HARDENED, node: nodeHex(node)})
  }
  return steps
}

const cashDerivation = {
  version: VERSION,
  spec: SPEC,
  description:
    "LUD-25's specified seed-recoverable note secrets, the BIP-32 scheme under m/139'. cashRoot is m/139' as privateKey||chainCode hex (64 bytes, no version/depth/fingerprint framing). domainIndices are the four raw uint32 read big-endian from the first 16 bytes of HMAC-SHA256(key = the private key at m/139'/0, msg = utf8(host)); they are used as BIP-32 child indices exactly as they fall, so `hardened` records which of them land >= 2^31 by magnitude - an implementation that masks the top bit or hardens all four derives a different tree and will restore nothing. domainNode is m/139'/d1/d2/d3/d4. k1 is the private key at the hardened child `index` of that node, 32 bytes lowercase hex, and the mint sees only sha256(k1) as ever. host is the mint host exactly as the wallet stores it, with the port when there is one. seedHex is the 64-byte BIP39 seed with no passphrase. bip32Vector1 is BIP-32's own published test vector 1, so CKDpriv itself can be checked first.",
  scheme: {
    purpose: "m/139'",
    hashingKey: "m/139'/0",
    domainMsg: 'host',
    secretPath: "m/139'/d1/d2/d3/d4/i'",
    hardenedByMagnitudeOnly: true
  },
  bip32Vector1: bip32Vector1(),
  cases: [
    cashCase("standard mnemonic, index 0", MNEMONIC_A, 'mint.example', 0),
    cashCase("standard mnemonic, index 1", MNEMONIC_A, 'mint.example', 1),
    cashCase("standard mnemonic, index 20 (one past a 20-index gap limit)", MNEMONIC_A, 'mint.example', 20),
    cashCase('a second mnemonic, same host and index', MNEMONIC_B, 'mint.example', 0),
    cashCase('a host carrying a port', MNEMONIC_A, '127.0.0.1:8899', 0)
  ]
}

// ---- vectors: key-path notes, spends and certificates --------------------
//
// LUD-25 keys every note by a BIP-341 taproot output key Q. A key-path note
// is Q = x(sk·G) used as is: the holder keeps sk, discloses `cp1<Q>`, and
// spends the note with `ck1`, Q followed by a BIP-340 signature over the
// key-path sighash of the canonical spend transaction for the mint's domain
// (see "the canonical spend transaction" below). The mint certifies each
// note with `cs1`, a recoverable ECDSA signature over
// "LNURLcash:<domain>:<amount_msat>:<hex(Q)>:<t>" followed by u32 t, 69 bytes. A watch-only `cx1` (the branch's
// x-only key and chain code) lets a mint derive every pk on a branch and so
// mint straight to a holder's next key. The file is still called part2.json
// because the draft once called this half of LUD-25 "Part 2".
//
// Built from the primitives like everything else here. The address branch is
// the literal m/139'/d1..d4 path this section's text specifies, with the
// hashing key at m/139'/0 - the same node cashDomainNode derives. A
// reference-wallet extension once derived Part 1 secrets deterministically
// off that same node too, under its own m/139'/1' sub-purpose kept just to
// avoid colliding with it; that extension is gone (not part of LUD-25 Part 1,
// which is plain randomness), so there is nothing left to collide with.

const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let offset = 0
  for (const p of parts) {
    out.set(p, offset)
    offset += p.length
  }
  return out
}

const bech32mOf = (hrp, bytes) => bech32m.encode(hrp, bech32m.toWords(bytes), false)

const taggedHash = (tag, ...parts) => {
  const t = sha256(utf8ToBytes(tag))
  return sha256(concat(t, t, ...parts))
}

const lightningSignedDigest = message =>
  sha256(sha256(concat(utf8ToBytes('Lightning Signed Message:'), utf8ToBytes(message))))

// r || s || recovery id. noble puts the recovery id first; the wire puts it last.
const signRecoverable = (secretKey, digest) => {
  const sig = secp256k1.sign(digest, secretKey, {format: 'recovered', prehash: false})
  return concat(sig.subarray(1), sig.subarray(0, 1))
}

// BIP-340 permits auxiliary randomness. LUD-25 has a WALLET sign a ck1 with
// an all-zero aux_rand, so the ck1 is a deterministic function of the key
// and the domain and comes back on recovery from seed; the same zeroes keep
// every other signature here reproducible.
const SCHNORR_AUX = new Uint8Array(32)
// Signs sha256(message), a 32-byte digest, rather than the raw message
// bytes: BIP-340's own reference implementation, and most conforming
// Schnorr signers (libsecp256k1's schnorrsig module included), only accept
// a 32-byte message (2026-09-16, luds#6de59b2).
const signSchnorr = (secretKey, message) =>
  schnorr.sign(sha256(utf8ToBytes(message)), secretKey, SCHNORR_AUX)

// ---- the canonical spend transaction --------------------------------------
//
// Every note is spent as input 0 of one fixed, never-broadcast transaction
// (25.md "The canonical spend transaction"):
//
//   nVersion   2
//   vin[0]     prevout (tagged_hash("LNURLcash/mint", domain), 0),
//              empty scriptSig, nSequence as claimed
//   vout[0]    value 0, empty scriptPubKey
//   nLockTime  as claimed
//   spent      (OP_1 <Q>, 0)
//
// and every signature in a spend signs the BIP-341 sighash of that input.
// Built here field by field from BIP-341's own "common signature message"
// rather than through any taproot library, for the reason at the top of
// this file. A key path always claims locktime 0 and sequence 0xffffffff.

const TAPLEAF_VERSION = 0xc0
// BIP-341's nothing-up-my-sleeve point, lift_x(sha256(G)): no known
// discrete log, so a note on it has no key path.
const NUMS_H = hexToBytes('50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0')

const u32le = n => {
  const out = new Uint8Array(4)
  new DataView(out.buffer).setUint32(0, n, true)
  return out
}
const u32be = n => {
  const out = new Uint8Array(4)
  new DataView(out.buffer).setUint32(0, n, false)
  return out
}
const u16be = n => Uint8Array.of(n >> 8, n & 0xff)
const I64_ZERO = new Uint8Array(8)
const compactSize = n => {
  if (n < 0xfd) return Uint8Array.of(n)
  if (n <= 0xffff) return Uint8Array.of(0xfd, n & 0xff, n >> 8)
  throw new Error('no item here is that long')
}

const tapLeafHash = (script, version = TAPLEAF_VERSION) =>
  taggedHash('TapLeaf', Uint8Array.of(version), compactSize(script.length), script)

const tapBranch = (a, b) =>
  bytesToHex(a) < bytesToHex(b) ? taggedHash('TapBranch', a, b) : taggedHash('TapBranch', b, a)

const liftEven = x => secp256k1.Point.fromBytes(concat(Uint8Array.of(0x02), x))
const xOnlyOf = point => point.toBytes(true).slice(1)

// Q = lift_x(P) + tagged_hash("TapTweak", P || root)·G
const taprootOutput = (internalKey, merkleRoot) => {
  const t = bytesToNumber(taggedHash('TapTweak', internalKey, merkleRoot))
  if (t >= CURVE_N) throw new Error('tweak out of range')
  const Q = liftEven(internalKey).add(secp256k1.Point.BASE.multiply(t))
  return {t, Q: xOnlyOf(Q), parity: Q.y % 2n === 0n ? 0 : 1}
}

const bearerLeafOf = h => concat(Uint8Array.of(0xa8, 0x20), h, Uint8Array.of(0x87))

// A bearer note, from its preimage: NUMS internal key, one hashlock leaf.
const bearerNoteOf = preimage => {
  const h = sha256(preimage)
  const leaf = bearerLeafOf(h)
  const leafHash = tapLeafHash(leaf)
  const {t, Q, parity} = taprootOutput(NUMS_H, leafHash)
  return {preimage, h, leaf, leafHash, t, Q, parity, controlBlock: concat(Uint8Array.of(TAPLEAF_VERSION | parity), NUMS_H)}
}

// The domain a spend is bound to: the host lowercased, in A-label form,
// without port, userinfo or trailing dot (luds fd80cdd).
const spendDomainOf = host => new URL(`http://${host}`).hostname.toLowerCase().replace(/\.$/, '')

const prevoutTxidOf = domain => taggedHash('LNURLcash/mint', utf8ToBytes(domain))
const p2trOf = Q => concat(Uint8Array.of(0x51, 0x20), Q)

// BIP-341's SigMsg, one named field at a time, SIGHASH_DEFAULT, integers
// little-endian; a script path appends BIP-342's extension.
const sigMsgFieldsOf = ({Q, domain, locktime = 0, sequence = 0xffffffff, leaf = null}) => [
  ['hash_type', Uint8Array.of(0x00)],
  ['nVersion', u32le(2)],
  ['nLockTime', u32le(locktime)],
  ['sha_prevouts', sha256(concat(prevoutTxidOf(domain), u32le(0)))],
  ['sha_amounts', sha256(I64_ZERO)],
  ['sha_scriptpubkeys', sha256(concat(Uint8Array.of(0x22), p2trOf(Q)))],
  ['sha_sequences', sha256(u32le(sequence))],
  ['sha_outputs', sha256(concat(I64_ZERO, Uint8Array.of(0x00)))],
  ['spend_type', Uint8Array.of(leaf ? 0x02 : 0x00)],
  ['input_index', u32le(0)],
  ...(leaf
    ? [
        ['tapleaf_hash', tapLeafHash(leaf)],
        ['key_version', Uint8Array.of(0x00)],
        ['codesep_pos', u32le(0xffffffff)]
      ]
    : [])
]
const sigMsgOf = args => concat(...sigMsgFieldsOf(args).map(([, value]) => value))
const tapSighashOf = sigMsg => taggedHash('TapSighash', Uint8Array.of(0x00), sigMsg)
const keyPathSighashOf = (Q, domain) => tapSighashOf(sigMsgOf({Q, domain}))

// The ck1 that spends the key-path note x(sk·G) at `domain`.
const keyPathSpendOf = (secretKey, domain) => {
  const Q = schnorr.getPublicKey(secretKey)
  const sighash = keyPathSighashOf(Q, domain)
  const signature = schnorr.sign(sighash, secretKey, SCHNORR_AUX)
  return {Q, sighash, signature, ck1: bech32mOf('ck', concat(Q, signature))}
}

// u32 locktime || u32 sequence || (u16 len || item)* over the script, the
// control block and the witness bottom of stack first; all big-endian.
const cw1PayloadOf = ({locktime = 0, sequence = 0xffffffff, script, controlBlock, witness}) =>
  concat(
    u32be(locktime),
    u32be(sequence),
    ...[script, controlBlock, ...witness].flatMap(item => [u16be(item.length), item])
  )
const cw1Of = spend => bech32mOf('cw', cw1PayloadOf(spend))

// The canonical spend transaction itself, serialised with its witness, so a
// verifier can hand it to libbitcoinkernel unchanged.
const spendTransactionOf = ({domain, locktime = 0, sequence = 0xffffffff, stack}) =>
  concat(
    u32le(2),
    Uint8Array.of(0x00, 0x01), // segwit marker and flag
    Uint8Array.of(0x01), // one input
    prevoutTxidOf(domain),
    u32le(0),
    Uint8Array.of(0x00), // empty scriptSig
    u32le(sequence),
    Uint8Array.of(0x01), // one output
    I64_ZERO,
    Uint8Array.of(0x00), // empty scriptPubKey
    compactSize(stack.length),
    ...stack.flatMap(item => [compactSize(item.length), item]),
    u32le(locktime)
  )

// BOLT-11's amount suffix, reused verbatim by cs1's human-readable part.
// Pick the coarsest unit that can express the integer msat amount exactly.
const AMOUNT_MSAT_PER_UNIT = [
  ['', 100_000_000_000],
  ['m', 100_000_000],
  ['u', 100_000],
  ['n', 100],
  ['p', 0.1]
]
const amountSuffix = amountMsat => {
  if (!Number.isSafeInteger(amountMsat) || amountMsat < 0) {
    throw new Error('amount_msat must be a non-negative safe integer')
  }
  for (const [unit, per] of AMOUNT_MSAT_PER_UNIT) {
    const digits = amountMsat / per
    if (Number.isInteger(digits)) return `${digits}${unit}`
  }
  throw new Error('amount_msat could not be encoded')
}

const ser32 = index => {
  const out = new Uint8Array(4)
  new DataView(out.buffer).setUint32(0, index, false)
  return out
}

// The superseded per-note tweak (luds 50d740a until a6c4652), kept only for
// part2.json's legacy record: purpose 0 was the wallet's own notes, 1 a
// split's change, 2 the Lightning Address rail. LUD-26 replaced it with plain
// BIP-32 below.
const PURPOSE_WALLET = 0
const PURPOSE_CHANGE = 1
const PURPOSE_ADDRESS = 2
const deriveTweakOf = (Px, chainCode, purpose, index) =>
  purpose === null
    ? bytesToNumber(taggedHash('LNURLcash/derive', Px, chainCode, ser32(index))) % CURVE_N
    : bytesToNumber(taggedHash('LNURLcash/derive', Px, chainCode, ser32(purpose), ser32(index))) % CURVE_N
// purpose null is the superseded pre-purpose derivation (luds 6e865b1),
// kept only for the prePurpose record in part2.json.
const noteKeysAt = (node, purpose, index) => {
  const p = bytesToNumber(node.privateKey)
  const P = secp256k1.Point.BASE.multiply(p)
  const Px = P.toBytes(true).slice(1)
  const t = deriveTweakOf(Px, node.chainCode, purpose, index)
  const even = P.y % 2n === 0n
  const sk = ((even ? p : CURVE_N - p) + t) % CURVE_N
  const watched = secp256k1.Point.fromBytes(concat(Uint8Array.of(0x02), Px))
    .add(secp256k1.Point.BASE.multiply(t))
    .toBytes(true)
    .slice(1)
  const held = secp256k1.Point.BASE.multiply(sk).toBytes(true).slice(1)
  if (bytesToHex(watched) !== bytesToHex(held)) throw new Error(`watch-only and held keys disagree at ${purpose}/${index}`)
  return {secretKey: numberTo32(sk), pubkey: held}
}

// ---- LUD-26: plain BIP-32 below each SERVICE's root --------------------------
//
// Since luds a6c4652 ("BREAKING simpler derivation") a note key is nothing
// but the BIP-32 private key at its path:
//
//   S            = m/139'/d1/d2/d3/d4     d1..d4 from LUD-05's steps over the domain
//   S/a'/0/i     wallet: every note the wallet mints or swaps into, but change
//   S/a'/1/i     change: the last p of a swap with several p
//   S/a'/2/n'    share n, exported as cx1 = bech32m("cx", chainCode || P compressed)
//   S/a'/2/n'/i  note i of share n, credited by the SERVICE, which derives it with CKDpub
//
// Q = x(sk·G), as for any key-path note. `domain` is the string the canonical
// spend transaction commits to, the host's lowercase name without its port,
// so a host carrying a port hashes the same as its bare name here (the
// superseded schemes above hashed the host as stored, port included).

const CHAIN_WALLET = 0
const CHAIN_CHANGE = 1
const CHAIN_SHARE = 2

const pointOf = privateKey => secp256k1.Point.BASE.multiply(bytesToNumber(privateKey))

// CKDpub, so every share note below is also derived from the cx1 alone and
// the two are held equal: a SERVICE never holds anything else.
const ckdPub = ({publicKey, chainCode}, index) => {
  if (index >= HARDENED) throw new Error(`CKDpub cannot take hardened ${index}`)
  const material = hmac(sha512, chainCode, concat(publicKey, ser32(index)))
  const left = bytesToNumber(material.subarray(0, 32))
  if (left >= CURVE_N) throw new Error(`invalid public child at ${index}`)
  const child = secp256k1.Point.fromBytes(publicKey).add(secp256k1.Point.BASE.multiply(left))
  return {publicKey: child.toBytes(true), chainCode: material.slice(32)}
}

const serviceRootOf = (seed, host) => {
  const domain = spendDomainOf(host)
  const cashRoot = cashRootOf(seed)
  const domainIndices = cashDomainIndices(cashRoot, domain)
  return {
    domain,
    domainIndices,
    cashHashingKey: ckdPriv(cashRoot, 0).privateKey,
    node: domainIndices.reduce(ckdPriv, cashRoot)
  }
}

// d1..d4 are raw indices, written as they fall; everything below S marks a
// hardened step with ', the way 26-vectors.json writes its paths.
const pathOf = (root, below) =>
  `m/139'/${root.domainIndices.join('/')}` +
  below.map(i => (i >= HARDENED ? `/${i - HARDENED}'` : `/${i}`)).join('')

const cx1Of = node => bech32mOf('cx', concat(node.chainCode, pointOf(node.privateKey).toBytes(true)))

// Every note, with its key-path spend at the root's domain.
const noteRecord = (root, below, index) => {
  const node = below.concat(index).reduce(ckdPriv, root.node)
  const compressed = pointOf(node.privateKey).toBytes(true)
  const spend = keyPathSpendOf(node.privateKey, root.domain)
  if (bytesToHex(spend.Q) !== bytesToHex(compressed.slice(1))) throw new Error(`Q is not x(pk) at ${pathOf(root, below.concat(index))}`)
  return {
    index,
    path: pathOf(root, below.concat(index)),
    noteSecretKey: bytesToHex(node.privateKey),
    notePubkeyCompressed: bytesToHex(compressed),
    notePubkey: bytesToHex(spend.Q),
    cp1: bech32mOf('cp', spend.Q),
    sighash: bytesToHex(spend.sighash),
    keyPathSignature: bytesToHex(spend.signature),
    ck1: spend.ck1
  }
}

const shareRecord = (root, account, share, indices) => {
  const below = [account + HARDENED, CHAIN_SHARE, share + HARDENED]
  const node = below.reduce(ckdPriv, root.node)
  const P = pointOf(node.privateKey).toBytes(true)
  const notes = indices.map(i => noteRecord(root, below, i))
  for (const n of notes) {
    const watched = ckdPub({publicKey: P, chainCode: node.chainCode}, n.index)
    if (bytesToHex(watched.publicKey) !== n.notePubkeyCompressed) throw new Error(`CKDpub disagrees at share ${share} note ${n.index}`)
  }
  return {
    share,
    path: pathOf(root, below),
    sharePrivateKey: bytesToHex(node.privateKey),
    sharePubkey: bytesToHex(P),
    chainCode: bytesToHex(node.chainCode),
    cx1: cx1Of(node),
    notes
  }
}

const accountRecord = (root, account, {wallet, change, shares}) => ({
  account,
  wallet: wallet.map(i => noteRecord(root, [account + HARDENED, CHAIN_WALLET], i)),
  change: change.map(i => noteRecord(root, [account + HARDENED, CHAIN_CHANGE], i)),
  shares: shares.map(([share, indices]) => shareRecord(root, account, share, indices))
})

// A share's key signs its own registration: BIP-340 over BIP-340's
// tagged_hash("LNURLcash/<action>", message), the message binding the
// SERVICE's domain, the lowercased username and, for register and update,
// the cx1 being put on file (luds 139c239).
const addressProofTagOf = action => `LNURLcash/${action}`
const addressProofMessageOf = (action, domain, username, cx1) =>
  action === 'unregister' ? `${domain}:${username.toLowerCase()}` : `${domain}:${username.toLowerCase()}:${cx1}`
const addressProofDigestOf = (action, message) => taggedHash(addressProofTagOf(action), utf8ToBytes(message))

const signShare = (sharePrivateKey, action, message) => schnorr.sign(addressProofDigestOf(action, message), sharePrivateKey, SCHNORR_AUX)

// ---- superseded derivations, kept so a wallet can sweep -----------------------
//
// Two tweak-based schemes came before LUD-26's plain BIP-32, both on the
// node m/139'/d1/d2/d3/d4 for the host exactly as stored (port included),
// both with a 64-byte cx1 = bech32m("cx", x(P) || chainCode):
//
//   luds 50d740a..2f17578   t = tagged_hash("LNURLcash/derive", P || c || ser32(purpose) || ser32(i))
//   luds 6e865b1..50d740a   t = tagged_hash("LNURLcash/derive", P || c || ser32(i))
//
// Notes minted under them are still money, so a wallet scans these too and
// rotates whatever it finds into a LUD-26 key. No SERVICE derives there any
// more, and no cx1 of this shape is ever registered again.

const PURPOSE_KEYS = [
  [PURPOSE_WALLET, 0],
  [PURPOSE_WALLET, 1],
  [PURPOSE_WALLET, 2],
  [PURPOSE_CHANGE, 0],
  [PURPOSE_ADDRESS, 0]
]

const legacyBranch = (mnemonic, host) => {
  const node = cashDomainNode(cashRootOf(seedOf(mnemonic)), host)
  const P = pointOf(node.privateKey)
  const branchPubkey = P.toBytes(true).slice(1)
  return {
    mnemonic,
    host,
    addressNode: nodeHex(node),
    branchPubkey: bytesToHex(branchPubkey),
    branchParity: P.y % 2n === 0n ? 'even' : 'odd',
    chainCode: bytesToHex(node.chainCode),
    cx1: bech32mOf('cx', concat(branchPubkey, node.chainCode)),
    notes: PURPOSE_KEYS.map(([purpose, index]) => {
      const {secretKey, pubkey} = noteKeysAt(node, purpose, index)
      return {purpose, index, notePubkey: bytesToHex(pubkey), cp1: bech32mOf('cp', pubkey), noteSecretKey: bytesToHex(secretKey)}
    }),
    prePurpose: [0, 1, 2].map(index => {
      const {secretKey, pubkey} = noteKeysAt(node, null, index)
      return {index, notePubkey: bytesToHex(pubkey), cp1: bech32mOf('cp', pubkey), noteSecretKey: bytesToHex(secretKey)}
    })
  }
}

// ---- vectors: LUD-25's and LUD-26's own published test vectors ---------------
//
// lnurl/luds publishes its vectors as 25-vectors.json and 26-vectors.json.
// spec-vectors.json rebuilds both from the primitives above, in their exact
// shape and field names, so an implementation can load either file. The
// selfcheck compares every value with a typed copy of the luds files
// (tools/luds/), so a spec edit and a generator bug can never silently agree.

const LUDS_COMMIT = 'b071263'

const keyPathSpendVectorOf = (secretKey, domain) => {
  const Q = schnorr.getPublicKey(secretKey)
  const fields = sigMsgFieldsOf({Q, domain})
  const sigmsg = concat(...fields.map(([, value]) => value))
  const sighash = tapSighashOf(sigmsg)
  const sig = schnorr.sign(sighash, secretKey, SCHNORR_AUX)
  if (!schnorr.verify(sig, sighash, Q)) throw new Error('key-path spend does not verify')
  return {
    Q: bytesToHex(Q),
    cp1: bech32mOf('cp', Q),
    domain,
    prevout_txid: bytesToHex(prevoutTxidOf(domain)),
    spent_script_pubkey: bytesToHex(p2trOf(Q)),
    sigmsg_fields: Object.fromEntries(fields.map(([name, value]) => [name, bytesToHex(value)])),
    sigmsg: bytesToHex(sigmsg),
    sighash: bytesToHex(sighash),
    aux_rand: bytesToHex(SCHNORR_AUX),
    sig: bytesToHex(sig),
    spend_tx: bytesToHex(spendTransactionOf({domain, stack: [sig]})),
    ck1: bech32mOf('ck', concat(Q, sig))
  }
}

// An arbitrary SERVICE signing key, the one LUD-25's certificate vectors name.
const SPEC_MINT_SEED_LABEL = 'LUD-25 test vector mint node'
const SPEC_MINT_KEY = sha256(utf8ToBytes(SPEC_MINT_SEED_LABEL))

// LUD-25's certificate, bound to the SERVICE's domain since luds 92abbb3 and
// to the time of signing since luds fd80cdd: the payload is the 65-byte
// signature followed by u32 t, big-endian, and t is in the message too.
const CERT_T = 1800000000
const certificateMessageOf = (domain, amountMsat, qHex, t = CERT_T) => `LNURLcash:${domain}:${amountMsat}:${qHex}:${t}`
const cs1Of = (amountMsat, signature, t = CERT_T) => bech32mOf(`cs${amountSuffix(amountMsat)}`, concat(signature, u32be(t)))

const specCertificate = (domain, qHex, amountMsat, t = CERT_T) => {
  const message = certificateMessageOf(domain, amountMsat, qHex, t)
  const digest = lightningSignedDigest(message)
  const signature = signRecoverable(SPEC_MINT_KEY, digest)
  return {
    amount_msat: amountMsat,
    t,
    message,
    digest: bytesToHex(digest),
    signature: bytesToHex(signature),
    cs1: cs1Of(amountMsat, signature, t)
  }
}

// ---- 25-vectors.json's timelock_note, domains, fees and transcripts (luds fd80cdd)

// A minimal CScriptNum push, for the CLTV leaf.
const scriptNumOf = n => {
  const out = []
  for (let v = n; v > 0; v = Math.floor(v / 256)) out.push(v % 256)
  if (out[out.length - 1] & 0x80) out.push(0)
  return Uint8Array.from(out)
}

// <T> OP_CHECKLOCKTIMEVERIFY OP_DROP <pk> OP_CHECKSIG under NUMS, T a Unix time.
const LUD25_LOCK_T = 1800000000
const lud25TimelockNote = domain => {
  const sk = sha256(utf8ToBytes('LUD-25 test vector timelock key'))
  const pk = schnorr.getPublicKey(sk)
  const T = scriptNumOf(LUD25_LOCK_T)
  const leaf = concat(Uint8Array.of(T.length), T, Uint8Array.of(0xb1, 0x75, 0x20), pk, Uint8Array.of(0xac))
  const {Q, parity} = taprootOutput(NUMS_H, tapLeafHash(leaf))
  const controlBlock = concat(Uint8Array.of(TAPLEAF_VERSION | parity), NUMS_H)
  const spendAt = (locktime, expect) => {
    const sequence = 0xfffffffe
    const sighash = tapSighashOf(sigMsgOf({Q, domain, locktime, sequence, leaf}))
    const sig = schnorr.sign(sighash, sk, SCHNORR_AUX)
    return {locktime, sequence, sighash: bytesToHex(sighash), cw1: cw1Of({locktime, sequence, script: leaf, controlBlock, witness: [sig]}), expect}
  }
  return {
    description: `Leaf <T> OP_CHECKLOCKTIMEVERIFY OP_DROP <pk> OP_CHECKSIG under BIP-341's NUMS key, T = ${LUD25_LOCK_T}, signed with an all-zero aux_rand. expect maps the SERVICE's clock to its verdict: the first spend claims T, the second a time before it, which the script refuses.`,
    T: LUD25_LOCK_T,
    sk: bytesToHex(sk),
    leaf: bytesToHex(leaf),
    Q: bytesToHex(Q),
    control_block: bytesToHex(controlBlock),
    cp1: bech32mOf('cp', Q),
    domain,
    spends: [
      spendAt(LUD25_LOCK_T, {[LUD25_LOCK_T - 1]: 'refused', [LUD25_LOCK_T]: 'accepted'}),
      spendAt(LUD25_LOCK_T - 1, {[LUD25_LOCK_T - 1]: 'refused', [LUD25_LOCK_T]: 'refused'})
    ]
  }
}

// withdrawLink -> domain: LUD-17's lnurlw:// and a bech32 LNURL resolve
// first; then the host, lowercased, A-label, without port, userinfo or
// trailing dot.
const domainOfWithdrawLink = link => {
  let url = link
  if (/^lnurl1/i.test(url)) url = new TextDecoder().decode(bech32.fromWords(bech32.decode(url.toLowerCase(), 2000).words))
  return spendDomainOf(new URL(url.replace(/^lnurlw:\/\//i, 'https://')).host)
}
const LUD25_ONION = 'mintmintmintmintmintmintmintmintmintmintmintmintmint4ad'
const lud25DomainCases = () =>
  Object.fromEntries(
    [
      ['https://Mint.Example.:443/w', 'mint.example'],
      ['https://mint.example:8443/w', 'mint.example'],
      ['https://user:pass@mint.example/w', 'mint.example'],
      ['lnurlw://mint.example/w', 'mint.example'],
      [bech32.encode('lnurl', bech32.toWords(utf8ToBytes('https://mint.example/w')), 2000).toUpperCase(), 'mint.example'],
      ['https://BÜCHER.straße.example/w', 'xn--bcher-kva.xn--strae-oqa.example'],
      [`http://${LUD25_ONION.toUpperCase()}.onion/w`, `${LUD25_ONION}.onion`]
    ].map(([link, domain]) => {
      if (domainOfWithdrawLink(link) !== domain) throw new Error(`domain of ${link}`)
      return [link, domain]
    })
  )

// Fees (luds 9f2f8b5, 67fbf61): value pays only on its way in. A mint of
// amount credits amount - base - floor(amount * ppm / 1e6) msat, refused as
// insufficient value below 1000 msat; a swap keeps the value, every p but
// the last worth its amount and the last the rest, refused below 1000 msat.
const creditOf = (amountMsat, baseMsat, ppm) =>
  Number(BigInt(amountMsat) - BigInt(baseMsat) - (BigInt(amountMsat) * BigInt(ppm)) / 1_000_000n)
const MIN_NOTE_MSAT = 1000
const swapOutputsOf = (valuesIn, amounts) => {
  const rest = valuesIn.reduce((a, b) => a + b, 0) - amounts.reduce((a, b) => a + b, 0)
  return rest < MIN_NOTE_MSAT ? null : [...amounts, rest]
}
// A melt's bounds (luds b071263): maxWithdrawable is the note's value,
// minWithdrawable that value rounded down to whole sats; a pr without an
// amount is paid the value, and SERVICE keeps what a pr leaves.
const minWithdrawableOf = value => Math.floor(value / 1000) * 1000
const meltPaidOf = (value, asked) =>
  asked === null ? value : asked >= minWithdrawableOf(value) && asked <= value ? asked : null
const lud25Fees = () => ({
  description:
    "The credit that fees describe at minting, in whole millisatoshis (error: the invoice request is refused; SERVICE's quoted credit may be higher); a swap's outputs, which keep the value; and a melt's bounds, where pr_amount_msat null is a pr without an amount, paid_msat is what the pr gets and kept_msat what SERVICE keeps of the burned note (error true: the pr is rejected, any reason).",
  mint: [
    [100_500, 0, 0],
    [100_000, 1000, 2000],
    [21_000_999, 1000, 10],
    [2_100_000_000_000_000, 0, 999_999],
    [1999, 1000, 0]
  ].map(([amount_msat, base_msat, ppm]) => {
    const credit = creditOf(amount_msat, base_msat, ppm)
    return {amount_msat, base_msat, ppm, ...(credit < MIN_NOTE_MSAT ? {error: 'insufficient value'} : {credited_msat: credit})}
  }),
  swap: [
    [[10_000_000], [4_000_000]],
    [[4_000_000, 6_000_000], []],
    [[4_000_000, 6_000_000], [3_000_000, 2_000_000]],
    [[3_000_000, 2_000_000, 5_000_000], [6_000_000]],
    [[10_000_000], [4_000_500]],
    [[10_000_000], [10_000_000]]
  ].map(([values_in_msat, amounts_msat]) => {
    const out = swapOutputsOf(values_in_msat, amounts_msat)
    return {values_in_msat, amounts_msat, ...(out ? {values_out_msat: out} : {error: 'insufficient value'})}
  }),
  melt: [
    [98_800, 98_000],
    [98_800, 98_400],
    [98_800, 98_800],
    [98_800, null],
    [98_800, 97_999],
    [98_800, 98_801],
    [10_000_000, 10_000_000],
    [10_000_000, 9_999_000],
    [1999, 1000]
  ].map(([value_msat, pr_amount_msat]) => {
    const paid = meltPaidOf(value_msat, pr_amount_msat)
    return {
      value_msat,
      minWithdrawable: minWithdrawableOf(value_msat),
      maxWithdrawable: value_msat,
      pr_amount_msat,
      ...(paid === null ? {error: true} : {paid_msat: paid, kept_msat: value_msat - paid})
    }
  })
})

// cs1's human-readable part, read as BOLT-11 reads an amount: a positive
// whole number of millisatoshis, else refused (null) (luds fda194d).
const LUD25_HRP_CASES = ['cs10n', 'cs10000p', 'cs210u', 'cs1', 'cs', 'cs0n', 'cs15p']
const amountOfHrp = hrp => {
  const m = hrp.match(/^cs([0-9]+)([munp]?)$/)
  if (!m || /^0[0-9]/.test(m[1])) return null
  const per = {'': 100_000_000_000n, m: 100_000_000n, u: 100_000n, n: 100n}
  const n = BigInt(m[1])
  if (m[2] === 'p') return n > 0n && n % 10n === 0n ? Number(n / 10n) : null
  const msat = n * per[m[2]]
  return msat > 0n ? Number(msat) : null
}

// SERVICE's own reading of a time claim (25.md "Timelocks"): a non-zero
// nLockTime is a Unix time that is due, an enabled relative lock is
// time-typed and has elapsed since the note was credited.
const judgeClaim = ({locktime, sequence}, now, creditedAt) => {
  if (locktime !== 0 && (locktime < 500_000_000 || locktime > now)) return 'refused'
  if (sequence >= 2 ** 31) return 'accepted'
  if (!(sequence & (1 << 22))) return 'refused'
  return now - creditedAt >= (sequence & 0xffff) * 512 ? 'accepted' : 'refused'
}

// The bearer note's spend claiming a time; consensus accepts every one.
const LUD25_BEARER_CREDITED = 1_799_999_000
const lud25BearerClaims = note => {
  const claim = (locktime, sequence, clocks) => {
    const verdicts = clocks.map(now => judgeClaim({locktime, sequence}, now, LUD25_BEARER_CREDITED))
    return {
      locktime,
      sequence,
      cw1: cw1Of({locktime, sequence, script: note.leaf, controlBlock: note.controlBlock, witness: [note.preimage]}),
      expect: clocks.length === 1 ? verdicts[0] : Object.fromEntries(clocks.map((now, i) => [now, verdicts[i]]))
    }
  }
  return [
    claim(LUD25_LOCK_T, (1 << 22) | 2, [LUD25_LOCK_T - 1, LUD25_LOCK_T, LUD25_LOCK_T + 24]),
    claim(500_000, 0xffffffff, [LUD25_LOCK_T]),
    claim(0, 1, [LUD25_LOCK_T])
  ]
}

// Four leaves under NUMS, tree (hashlock, (op_success, (leaf_version,
// pubkey_type))): merkle paths of one, two and three hashes, and the two
// leaves consensus accepts unconditionally but SERVICE refuses. The
// hashlock's preimage is fixed test material, picked so that its h carries
// 0x50 (OP_SUCCESS80) as pushed data.
const LUD25_TREE_PREIMAGE = hexToBytes('c17e56ccdede97b2cc75f6859e2d61fed65c6c501027f871a30eeda13efe7b40')
const lud25ScriptTree = domain => {
  const timelockPk = secp256k1.getPublicKey(sha256(utf8ToBytes('LUD-25 test vector timelock key')), true)
  const leaves = {
    hashlock: {version: 0xc0, script: bearerLeafOf(sha256(LUD25_TREE_PREIMAGE)), witness: [LUD25_TREE_PREIMAGE], expect: 'accepted'},
    op_success: {version: 0xc0, script: Uint8Array.of(0x50), witness: [], expect: 'refused'},
    leaf_version: {version: 0xc2, script: Uint8Array.of(0x51), witness: [], expect: 'refused'},
    pubkey_type: {version: 0xc0, script: concat(Uint8Array.of(0x21), timelockPk, Uint8Array.of(0xac)), witness: [Uint8Array.of(1)], expect: 'accepted'}
  }
  const h = Object.fromEntries(Object.entries(leaves).map(([name, l]) => [name, tapLeafHash(l.script, l.version)]))
  const inner = tapBranch(h.leaf_version, h.pubkey_type)
  const middle = tapBranch(h.op_success, inner)
  const root = tapBranch(h.hashlock, middle)
  const {t, Q, parity} = taprootOutput(NUMS_H, root)
  const paths = {
    hashlock: [middle],
    op_success: [inner, h.hashlock],
    leaf_version: [h.pubkey_type, h.op_success, h.hashlock],
    pubkey_type: [h.leaf_version, h.op_success, h.hashlock]
  }
  return {
    description:
      "Four leaves under BIP-341's NUMS key, tree (hashlock, (op_success, (leaf_version, pubkey_type))), so the control blocks carry merkle paths of one, two and three hashes. hashlock is a bearer-shaped leaf whose h contains 0x50 as pushed data; it is not the bearer note of h, since its control block is not a bearer note's. op_success is OP_SUCCESS80 and leaf_version a leaf of version 0xc2, both accepted by consensus and refused by SERVICE. pubkey_type checks a signature against a 33-byte key, timelock_note's compressed, which consensus and SERVICE accept with any non-empty signature, so WALLET never builds it.",
    domain,
    tapleaf_hashes: Object.fromEntries(Object.entries(h).map(([name, hash]) => [name, bytesToHex(hash)])),
    merkle_root: bytesToHex(root),
    tweak: bytesToHex(numberTo32(t)),
    Q: bytesToHex(Q),
    cp1: bech32mOf('cp', Q),
    spends: Object.entries(leaves).map(([name, l]) => {
      const controlBlock = concat(Uint8Array.of(l.version | parity), NUMS_H, ...paths[name])
      return {
        leaf: name,
        leaf_version: l.version.toString(16),
        script: bytesToHex(l.script),
        control_block: bytesToHex(controlBlock),
        locktime: 0,
        sequence: 0xffffffff,
        witness: l.witness.map(bytesToHex),
        cw1: cw1Of({script: l.script, controlBlock, witness: l.witness}),
        consensus: 'accepted',
        expect: l.expect
      }
    })
  }
}

// What every SERVICE in luds' transcripts advertises and answers with.
const SPEC_FEES = {base_msat: 1000, ppm: 0}
const specMintPayRequest = (domain, mintPubkey) => ({
  tag: 'payRequest',
  callback: `https://${domain}/lnurlp/mint/cb`,
  minSendable: 2000,
  maxSendable: 100000000000,
  metadata: JSON.stringify([['text/plain', `Mint a note at ${domain}`]]),
  commentAllowed: 64,
  lnurlcash: {withdrawLink: `https://${domain}/w`, mintPubkey, fees: SPEC_FEES}
})
const specWithdrawInfo = (domain, mintPubkey) => (value, k1, Q) => ({
  tag: 'withdrawRequest',
  callback: `https://${domain}/w/cb`,
  ...(k1 ? {k1} : {}),
  defaultDescription: '',
  minWithdrawable: minWithdrawableOf(value),
  maxWithdrawable: value,
  payLink: `https://${domain}/.well-known/lnurlp/mint`,
  lnurlcash: {mintPubkey, fees: SPEC_FEES, ...(value ? {c: specCertificate(domain, Q, value).cs1} : {})}
})
const specInvoice = (pr, credit) => ({pr, routes: [], lnurlcash: {credit}})
const specError = reason => ({status: 'ERROR', reason})
const formOf = pairs => pairs.map(([k, v]) => `${k}=${v}`).join('&')

// A session at one SERVICE, request by request; luds publishes it.
const lud25Transcripts = (domain, A, bearer) => {
  const MINT_PUBKEY = bytesToHex(secp256k1.getPublicKey(SPEC_MINT_KEY, true))
  const keyNote = label => {
    const sk = sha256(utf8ToBytes(`LUD-25 transcript note ${label}`))
    const {Q, ck1} = keyPathSpendOf(sk, domain)
    return {Q: bytesToHex(Q), cp1: bech32mOf('cp', Q), ck1}
  }
  const [B, C, D, E, F, G, H, I, U] = ['B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'unknown'].map(keyNote)
  const preimage = bytesToHex(bearer.preimage)
  const h = bytesToHex(bearer.h)
  const bearerQ = bytesToHex(bearer.Q)
  const bearerCw1 = cw1Of({script: bearer.leaf, controlBlock: bearer.controlBlock, witness: [bearer.preimage]})
  const payLink = `https://${domain}/.well-known/lnurlp/mint`
  const W = `https://${domain}/w`
  const CB_ = `https://${domain}/w/cb`
  const MINT_CB = `https://${domain}/lnurlp/mint/cb`
  const cs = (Q, value) => specCertificate(domain, Q, value).cs1
  const info = specWithdrawInfo(domain, MINT_PUBKEY)
  const post = (pairs, response) => ({request: `POST ${CB_}`, body: formOf(pairs), response})
  const swapped = (...outs) => ({status: 'OK', c: outs.map(([note, value]) => cs(note.Q, value))})
  const melted = verify => ({status: 'OK', verify})
  const any = specError('<reason>')
  return {
    description: `In order, at a SERVICE on ${domain} with fees {"base_msat": 1000, "ppm": 0} and no notes yet, which mints the bearer note. Certificates are by the certificates key at t = ${CERT_T}; <mint pr> is the mint invoice, <pr> any BOLT-11 invoice the note's withdrawRequest allows (here the note's value, a whole number of satoshis) or without an amount, <verify> and <verify 2> the unguessable verify URLs of the two melts of <pr>, and <preimage> the preimage of <pr>; <reason> is any reason; a POST step lists its form-encoded body; an event step marks something that happens outside the requests. Key-path notes are A (key_path_spend's) and B to I and unknown, each with sk sha256("LUD-25 transcript note <name>").`,
    steps: [
      {request: `GET ${payLink}`, response: specMintPayRequest(domain, MINT_PUBKEY)},
      {request: `GET ${MINT_CB}?amount=10001000&comment=${h}`, response: specInvoice('<mint pr>', 10_000_000)},
      {request: `GET ${W}?p=${h}`, response: info(0)},
      {request: `GET ${MINT_CB}?amount=10001000&comment=${h}`, response: specInvoice('<mint pr>', 10_000_000)},
      {request: `GET ${MINT_CB}?amount=20001000&comment=${h}`, response: specError('pending')},
      {event: '<mint pr> is paid'},
      {request: `GET ${W}?p=${h}`, response: info(10_000_000, null, bearerQ)},
      {request: `GET ${MINT_CB}?amount=10001000&comment=${bech32mOf('cp', bearer.Q)}`, response: specError('already in use')},
      {request: `GET ${W}?k1=${preimage}`, response: info(10_000_000, preimage, bearerQ)},
      {request: `GET ${W}?p=${U.cp1}`, response: specError('unknown note')},
      {request: `GET ${CB_}?k1=${preimage}&p=${A.cp1}`, response: any},
      post([['k1', preimage], ['k1', bearerCw1], ['p', A.cp1]], any),
      post([['k1', preimage], ['p', A.cp1]], swapped([A, 10_000_000])),
      post([['k1', preimage], ['p', A.cp1]], swapped([A, 10_000_000])),
      post([['k1', A.ck1], ['p', B.cp1], ['amount', 4000000], ['p', C.cp1], ['amount', 6000000]], any),
      post([['k1', A.ck1], ['p', B.cp1], ['amount', 4000000], ['p', C.cp1]], swapped([B, 4_000_000], [C, 6_000_000])),
      post(
        [['k1', B.ck1], ['k1', C.ck1], ['p', E.cp1], ['amount', 3000000], ['p', F.cp1], ['amount', 2000000], ['p', G.cp1]],
        swapped([E, 3_000_000], [F, 2_000_000], [G, 5_000_000])
      ),
      post([['k1', B.ck1], ['k1', C.ck1], ['p', F.cp1], ['amount', 2000000], ['p', E.cp1], ['amount', 3000000], ['p', G.cp1]], specError('already in use')),
      post([['k1', E.ck1], ['k1', F.ck1], ['k1', G.ck1], ['p', H.cp1], ['amount', 6000000], ['p', I.cp1]], swapped([H, 6_000_000], [I, 4_000_000])),
      post([['k1', H.ck1], ['k1', I.ck1], ['p', D.cp1]], swapped([D, 10_000_000])),
      post([['k1', D.ck1], ['pr', '<pr>']], any),
      {request: `GET ${CB_}?k1=${D.ck1}&pr=<pr>`, response: melted('<verify>')},
      {request: `GET ${W}?k1=${D.ck1}`, response: info(0, D.ck1)},
      post([['k1', D.ck1], ['p', U.cp1]], specError('pending')),
      {request: 'GET <verify>', response: {status: 'OK', settled: false, preimage: null, pr: '<pr>'}},
      {event: 'the payment fails'},
      {request: 'GET <verify>', response: any},
      {request: `GET ${W}?p=${D.cp1}`, response: info(10_000_000, null, D.Q)},
      {request: `GET ${CB_}?k1=${D.ck1}&pr=<pr>`, response: melted('<verify 2>')},
      {event: 'the payment settles'},
      {request: 'GET <verify 2>', response: {status: 'OK', settled: true, preimage: '<preimage>', pr: '<pr>'}},
      {request: `GET ${CB_}?k1=${D.ck1}&pr=<pr>`, response: melted('<verify 2>')},
      {request: `GET ${W}?k1=${D.ck1}`, response: info(0, D.ck1)},
      post([['k1', D.ck1], ['p', U.cp1]], specError('already in use'))
    ]
  }
}

const SPEC_SPEND_KEY = hexToBytes('3616b02290a133da73e758a54dbff1bf6439b4067a820cb51ca873fa4a13a96a')

const lud25Vectors = () => {
  const domain = 'mint.example'
  const spend = keyPathSpendVectorOf(SPEC_SPEND_KEY, domain)
  const note = bearerNoteOf(hexToBytes('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'))
  const bearerCertificate = specCertificate(domain, bytesToHex(note.Q), 1000)
  const certificateCases = [specCertificate(domain, spend.Q, 1000), specCertificate(domain, spend.Q, 21000000)]
  return {
    description: `LUD-25's own test vectors (lnurl/luds ${LUDS_COMMIT}, 25-vectors.json), rebuilt from the primitives in the same shape.`,
    key_path_spend: {
      description: 'A ck1 for an arbitrary key-path note, signed with an all-zero aux_rand. The same ck1 fails at any other domain.',
      sk: bytesToHex(SPEC_SPEND_KEY),
      ...spend
    },
    certificates: {
      description: `cs1 certificates from an arbitrary SERVICE key, signed for domain mint.example at t = ${CERT_T}. Signatures are r || s || recovery-id; the cs1 payload appends u32 t, big-endian.`,
      service_sk: bytesToHex(SPEC_MINT_KEY),
      mintPubkey: bytesToHex(secp256k1.getPublicKey(SPEC_MINT_KEY, true)),
      Q: spend.Q,
      domain,
      cases: certificateCases,
      hrp: Object.fromEntries(LUD25_HRP_CASES.map(hrp => [hrp, amountOfHrp(hrp)])),
      same_as_first: bech32mOf('cs10000p', concat(hexToBytes(certificateCases[0].signature), u32be(CERT_T))),
      refused: bech32mOf(
        `cs${amountSuffix(1000)}`,
        concat(hexToBytes(certificateCases[0].signature).slice(0, 64), Uint8Array.of(4), u32be(CERT_T))
      )
    },
    bearer_note: {
      description: 'A bearer note: both short forms, its full cw1, and a cs1 from the certificates SERVICE key.',
      preimage: bytesToHex(note.preimage),
      h: bytesToHex(note.h),
      leaf: bytesToHex(note.leaf),
      tapleaf_hash: bytesToHex(note.leafHash),
      H: bytesToHex(NUMS_H),
      tweak: bytesToHex(numberTo32(note.t)),
      Q: bytesToHex(note.Q),
      control_block: bytesToHex(note.controlBlock),
      cp1: bech32mOf('cp', note.Q),
      cw1: cw1Of({script: note.leaf, controlBlock: note.controlBlock, witness: [note.preimage]}),
      certificate: bearerCertificate,
      note_url: `lnurlw://${domain}/w?k1=${bytesToHex(note.preimage)}&c=${bearerCertificate.cs1}`,
      claims: lud25BearerClaims(note)
    },
    timelock_note: lud25TimelockNote(domain),
    script_tree: lud25ScriptTree(domain),
    domains: {description: 'withdrawLink to domain.', cases: lud25DomainCases()},
    fees: lud25Fees(),
    transcripts: lud25Transcripts(domain, spend, note)
  }
}

// 26-vectors.json's own shape: short field names, notes keyed by i.
const lud26Note = (root, below, i) => {
  const node = below.concat(i).reduce(ckdPriv, root.node)
  const pk = pointOf(node.privateKey).toBytes(true)
  return {
    i,
    path: pathOf(root, below.concat(i)),
    sk: bytesToHex(node.privateKey),
    pk: bytesToHex(pk),
    Q: bytesToHex(pk.slice(1)),
    cp1: bech32mOf('cp', pk.slice(1))
  }
}

// BIP-380 descriptor checksum, and BIP-32 extended keys of depth 0 for the
// descriptors 26-vectors.json carries (luds fd80cdd).
const DESCRIPTOR_INPUT = "0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~ijklmnopqrstuvwxyzABCDEFGH`#\"\\ "
const DESCRIPTOR_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'
const DESCRIPTOR_GENERATOR = [0xf5dee51989n, 0xa9fdca3312n, 0x1bab10e32dn, 0x3706b1677an, 0x644d626ffdn]
const descriptorPolymod = (c, value) => {
  const c0 = c >> 35n
  c = ((c & 0x7ffffffffn) << 5n) ^ BigInt(value)
  for (let i = 0; i < 5; i++) if ((c0 >> BigInt(i)) & 1n) c ^= DESCRIPTOR_GENERATOR[i]
  return c
}
const withDescriptorChecksum = descriptor => {
  let c = 1n
  let classes = 0
  let count = 0
  for (const ch of descriptor) {
    const pos = DESCRIPTOR_INPUT.indexOf(ch)
    if (pos < 0) throw new Error(`not a descriptor character: ${ch}`)
    c = descriptorPolymod(c, pos & 31)
    classes = classes * 3 + (pos >> 5)
    if (++count === 3) {
      c = descriptorPolymod(c, classes)
      classes = 0
      count = 0
    }
  }
  if (count > 0) c = descriptorPolymod(c, classes)
  for (let i = 0; i < 8; i++) c = descriptorPolymod(c, 0)
  c ^= 1n
  let checksum = ''
  for (let j = 0; j < 8; j++) checksum += DESCRIPTOR_CHARSET[Number((c >> BigInt(5 * (7 - j))) & 31n)]
  return `${descriptor}#${checksum}`
}
if (withDescriptorChecksum('raw(deadbeef)') !== 'raw(deadbeef)#89f8spxm') throw new Error('BIP-380 checksum')
const base58check = createBase58check(sha256)
// depth, parent fingerprint and child number all 0, as LUD-26 serializes a cx1
const xpubOf = (chainCode, publicKey) => base58check.encode(concat(hexToBytes('0488b21e'), new Uint8Array(9), chainCode, publicKey))
const xprvOf = node => base58check.encode(concat(hexToBytes('0488ade4'), new Uint8Array(9), node.chainCode, Uint8Array.of(0), node.privateKey))
const descriptorStep = i => (i >= HARDENED ? `${i - HARDENED}h` : `${i}`)

const lud26Account = (root, account, {wallet, change, shares}) => {
  const chain = (c, indices) => ({
    path: `${pathOf(root, [account + HARDENED, c])}/i`,
    descriptor: withDescriptorChecksum(
      `rawtr(${xprvOf(root.master)}/${[139 + HARDENED, ...root.domainIndices, account + HARDENED, c].map(descriptorStep).join('/')}/*)`
    ),
    notes: indices.map(i => lud26Note(root, [account + HARDENED, c], i))
  })
  return {
    account,
    wallet: chain(CHAIN_WALLET, wallet),
    change: chain(CHAIN_CHANGE, change),
    shareable: shares.map(([share, indices]) => {
      const below = [account + HARDENED, CHAIN_SHARE, share + HARDENED]
      const node = below.reduce(ckdPriv, root.node)
      return {
        share,
        path: pathOf(root, below),
        p: bytesToHex(node.privateKey),
        P: bytesToHex(pointOf(node.privateKey).toBytes(true)),
        chaincode: bytesToHex(node.chainCode),
        cx1: cx1Of(node),
        descriptor: withDescriptorChecksum(`rawtr(${xpubOf(node.chainCode, pointOf(node.privateKey).toBytes(true))}/*)`),
        notes: indices.map(i => lud26Note(root, below, i))
      }
    })
  }
}

const BIP32_SEED_1 = hexToBytes('000102030405060708090a0b0c0d0e0f')
const BIP32_SEED_2 = hexToBytes(
  'fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542'
)

const lud26Derivation = (seed, host, accounts) => {
  const root = {...serviceRootOf(seed, host), master: masterOf(seed)}
  return {
    seed: bytesToHex(seed),
    domain: root.domain,
    cashHashingKey: bytesToHex(root.cashHashingKey),
    d: root.domainIndices,
    accounts: accounts.map(([account, layout]) => lud26Account(root, account, layout))
  }
}

const lud26Vectors = () => {
  const derivation = [
    lud26Derivation(BIP32_SEED_1, 'mint.example', [
      [0, {wallet: [0, 2], change: [0], shares: [[0, [0, 1]], [1, [0]]]}],
      [1, {wallet: [0], change: [0], shares: [[0, [0]]]}]
    ]),
    lud26Derivation(BIP32_SEED_2, 'cash.example.com', [
      [0, {wallet: [0, 1], change: [0], shares: [[0, [0, 1]], [1, [0]]]}]
    ])
  ]

  // derivation[0]'s wallet note 0, whose pk has odd y.
  const spendNote = derivation[0].accounts[0].wallet.notes[0]
  const sk = hexToBytes(spendNote.sk)
  if (spendNote.pk.slice(0, 2) !== '03') throw new Error('the LUD-26 spend vector no longer has an odd-y pk')
  const signingSk = numberTo32(CURVE_N - bytesToNumber(sk))

  // Proofs at derivation[1]'s domain: register share 0, update to share 1,
  // unregister with share 1, now on file.
  const {domain} = derivation[1]
  const [oldShare, newShare] = derivation[1].accounts[0].shareable
  const username = 'alice'
  const proof = (action, cx1, signer, at = domain, name = username) => {
    const message = addressProofMessageOf(action, at, name, cx1)
    return {
      tag: addressProofTagOf(action),
      message,
      digest: bytesToHex(addressProofDigestOf(action, message)),
      sig: bytesToHex(signShare(hexToBytes(signer.p), action, message))
    }
  }

  // Two registers SERVICE refuses, at derivation[0]'s domain, each with a
  // cx1 registered nowhere: a username outside a-z0-9-_. whose proof
  // verifies, and a sig over derivation[1]'s domain.
  const [eveShare, otherShare] = derivation[0].accounts[0].shareable
  const refusedDomain = derivation[0].domain
  const refusedUsername = (() => {
    const {tag, message, digest, sig} = proof('register', eveShare.cx1, eveShare, refusedDomain, 'eve+label')
    return {tag, username: 'eve+label', domain: refusedDomain, cx1: eveShare.cx1, message, digest, sig, error: true}
  })()
  const refusedSig = (() => {
    const {tag, message, digest} = proof('register', otherShare.cx1, otherShare, refusedDomain, 'eve')
    const signed = proof('register', otherShare.cx1, otherShare, domain, 'eve')
    return {
      tag,
      username: 'eve',
      domain: refusedDomain,
      cx1: otherShare.cx1,
      message,
      digest,
      signed_message: signed.message,
      signed_digest: signed.digest,
      sig: signed.sig,
      error: true
    }
  })()

  const registration = {
    description:
      "Proofs for username alice at derivation[1]'s domain, in order: register against account 0 share 0's cx1, update to share 1's cx1 (sig by the key on file, newsig by the new cx1's key over the register message), then unregister with share 1's key, now on file. Each digest is BIP-340's tagged_hash(tag, message), signed BIP-340 with an all-zero aux_rand by the share's own key p and verified against x(P) of the signing share's cx1. The two refused registers are unrelated to those and to each other: both are sent to derivation[0]'s domain, each against a cx1 registered nowhere, account 0's share 0 and share 1 (error true: any reason). refused_username names eve+label with a proof that verifies: the SERVICE refuses it, without stripping the +label, since a username is a-z0-9-_. only. refused_sig names eve with a sig by the cx1's own key over signed_message, the register message for derivation[1]'s domain: it does not verify against message, the one this SERVICE builds from its own domain.",
    username,
    domain,
    cx1: oldShare.cx1,
    new_cx1: newShare.cx1,
    register: proof('register', oldShare.cx1, oldShare),
    update: {
      sig: proof('update', newShare.cx1, oldShare),
      newsig: proof('register', newShare.cx1, newShare)
    },
    unregister: proof('unregister', null, newShare),
    refused_username: refusedUsername,
    refused_sig: refusedSig
  }

  return {
    description: `LUD-26's own test vectors (lnurl/luds ${LUDS_COMMIT}, 26-vectors.json), rebuilt from the primitives in the same shape. S = m/139'/d1/d2/d3/d4; wallet notes S/a'/0/i, change S/a'/1/i, share n S/a'/2/n' exported as cx1 = bech32m(chaincode || P compressed), its notes S/a'/2/n'/i. Q = x(pk). Each chain and share carries its BIP-386 descriptor.`,
    derivation,
    key_path_spend: {
      description: "A ck1 for derivation[0]'s wallet note 0, whose pk has odd y: the BIP-340 signer negates sk before signing.",
      path: spendNote.path,
      sk: spendNote.sk,
      pk: spendNote.pk,
      signing_sk: bytesToHex(signingSk),
      ...keyPathSpendVectorOf(sk, derivation[0].domain)
    },
    registration,
    transcripts: lud26Transcripts(registration, derivation[1].accounts[0].shareable)
  }
}

// alice at derivation[1]'s domain, start to finish (luds 8d6754c): the
// address fee, a payment and an internal transfer landing on share notes 0
// and 1, an update, a refused mint comment naming the new share's next key,
// and unregistering.
const LUD26_ADDRESS_FEE_MSAT = 21000
const lud26Transcripts = (r, [share0, share1]) => {
  const {domain} = r
  const MINT_PUBKEY = bytesToHex(secp256k1.getPublicKey(SPEC_MINT_KEY, true))
  const info = specWithdrawInfo(domain, MINT_PUBKEY)
  const address = `https://${domain}/.well-known/lnurlp/${r.username}`
  const check = `https://${domain}/.well-known/lnurlp/mint?cx1=${r.cx1}`
  const bearer = bearerNoteOf(hexToBytes('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'))
  const register = {request: `POST ${address}`, body: formOf([['cx1', r.cx1], ['sig', r.register.sig]])}
  const update = {
    request: `PUT ${address}`,
    body: formOf([['cx1', r.new_cx1], ['sig', r.update.sig.sig], ['newsig', r.update.newsig.sig]]),
    response: {status: 'OK'}
  }
  const unregister = {request: `DELETE ${address}`, body: formOf([['sig', r.unregister.sig]])}
  const identifier = `${r.username}@${domain}`
  return {
    description: `In order, at a SERVICE on ${domain} with the LUD-25 certificates key and fees {"base_msat": 1000, "ppm": 0} and an address fee of ${LUD26_ADDRESS_FEE_MSAT} msat, where LUD-25's bearer note holds 5000000 msat: alice registers derivation[1]'s account 0 share 0 with registration's proofs, receives a payment and an internal transfer at share notes 0 and 1, moves to share 1, where a mint comment naming the share's next key is refused, and unregisters. Certificates are at t = ${CERT_T}; <fee pr> is the address-fee invoice and <pay pr> the invoice for a payment to alice; a POST, PUT or DELETE step lists its form-encoded body; an event step marks something that happens outside the requests.`,
    steps: [
      {request: `GET https://${domain}/.well-known/lnurlp/mint`, response: specMintPayRequest(domain, MINT_PUBKEY)},
      {request: `GET ${check}`, response: specError('unknown cx1')},
      {...register, response: {status: 'OK', pr: '<fee pr>'}},
      {request: `GET ${address}`, response: specError('unknown user')},
      {...register, response: {status: 'OK', pr: '<fee pr>'}},
      {request: `GET ${check}`, response: {status: 'OK', username: r.username}},
      {request: `POST ${address}`, body: formOf([['cx1', r.new_cx1], ['sig', r.update.newsig.sig]]), response: specError('already registered')},
      {event: '<fee pr> is paid'},
      {
        request: `GET ${address}`,
        response: {
          tag: 'payRequest',
          callback: `https://${domain}/lnurlp/${r.username}/cb`,
          minSendable: 2000,
          maxSendable: 100000000000,
          metadata: JSON.stringify([['text/plain', `Pay ${identifier}`], ['text/identifier', identifier]]),
          lnurlcash: {withdrawLink: `https://${domain}/w`, mintPubkey: MINT_PUBKEY, fees: SPEC_FEES}
        }
      },
      {request: `GET https://${domain}/lnurlp/${r.username}/cb?amount=10001000`, response: specInvoice('<pay pr>', 10_000_000)},
      {event: '<pay pr> is paid'},
      {request: `GET https://${domain}/w?p=${share0.notes[0].cp1}`, response: info(10_000_000, null, share0.notes[0].Q)},
      {
        request: `POST https://${domain}/lnurlp/${r.username}/cb`,
        body: formOf([['amount', 5000000], ['k1', bytesToHex(bearer.preimage)]]),
        response: {status: 'OK'}
      },
      {request: `GET https://${domain}/w?p=${share0.notes[1].cp1}`, response: info(5_000_000, null, share0.notes[1].Q)},
      update,
      update,
      {request: `GET https://${domain}/lnurlp/mint/cb?amount=10001000&comment=${share1.notes[0].cp1}`, response: specError('<reason>')},
      {request: `GET ${check}`, response: specError('cx1 already used')},
      {...unregister, response: {status: 'OK'}},
      {...unregister, response: specError('unknown user')},
      {...register, response: specError('cx1 already used')}
    ]
  }
}

const specVectors = {
  version: VERSION,
  spec: SPEC,
  description: `LUD-25's and LUD-26's own published test vectors (lnurl/luds ${LUDS_COMMIT}, 25-vectors.json and 26-vectors.json), rebuilt here from the primitives in exactly their shape and field names, so an implementation can load lud25 and lud26 in place of the luds files. The selfcheck compares every value with a typed copy of those files and re-derives each of them independently.`,
  luds: LUDS_COMMIT,
  lud25: lud25Vectors(),
  lud26: lud26Vectors()
}

// ---- vectors: key-path notes (part2.json) -------------------------------------
//
// Broader than the spec's own vectors: two BIP39 mnemonics across four hosts,
// one of them with a port, every note with its ck1, the share notes derived
// both privately and from the cx1, address proofs for every action, domain-
// bound certificates, and the superseded schemes a wallet still sweeps. The
// file keeps its name from when the draft called this half of LUD-25 "Part 2".

const PART2_HOSTS = ['mint.example', 'mint.lnurlcash.com', 'moneyer.dev', 'localhost:3338']
// The largest index that is not a hardened step, so an implementation that
// reads a note index as anything wider than a non-hardened uint31 shows up.
const MAX_NOTE_INDEX = HARDENED - 1
const PART2_LAYOUT = [
  [0, {wallet: [0, 1, 2, 1000, MAX_NOTE_INDEX], change: [0, 1], shares: [[0, [0, 1, 2, MAX_NOTE_INDEX]], [1, [0]]]}],
  [1, {wallet: [0], change: [0], shares: [[0, [0]]]}]
]

const part2Branch = (mnemonic, host) => {
  const seed = seedOf(mnemonic)
  const root = serviceRootOf(seed, host)
  return {
    mnemonic,
    seedHex: bytesToHex(seed),
    host,
    domain: root.domain,
    cashHashingKey: bytesToHex(root.cashHashingKey),
    domainIndices: root.domainIndices,
    serviceRoot: nodeHex(root.node),
    accounts: PART2_LAYOUT.map(([account, layout]) => accountRecord(root, account, layout))
  }
}

const part2Branches = [MNEMONIC_A, MNEMONIC_B].flatMap(m => PART2_HOSTS.map(h => part2Branch(m, h)))

const PART2_MINT_KEY = hexToBytes('da6ec5c4342514114ee493a55ddc06d085d61eb78f0b7163e07cdb7f1f66ac05')

const part2Certificate = (domain, notePubkey, amountMsat, t = CERT_T) => {
  const message = certificateMessageOf(domain, amountMsat, notePubkey, t)
  const digest = lightningSignedDigest(message)
  const signature = signRecoverable(PART2_MINT_KEY, digest)
  return {
    domain,
    notePubkey,
    amountMsat,
    t,
    message,
    digest: bytesToHex(digest),
    signature: bytesToHex(signature),
    cs1: cs1Of(amountMsat, signature, t)
  }
}

const firstBranch = part2Branches[0]
const firstWallet = firstBranch.accounts[0].wallet
const [firstShare, secondShare] = firstBranch.accounts[0].shares
const samplePubkey = hexToBytes(firstWallet[0].notePubkey)
const sampleCp1 = firstWallet[0].cp1
const sampleCx1 = firstShare.cx1
const sampleCx1Bytes = concat(hexToBytes(firstShare.chainCode), hexToBytes(firstShare.sharePubkey))
const mixedCase = value => value.slice(0, 8) + value.slice(8, 20).toUpperCase() + value.slice(20)

const part2Certificates = [
  part2Certificate(firstBranch.domain, firstWallet[0].notePubkey, 1000),
  part2Certificate(firstBranch.domain, firstWallet[1].notePubkey, 21000),
  part2Certificate(firstBranch.domain, firstWallet[2].notePubkey, 99999),
  part2Certificate(firstBranch.domain, firstWallet[3].notePubkey, 100000000),
  // the same note and amount at another domain: a different certificate
  part2Certificate('moneyer.dev', firstWallet[0].notePubkey, 1000),
  // the same note, amount and domain a second later: a different certificate
  part2Certificate(firstBranch.domain, firstWallet[0].notePubkey, 1000, CERT_T + 1)
]

// A certificate as every mint signed one before luds fd80cdd: 65 bytes, no
// t. A clean break: a current WALLET refuses it.
const preTimeCertificate = (() => {
  const message = `LNURLcash:${firstBranch.domain}:1000:${firstWallet[0].notePubkey}`
  return bech32mOf(`cs${amountSuffix(1000)}`, signRecoverable(PART2_MINT_KEY, lightningSignedDigest(message)))
})()

const addressProof = ({action, username, domain = firstBranch.domain, cx1 = null, signer, role}) => {
  const message = addressProofMessageOf(action, domain, username, cx1)
  return {
    ...(role ? {role} : {}),
    action,
    domain,
    username,
    cx1,
    tag: addressProofTagOf(action),
    message,
    digest: bytesToHex(addressProofDigestOf(action, message)),
    signerCx1: signer.cx1,
    signerPubkey: signer.sharePubkey.slice(2),
    signature: bytesToHex(signShare(hexToBytes(signer.sharePrivateKey), action, message))
  }
}

const part2AddressProofs = [
  addressProof({action: 'register', username: 'alice', cx1: firstShare.cx1, signer: firstShare}),
  addressProof({action: 'update', username: 'alice', cx1: secondShare.cx1, signer: firstShare, role: 'sig'}),
  addressProof({action: 'register', username: 'alice', cx1: secondShare.cx1, signer: secondShare, role: 'newsig'}),
  addressProof({action: 'unregister', username: 'alice', signer: secondShare}),
  addressProof({action: 'register', username: 'bob', cx1: firstShare.cx1, signer: firstShare}),
  addressProof({action: 'register', username: 'alice', domain: 'moneyer.dev', cx1: firstShare.cx1, signer: firstShare})
]

const legacyCx1Bytes = hexToBytes(legacyBranch(MNEMONIC_A, 'mint.example').branchPubkey)

const part2 = {
  version: VERSION,
  spec: SPEC,
  description: `LUD-26 key-path notes (lnurl/luds ${LUDS_COMMIT}). Every branch is a BIP39 seed (no passphrase) at one host. domain is the host's lowercase name without its port; cashHashingKey is the private key at m/139'/0, domainIndices the four raw uint32 read big-endian from HMAC-SHA256(cashHashingKey, utf8(domain)), used as BIP-32 indices exactly as they fall, and serviceRoot S = m/139'/d1/d2/d3/d4 as privateKey||chainCode hex. Below S everything is plain BIP-32: account a's wallet notes at S/a'/0/i, its change at S/a'/1/i, and share n at S/a'/2/n', exported as cx1 = bech32m("cx", chainCode || P compressed), 65 bytes; share notes S/a'/2/n'/i equal CKDpub from the cx1 alone. A note's noteSecretKey is the BIP-32 private key at its path, notePubkeyCompressed its point, and notePubkey = Q = x(point), with no BIP-86 tweak. sighash is the BIP-341 key-path sighash of input 0 of the canonical spend transaction for domain, keyPathSignature BIP-340 with an all-zero aux_rand (the signer negates the key for an odd-y point), ck1 = bech32m("ck", Q || signature). certificates are recoverable ECDSA by the mint key over sha256(sha256("Lightning Signed Message:" || "LNURLcash:<domain>:<amount_msat>:<hex(Q)>:<t>")), the cs1 payload r || s || recovery-id || u32 t (69 bytes), HRP "cs" plus the BOLT-11 amount. addressProofs are BIP-340 (all-zero aux_rand) by the share's own key over BIP-340's tagged_hash("LNURLcash/register", "<domain>:<username>:<cx1>"), tagged_hash("LNURLcash/update", "<domain>:<username>:<new cx1>") (by the key on file) or tagged_hash("LNURLcash/unregister", "<domain>:<username>"), the username lowercased; a PUT carries an update sig and a register newsig by the new share. legacy records the superseded tweak schemes, for sweeping only.`,
  conventions: {
    serviceRoot: "m/139'/d1/d2/d3/d4",
    hashingKey: "m/139'/0",
    domainHashed: "the host lowercased, in A-label form, without port, userinfo or trailing dot: the string the canonical spend transaction commits to",
    walletChain: "S/a'/0/i",
    changeChain: "S/a'/1/i",
    share: "S/a'/2/n'",
    shareNote: "S/a'/2/n'/i",
    noteIndex: 'non-hardened, 0 to 2^31 - 1',
    cx1Payload: 'chainCode (32) || P (33, compressed), BIP-32 order, 113 characters',
    spendDomain: "the host of withdrawLink, lowercased, in A-label form, without port, userinfo or trailing dot",
    canonicalSpendTransaction: 'nVersion 2; vin[0] prevout (tagged_hash("LNURLcash/mint", domain), 0), empty scriptSig, nSequence 0xffffffff; vout[0] value 0, empty scriptPubKey; nLockTime 0; spent output (OP_1 <Q>, 0)',
    ck1Signs: 'tagged_hash("TapSighash", 0x00 || SigMsg), the BIP-341 key-path sighash (SIGHASH_DEFAULT, spend_type 0x00) of input 0 of the canonical spend transaction for the domain',
    keyPathSignature: 'BIP-340 Schnorr, 64 bytes, all-zero aux_rand, so a ck1 is a deterministic function of the key and the domain',
    ck1Payload: '32-byte x-only public key || 64-byte Schnorr signature',
    addressProofMessages: {
      register: 'tagged_hash("LNURLcash/register", <domain>:<username>:<cx1>)',
      update: 'tagged_hash("LNURLcash/update", <domain>:<username>:<new cx1>)',
      unregister: 'tagged_hash("LNURLcash/unregister", <domain>:<username>)'
    },
    addressProofSigner: "the share's own key p at S/a'/2/n', verified against x(P) of the cx1 being registered, or of the one on file",
    addressProofEncoding: "UTF-8, username and cx1 lowercased, BIP-340's tagged_hash with the action's tag, BIP-340 with an all-zero aux_rand",
    certificateMessage: 'LNURLcash:<domain>:<amount_msat>:<hex(Q)>:<t>',
    certificateHrp: 'cs || BOLT11_amount_suffix(amount_msat)',
    cs1Payload: 'r || s || recovery-id || u32 t (big-endian), 69 bytes, recovery-id 0 to 3, t the Unix time of signing in seconds'
  },
  mint: {
    privateKey: bytesToHex(PART2_MINT_KEY),
    mintPubkey: bytesToHex(secp256k1.getPublicKey(PART2_MINT_KEY, true))
  },
  branches: part2Branches,
  certificates: part2Certificates,
  addressProofs: part2AddressProofs,
  legacy: {
    superseded: true,
    description:
      'The tweak schemes before LUD-26 (luds a6c4652), for one mnemonic at every host, so a wallet can find and sweep notes it derived under them. node is m/139\'/d1/d2/d3/d4 for the host exactly as stored, port included; cx1 is the 64-byte bech32m("cx", x(P) || chainCode). notes: t = tagged_hash("LNURLcash/derive", x(P) || chainCode || ser32(purpose) || ser32(index)) mod n (luds 50d740a, purposes 0 wallet, 1 change, 2 Lightning Address); prePurpose: the same without ser32(purpose) (luds 6e865b1). notePubkey = x(lift_x(x(P)) + t·G), noteSecretKey = ((P even ? p : n - p) + t) mod n.',
    branches: PART2_HOSTS.map(host => legacyBranch(MNEMONIC_A, host))
  },
  valid: [
    {type: 'cp1', value: sampleCp1.toUpperCase(), bytes: bytesToHex(samplePubkey), why: 'all uppercase is the same string (BIP-350)'},
    {type: 'cx1', value: sampleCx1.toUpperCase(), bytes: bytesToHex(sampleCx1Bytes), why: 'all uppercase is the same string (BIP-350)'}
  ],
  invalid: [
    {type: 'cp1', value: bech32mOf('ck', samplePubkey), why: 'the ck human-readable part on a cp1 payload'},
    {type: 'cp1', value: bech32mOf('cp', concat(samplePubkey, Uint8Array.of(0))), why: '33 bytes, not 32'},
    {type: 'cp1', value: bech32.encode('cp', bech32.toWords(samplePubkey), false), why: 'a bech32 checksum, not bech32m'},
    {type: 'cp1', value: sampleCp1.slice(0, -1) + (sampleCp1.endsWith('q') ? 'p' : 'q'), why: 'the checksum does not verify'},
    {type: 'cp1', value: mixedCase(sampleCp1), why: 'mixed case (BIP-350)'},
    {type: 'ck1', value: sampleCp1, why: 'a cp1 is not a ck1'},
    {type: 'ck1', value: bech32mOf('ck', hexToBytes(firstWallet[0].keyPathSignature)), why: '64-byte signature without the 32-byte public key'},
    {type: 'cs1', value: firstWallet[0].ck1, why: 'a ck1 is not a cs1'},
    {type: 'cs1', value: bech32mOf('cs', concat(hexToBytes(part2Certificates[0].signature), u32be(CERT_T))), why: 'legacy fixed cs HRP carries no amount'},
    {
      type: 'cs1',
      value: bech32mOf('cs10n', concat(hexToBytes(part2Certificates[0].signature).slice(0, 64), Uint8Array.of(4), u32be(CERT_T))),
      why: 'a recovery-id above 3'
    },
    {type: 'cs1', value: preTimeCertificate, why: '65 bytes: a certificate from before t (luds fd80cdd), which a current wallet refuses'},
    {type: 'cs1', value: bech32mOf('cs10n', concat(hexToBytes(part2Certificates[0].signature).slice(0, 64), u32be(CERT_T))), why: '68 bytes: no recovery-id'},
    {type: 'cs1', value: bech32mOf('cs10n', concat(hexToBytes(part2Certificates[0].signature), u32be(CERT_T), Uint8Array.of(0))), why: '70 bytes, not 69'},
    {type: 'cx1', value: bech32mOf('cx', concat(legacyCx1Bytes, hexToBytes(legacyBranch(MNEMONIC_A, 'mint.example').chainCode))), why: 'the superseded 64-byte x(P) || chainCode shape'},
    {type: 'cx1', value: bech32mOf('cx', concat(sampleCx1Bytes.slice(0, 32), Uint8Array.of(0x04), sampleCx1Bytes.slice(33))), why: 'P is not a compressed point (prefix 04)'},
    {type: 'cx1', value: bech32mOf('cx', concat(sampleCx1Bytes.slice(0, 32), Uint8Array.of(0x02), new Uint8Array(32).fill(0xff))), why: 'P is not on the curve'},
    {type: 'cx1', value: mixedCase(sampleCx1), why: 'mixed case (BIP-350)'}
  ]
}

// ---- vectors: Nostr-key branches (an extension, not LUD-25/26) ------------------
//
// A holder with no BIP39 words - a hardware signer that keeps only its
// identity key, or a wallet that never made any - can still be paid to keys
// of its own: seed = HMAC-SHA256(key = the Nostr identity's secret key,
// msg = "LNURLcash/nostr-seed"), then LUD-26's tree from that seed,
// unchanged. A mint only ever sees a cx1, so nothing here changes what a
// mint does.

const NOSTR_SEED_LABEL = 'LNURLcash/nostr-seed'

const nostrSeedCase = (identityHex, host) => {
  const seed = hmac(sha256, hexToBytes(identityHex), utf8ToBytes(NOSTR_SEED_LABEL))
  const root = serviceRootOf(seed, host)
  return {
    identity: identityHex,
    identityPubkey: bytesToHex(pointOf(hexToBytes(identityHex)).toBytes(true).slice(1)),
    host,
    domain: root.domain,
    seed: bytesToHex(seed),
    serviceRoot: nodeHex(root.node),
    accounts: [accountRecord(root, 0, {wallet: [0, 1, 7], change: [0], shares: [[0, [0]]]})]
  }
}

const IDENTITY_ONE = '0000000000000000000000000000000000000000000000000000000000000001'
const IDENTITY_TWO = '7f4c11a9742721d66e40e321ca70b682c27f7422190c84a187525e69e6038369'

const nostrSeed = {
  version: VERSION,
  spec: SPEC,
  extension: true,
  description:
    'An extension, not LUD-25/26: a LUD-26 tree rooted in a Nostr identity key, for a holder with no BIP39 words. seed = HMAC-SHA256(key = identity (the 32-byte secret key), msg = utf8("LNURLcash/nostr-seed")); everything below is LUD-26 from that seed exactly as in part2.json, and every field means what it means there. identityPubkey is the identity\'s x-only public key, the npub a lightning address belongs to. A mint sees an ordinary cx1.',
  label: NOSTR_SEED_LABEL,
  cases: [
    nostrSeedCase(IDENTITY_ONE, 'moneyer.dev'),
    nostrSeedCase(IDENTITY_ONE, 'mint.example'),
    nostrSeedCase(IDENTITY_TWO, 'moneyer.dev'),
    nostrSeedCase(IDENTITY_TWO, '127.0.0.1:8899')
  ]
}

// ---- vectors: bech32 (LUD-01) --------------------------------------------

const lnurlEncode = url =>
  bech32.encode('lnurl', bech32.toWords(utf8ToBytes(url)), 2048).toUpperCase()

const bech32Urls = [
  'https://mint.example/w?k1=' + K1_A,
  'https://mint.example/.well-known/lnurlp/mint',
  'https://mint.example/w?k1=' + K1_A + '&amount=21000',
  'http://localhost:8000/w?k1=' + K1_C
]

const bech32Vectors = {
  version: VERSION,
  spec: 'LUD-01',
  description:
    'bech32 encoding of LNURLs. The hrp is "lnurl"; the limit is raised well above bech32 default because a note URL carrying k1, amount and c is long.',
  encode: bech32Urls.map(url => ({url, lnurl: lnurlEncode(url)})),
  decodeInvalid: [
    {input: '', why: 'empty'},
    {input: 'LNURL1', why: 'no data part'},
    {input: 'https://mint.example/w', why: 'not bech32 at all'},
    {
      input: lnurlEncode('https://mint.example/w').slice(0, -1) + 'q',
      why: 'checksum corrupted'
    },
    {input: 'LNBC1QQQQ', why: 'wrong hrp'}
  ],
  caseInsensitive: {
    note: 'bech32 is case-insensitive; a decoder must accept either casing and produce the same URL',
    lower: lnurlEncode('https://mint.example/w').toLowerCase(),
    upper: lnurlEncode('https://mint.example/w'),
    url: 'https://mint.example/w'
  }
}

// ---- vectors: URL admission ----------------------------------------------

const urlAdmission = {
  version: VERSION,
  spec: SPEC,
  description:
    'Which URLs an implementation may fetch. Applies to every URL, whether scanned/pasted by a user or handed over by a SERVICE in its own response (callback, verify, payLink). https always; http only for loopback and .onion. Anything else is refused, so a crafted note cannot answer its own informational GET (a data: URL carrying withdrawRequest JSON would otherwise mint a self-contained fake note) and a SERVICE cannot redirect a k1-bearing callback onto cleartext.',
  allowed: [
    'https://mint.example/w',
    'https://mint.example:8443/w?k1=' + K1_A,
    'http://localhost:8000/w',
    'http://127.0.0.1:8000/w',
    'http://0.0.0.0:8000/w',
    'http://mint.onion/w',
    'http://sub.domain.onion/w?k1=' + K1_A
  ],
  rejected: [
    {url: 'http://mint.example/w', why: 'cleartext to a clearnet host'},
    {url: 'data:application/json,{"tag":"withdrawRequest"}', why: 'data: URL - a note that answers itself'},
    {url: 'file:///etc/passwd', why: 'file: URL'},
    {url: 'javascript:alert(1)', why: 'javascript: URL'},
    {url: 'ftp://mint.example/w', why: 'unsupported scheme'},
    {url: 'not a url at all', why: 'unparseable'},
    {url: '', why: 'empty'}
  ]
}

// ---- vectors: input resolution -------------------------------------------

const inputResolution = {
  version: VERSION,
  spec: 'LUD-01, LUD-16, LUD-17, LUD-25',
  description:
    'Resolving user-supplied text down to a fetchable URL. Every branch that produces a URL must also pass the url-admission rules.',
  lnurl: [
    {input: 'https://mint.example/w?k1=' + K1_A, expect: 'https://mint.example/w?k1=' + K1_A},
    {input: 'lnurlw://mint.example/w?k1=' + K1_A, expect: 'https://mint.example/w?k1=' + K1_A},
    {input: 'LNURLW://mint.example/w?k1=' + K1_A, expect: 'https://mint.example/w?k1=' + K1_A, why: 'scheme is case-insensitive'},
    {input: 'lnurlp://mint.example/p', expect: 'https://mint.example/p'},
    {input: 'lnurlw://localhost:8000/w', expect: 'http://localhost:8000/w', why: 'loopback resolves to http'},
    {input: 'lnurlw://mint.onion/w', expect: 'http://mint.onion/w'},
    {input: lnurlEncode('https://mint.example/w'), expect: 'https://mint.example/w'},
    {input: '  https://mint.example/w  ', expect: 'https://mint.example/w', why: 'surrounding whitespace trimmed'},
    {input: 'mint@mint.example', expect: 'https://mint.example/.well-known/lnurlp/mint'},
    {input: 'http://mint.example/w', expect: null, why: 'cleartext clearnet'},
    {input: '', expect: null},
    {input: 'gibberish', expect: null}
  ],
  mint: [
    {input: 'mint@mint.example', expect: 'https://mint.example/.well-known/lnurlp/mint'},
    {input: 'alice@mint.example', expect: 'https://mint.example/.well-known/lnurlp/alice'},
    {input: '_@mint.example', expect: 'https://mint.example/.well-known/lnurlp/_', why: 'LUD-16 bare-domain reserved name'},
    {input: 'mint@localhost:8000', expect: 'http://localhost:8000/.well-known/lnurlp/mint'},
    {input: lnurlEncode('https://mint.example/.well-known/lnurlp/mint'), expect: 'https://mint.example/.well-known/lnurlp/mint'},
    {input: 'https://mint.example/w?k1=' + K1_A, expect: null, why: 'a raw URL is not a mint address'},
    {input: '', expect: null}
  ],
  note: [
    {input: 'lnurlw://mint.example/w?k1=' + K1_A, expect: 'https://mint.example/w?k1=' + K1_A},
    {input: 'https://mint.example/w?k1=' + K1_A.toUpperCase(), expect: 'https://mint.example/w?k1=' + K1_A.toUpperCase(), why: 'resolution preserves the URL; k1 casing is normalised on extraction, not here'},
    {input: 'https://mint.example/w', expect: null, why: 'no k1 - not a note'},
    {input: 'https://mint.example/w?k1=short', expect: null, why: 'k1 must be 32 bytes hex'},
    {input: 'https://mint.example/w?k1=' + 'z'.repeat(64), expect: null, why: 'k1 must be hex'},
    {input: lnurlEncode('https://mint.example/w?k1=' + K1_A), expect: 'https://mint.example/w?k1=' + K1_A}
  ],
  mintAddressUrl: [
    {payUrl: 'https://mint.example/.well-known/lnurlp/mint', expect: 'https://mint.example/.well-known/lnurlw/mint'},
    {payUrl: 'https://mint.example/.well-known/lnurlp/_', expect: 'https://mint.example/.well-known/lnurlw/_'},
    {payUrl: 'https://mint.example/p', expect: null, why: 'not at the conventional well-known path'}
  ],
  lightningAddressUsername: [
    {payUrl: 'https://mint.example/.well-known/lnurlp/mint', expect: 'mint'},
    {payUrl: 'https://mint.example/.well-known/lnurlp/_', expect: '_'},
    {payUrl: 'https://mint.example/p', expect: null}
  ]
}

// ---- vectors: note URLs --------------------------------------------------

const noteUrl = {
  version: VERSION,
  spec: SPEC,
  description:
    'A note is an ordinary LUD-03 withdrawRequest URL whose k1 IS the asset. `amount` alongside it is only a claim by whoever encoded the note - the authoritative value is always maxWithdrawable from an informational GET. An amount-bearing cs1 carries that same declared amount itself, so the current reference wallet omits the duplicate `amount` query parameter and reads it from `c`. A SERVICE returning a rotate, split or merge to a cp1 output MUST include that certificate in `c` (and `c2` for the second split output). A legacy hash output may instead carry the reference mint\'s raw Part 1 signature when a signer is available; it never carries cs1. The parameter was `sig` before lnurl/luds 50d740a: a WALLET MAY still read a certificate from a `sig` it finds on an older note URL, but writes only `c`, and drops a stale `sig` along with a stale `c` whenever the k1 changes.',
  parse: [
    {
      url: 'https://mint.example/w?k1=' + K1_A + '&amount=21000',
      k1: K1_A,
      declaredAmountMsat: 21000,
      signature: null
    },
    {
      url: 'https://mint.example/w?k1=' + K1_A.toUpperCase(),
      k1: K1_A,
      declaredAmountMsat: null,
      signature: null,
      why: 'k1 is bytes, not text: normalise to lowercase so the same secret in two casings is one note'
    },
    {
      url: 'https://mint.example/w?k1=' + K1_A + '&amount=21000&c=' + 'ab'.repeat(65),
      k1: K1_A,
      declaredAmountMsat: 21000,
      signature: 'ab'.repeat(65)
    },
    {
      url: 'https://mint.example/w?k1=' + K1_A + '&c=' + part2Certificates[1].cs1,
      k1: K1_A,
      declaredAmountMsat: 21000,
      signature: part2Certificates[1].cs1,
      why: 'an amount-bearing cs1 carries the declared amount without a duplicate amount query parameter'
    },
    {
      url: 'https://mint.example/w',
      k1: null,
      declaredAmountMsat: null,
      signature: null
    },
    {
      url: 'https://mint.example/w?k1=' + K1_A + '&amount=notanumber',
      k1: K1_A,
      declaredAmountMsat: null,
      signature: null,
      why: 'an unparseable declared amount is absent, not zero'
    },
    {
      url: 'not a url',
      k1: null,
      declaredAmountMsat: null,
      signature: null
    }
  ],
  build: [
    {
      withdrawLink: 'lnurlw://mint.example/w',
      k1: K1_A,
      amountMsat: 21000,
      expect: 'https://mint.example/w?k1=' + K1_A + '&amount=21000'
    },
    {
      withdrawLink: 'https://mint.example/w',
      k1: K1_A.toUpperCase(),
      amountMsat: null,
      expect: 'https://mint.example/w?k1=' + K1_A,
      why: 'omit amount entirely when the real value is not known yet; some SERVICEs validate it strictly rather than ignoring it'
    },
    {
      withdrawLink: 'lnurlw://localhost:8000/w',
      k1: K1_C,
      amountMsat: 1000,
      expect: 'http://localhost:8000/w?k1=' + K1_C + '&amount=1000'
    }
  ],
  withNewK1: [
    {
      url: 'https://mint.example/w?k1=' + K1_A + '&amount=21000&c=' + 'ab'.repeat(65),
      k1: K1_B,
      amountMsat: 5000,
      signature: null,
      expect: 'https://mint.example/w?k1=' + K1_B + '&amount=5000',
      why: 'a stale signature must be dropped: it no longer matches the new secret'
    },
    {
      url: 'https://mint.example/w?k1=' + K1_A + '&amount=21000',
      k1: K1_B,
      amountMsat: 5000,
      signature: 'cd'.repeat(65),
      expect: 'https://mint.example/w?k1=' + K1_B + '&amount=5000&c=' + 'cd'.repeat(65)
    },
    {
      url: 'https://mint.example/w?k1=' + K1_A + '&amount=21000',
      k1: K1_B,
      amountMsat: 21000,
      signature: part2Certificates[1].cs1,
      expect: 'https://mint.example/w?k1=' + K1_B + '&c=' + part2Certificates[1].cs1,
      why: 'the cs1 already carries amount_msat, so the current reference wallet omits the duplicate amount parameter'
    }
  ],
  withoutK1: [
    {
      url: 'https://mint.example/w?k1=' + K1_A + '&amount=21000&c=' + 'ab'.repeat(65),
      amountMsat: 5000,
      signature: null,
      expect: 'https://mint.example/w?amount=5000',
      why: 'a device-backed note keeps the URL template but never the secret'
    },
    {
      url: 'https://mint.example/w?k1=' + K1_A + '&amount=21000',
      amountMsat: 21000,
      signature: part2Certificates[1].cs1,
      expect: 'https://mint.example/w?c=' + part2Certificates[1].cs1,
      why: 'a secret-free mirror also avoids duplicating the amount already encoded in cs1'
    }
  ]
}

// ---- vectors: mint fees --------------------------------------------------

const meta = entries => JSON.stringify(entries)

// The normative formula, straight from the LUD-25 text (luds 67fbf61):
//   credit = amount - base_msat - floor(amount * ppm / 1_000_000)
// in whole millisatoshis, refused as "insufficient value" below 1000 msat.
//
// The proportional term is split rather than computed as (g * ppm) / 1e6,
// because that product overflows 64-bit unsigned at realistic amounts: 21M
// BTC is 2.1e15 msat, and 2.1e15 * 999_999 is about 2.1e21, well past
// 1.8e19. Splitting keeps both halves small: the quotient half reaches at
// most 2.1e15, the remainder half at most 1e12. Implementations in Go and
// Rust that multiply naively pass every small vector and then silently
// mangle a large one, which is exactly what the large case below catches.
const proportional = (g, ppm) =>
  Math.floor(g / 1e6) * ppm + Math.floor(((g % 1e6) * ppm) / 1e6)

const applyFee = (g, f) => g - f.baseFeeMsat - proportional(g, f.feePpm)

// The inverse: the SMALLEST gross amount that credits at least `net`.
//
// applyFee is non-decreasing in gross and grows by 0 or 1 per msat, since
// ppm < 1_000_000, so the minimal such gross exists, credits exactly net,
// and binary search finds it. The obvious alternative - estimate linearly,
// then walk one msat at a time - is unbounded at the edge: for a 99.9999%
// fee the walk is around a million steps, so any sane guard trips and
// returns a non-minimal answer. A SERVICE can advertise such a fee, so the
// walk is a hostile-input hazard as well as an accuracy one.
const grossUpFee = (net, f) => {
  if (net <= 0) return 0
  let hi = net + f.baseFeeMsat
  while (applyFee(hi, f) < net) hi *= 2
  let lo = 0
  while (lo < hi) {
    const mid = Math.floor((lo + hi) / 2)
    if (applyFee(mid, f) >= net) hi = mid
    else lo = mid + 1
  }
  return lo
}

const FEE_A = {baseFeeMsat: 1000, feePpm: 2000}
const FEE_FREE = {baseFeeMsat: 0, feePpm: 0}
const FEE_FLAT = {baseFeeMsat: 2000, feePpm: 0}
const FEE_TINY = {baseFeeMsat: 0, feePpm: 1}
const FEE_PCT = {baseFeeMsat: 0, feePpm: 10000}
const FEE_HOSTILE = {baseFeeMsat: 0, feePpm: 999999}
// where a credit rounded to whole satoshis and a whole-msat one differ
const FEE_SAT_TRAP = {baseFeeMsat: 1000, feePpm: 1000}

const MIN_CREDIT_MSAT = 1000
const applyCase = (grossMsat, fee, why) => {
  const credit = applyFee(grossMsat, fee)
  return {grossMsat, fee, ...(credit < MIN_CREDIT_MSAT ? {error: 'insufficient value'} : {expect: credit}), ...(why ? {why} : {})}
}

const grossUpCase = (netMsat, fee, why) => ({
  netMsat,
  fee,
  expect: grossUpFee(netMsat, fee),
  ...(why ? {why} : {})
})

const fees = {
  version: VERSION,
  spec: SPEC,
  description:
    'Mint fees (LUD-25, luds 3751008 to 67fbf61). A SERVICE MUST advertise lnurlcash.fees = {"base_msat": integer, "ppm": integer} in its mint payRequest and its withdrawRequest, the same in both, and quotes with every mint invoice lnurlcash.credit, what the note will be worth: at least what fees give, never less. Value pays only on its way in: swaps are free, and a melt pays exactly the note\'s value. parse reads a response\'s lnurlcash object as a WALLET does, to {baseFeeMsat, feePpm} or null where fees is missing or not two non-negative safe integers, ppm under a million; there is no metadata token any more.',
  formula: {
    apply: 'gross - base_msat - floor(gross * ppm / 1_000_000), in whole millisatoshis; refused as "insufficient value" below 1000 msat (luds 67fbf61)',
    grossUp: 'the smallest gross for which apply(gross) >= net, which credits exactly net',
    quote: "SERVICE MAY quote a credit above apply(gross), never below; the quote is what the note is worth",
    overflowWarning:
      'compute the proportional term as floor(gross/1e6)*ppm + floor((gross%1e6)*ppm/1e6). A direct gross*ppm overflows 64-bit unsigned at realistic amounts (2.1e15 msat is 21M BTC; times 999999 ppm is ~2.1e21, past the 1.8e19 limit).',
    minimality:
      'grossUp must return the exact minimum. A linear estimate followed by a one-msat walk is unbounded for a near-100% fee - about a million steps at 999999 ppm - so any guard on that walk yields a non-minimal answer on input a hostile SERVICE can choose. Use binary search: apply is non-decreasing with steps of 0 or 1.'
  },
  parse: [
    {lnurlcash: {fees: {base_msat: 1000, ppm: 2000}}, expect: FEE_A},
    {lnurlcash: {fees: {base_msat: 0, ppm: 0}}, expect: FEE_FREE, why: 'an explicit zero fee: minting is free'},
    {lnurlcash: {fees: {base_msat: 500, ppm: 0}}, expect: {baseFeeMsat: 500, feePpm: 0}, why: 'a base fee in whole millisatoshis (luds 67fbf61); it no longer has to be whole satoshis'},
    {lnurlcash: {fees: {base_msat: 1000, ppm: 2000, flat_msat: 5}}, expect: FEE_A, why: 'a WALLET ignores keys it does not know'},
    {lnurlcash: {withdrawLink: 'https://mint.example/w'}, expect: null, why: 'no fees: a SERVICE MUST advertise them'},
    {lnurlcash: {fees: null}, expect: null},
    {lnurlcash: {fees: {base_msat: 1000}}, expect: null, why: 'both components are required'},
    {lnurlcash: {fees: {base_msat: '1000', ppm: 2000}}, expect: null, why: 'numbers, not strings'},
    {lnurlcash: {fees: {base_msat: 1000.5, ppm: 2000}}, expect: null, why: 'whole millisatoshis'},
    {lnurlcash: {fees: {base_msat: -1, ppm: 2000}}, expect: null, why: 'negative components are not a valid advertisement'},
    {
      lnurlcash: {fees: {base_msat: 0, ppm: 1000000}},
      expect: null,
      why: 'a fee of 100% or more can never credit anything, and would make a naive gross-up walk hang'
    },
    {
      lnurlcash: {fees: {base_msat: 2 ** 53, ppm: 0}},
      expect: null,
      why: 'past 2^53 an integer loses precision in most languages - refuse rather than estimate with a mangled fee'
    },
    {lnurlcash: null, expect: null, why: 'no lnurlcash object: not a mint'}
  ],
  apply: [
    applyCase(100000, FEE_A),
    applyCase(100000, FEE_FREE),
    applyCase(1000, FEE_FLAT, 'below 1000 msat: refused before an invoice exists'),
    applyCase(1999, {baseFeeMsat: 1000, feePpm: 0}, 'credits 999 msat: insufficient value'),
    applyCase(2000, {baseFeeMsat: 1000, feePpm: 0}, 'credits exactly 1000 msat, the smallest note'),
    applyCase(1001, FEE_TINY, 'the proportional part floors to zero'),
    applyCase(2000000, FEE_TINY),
    applyCase(21000, FEE_PCT),
    applyCase(
      2100000000000000,
      FEE_HOSTILE,
      '21M BTC in msat at a 99.9999% fee: a naive gross*ppm multiply overflows 64-bit unsigned here and produces a wrong answer'
    ),
    applyCase(
      2100000000000000,
      FEE_TINY,
      'same magnitude, ordinary fee - still past the naive-multiply limit'
    ),
    applyCase(
      500000,
      FEE_SAT_TRAP,
      'credits 498500 msat: whole millisatoshis since luds 67fbf61. An implementation still rounding to whole satoshis, as fd80cdd had it, quotes 498000 and falls below what its fees promise'
    )
  ],
  grossUp: [
    grossUpCase(98800, FEE_A),
    grossUpCase(100000, FEE_FREE),
    grossUpCase(1000, {baseFeeMsat: 1000, feePpm: 0}),
    grossUpCase(10000, FEE_PCT),
    grossUpCase(21000, FEE_A),
    grossUpCase(
      1000,
      FEE_HOSTILE,
      'a 99.9999% fee: the answer is far below the linear estimate, so an estimate-then-walk implementation returns a non-minimal gross unless its guard is around a million steps'
    ),
    grossUpCase(1000000, FEE_HOSTILE),
    grossUpCase(1501, FEE_SAT_TRAP, 'a net that is no whole satoshi'),
    grossUpCase(0, FEE_A, 'nothing to gross up')
  ],
  grossUpRoundTrip: {
    note: 'for every fee and net amount below, apply(grossUp(net, fee), fee) must be exactly net, and apply(grossUp(net, fee) - 1, fee) strictly less than net - that is, the result is the true minimum, not merely sufficient',
    fees: [FEE_FREE, {baseFeeMsat: 1000, feePpm: 0}, {baseFeeMsat: 0, feePpm: 2000}, FEE_A, FEE_HOSTILE, FEE_TINY, {baseFeeMsat: 1, feePpm: 0}],
    netAmountsMsat: [1000, 1001, 1999, 21000, 100000, 1000000, 123456789]
  },
  formatPercent: [
    {ppm: 2000, expect: '0.2'},
    {ppm: 10000, expect: '1'},
    {ppm: 1, expect: '0.0001'},
    {ppm: 0, expect: '0'},
    {ppm: 999999, expect: '99.9999'},
    {ppm: 12345, expect: '1.2345'}
  ]
}

// ---- vectors: bolt11 -----------------------------------------------------

const bolt11 = {
  version: VERSION,
  spec: 'BOLT-11',
  description:
    'Only what a WALLET needs to bind a SERVICE response to the payment it asked for: the amount out of the human-readable part, a loose shape check, and case-insensitive equality. No full TLV decode is required.',
  decodeAmountMsat: [
    {pr: 'lnbc210n1pjqrstuvwxyz', expect: 21000},
    {pr: 'lnbc1u1pjqrstuvwxyz', expect: 100000},
    {pr: 'lnbc1m1pjqrstuvwxyz', expect: 100000000},
    {pr: 'lnbc10p1pjqrstuvwxyz', expect: 1},
    {pr: 'lnbc1pjqrstuvwxyz', expect: null, why: 'amountless invoice'},
    {pr: 'lntb210n1pjqrstuvwxyz', expect: 21000, why: 'testnet prefix'},
    {pr: 'lnbcrt210n1pjqrstuvwxyz', expect: 21000, why: 'regtest prefix'},
    {pr: 'LNBC210N1PJQRSTUVWXYZ', expect: 21000, why: 'bech32 is case-insensitive'},
    {pr: 'lnbc1p1pjqrstuvwxyz', expect: null, why: '1 pico-BTC is 0.1 msat - not an integer number of msat'},
    {pr: 'not an invoice', expect: null},
    {pr: '', expect: null},
    {pr: 'lnurl1dp68gurn8ghj7', expect: null, why: 'an LNURL is not an invoice'}
  ],
  isInvoice: [
    {pr: 'lnbc210n1pjqrstuvwxyz', expect: true},
    {pr: 'lnbc1pjqrstuvwxyz', expect: true},
    {pr: 'lntb1pjqrstuvwxyz', expect: true},
    {pr: 'lnurl1dp68gurn8ghj7', expect: false, why: 'must not match a bech32 LNURL'},
    {pr: 'lnbc', expect: false},
    {pr: '', expect: false}
  ],
  sameInvoice: [
    {a: 'lnbc210n1pjq', b: 'LNBC210N1PJQ', expect: true},
    {a: ' lnbc210n1pjq ', b: 'lnbc210n1pjq', expect: true},
    {a: 'lnbc210n1pjq', b: 'lnbc220n1pjq', expect: false}
  ],
  isPreimage: [
    {value: K1_A, expect: true},
    {value: K1_A.toUpperCase(), expect: true},
    {value: 'z'.repeat(64), expect: false},
    {value: 'ab'.repeat(31), expect: false, why: '31 bytes'},
    {value: '', expect: false}
  ]
}

// ---- vectors: callback requests ------------------------------------------

const CB = 'https://mint.example/w/cb'
const PAY_LINK = 'https://mint.example/.well-known/lnurlp/mint'

// A fourth bearer secret, so a swap's outputs never name an input.
const K1_D = '0e'.repeat(32)

const callbacks = {
  version: VERSION,
  spec: SPEC,
  description:
    "The callback (luds bea9255). A melt is LUD-03's GET: exactly one k1 and a pr, in the query string. A swap is a POST to the callback URL as given, application/x-www-form-urlencoded, its parameters in the body so its spends stay out of the URL: every k1 to burn, a p for every resulting note, and exactly one fewer amount than p, in order - each p but the last is worth its amount, the last the rest. A p names a note whose spend the WALLET generates - here by a bearer note's hex h - so the SERVICE never sees one. A swap with as many p as k1 is a rotate, with fewer a merge, with more a split. Only the order among the k1, among the p and among the amounts matters, not how they interleave; expectBody is one valid serialisation, and implementations should compare parsed parameters, honouring repeats.",
  cases: [
    {
      name: 'melt',
      op: 'melt',
      method: 'GET',
      callback: CB,
      params: {k1: [K1_A], pr: 'lnbc210n1pjqrstuvwxyz'},
      expectQuery: [['k1', K1_A], ['pr', 'lnbc210n1pjqrstuvwxyz']]
    },
    {
      name: 'rotate',
      op: 'rotate',
      method: 'POST',
      callback: CB,
      params: {k1: [K1_A], p: [noteId(K1_B)], amountsMsat: []},
      expectBody: [['k1', K1_A], ['p', noteId(K1_B)]]
    },
    {
      name: 'split one note',
      op: 'split',
      method: 'POST',
      callback: CB,
      params: {k1: [K1_A], p: [noteId(K1_B), noteId(K1_C)], amountsMsat: [5000]},
      expectBody: [['k1', K1_A], ['p', noteId(K1_B)], ['amount', '5000'], ['p', noteId(K1_C)]]
    },
    {
      name: 'split one note in three, at whole millisatoshis',
      op: 'split',
      method: 'POST',
      callback: CB,
      params: {k1: [K1_A], p: [noteId(K1_B), noteId(K1_C), noteId(K1_D)], amountsMsat: [5001, 999]},
      expectBody: [['k1', K1_A], ['p', noteId(K1_B)], ['amount', '5001'], ['p', noteId(K1_C)], ['amount', '999'], ['p', noteId(K1_D)]],
      why: 'any number of p; amounts are whole millisatoshis (luds 67fbf61), and only the last p must come to at least 1000 msat'
    },
    {
      name: 'split several notes at once',
      op: 'split',
      method: 'POST',
      callback: CB,
      params: {k1: [K1_A, K1_B], p: [noteId(K1_C), noteId(K1_D), noteId('0d'.repeat(32))], amountsMsat: [5000, 2000]},
      expectBody: [['k1', K1_A], ['k1', K1_B], ['p', noteId(K1_C)], ['amount', '5000'], ['p', noteId(K1_D)], ['amount', '2000'], ['p', noteId('0d'.repeat(32))]],
      why: 'one swap burns any number of k1 and mints any number of p - no prior merge required'
    },
    {
      name: 'merge',
      op: 'merge',
      method: 'POST',
      callback: CB,
      params: {k1: [K1_A, K1_B, K1_C], p: [noteId(K1_D)], amountsMsat: []},
      expectBody: [['k1', K1_A], ['k1', K1_B], ['k1', K1_C], ['p', noteId(K1_D)]],
      why: 'k1 repeats rather than being comma-joined: append, never set'
    },
    {
      name: 'a callback that already carries query parameters',
      op: 'rotate',
      method: 'POST',
      callback: 'https://mint.example/w/cb?token=abc',
      params: {k1: [K1_A], p: [noteId(K1_B)], amountsMsat: []},
      expectQuery: [['token', 'abc']],
      expectBody: [['k1', K1_A], ['p', noteId(K1_B)]],
      why: 'a swap is POSTed to the callback URL as given, its own parameters in the body'
    },
    {
      name: 'a melt at a callback that already carries query parameters',
      op: 'melt',
      method: 'GET',
      callback: 'https://mint.example/w/cb?token=abc',
      params: {k1: [K1_A], pr: 'lnbc210n1pjq'},
      expectQuery: [['token', 'abc'], ['k1', K1_A], ['pr', 'lnbc210n1pjq']],
      why: 'existing parameters must be preserved, not overwritten'
    }
  ],
  rejected: [
    {
      name: 'melt with several k1',
      op: 'melt',
      method: 'GET',
      params: {k1: [K1_A, K1_B], pr: 'lnbc210n1pjq'},
      why: 'a melt spends exactly one k1. Merge first, then melt.'
    },
    {
      name: 'a swap sent by GET',
      op: 'rotate',
      method: 'GET',
      params: {k1: [K1_A], p: [noteId(K1_B)], amountsMsat: []},
      why: 'a GET without pr is refused: a swap is a POST, so its spends stay out of the URL (luds bea9255)'
    },
    {
      name: 'a melt sent by POST',
      op: 'melt',
      method: 'POST',
      params: {k1: [K1_A], pr: 'lnbc210n1pjq'},
      why: "a POST with pr is refused: a melt is LUD-03's GET"
    },
    {
      name: 'a swap without p',
      op: 'rotate',
      method: 'POST',
      params: {k1: [K1_A], p: [], amountsMsat: []},
      why: 'a swap carries at least one p - a SERVICE must never generate the resulting note'
    },
    {
      name: 'as many amounts as p',
      op: 'split',
      method: 'POST',
      params: {k1: [K1_A], p: [noteId(K1_B), noteId(K1_C)], amountsMsat: [5000, 5000]},
      why: 'exactly one fewer amount than p: the last p takes the rest'
    },
    {
      name: 'two p and no amount',
      op: 'split',
      method: 'POST',
      params: {k1: [K1_A], p: [noteId(K1_B), noteId(K1_C)], amountsMsat: []},
      why: 'exactly one fewer amount than p'
    },
    {
      name: 'an amount of 0',
      op: 'split',
      method: 'POST',
      params: {k1: [K1_A], p: [noteId(K1_B), noteId(K1_C)], amountsMsat: [0]},
      why: 'each amount is a positive whole number of millisatoshis'
    },
    {
      name: 'two p naming one note',
      op: 'split',
      method: 'POST',
      params: {k1: [K1_A], p: [noteId(K1_B), bech32mOf('cp', bearerNoteOf(hexToBytes(K1_B)).Q)], amountsMsat: [5000]},
      why: 'notes are compared by the Q they decode to: a bearer note\'s hex h and its cp1 are one note'
    },
    {
      name: 'no k1 at all',
      op: 'rotate',
      method: 'POST',
      params: {k1: [], p: [noteId(K1_B)], amountsMsat: []},
      why: 'nothing to burn'
    }
  ]
}

// ---- vectors: responses --------------------------------------------------

// Opaque, well-formed cs1 strings: a classifier reads only their presence.
const CS1_A = bech32mOf('cs210n', hexToBytes('ab'.repeat(69)))
const CS1_B = bech32mOf('cs210n', hexToBytes('cd'.repeat(69)))

const responses = {
  version: VERSION,
  spec: SPEC,
  description:
    'Classifying a SERVICE response. The distinction that matters for funds is definitive-rejection versus ambiguous-outcome: a parsed {"status":"ERROR"} means the request was processed and refused, while a transport failure, an unparseable body, or a 200 that does not confirm means the mutation MAY have landed - and for a swap the WALLET-generated spends are then the only copy of the outputs, so they must ride the error rather than be discarded. A confirmed swap missing a certificate is its own outcome: it definitely landed, so the spends matter more than ever. A swap answers {"status": "OK", "c": [cs1, ...]}, the i-th certificate for the i-th p (luds 3751008). `op` says which call each case is driven through - a melt is the one mutation with no certificate to return.',
  outcomes: {
    ok: 'the operation is confirmed',
    unverifiable: 'the swap is confirmed but an output came back without its cs1 certificate, which a SERVICE MUST return, one per p, a bearer note included. The note EXISTS at the output the WALLET disclosed, so keep its spend even while reporting the missing proof',
    pending: 'this k1 has another operation in flight (a melt); retry shortly',
    spent: 'the SERVICE is authoritative that the note is already burned; a holder may lock it as spent',
    unknown: 'the SERVICE does not recognise this note; surface it, do not silently lock it',
    error: 'definitively rejected for some other stated reason',
    ambiguous: 'the outcome is not known - preserve any fresh secrets'
  },
  cases: [
    {
      name: 'success without a certificate',
      op: 'mutation',
      http: 200,
      body: {status: 'OK'},
      expect: 'unverifiable',
      why: 'every output is owed a cs1 certificate in c, a bearer note included; without one the note it names cannot be verified offline. The note exists at the output the WALLET disclosed'
    },
    {
      name: 'success with its certificate',
      op: 'mutation',
      http: 200,
      body: {status: 'OK', c: [CS1_A]},
      expect: 'ok',
      certificates: [CS1_A]
    },
    {
      name: 'split success with both certificates',
      op: 'split',
      http: 200,
      body: {status: 'OK', c: [CS1_A, CS1_B]},
      expect: 'ok',
      certificates: [CS1_A, CS1_B]
    },
    {
      name: 'a split that certifies only its first output',
      op: 'split',
      http: 200,
      body: {status: 'OK', c: [CS1_A]},
      expect: 'unverifiable',
      why: 'c holds one certificate per p, in order; the last p is not a lesser note'
    },
    {
      name: 'a certificate as a bare string',
      op: 'mutation',
      http: 200,
      body: {status: 'OK', c: CS1_A},
      expect: 'unverifiable',
      why: 'c is an array since luds 3751008; a bare string is the shape before it, and certifies nothing a current WALLET reads. The note exists regardless'
    },
    {
      name: 'a split certified in c and c2',
      op: 'split',
      http: 200,
      body: {status: 'OK', c: CS1_A, c2: CS1_B},
      expect: 'unverifiable',
      why: 'the c and c2 of a split before luds bea9255: the swap landed, but neither certificate is where a WALLET looks'
    },
    {
      name: 'melt success with its verify',
      op: 'melt',
      http: 200,
      body: {status: 'OK', verify: 'https://mint.example/verify/9c0b1f5e2d7a4c38b6e1d0f2a7c5e9b3'},
      expect: 'ok',
      why: 'OK on a melt means the payment is in flight, NOT that the note is confirmed spent. A melt mints nothing, so it has no signature to return; it carries LUD-21 verify (luds fd80cdd), which the WALLET follows to settled or Not found instead of repeating its spend'
    },
    {
      name: 'melt success with an echoed pr',
      op: 'melt',
      http: 200,
      body: {status: 'OK', pr: 'lnbc210n1pjq', verify: 'https://mint.example/verify/9c0b1f5e2d7a4c38b6e1d0f2a7c5e9b3'},
      expect: 'ok',
      why: 'an echoed pr is harmless and ignored'
    },
    {
      name: 'melt success without verify',
      op: 'melt',
      http: 200,
      body: {status: 'OK'},
      expect: 'ok',
      why: 'a melt MUST carry verify, but the OK still confirms the melt was accepted: the payment is in flight either way. Reading it as an error would have the holder retry a melt that landed; the WALLET has to follow it with the informational GET instead'
    },
    {
      name: 'pending',
      op: 'mutation',
      http: 200,
      body: {status: 'ERROR', reason: 'pending'},
      expect: 'pending',
      why: 'the exact reason LUD-25 fixes for a pending Q: mid-melt, or named by an open mint invoice'
    },
    {
      name: 'already in use',
      op: 'mutation',
      http: 200,
      body: {status: 'ERROR', reason: 'already in use'},
      expect: 'spent',
      why: 'the exact reason LUD-25 fixes for a spend that opens a burned note at the callback, or a p naming an outstanding or burned one'
    },
    {
      name: 'unknown note',
      op: 'mutation',
      http: 200,
      body: {status: 'ERROR', reason: 'unknown note'},
      expect: 'unknown',
      why: 'the exact reason LUD-25 fixes for a note the SERVICE never credited (luds fd80cdd)'
    },
    {
      name: 'already spent, older wording',
      op: 'mutation',
      http: 200,
      body: {status: 'ERROR', reason: 'Note already spent.'},
      expect: 'spent'
    },
    {
      name: 'unknown note, older wording',
      op: 'mutation',
      http: 200,
      body: {status: 'ERROR', reason: 'Unknown note.'},
      expect: 'unknown'
    },
    {
      name: 'not found wording',
      op: 'mutation',
      http: 200,
      body: {status: 'ERROR', reason: 'k1 not found'},
      expect: 'unknown'
    },
    {
      name: 'ambiguous callback wording is treated as spent',
      op: 'mutation',
      http: 200,
      body: {status: 'ERROR', reason: 'Invalid or already spent k1.'},
      expect: 'spent',
      why: 'an atomic multi-k1 callback cannot say which k1 failed; the spent reading is the safe one'
    },
    {
      name: 'some other refusal',
      op: 'mutation',
      http: 200,
      body: {status: 'ERROR', reason: 'This mint is sunsetting - splits are disabled.'},
      expect: 'error'
    },
    {
      name: 'insufficient value',
      op: 'split',
      http: 200,
      body: {status: 'ERROR', reason: 'insufficient value'},
      expect: 'error',
      why: 'the last p would be worth less than 1000 msat; nothing was burned'
    },
    {
      name: 'rate limited',
      op: 'mutation',
      http: 200,
      body: {status: 'ERROR', reason: 'rate limited'},
      expect: 'error',
      why: 'any request of LUD-25 or LUD-26 MAY be answered "rate limited", changing no state: retry later'
    },
    {
      name: 'error with no reason',
      op: 'mutation',
      http: 200,
      body: {status: 'ERROR'},
      expect: 'error'
    },
    {
      name: '200 with neither OK nor ERROR',
      op: 'mutation',
      http: 200,
      body: {something: 'else'},
      expect: 'ambiguous',
      why: 'the mutation was not confirmed and may still have landed'
    },
    {
      name: 'unparseable body',
      op: 'mutation',
      http: 200,
      bodyRaw: 'not json at all',
      expect: 'ambiguous'
    },
    {
      name: 'server error',
      op: 'mutation',
      http: 500,
      bodyRaw: 'upstream failure',
      expect: 'ambiguous'
    },
    {
      name: 'transport failure',
      op: 'mutation',
      transportError: true,
      expect: 'ambiguous'
    },
    {
      name: 'timeout',
      op: 'mutation',
      timeout: true,
      expect: 'ambiguous'
    }
  ]
}

// ---- vectors: withdrawRequest info ---------------------------------------

// A withdrawRequest for a note: LUD-25's fields in one lnurlcash object
// (luds 3751008).
const FEES_A = {base_msat: 1000, ppm: 2000}
const noteInfo = (fields = {}, cash = {}) => ({
  tag: 'withdrawRequest',
  callback: CB,
  k1: K1_A,
  minWithdrawable: 21000,
  maxWithdrawable: 21000,
  payLink: PAY_LINK,
  ...fields,
  lnurlcash: {mintPubkey: MINT_PUB, fees: FEES_A, ...cash}
})

const withdrawInfo = {
  version: VERSION,
  spec: 'LUD-03, LUD-19, LUD-25',
  description:
    "The informational GET on a note. Never burns, swaps or alters it. maxWithdrawable is the ONLY authoritative statement of what a note is worth - the URL's own `amount` is a claim and the SERVICE ignores it here. The response's k1 MUST be the spend queried, echoed, never a derived or opaque id. It MUST carry LUD-19 payLink to the mint payRequest and a lnurlcash object (luds 3751008) with mintPubkey and fees, the same fees the mint payRequest advertises, and the certificate c of an outstanding note. A withdrawRequest that carries lnurlcash is a note, and a WALLET refuses it as payment unless lnurlcash.c verifies against lnurlcash.mintPubkey; one without lnurlcash is an ordinary LUD-03 voucher. A burned or pending note answers worth 0 with no certificate. A WALLET looks a note up by ?p= and never sends ?k1= here (luds 97584d0); a SERVICE answers both.",
  queriedUrl: 'https://mint.example/w?k1=' + K1_A + '&amount=99999&c=' + 'ab'.repeat(69),
  requestMustNotSend: ['c'],
  requestMustSendUnchanged: ['k1'],
  accepted: [
    {name: 'minimal valid', body: noteInfo({minWithdrawable: 0}), maxWithdrawable: 21000},
    {name: 'minWithdrawable omitted', body: (({minWithdrawable, ...rest}) => rest)(noteInfo()), maxWithdrawable: 21000},
    {
      name: 'a value with a msat remainder',
      body: noteInfo({minWithdrawable: 21000, maxWithdrawable: 21500}),
      maxWithdrawable: 21500,
      why: 'minWithdrawable is the value rounded down to whole satoshis, so a WALLET that invoices only in whole sats can melt (luds b071263)'
    },
    {
      name: 'echoed k1 in a different casing',
      body: noteInfo({k1: K1_A.toUpperCase()}),
      maxWithdrawable: 21000,
      why: 'k1 is bytes; casing carries no meaning'
    },
    {
      name: 'mintPubkey in a different casing',
      body: noteInfo({}, {mintPubkey: MINT_PUB.toUpperCase()}),
      maxWithdrawable: 21000,
      why: 'hex is read in any case (luds fda194d)'
    },
    {
      name: 'a lnurlcash key the WALLET does not know',
      body: noteInfo({}, {expires: 1800000000}),
      maxWithdrawable: 21000,
      why: 'a WALLET MUST ignore keys in lnurlcash that it does not know'
    },
    {
      name: 'a burned or pending note',
      body: noteInfo({minWithdrawable: 0, maxWithdrawable: 0}),
      maxWithdrawable: 0,
      why: 'a burned note, and a pending one (mid-melt, or named by an open mint invoice), answers the informational GET worth 0 with no c, as LUD-03 allows, never as an error'
    }
  ],
  rejected: [
    {name: 'wrong tag', body: noteInfo({tag: 'payRequest'})},
    {name: 'no callback', body: (({callback, ...rest}) => rest)(noteInfo())},
    {name: 'no k1', body: (({k1, ...rest}) => rest)(noteInfo())},
    {name: 'no maxWithdrawable', body: (({maxWithdrawable, ...rest}) => rest)(noteInfo())},
    {name: 'maxWithdrawable is a string', body: noteInfo({maxWithdrawable: '21000'})},
    {name: 'negative maxWithdrawable', body: noteInfo({minWithdrawable: 0, maxWithdrawable: -1})},
    {name: 'fractional maxWithdrawable', body: noteInfo({minWithdrawable: 0, maxWithdrawable: 21000.5}), why: 'msat are integers'},
    {
      name: 'maxWithdrawable past 2^63',
      body: noteInfo({minWithdrawable: 0, maxWithdrawable: 2 ** 64}),
      why: 'no common integer type holds it and a double rounds it - refuse rather than guess the amount'
    },
    {name: 'minWithdrawable above maxWithdrawable', body: noteInfo({minWithdrawable: 30000})},
    {
      name: 'echoed a different k1 than queried',
      body: noteInfo({k1: K1_B}),
      why: 'the response k1 is the spend queried. A SERVICE returning something else is non-compliant, or the note was swapped by someone else'
    },
    {
      name: 'no payLink',
      body: (({payLink, ...rest}) => rest)(noteInfo()),
      why: 'the response MUST carry LUD-19 payLink to the mint payRequest'
    },
    {
      name: 'no lnurlcash object',
      body: (({lnurlcash, ...rest}) => rest)(noteInfo()),
      why: 'without lnurlcash it is an ordinary LUD-03 voucher, and a WALLET MUST NOT treat it as a note'
    },
    {
      name: 'mintPubkey and c at the top level',
      body: (({lnurlcash, ...rest}) => ({...rest, mintPubkey: MINT_PUB}))(noteInfo()),
      why: 'the shape before luds 3751008: a current WALLET finds no lnurlcash object, so no note'
    },
    {
      name: 'no mintPubkey',
      body: noteInfo({}, {mintPubkey: undefined}),
      why: 'offline verification is mandatory: without the key a certificate verifies against nothing'
    },
    {
      name: 'mintPubkey that is not a compressed secp256k1 key',
      body: noteInfo({}, {mintPubkey: MINT_PUB.slice(2)}),
      why: 'an x-only key, a node URI or a truncated hex string verifies nothing'
    },
    {
      name: 'no fees',
      body: noteInfo({}, {fees: undefined}),
      why: "a SERVICE MUST advertise fees in its withdrawRequest, the same as its mint payRequest's, so a WALLET melting sees the routing budget it is owed (luds cbe3ffb)"
    }
  ]
}

// ---- vectors: payRequest -------------------------------------------------

// A mint payRequest: a lnurlcash object and a commentAllowed of at least 64
// (luds 3751008).
const mintPay = ({cash = {}, ...fields} = {}) => ({
  tag: 'payRequest',
  callback: 'https://mint.example/p/cb',
  minSendable: 1000,
  maxSendable: 100000000,
  metadata: meta([['text/plain', 'Mint a note at mint.example'], ['text/identifier', 'mint@mint.example']]),
  commentAllowed: 64,
  ...fields,
  lnurlcash: {withdrawLink: 'https://mint.example/w', mintPubkey: MINT_PUB, fees: FEES_A, ...cash}
})
const FEE_A_READ = {baseFeeMsat: 1000, feePpm: 2000}

const payRequest = {
  version: VERSION,
  spec: 'LUD-06, LUD-11, LUD-12, LUD-16, LUD-21, LUD-25, LUD-26',
  description:
    "Minting. A LUD-06 payRequest carrying a lnurlcash object and a commentAllowed of at least 64 is a mint payRequest (luds 3751008): lnurlcash.withdrawLink is the https:// URL of the withdraw endpoint (a WALLET also accepts LUD-17's lnurlw://), lnurlcash.mintPubkey the key its certificates verify against, and lnurlcash.fees {base_msat, ppm} what a mint credits. Before paying, the WALLET names the note it buys with comment = cp1<Q>, or a bearer note's hex h; the SERVICE refuses a missing or malformed comment, and one naming a used Q, before issuing an invoice. Every mint invoice quotes lnurlcash.credit, what the note will be worth - at least what fees give. A payRequest carrying lnurlcash without commentAllowed is a LUD-26 Lightning Address, which mints into its share and is no mint payRequest. The payment preimage is settlement proof, never the note's spend.",
  accepted: [
    {
      name: 'a mint payRequest',
      body: mintPay(),
      mintPayRequest: true,
      withdrawLink: 'https://mint.example/w',
      commentAllowed: 64,
      mintFee: FEE_A_READ
    },
    {
      name: 'withdrawLink in its lnurlw:// form',
      body: mintPay({cash: {withdrawLink: 'lnurlw://mint.example/w'}}),
      mintPayRequest: true,
      withdrawLink: 'lnurlw://mint.example/w',
      commentAllowed: 64,
      mintFee: FEE_A_READ,
      why: 'withdrawLink is the https:// URL since luds fd80cdd, but a WALLET SHOULD still accept LUD-17\'s lnurlw:// and resolve it through the same LUD-17 rule as any other input'
    },
    {
      name: 'withdrawLink on an onion service',
      body: mintPay({
        callback: 'http://mintmintmintmintmintmintmintmintmintmintmintmintmintmi.onion/p/cb',
        cash: {withdrawLink: 'http://mintmintmintmintmintmintmintmintmintmintmintmintmintmi.onion/w'}
      }),
      mintPayRequest: true,
      withdrawLink: 'http://mintmintmintmintmintmintmintmintmintmintmintmintmintmi.onion/w',
      commentAllowed: 64,
      mintFee: FEE_A_READ,
      why: 'http:// only for an onion service'
    },
    {
      name: 'a free mint',
      body: mintPay({cash: {fees: {base_msat: 0, ppm: 0}}}),
      mintPayRequest: true,
      withdrawLink: 'https://mint.example/w',
      commentAllowed: 64,
      mintFee: {baseFeeMsat: 0, feePpm: 0}
    },
    {
      name: 'a LUD-26 Lightning Address',
      body: (({commentAllowed, ...rest}) => ({
        ...rest,
        callback: 'https://mint.example/lnurlp/alice/cb',
        metadata: meta([['text/plain', 'Pay alice@mint.example'], ['text/identifier', 'alice@mint.example']])
      }))(mintPay()),
      mintPayRequest: false,
      withdrawLink: 'https://mint.example/w',
      mintFee: FEE_A_READ,
      why: 'the same lnurlcash object as the mint payRequest and no commentAllowed: it mints into its share, so a WALLET MUST NOT attach a cp1 or h to it, and an internal transfer goes to its callback'
    },
    {
      name: 'an ordinary payRequest with no minting',
      body: {
        tag: 'payRequest',
        callback: 'https://mint.example/p/cb',
        minSendable: 1000,
        maxSendable: 100000000,
        metadata: meta([['text/plain', 'not a mint']])
      },
      mintPayRequest: false,
      withdrawLink: null,
      mintFee: null
    }
  ],
  rejected: [
    {name: 'wrong tag', body: {tag: 'withdrawRequest', callback: 'https://mint.example/p/cb'}},
    {name: 'no callback', body: {tag: 'payRequest', minSendable: 1000, maxSendable: 1000}},
    {
      name: 'lnurlcash with a commentAllowed too short to name a note',
      body: mintPay({commentAllowed: 32}),
      why: 'a mint payRequest needs a commentAllowed of at least 64; a Lightning Address sets none'
    },
    {
      name: 'a mint payRequest without mintPubkey',
      body: mintPay({cash: {mintPubkey: undefined}}),
      why: 'a SERVICE MUST publish lnurlcash.mintPubkey, so a WALLET knows the key before it pays'
    },
    {
      name: 'a mint payRequest without fees',
      body: mintPay({cash: {fees: undefined}}),
      why: 'a SERVICE MUST advertise lnurlcash.fees, so a WALLET knows what a mint credits before it asks for an invoice'
    },
    {
      name: 'a mint payRequest without withdrawLink',
      body: mintPay({cash: {withdrawLink: undefined}}),
      why: 'a WALLET cannot tell where the notes it mints are redeemed'
    },
    {
      name: 'the fields at the top level',
      body: (({lnurlcash, ...rest}) => ({
        ...rest,
        metadata: meta([['text/plain', 'a mint'], ['text/plain', 'Mint fees: 1000,2000']]),
        withdrawLink: 'https://mint.example/w',
        mintPubkey: MINT_PUB
      }))(mintPay()),
      why: 'the shape before luds 3751008, with the retired Mint fees token: a current WALLET finds no lnurlcash object, so no mint'
    }
  ],
  mintCallback: {
    accepted: [
      {
        name: 'the WALLET names its bearer note by its hex h',
        amountMsat: 21000,
        comment: noteId(K1_A),
        result: 'invoice',
        noteId: noteId(K1_A),
        bearerK1: K1_A,
        paymentPreimageIsBearerK1: false
      },
      {
        name: 'the WALLET names a key-path note by its cp1',
        amountMsat: 21000,
        comment: part2.branches[0].accounts[0].wallet[0].cp1,
        result: 'invoice',
        paymentPreimageIsBearerK1: false
      },
      {
        name: 'a retry of an open invoice\'s request',
        amountMsat: 21000,
        comment: noteId(K1_A),
        state: 'named by an open mint invoice for the same amount',
        result: 'the same invoice',
        why: 'a mint request at the same payRequest with the same Q and amount as an open mint invoice is a retry, answered with that invoice'
      }
    ],
    rejected: [
      {
        name: 'missing comment',
        amountMsat: 21000,
        comment: null,
        result: 'error-before-invoice',
        why: 'an unnamed mint would make the payment preimage the money'
      },
      {
        name: 'malformed comment',
        amountMsat: 21000,
        comment: 'not-a-32-byte-hash',
        result: 'error-before-invoice',
        why: "comment is a cp1, or a bearer note's 64-hex h"
      },
      {
        name: 'a comment naming an outstanding or burned note',
        amountMsat: 21000,
        comment: noteId(K1_A),
        state: 'outstanding',
        result: 'error-before-invoice',
        reason: 'already in use',
        why: 'paying it would credit a note whose spend someone already holds'
      },
      {
        name: 'a comment naming a pending note',
        amountMsat: 42000,
        comment: noteId(K1_A),
        state: 'named by an open mint invoice for another amount',
        result: 'error-before-invoice',
        reason: 'pending',
        why: 'an open mint invoice holds its Q pending; whichever payment settled first would take it'
      },
      {
        name: 'a mint that would credit under 1000 msat',
        amountMsat: 1999,
        fees: {base_msat: 1000, ppm: 0},
        comment: noteId(K1_A),
        result: 'error-before-invoice',
        reason: 'insufficient value',
        why: 'no note is worth less than 1000 msat'
      }
    ]
  },
  invoice: {
    fees: FEES_A,
    accepted: [
      {
        name: 'an invoice for the amount requested, quoting its credit',
        requestedMsat: 21000,
        body: {pr: 'lnbc210n1pjqrstuvwxyz', routes: [], lnurlcash: {credit: 19958}},
        credit: 19958,
        disposable: true,
        why: 'LUD-11: disposable absent MUST be read as true. 21000 - 1000 - floor(21000 * 2000 / 1e6) = 19958'
      },
      {
        name: 'a credit above what the fees give',
        requestedMsat: 21000,
        body: {pr: 'lnbc210n1pjqrstuvwxyz', routes: [], lnurlcash: {credit: 21000}},
        credit: 21000,
        disposable: true,
        why: 'a SERVICE MAY quote a higher credit than fees give, never a lower one; the quote is what it credits'
      },
      {
        name: 'explicitly reusable address',
        requestedMsat: 21000,
        body: {pr: 'lnbc210n1pjqrstuvwxyz', routes: [], disposable: false, lnurlcash: {credit: 19958}},
        credit: 19958,
        disposable: false
      },
      {
        name: 'with a LUD-21 verify url',
        requestedMsat: 21000,
        body: {pr: 'lnbc210n1pjqrstuvwxyz', routes: [], verify: 'https://mint.example/verify/abc', lnurlcash: {credit: 19958}},
        credit: 19958,
        disposable: true,
        verify: 'https://mint.example/verify/abc'
      },
      {
        name: 'amountless invoice passes through',
        requestedMsat: 21000,
        body: {pr: 'lnbc1pjqrstuvwxyz', routes: [], lnurlcash: {credit: 19958}},
        credit: 19958,
        disposable: true,
        why: 'nothing to check it against here; the SERVICE judges it later'
      }
    ],
    rejected: [
      {
        name: 'invoice for a different amount',
        requestedMsat: 21000,
        body: {pr: 'lnbc220n1pjqrstuvwxyz', routes: [], lnurlcash: {credit: 19958}},
        why: 'a SERVICE answering with an invoice for another amount is broken or hostile'
      },
      {
        name: 'no credit quoted',
        requestedMsat: 21000,
        body: {pr: 'lnbc210n1pjqrstuvwxyz', routes: []},
        why: 'every mint invoice quotes lnurlcash.credit, and a WALLET shows it before paying (luds 3751008)'
      },
      {
        name: 'a credit below what the fees give',
        requestedMsat: 21000,
        body: {pr: 'lnbc210n1pjqrstuvwxyz', routes: [], lnurlcash: {credit: 19000}},
        why: 'never lower than fees give: 19958 here'
      },
      {name: 'no invoice', requestedMsat: 21000, body: {}}
    ]
  },
  verify: {
    accepted: [
      {
        name: 'settled, preimage disclosed',
        body: {status: 'OK', settled: true, preimage: K1_A, pr: 'lnbc210n1pjq'},
        settled: true,
        preimage: K1_A,
        why: 'the payment preimage proves settlement but cannot redeem the comment-bound bearer note'
      },
      {
        name: 'settled, preimage withheld',
        body: {status: 'OK', settled: true, preimage: null, pr: 'lnbc210n1pjq'},
        settled: true,
        preimage: null
      },
      {
        name: 'not yet settled',
        body: {status: 'OK', settled: false, preimage: null, pr: 'lnbc210n1pjq'},
        settled: false,
        preimage: null
      }
    ],
    melt: [
      {
        name: 'melt in flight',
        body: {status: 'OK', settled: false, preimage: null, pr: 'lnbc210n1pjq'},
        outcome: 'in-flight',
        why: 'the note is pending: the informational GET answers 0 and the callback answers pending'
      },
      {
        name: 'melt settled',
        body: {status: 'OK', settled: true, preimage: K1_A, pr: 'lnbc210n1pjq'},
        outcome: 'settled',
        why: 'the note is burned; the preimage is the receipt'
      },
      {
        name: 'melt failed, note restored',
        body: {status: 'ERROR', reason: 'Not found'},
        outcome: 'failed',
        why: "a melt's verify answers an error once the payment failed and the note is outstanding again"
      },
      {
        name: 'melt failed, in other words',
        body: {status: 'ERROR', reason: 'payment failed'},
        outcome: 'failed',
        why: 'any reason (luds bbbe6ec): on an error the WALLET looks the note up, and a melt whose note is outstanding again has failed'
      }
    ],
    rejected: [
      {name: 'no settled field', body: {status: 'OK', pr: 'lnbc210n1pjq'}},
      {name: 'settled is a string', body: {status: 'OK', settled: 'true', pr: 'lnbc210n1pjq'}},
      {name: 'no pr to bind the result to', body: {status: 'OK', settled: true}}
    ]
  }
}

// ---- vectors: note lifecycle ---------------------------------------------

const lifecycle = {
  version: VERSION,
  spec: SPEC,
  description:
    "The state machine a holder must implement, and the transitions that are fund-critical. A SERVICE answers each Q by its state (luds 4c4719b): unknown, outstanding, pending (mid-melt, or named by an open mint invoice) or burned, and changes it only along the transitions LUD-25 lists. These are behavioural requirements rather than pure functions, so they are expressed as scenarios the mock mint can drive.",
  states: ['pending', 'confirmed', 'spent'],
  noteStates: ['unknown', 'outstanding', 'pending', 'burned'],
  transitions: [
    {from: 'unknown', to: 'pending', when: 'a mint invoice names it'},
    {from: 'unknown', to: 'outstanding', when: 'a swap names it as a p, or LUD-26 credits it'},
    {from: 'outstanding', to: 'pending', when: 'it is melted'},
    {from: 'outstanding', to: 'burned', when: 'a swap spends it'},
    {from: 'pending', to: 'outstanding', when: 'its mint invoice is paid, or its melt\'s payment fails'},
    {from: 'pending', to: 'burned', when: 'its mint invoice expires or is cancelled, or its melt\'s payment settles'}
  ],
  scenarios: [
    {
      name: 'mint to a wallet-generated note',
      steps: ['persist a fresh secret', 'send its cp1, or a bearer note\'s hex h, as the LUD-12 comment', 'show the quoted credit', 'pay the invoice', 'look the note up by p'],
      requirement:
        'a SERVICE MUST reject a missing or malformed comment, or one naming a used Q, before invoicing, and quote lnurlcash.credit with the invoice. The Q is pending until the invoice is paid, then outstanding at exactly the quoted credit. The payment preimage is only settlement proof.'
    },
    {
      name: 'melt is not settlement',
      steps: ['melt', 'receive OK', 'observe the note still reserved'],
      requirement:
        "OK on a melt means the payment is in flight. The note MUST NOT be treated as confirmed spent until settlement, and a failed payment restores it to outstanding. The OK carries LUD-21 verify: settled true (with the preimage) confirms the burn; an error means look the note up, and a note outstanding again means the melt failed. A holder locking it optimistically must be able to unlock on a confirmed failure."
    },
    {
      name: 'pending lockout',
      steps: ['melt k1', 'attempt a swap on the same k1 before settlement'],
      requirement: 'the swap fails with reason "pending" and MUST be retried, never read as spent. Meanwhile the informational GET answers the note as worth 0'
    },
    {
      name: 'ambiguous swap',
      steps: ['swap', 'the connection drops before a response'],
      requirement:
        'every fresh spend MUST be preserved, because the SERVICE may have minted them. Retry the same request, which returns its original answer once accepted; or look the inputs and outputs up by p: an input still outstanding and every p unknown means the request never landed, and the fresh spends can be reused in the next one; a failed lookup means keep everything.'
    },
    {
      name: 'ambiguous split',
      steps: ['split', 'the response is unparseable'],
      requirement: 'EVERY fresh spend must be preserved, in the order of the request: each p\'s note, the last holding the rest'
    },
    {
      name: 'a retried swap',
      steps: ['swap', 'the connection drops after the SERVICE applied it', 'the WALLET sends the same request again'],
      requirement:
        'a SERVICE MUST recognise a request that burns the same set of Q with the same p and amount in the same order, compared decoded, and return the original success - one certificate per p, fresh ones allowed - without moving balance again. A request that changes any of them is no retry: its p are outstanding, and it is refused "already in use".'
    },
    {
      name: 'settle a swap\'s outputs',
      steps: ['split', 'look each output up by p'],
      requirement:
        "each p but the last is worth its amount and the last the rest, with no fee: swaps are free (luds 9f2f8b5). The certificates in c carry each value too; the informational GET by p is the authoritative one, and it puts no spend on the wire."
    },
    {
      name: 'a duplicated k1',
      steps: ['merge with the same k1 given twice', 'observe the refusal'],
      requirement:
        'a SERVICE MUST refuse a swap with two spends that open the same Q, atomically and before burning anything - counting one note\'s value twice creates money from nothing. Notes are compared by the Q they decode to: a bearer note\'s preimage and its cw1 are one note.'
    },
    {
      name: 'an output already in use',
      steps: ['swap with a p naming an outstanding or burned note, or a pending one', 'observe the refusal'],
      requirement:
        'a SERVICE MUST refuse a p naming a used Q before burning anything: "already in use" for an outstanding or burned one, "pending" for a pending one. Minting over a used Q hands the output to whoever already holds its spend. A WALLET told so retries with a fresh key, and looks the old key up, keeping any value it holds.'
    },
    {
      name: 'a split into the same note twice',
      steps: ['swap with two p naming one Q, as its hex h and its cp1', 'observe the refusal'],
      requirement:
        'a SERVICE MUST refuse a swap whose p name one note twice - one Q cannot carry two notes.'
    }
  ]
}

// ---- vectors: threat suite -------------------------------------------------

// Not conformance data in the usual sense: the transport/exposure scorecard
// from the LUD-25 design debate, written down as scenarios so candidate spec
// changes are measured against the same attacks instead of argued about in
// the abstract. NON-NORMATIVE - every option but A is a proposal, and rows
// pinning today's vulnerable behavior exist to be INVERTED by the PR that
// lands the named option. The executable twin of this file is lnurl-mint's
// tests/test_bearer_threat_suite_poc.py (dni/lnurl-mint#22).

// T10's merge-budget arithmetic, computed against the same example callback
// the callback vectors use, so the scenario's numbers recompute rather than
// being asserted.
const URL_BUDGET = 2000 // the practical GET budget LUD-12 itself notes
const ENCRYPTED_K1_BYTES = 33 + 12 + 32 + 16 // ephemeral pubkey + nonce + ciphertext + tag
const ENCRYPTED_K1_B64_CHARS = 4 * Math.ceil(ENCRYPTED_K1_BYTES / 3)
const mergeUrl = (param, secretChars, n) =>
  CB +
  '?' +
  Array.from({length: n}, () => `${param}=${'a'.repeat(secretChars)}`).join('&') +
  '&h=' +
  'a'.repeat(64)
const mergeCapacity = (param, secretChars) => {
  let n = 0
  while (mergeUrl(param, secretChars, n + 1).length <= URL_BUDGET) n++
  return n
}

const threatSuite = {
  version: VERSION,
  spec: SPEC,
  description:
    'The transport/exposure scorecard from the LUD-25 design debate: candidate spec options measured against a fixed set of attacks, so proposed changes are argued against the same scenarios instead of in the abstract. NON-NORMATIVE - option A is the current draft and every other option is a proposal, marked as such below; only rows with status "pins-current" describe behavior the draft already requires, and rows pinning today\'s vulnerable behavior exist to be INVERTED by the PR landing the named option. The executable twin of this file is lnurl-mint\'s tests/test_bearer_threat_suite_poc.py (dni/lnurl-mint#22).',
  options: {
    A: {name: 'status quo', status: 'current-draft', summary: 'lnurl/luds#301 as drafted'},
    B: {
      name: 'comment-secret',
      status: 'proposal',
      summary:
        'A + a secret the WALLET attaches to the payRequest (LUD-12 comment), encrypted to the mint; the note\'s k1 becomes "<secret>:<preimage>" and the public LUD-21 preimage alone no longer redeems'
    },
    C: {
      name: '?p= everywhere',
      status: 'proposal',
      summary: 'every k1 replaced in transport by that k1 encrypted to the mint'
    },
    D: {
      name: 'hash-keyed informational GET',
      status: 'proposal',
      summary: 'A + poll /w by sha256(k1), never k1'
    },
    E: {name: 'blinded signatures', status: 'proposal', summary: 'the chaumian model'},
    F: {name: 'B + D', status: 'proposal', summary: 'comment-secret plus the hash-keyed informational GET'},
    G: {
      name: 'locked notes',
      status: 'proposal',
      summary:
        'a second asset class, not a bearer variant: redemption requires an LUD-04 signature from the LUD-05/LUD-13 linkingKey registered at mint/rotate time, over the FULL redemption request (k1, p, amount/pr), so logged signatures are not replayable. Scored separately per scenario as lockedNotes, because the trades differ by note type'
    }
  },
  policy: {
    redGreen:
      'Scenarios asserting today\'s vulnerable behavior are pins that must be INVERTED by the PR landing the named option, mirroring the INVERTS WHEN policy in this file\'s executable companion, lnurl-mint\'s tests/test_bearer_threat_suite_poc.py (dni/lnurl-mint#22): that PR flips the pin red and forces the assertion to be rewritten against the fixed behavior. Controls (T4, T5) assert behavior that must never change.',
    coreTheorem:
      'Re-encrypting a bearer credential to the party that redeems it never shrinks its exposure set: the mint honors the ciphertext, so the ciphertext IS the note. The only encryption that helps is encrypting to the holder, which kills bearer-ness - option G takes that trade deliberately, via signatures rather than ciphertext.',
    seedRecoverableNotes:
      'A WALLET deriving note secrets deterministically (BIP85, or an LUD-05-style HMAC path plus a counter) can restore outstanding notes from the seed via hash-keyed lookup - option D doubles as the restore API. Restore covers device loss, NOT theft: anyone who copied a circulating note may have spent it long before the restore runs. One derivation convention must be pinned in the spec, or wallets fragment and restores silently miss notes.'
  },
  scenarios: [
    {
      id: 'T1',
      name: 'verify race',
      kind: 'attack',
      adversary: 'anyone who saw the unpaid mint invoice - the payment hash travels inside it',
      steps: [
        'observe an unpaid mint invoice and extract its payment hash',
        'poll the LUD-21 verify endpoint until the invoice settles',
        'take the disclosed preimage the moment it settles',
        'rotate the note before the payer does'
      ],
      currentBehavior: 'succeeds when verify is on',
      options: {
        closedBy: ['B', 'F'],
        notClosedBy: ['C', 'E'],
        lockedNotes: 'closed - the note is locked to its linkingKey from birth, so a racer holding only P cannot redeem'
      },
      status: 'inverts-when-option-B',
      notes:
        'C does not close it: encrypting to the mint is a public operation (mintPubkey is advertised), so the racer wraps the leaked preimage himself and replays. E does not either: the race becomes "whoever presents P plus a blinded B first gets the signature".'
    },
    {
      id: 'T2',
      name: 'routing-node race',
      kind: 'attack',
      adversary: 'every routing hop on the mint payment\'s path - each learns the preimage as the HTLC settles',
      steps: [
        'sit on the payment path of a mint invoice',
        'learn the preimage as the settling HTLC propagates back',
        'rotate before the payer'
      ],
      currentBehavior: 'succeeds even with VERIFY_ENABLED=false - no spec endpoint is involved',
      options: {
        closedBy: ['B', 'F'],
        lockedNotes: 'closed for locked notes only'
      },
      status: 'inverts-when-option-B',
      notes:
        'The same outcome as T1 with no verify at all: the preimage leaks from the payment protocol itself, not from any endpoint.'
    },
    {
      id: 'T3',
      name: 'poll-log replay',
      kind: 'attack',
      adversary: 'anyone reading whatever retains request URLs - a proxy, an access log, browser history',
      steps: [
        'the holder polls the informational GET /w?k1=<live note>',
        'the poll burns nothing, so the SPENDABLE k1 is left in the log',
        'the reader replays it into a rotate'
      ],
      currentBehavior: 'succeeds - every value poll leaves the SPENDABLE k1 in whatever retains request URLs',
      options: {
        closedBy: ['D', 'F'],
        notClosedBy: ['C'],
        lockedNotes: 'closed - a logged k1 is useless without the key'
      },
      status: 'inverts-when-option-D',
      notes:
        'D leaves only a harmless hash in those logs. C does not close it: a logged p redeems exactly like a logged k1 - the mint honors the ciphertext, so the ciphertext IS the note.'
    },
    {
      id: 'T4',
      name: 'callback-log replay',
      kind: 'control',
      adversary: 'anyone reading a logged mutating callback URL',
      steps: [
        'a k1 is captured from a MUTATING callback URL',
        'the request it rode in on already burned it',
        'replay it later'
      ],
      currentBehavior:
        'fails with "Invalid or already spent k1." - the burn from the original request is the protection',
      options: {holdsUnder: ['A', 'B', 'C', 'D', 'E', 'F', 'G']},
      status: 'pins-current',
      notes:
        'Must hold under every option. A replay landing in the same millisecond as the original is a plain race, not a logging problem.'
    },
    {
      id: 'T5',
      name: 'note at rest',
      kind: 'control',
      adversary: 'whoever finds the note URL - chat history, a screenshot, a printed QR',
      steps: ['find a note URL at rest', 'spend it'],
      currentBehavior: 'the finder spends it - a note URL at rest IS the money',
      options: {
        notClosedBy: ['A', 'B', 'C', 'D', 'E', 'F'],
        lockedNotes: 'beaten - the only option that beats the at-rest axiom, precisely because it surrenders bearer-ness'
      },
      status: 'pins-current',
      notes:
        'The bearer axiom: every bearer option "fails" this by design, and the all-minus row is deliberate. Any future option claiming to fix at-rest exposure has to answer this scenario first.'
    },
    {
      id: 'T6',
      name: 'operator correlation',
      kind: 'property',
      adversary: 'the mint operator',
      steps: [
        'at rotate, the WALLET discloses h = sha256(new_k1)',
        'the mint keys its storage by h',
        'a later spend of new_k1 matches the recorded h'
      ],
      currentBehavior: 'issuance links to redemption - a full transaction graph at the operator',
      options: {
        closedBy: ['E'],
        notClosedBy: ['A', 'B', 'C', 'D', 'F'],
        lockedNotes: 'open - the operator knows exactly which key owns which notes'
      },
      status: 'privacy-axis',
      notes:
        'h-preimages give log confidentiality (T4) but not unlinkability from the operator; only blinded issuance closes this.'
    },
    {
      id: 'T7',
      name: 'legacy LUD-03 melt',
      kind: 'property',
      adversary: 'none - a compatibility property',
      steps: ['a wallet that knows nothing of LNURLcash melts a note to a BOLT-11 pr, as plain LUD-03'],
      currentBehavior: 'works - the note melts to a BOLT-11 pr as plain LUD-03',
      options: {
        preservedBy: ['A', 'B', 'D', 'E', 'F'],
        brokenBy: ['C'],
        lockedNotes: 'broken - a plain LUD-03 wallet cannot lnurl-auth, so locked notes have no legacy story'
      },
      status: 'pins-current',
      notes:
        'C breaks it because legacy wallets cannot encrypt - unless mixed mode re-admits plaintext k1, which voids C\'s only claim.'
    },
    {
      id: 'T8',
      name: 'first-contact offline verify',
      kind: 'gap',
      adversary: 'an attacker who self-signs a note and supplies their own key',
      steps: [
        'a recipient who has never interacted with this mint receives a note',
        'it has no mintPubkey on record, so it cannot verify the note\'s certificate offline',
        'embedding the pubkey in the note URL proves nothing - an attacker self-signs and supplies their own key'
      ],
      currentBehavior: 'no offline verification on first contact - a spec-level gap, no endpoint to hit',
      options: {closedBy: []},
      status: 'spec-gap',
      notes:
        'No option on the scorecard addresses this; it needs a key-distribution story, not a transport change.'
    },
    {
      id: 'T9',
      name: 'comment silently ignored',
      kind: 'gap',
      adversary: 'none - a silent downgrade hazard, not an attacker',
      steps: [
        'a wallet already sending a LUD-12 comment calls the payRequest callback',
        'the callback takes no comment param and unknown query params are dropped silently',
        'the wallet gets a bare k1=P note with verify advertised anyway'
      ],
      currentBehavior: 'a silent downgrade with no signal to the wallet',
      options: {closedBy: ['B', 'F']},
      status: 'inverts-when-option-B',
      notes:
        'Option B must define semantics - fail-closed (reject the callback) or fallback (k1=P, no verify for that invoice) - never silent.'
    },
    {
      id: 'T10',
      name: 'merge URL budget',
      kind: 'property',
      adversary: 'none - pure URL arithmetic',
      steps: [
        'build a merge callback carrying one k1 per input note plus h for the result',
        'compare its length against the ~2000-character practical GET budget LUD-12 itself notes'
      ],
      currentBehavior: 'a merge of 25 notes fits in plaintext hex k1s (64 chars each)',
      options: {
        preservedBy: ['A', 'B', 'D', 'E', 'F'],
        brokenBy: ['C']
      },
      arithmetic: {
        budgetChars: URL_BUDGET,
        exampleCallback: CB,
        plaintextK1Chars: 64,
        encryptedK1: {
          layout: '33-byte ephemeral pubkey + 12-byte nonce + 32-byte ciphertext + 16-byte tag',
          bytes: ENCRYPTED_K1_BYTES,
          base64Chars: ENCRYPTED_K1_B64_CHARS
        },
        mergeOf25: {
          plaintextChars: mergeUrl('k1', 64, 25).length,
          plaintextFits: mergeUrl('k1', 64, 25).length <= URL_BUDGET,
          encryptedChars: mergeUrl('p', ENCRYPTED_K1_B64_CHARS, 25).length,
          encryptedFits: mergeUrl('p', ENCRYPTED_K1_B64_CHARS, 25).length <= URL_BUDGET
        },
        mergeCapacity: {
          plaintext: mergeCapacity('k1', 64),
          encrypted: mergeCapacity('p', ENCRYPTED_K1_B64_CHARS),
          advertisedMaxK1s: 100
        }
      },
      status: 'arithmetic',
      notes:
        'The same merge with every k1 swapped for an encrypted-to-the-mint blob (option C) does not fit. max_k1s=100 is unreachable in BOTH variants under the budget - plaintext caps at 28, blobs at 15 - so C would halve the merge ceiling in exchange for nothing, per T1/T2/T3. Historical since luds bea9255: a swap is a POST with its spends in the body, so no URL budget bounds it any more; a SERVICE MAY cap the k1 and p of a swap and SHOULD accept at least 20 of each.'
    },
    {
      id: 'T11',
      name: 'offline handoff',
      kind: 'property',
      adversary: 'none - the bearer property itself',
      steps: ['hand a bearer note to its next holder with no mint contact at handoff time'],
      currentBehavior: 'works - the spec\'s Offline circulation section',
      options: {
        preservedBy: ['A', 'B', 'C', 'D', 'E', 'F'],
        lockedNotes: 'lost - transfer requires an online re-lock via the mint'
      },
      status: 'pins-current',
      notes:
        'Structural, no endpoint. Locked notes are registered claims, not cash; the bearer core and locked notes are complements, not competitors.'
    }
  ]
}

// ---- vectors: the retried mutation ---------------------------------------

// A WALLET that loses the connection mid-request never heard the outcome,
// so it sends the same request again, and by the time the second arrives
// its inputs are burned. Answering it as an already-spent input tells the
// holder the swap never happened, and a holder that believes that discards
// the only copy of a spend the SERVICE really did mint a note against.
//
// Which makes "the same request" a wire question, not an implementation
// detail: two SERVICEs that draw the line differently give the same wallet
// two different answers to the same dropped connection.

const RETRY_IN_A = K1_A
const RETRY_IN_B = K1_B
const RETRY_OUT = noteId(K1_C)
const RETRY_OUT_2 = noteId('0e'.repeat(32))
const RETRY_OTHER = noteId('0d'.repeat(32))

const sameInputs = (a, b) =>
  a.length === b.length && [...a].sort().join(',') === [...b].sort().join(',')

const retryOutcome = (recorded, retry) =>
  sameInputs(recorded.k1, retry.k1) && recorded.p.join() === retry.p.join() && recorded.amount.join() === retry.amount.join()
    ? 'replay'
    : 'already in use'

const retryCase = (name, recorded, retry, note) => ({
  name,
  recorded,
  retry,
  outcome: retryOutcome(recorded, retry),
  ...(note ? {note} : {})
})

const ROTATE = {k1: [RETRY_IN_A], p: [RETRY_OUT], amount: []}
const SPLIT = {k1: [RETRY_IN_A], p: [RETRY_OUT, RETRY_OUT_2], amount: [5000]}
const MERGE = {k1: [RETRY_IN_A, RETRY_IN_B], p: [RETRY_OUT], amount: []}

const retriedMutation = {
  version: VERSION,
  spec: SPEC,
  description:
    'What counts as a retry, and what is still a double-spend attempt. A WALLET that never heard an outcome sends the same request again, and the second one arrives with its inputs already burned. A SERVICE that answers the retry as an already-spent input tells the holder the swap never happened, and the holder discards the only copy of a spend the SERVICE really did mint a note against. Returning the original success is therefore a MUST. The retry path is a read: it burns nothing, mints nothing and moves no balance, and returns one certificate per p, fresh ones allowed. Anything that is NOT a retry and names a burned input, or a p already credited, is refused "already in use", so no oracle appears for whoever is holding a burned spend.',
  identity: [
    'the same set of input Q, compared as a SET of decoded notes: a merge naming the same notes in a different order is the same merge, and a bearer note\'s preimage and its cw1 are one input',
    'the same p, decoded, in the same order',
    'the same amounts, in the same order',
    'how p and amount interleave in the body does not matter'
  ],
  provenance:
    'Recorded, never inferred. A SERVICE links the burned inputs to the outputs they minted and matches against that. Matching on "a note exists at p" alone would let anyone holding a burned k1 and any outstanding note pull a success out of the SERVICE.',
  outcomes: {
    replay: 'the original success: the same status, one certificate per p, and no balance moved',
    'already in use': 'refused exactly as any other attempt to spend a burned note, or to name an outstanding p'
  },
  cases: [
    retryCase('a rotate, retried unchanged', ROTATE, {...ROTATE}),
    retryCase('a split, retried unchanged', SPLIT, {...SPLIT}),
    retryCase('a merge, retried unchanged', MERGE, {...MERGE}),
    retryCase(
      'a merge retried with its inputs in the other order',
      MERGE,
      {...MERGE, k1: [RETRY_IN_B, RETRY_IN_A]},
      'the inputs are a set, not a sequence: this is the same merge'
    ),
    retryCase(
      'the same input with a different p',
      ROTATE,
      {...ROTATE, p: [RETRY_OTHER]},
      'the ordinary double-spend attempt'
    ),
    retryCase('a split retried with a different last p', SPLIT, {...SPLIT, p: [RETRY_OUT, RETRY_OTHER]}),
    retryCase(
      'a split retried with a different amount',
      SPLIT,
      {...SPLIT, amount: [6000]},
      'the same outputs for a different amount is not the same request; a SERVICE that replayed it would be asked to mint two different splits over one set of notes'
    ),
    retryCase('a split retried as a rotate', SPLIT, {k1: [RETRY_IN_A], p: [RETRY_OUT], amount: []}),
    retryCase(
      'a split retried with its p in the other order',
      SPLIT,
      {...SPLIT, p: [RETRY_OUT_2, RETRY_OUT]},
      'the order of the p decides what each is worth, so swapping them is a different request'
    ),
    retryCase('a merge retried naming only one of its inputs', MERGE, {...MERGE, k1: [RETRY_IN_A]}),
    retryCase('a merge retried with an extra input', MERGE, {...MERGE, k1: [RETRY_IN_A, RETRY_IN_B, K1_C]})
  ],
  melts: [
    {name: 'a melt retried with the same pr', recorded: {k1: RETRY_IN_A, pr: 'lnbc210n1pjq'}, state: 'pending or burned by this melt', retry: {k1: RETRY_IN_A, pr: 'lnbc210n1pjq'}, outcome: 'replay', note: 'the original OK and the same verify'},
    {name: 'a melt retried after its payment failed', recorded: {k1: RETRY_IN_A, pr: 'lnbc210n1pjq'}, state: 'outstanding again', retry: {k1: RETRY_IN_A, pr: 'lnbc210n1pjq'}, outcome: 'a new melt', note: 'the failed melt restored the note, so this is a new melt with a new verify'},
    {name: 'the same note melted into another pr', recorded: {k1: RETRY_IN_A, pr: 'lnbc210n1pjq'}, state: 'pending', retry: {k1: RETRY_IN_A, pr: 'lnbc210n1pjz'}, outcome: 'pending'},
    {name: 'the same note melted into another pr once burned', recorded: {k1: RETRY_IN_A, pr: 'lnbc210n1pjq'}, state: 'burned', retry: {k1: RETRY_IN_A, pr: 'lnbc210n1pjz'}, outcome: 'already in use'}
  ],
  mints: [
    {name: 'a mint request retried', recorded: {comment: RETRY_OUT, amount: 21000}, retry: {comment: RETRY_OUT, amount: 21000}, outcome: 'replay', note: 'the same payRequest, Q and amount as an open mint invoice: that invoice again'},
    {name: 'a mint request for the same Q at another amount', recorded: {comment: RETRY_OUT, amount: 21000}, retry: {comment: RETRY_OUT, amount: 42000}, outcome: 'pending'},
    {name: 'a mint request retried by the cp1 of its bearer note', recorded: {comment: RETRY_OUT, amount: 21000}, retry: {comment: bech32mOf('cp', bearerNoteOf(hexToBytes(K1_C)).Q), amount: 21000}, outcome: 'replay', note: 'Q is compared decoded'}
  ]
}

// ---- vectors: naming the note you are buying -----------------------------

// Current LUD-25 minting names every new output with the wallet's mandatory
// LUD-12 comment commitment. The payment preimage is ordinary settlement
// proof and never the bearer secret. ForgeSworn/Moneyer implementations that
// shipped the earlier `h` spelling repeat the same commitment in both fields;
// `h` is an additive capability and receipt vocabulary, never a substitute.
//
// What has to be pinned is the parameter name, what counts as well-formed,
// and the two refusal reasons - or two mints answer the same wallet two
// different ways, and a wallet cannot tell "this mint has not implemented
// it" from "this mint refused my hash".

const MTH_SECRET = '05'.repeat(32)
const MTH_H = noteId(MTH_SECRET)
const MTH_PREIMAGE = '06'.repeat(32)
const MTH_PAYMENT_HASH = noteId(MTH_PREIMAGE)
const MTH_AMOUNT = 21000
// the bound-mint receipt keeps the message it has always signed, LNURLcash:<amount>:<h>
const MTH_RECEIPT_SIG = bytesToHex(signRecoverable(MINT_PRIV, lightningSignedDigest(`LNURLcash:${MTH_AMOUNT}:${MTH_H}`)))

// Ids that are already spoken for on the mint the cases below run against:
// one note, one payment hash of an invoice it issued, and one output
// another quote is already waiting to credit.
const MTH_NOTE_ID = noteId(K1_A)
const MTH_INVOICE_HASH = noteId('07'.repeat(32))
const MTH_QUOTE_OUTPUT = noteId('08'.repeat(32))
const MTH_IN_USE = [MTH_NOTE_ID, MTH_INVOICE_HASH, MTH_QUOTE_OUTPUT]

const MTH_REASONS = {
  malformed: 'Invalid h.',
  collision: 'Invalid or already spent k1.'
}

// Hex is case-insensitive, so an `h` is well formed on its bytes and the
// SERVICE compares the lowercase form. The producer rule stays strict -
// a WALLET sends lowercase - but a SERVICE that keys the string it was
// handed would file the note under the upper-case spelling and never find
// it again when the wallet asks for its own lowercase secret.
const mthWellFormed = h => typeof h === 'string' && /^[0-9a-f]{64}$/i.test(h)
const mthComparedAs = h => (mthWellFormed(h) ? h.toLowerCase() : null)

const mintToHashOutcome = h => {
  if (h === null) return 'comment-only'
  if (!mthWellFormed(h)) return 'malformed-h'
  if (MTH_IN_USE.includes(mthComparedAs(h))) return 'collision'
  return 'extension-bound'
}

const mintToHashCase = (name, h, why) => {
  const outcome = mintToHashOutcome(h)
  const comparedAs = mthComparedAs(h)
  return {
    name,
    amountMsat: MTH_AMOUNT,
    // Current LUD-25 commitment. The extension may repeat the same output
    // in `h`, but it never substitutes for this field.
    comment: mthWellFormed(h) ? comparedAs : MTH_H,
    h,
    // what the SERVICE compares and keys by: the same 32 bytes, lowercase
    comparedAs,
    outcome,
    invoiced: outcome === 'extension-bound' || outcome === 'comment-only',
    // the pay callback's own response says whether THIS quote was bound
    echo: outcome === 'extension-bound',
    noteId: outcome === 'extension-bound' ? comparedAs : outcome === 'comment-only' ? MTH_H : null,
    reason:
      outcome === 'malformed-h'
        ? MTH_REASONS.malformed
        : outcome === 'collision'
          ? MTH_REASONS.collision
          : null,
    ...(why ? {why} : {})
  }
}

// Only the boolean true is the capability, wherever it is read. A wallet
// that accepts the string "true" will pay a mint that never implemented
// it, and a wallet that reads an absent field as anything but false will
// do the same.
const mintToHashAdvertised = value => value === true

const advertisementCase = (where, name, value, why) => {
  const field = value === undefined ? {} : {mintToHash: value}
  const body =
    where === 'payRequest'
      ? {
          tag: 'payRequest',
          callback: 'https://mint.example/p/cb',
          minSendable: 1000,
          maxSendable: 100000000,
          metadata: meta([['text/plain', 'a mint']]),
          commentAllowed: 64,
          withdrawLink: 'https://mint.example/w',
          ...field
        }
      : where === 'mintAddress'
        ? {
            tag: 'withdrawRequest',
            callback: 'https://mint.example/w',
            minWithdrawable: 1000,
            maxWithdrawable: 100000000,
            payLink: 'https://mint.example/.well-known/lnurlp/mint',
            mintPubkey: MINT_PUB,
            ...field
          }
        : {
            pr: 'lnbc210n1pjqrstuvwxyz',
            verify: 'https://mint.example/verify/' + MTH_PAYMENT_HASH,
            disposable: false,
            ...field
          }
  return {
    name,
    where,
    body,
    offered: mintToHashAdvertised(value),
    ...(why ? {why} : {})
  }
}

const advertisementCases = where => [
  advertisementCase(where, 'advertised', true),
  advertisementCase(
    where,
    'absent',
    undefined,
    'the ordinary case, and not a defect: absence means no, and a mint without the feature says nothing anywhere'
  ),
  advertisementCase(where, 'the boolean false', false),
  advertisementCase(
    where,
    'the string "true"',
    'true',
    'only the boolean true is the capability. A wallet that accepts the string will pay a mint that never implemented it'
  ),
  advertisementCase(where, 'the number 1', 1)
]

const mintToHash = {
  version: VERSION,
  spec: 'LUD-06, LUD-21, LUD-25 plus ForgeSworn mintToHash extension',
  description:
    'ForgeSworn compatibility profile layered on current LUD-25 minting. The normative output commitment is always `comment=hex(sha256(secret))`. A WALLET MAY repeat that same 64-hex hash as `h` for services and sealed-signer receipts that shipped before the comment spelling. `h` never replaces comment; if present it must be well formed and identify the same output. With or without the extension, the payment preimage is settlement proof and never a valid bearer k1.',
  parameter: {
    name: 'h',
    on: 'the LUD-06 pay callback, alongside amount and the mandatory identical comment',
    value: 'the same sha256 commitment already carried in comment, 32 bytes as 64 lowercase hex',
    optional: true,
    absent: 'current LUD-25 behaviour: comment alone names the wallet-generated bearer secret'
  },
  caseRule: {
    wallet:
      'A WALLET using this extension MUST send the same commitment in `comment` and `h`, each as 64 lowercase hex.',
    service:
      'A SERVICE MUST require the normative comment, SHOULD normalise hex case before comparing, MUST reject a mismatched h, and MUST NOT treat upper- and lower-case spellings as different outputs.',
    whyItMatters:
      'A SERVICE that keys the string it was handed files the note under the upper-case spelling, and then cannot find it when the wallet asks the withdraw endpoint for its own lowercase secret. The money is not stolen, it is simply lost, and nobody is told. A SERVICE that instead refuses an upper-case `h` outright is being strict rather than wrong, and loses nobody anything - the wallet learns before it pays.',
    comparedAs:
      'Every case below carries `comparedAs`: the value a SERVICE compares and keys by, which is `h` lowercased, or null when `h` is absent or malformed.'
  },
  advertisement: {
    field: 'mintToHash',
    value: true,
    rule: 'Anything that is not exactly the boolean true is false, in all three places. An absent field means no, and a mint without the feature says nothing anywhere.',
    places: [
      {
        where: 'payRequest',
        means: 'I accept an `h` on my pay callback',
        read: 'the LUD-06 payRequest at /.well-known/lnurlp/<user>',
        why: 'the universal one. Every mint has a payRequest and the mint address document is experimental, so this is the one a wallet should decide from.'
      },
      {
        where: 'mintAddress',
        means: 'the same fact, again',
        read: 'the experimental mint address document at /.well-known/lnurlw/<user>',
        why: 'corroboration, kept for consistency with the other capability fields published there. A mint that publishes no mint address document is not saying no.'
      },
      {
        where: 'quoteResponse',
        means: 'I bound THIS quote to the hash you named',
        read: 'the pay callback\'s own JSON response, alongside pr and verify',
        why: 'per quote, and the one that matters at the moment money moves. A wallet reads it just before it parts with anything, and unlike the other two it cannot be cached or stale.'
      }
    ],
    why: 'A wallet has to know before it asks rather than after it pays. A SERVICE that does not advertise it MAY still be sent `h`, and will ignore it - so a wallet that assumed otherwise has paid for a note whose secret the SERVICE generated.'
  },
  reasons: MTH_REASONS,
  outcomes: {
    'extension-bound':
      'comment and h name the same output; an invoice is issued carrying `mintToHash: true`, and settlement credits that committed hash. The payment preimage names nothing',
    'comment-only':
      'no h was sent: the mandatory comment still names the output, and the payment preimage names nothing',
    'malformed-h':
      'not 32 bytes of hex in any casing: refused before any invoice exists, so a wallet never pays for a quote the SERVICE was always going to reject',
    collision:
      'refused before any invoice exists, with the same reason a colliding output hash gets on the withdraw callback, so a probe learns nothing about which ids exist'
  },
  idsAlreadyInUse: {
    note: MTH_NOTE_ID,
    invoicePaymentHash: MTH_INVOICE_HASH,
    pendingQuoteOutput: MTH_QUOTE_OUTPUT,
    why: 'An id already spoken for must never be minted over. A note\'s id has a preimage every previous holder knows; an invoice\'s payment hash points a future payer\'s money at a stranger\'s note, since its verify endpoint serves the preimage that IS the k1 of whatever sits under that id; and a second quote at an id another quote is already waiting to credit means whichever settles first takes it and the other payment lands nowhere.'
  },
  cases: [
    mintToHashCase('no h at all', null, 'the current LUD-25 flow: the mandatory comment names the output without the extension'),
    mintToHashCase('a well-formed h', MTH_H),
    mintToHashCase(
      'an h that is not hex',
      'z'.repeat(64),
      'the value is 32 bytes; a string that is not hex is not 32 bytes of anything'
    ),
    mintToHashCase('an h one character short', '0'.repeat(63)),
    mintToHashCase('an h one character long', '0'.repeat(65)),
    mintToHashCase(
      'an empty h',
      '',
      'present and empty is not the same as absent. A wallet that sent `h=` meant to bind, and handing it an unbound quote in silence is how it pays for a note whose secret the SERVICE generated'
    ),
    mintToHashCase(
      'an h in upper case hex',
      MTH_H.toUpperCase(),
      'the same 32 bytes as the lowercase case above, so it names the same output and lands at the same id. A WALLET still MUST send lowercase; a SERVICE that keys the upper-case string instead has filed the note where the wallet will never look for it'
    ),
    mintToHashCase(
      'an h that already names a note',
      MTH_NOTE_ID,
      'every previous holder of that note knows the preimage of its id'
    ),
    mintToHashCase(
      'an h in upper case hex that already names a note',
      MTH_NOTE_ID.toUpperCase(),
      'case is normalised BEFORE the collision check, or an upper-case spelling walks straight past it and mints over a live note'
    ),
    mintToHashCase(
      'an h that already names an invoice this SERVICE issued',
      MTH_INVOICE_HASH,
      'that invoice\'s verify endpoint serves the preimage which IS the k1 of whatever sits under the id'
    ),
    mintToHashCase(
      'an h another quote is already waiting to credit',
      MTH_QUOTE_OUTPUT,
      'two payments, one output id: whichever settles first takes it and the other payer has bought nothing'
    )
  ],
  settlement: {
    description:
      'One worked settlement, both ways round, so an implementation can check where the note landed rather than only that an invoice came back.',
    walletSecret: MTH_SECRET,
    comment: MTH_H,
    h: MTH_H,
    preimage: MTH_PREIMAGE,
    paymentHash: MTH_PAYMENT_HASH,
    extensionBound: {
      noteId: MTH_H,
      k1: MTH_SECRET,
      preimageIsAValidK1: false,
      note: 'a software wallet can claim by asking the withdraw endpoint for its own secret directly. A sealed signer that will not export that secret instead uses the optional bound receipt below to confirm the note without revealing k1'
    },
    commentOnly: {
      noteId: MTH_H,
      k1: MTH_SECRET,
      preimageIsAValidK1: false,
      note: 'without h, the mandatory comment still binds the freshly minted note to the wallet secret'
    }
  },
  receipt: {
    description:
      'An optional LUD-21 settlement receipt for a bound quote. This is needed by a sealed signer that generated k1 but will not export it merely so its companion app can probe the withdraw endpoint. The quote commits to the exact output id and net amount before payment. Once settled, verify repeats that commitment and adds the ordinary LUD-25 note signature. No field changes the legacy LUD-21 meaning of preimage: it remains payment proof and still does not open the bound note.',
    optional: true,
    field: 'mint',
    keyEstablishment: {
      rule: 'The WALLET must know the receipt verification key before it pays: recover the signing node identity from the BOLT-11 invoice, or read mintPubkey from the payRequest under the wallet\'s existing trust/pinning policy.',
      payRequest: {commentAllowed: 64, mintToHash: true, mintPubkey: MINT_PUB}
    },
    commitment: {
      h: 'the normalised output id committed by this quote; 32 bytes as 64 lowercase hex',
      amount: 'the exact net note value in millisatoshis after fees',
      sig: 'absent before settlement; after settlement, the ordinary recoverable LUD-25 signature over LNURLcash:<amount>:<h>'
    },
    quote: {
      pr: 'lnbc210n1pjqrstuvwxyz',
      verify: 'https://mint.example/verify/' + MTH_PAYMENT_HASH,
      mintToHash: true,
      mint: {h: MTH_H, amount: MTH_AMOUNT}
    },
    unsettled: {
      status: 'OK',
      settled: false,
      preimage: null,
      pr: 'lnbc210n1pjqrstuvwxyz',
      mint: {h: MTH_H, amount: MTH_AMOUNT}
    },
    settled: {
      status: 'OK',
      settled: true,
      preimage: MTH_PREIMAGE,
      pr: 'lnbc210n1pjqrstuvwxyz',
      mint: {h: MTH_H, amount: MTH_AMOUNT, sig: MTH_RECEIPT_SIG}
    },
    walletRules: [
      'A WALLET that requires a receipt MUST refuse to show or pay an invoice unless quote.mintToHash is exactly true and quote.mint matches the h it requested and the exact amount it expects to receive.',
      'Before accepting settlement, it MUST match verify.pr to quote.pr, match verify.mint.h and verify.mint.amount to the quote commitment, require settled to be exactly true, and verify mint.sig with the mint public key and its locally held k1.',
      'A SERVICE MUST NOT return mint.sig before settlement. An unsettled response MAY repeat h and amount so a wallet can diagnose a mismatch, but that repetition is not a receipt.',
      'Absence of quote.mint means the optional receipt is not offered. A software wallet still claims the comment-bound note with its own k1; a sealed signer must use another authenticated confirmation path or decline before payment.'
    ],
    invalid: [
      {
        name: 'quote commits a different h',
        quote: {mintToHash: true, mint: {h: MTH_NOTE_ID, amount: MTH_AMOUNT}},
        reason: 'the invoice is not demonstrably buying the output the wallet named'
      },
      {
        name: 'verify changes the net amount',
        verify: {settled: true, mint: {h: MTH_H, amount: MTH_AMOUNT - 1, sig: MTH_RECEIPT_SIG}},
        reason: 'the settled receipt is not the commitment shown before payment'
      },
      {
        name: 'signature appears before settlement',
        verify: {settled: false, mint: {h: MTH_H, amount: MTH_AMOUNT, sig: MTH_RECEIPT_SIG}},
        reason: 'a note signature is evidence of minted value and cannot be issued speculatively'
      },
      {
        name: 'settled response has the wrong signature',
        verify: {settled: true, mint: {h: MTH_H, amount: MTH_AMOUNT, sig: '00'.repeat(65)}},
        reason: 'the signer cannot confirm a note the mint has not authenticated'
      }
    ]
  },
  normalisation: {
    description:
      'One worked pair, so an implementation can check that the two spellings name one output rather than two.',
    sent: MTH_H.toUpperCase(),
    comparedAs: MTH_H,
    outputId: MTH_H,
    sameOutputAs: MTH_H,
    walletSecret: MTH_SECRET,
    note: 'A quote sent with the upper-case spelling settles into a note the wallet opens with its own secret, exactly as the lowercase spelling does. Two spellings, 32 bytes, one output.'
  },
  advertisements: [
    ...advertisementCases('payRequest'),
    ...advertisementCases('mintAddress'),
    ...advertisementCases('quoteResponse')
  ],
  contradictions: [
    {
      name: 'claims the capability and does not bind',
      what: 'any of the three says `mintToHash: true`, but the service ignores h or lets it disagree with the mandatory comment',
      verdict: 'broken',
      why: 'the extension claim is false and any receipt commitment may authenticate a different output from the mandatory comment.'
    },
    {
      name: 'binds and says nothing on the quote',
      what: 'the payRequest advertises it, the quote carries `h`, and the response omits `mintToHash`',
      verdict: 'safe but unconfirmable',
      why: 'the comment-bound note remains safe, but the wallet cannot rely on extension-specific receipt semantics for this quote.'
    },
    {
      name: 'says nothing anywhere and ignores `h`',
      what: 'no extension advertisement or echo; the mandatory comment still names the note',
      verdict: 'not implemented',
      why: 'the additive extension is absent; current LUD-25 comment minting remains fully implemented.'
    }
  ],
  walletRules: [
    'A WALLET MUST persist its chosen secret BEFORE asking for the invoice, then send its hash in the mandatory comment.',
    'A WALLET using the extension MUST repeat that same hash as 64 lowercase hex in h; it MUST NOT send two different output commitments.',
    'A WALLET decides whether the additive h and receipt fields are supported from mintToHash on the payRequest; absence affects only the extension, never the mandatory comment-bound note.',
    'A WALLET requiring a bound receipt MUST check the pay callback\'s own mintToHash and mint commitment before paying. If absent, it declines or uses another authenticated confirmation path; it never falls back to a preimage-backed mint.',
    'A software WALLET needs no verify preimage to claim a comment-bound note: it already knows its secret. A sealed signer MAY require the optional receipt and use verify as authenticated settlement evidence.',
    'A comment-bound note belongs to the WALLET from birth. Seed-derived secrets make it recoverable without relying on payment history.'
  ]
}

// ---- vectors: payment requests -------------------------------------------

// "Send me 500 sat" as a string a payer's wallet can act on: the amount,
// the mints the payee will take, where to deliver it, and when the ask
// stops being live. Not to be confused with pay-request.json, which is
// the LUD-06 payRequest a mint publishes; this is one holder asking
// another for value, and no mint is involved in reading it.
//
// The encoding is the NUT-18 creqA idiom with our own prefix: a fixed
// human-readable prefix, then the request object canonicalised under
// RFC 8785 (JCS) and carried as unpadded base64url. Canonical because two
// wallets building the same request must produce the same string, or a
// payee cannot match what came back to what they asked for.

const REQ_PREFIX = 'lnurlcashreq1'

// RFC 8785. Object keys sorted by UTF-16 code unit, no whitespace, no
// insignificant zeros, strings serialised as ECMAScript JSON.stringify
// does (which leaves non-ASCII alone rather than escaping it). Every
// value in a payment request is a string, an integer or an array of
// strings, so this is the whole of it.
const jcs = value => {
  if (Array.isArray(value)) return '[' + value.map(jcs).join(',') + ']'
  if (value !== null && typeof value === 'object') {
    return (
      '{' +
      Object.keys(value)
        .filter(key => value[key] !== undefined)
        .sort()
        .map(key => JSON.stringify(key) + ':' + jcs(value[key]))
        .join(',') +
      '}'
    )
  }
  return JSON.stringify(value)
}

const encodeRequest = request =>
  REQ_PREFIX + base64urlnopad.encode(utf8ToBytes(jcs(request)))

// a payee's Nostr identity, as a real npub rather than a plausible one
const NPUB = bech32.encode('npub', bech32.toWords(new Uint8Array(32).fill(7)), 200)

// Fixed, so an expiry case means the same thing every time it is run. A
// consumer evaluates the decode cases as if the clock read exactly this.
const REQ_NOW = 1787000000
const REQ_FUTURE = REQ_NOW + 3600
const REQ_PAST = REQ_NOW - 3600

const MINIMAL_REQUEST = {
  v: 1,
  id: '0123456789abcdef',
  amount: '500',
  currency: 'sat',
  methodDetails: {mints: ['mint.example']}
}

const FULL_REQUEST = {
  v: 1,
  id: 'a1b2c3d4e5f60718',
  amount: '21000',
  currency: 'sat',
  methodDetails: {mints: ['mint.example', '127.0.0.1:8899']},
  to: NPUB,
  memo: 'lunch at the café',
  expires: REQ_FUTURE
}

const EXPIRED_REQUEST = {...FULL_REQUEST, id: 'dead0000beef0001', expires: REQ_PAST}

const decodeCase = (name, input, valid, extra = {}) => ({
  name,
  input,
  valid,
  ...extra
})

const paymentRequest = {
  version: VERSION,
  spec: SPEC,
  description:
    'Payment requests: one holder asking another for value. Distinct from pay-request.json, which is the LUD-06 payRequest a mint publishes. A request names an amount in whole sat (as a decimal string, because that is what the 402 payment-method schemas carry), the mints the payee will accept a note from, optionally who to deliver it to, a memo and an expiry. Encoding is the NUT-18 creqA idiom with our own prefix: "lnurlcashreq1" followed by the request object canonicalised under RFC 8785 (JCS) and carried as unpadded base64url. Canonical, because two wallets building the same request must produce the same string or the payee cannot match what came back to what they asked for. The decode cases are evaluated as if the clock read evaluatedAt exactly, so an expiry means the same thing on every run.',
  prefix: REQ_PREFIX,
  encoding: {
    canonicalisation: 'RFC 8785 (JCS)',
    payload: 'base64url of the canonical UTF-8 JSON, no padding',
    layout: 'prefix || base64url(JCS(request))'
  },
  evaluatedAt: REQ_NOW,
  fields: {
    v: 'protocol version, the integer 1',
    id: '16 lowercase hex characters, the payee\'s handle on this request',
    amount: 'whole sat as a decimal string. The payer sends amount * 1000 msat exactly; sub-sat requests are not a thing',
    currency: 'the string "sat"',
    methodDetails: '{mints: string[]} - the hosts a note must come from, at least one',
    to: 'optional. An npub, or a Lightning Address shaped name@domain',
    memo: 'optional free text, shown to the payer and carried back with the note',
    expires: 'optional unix seconds. At or after this the request is no longer payable'
  },
  reasons: {
    'wrong-prefix': 'the string does not begin with lnurlcashreq1',
    'not-base64url': 'the payload is not decodable as unpadded base64url',
    'not-json': 'the payload decodes to bytes that are not a JSON object',
    'unknown-version': 'v is not 1',
    'bad-id': 'id is not 16 lowercase hex characters',
    'amount-not-an-integer': 'amount is not a decimal string naming a whole number of sat above zero',
    'wrong-currency': 'currency is not "sat"',
    'no-mints': 'methodDetails.mints is missing or empty, so no note can satisfy it',
    'unroutable-to': 'to is present but is neither an npub nor name@domain',
    expired: 'expires is at or before the moment the request was read'
  },
  encode: [
    {
      name: 'minimal request',
      request: MINIMAL_REQUEST,
      canonical: jcs(MINIMAL_REQUEST),
      encoded: encodeRequest(MINIMAL_REQUEST)
    },
    {
      name: 'request with a recipient, a memo and an expiry',
      request: FULL_REQUEST,
      canonical: jcs(FULL_REQUEST),
      encoded: encodeRequest(FULL_REQUEST),
      note: 'the memo carries a non-ASCII character on purpose: JCS leaves it alone rather than escaping it, and a canonicaliser that escapes it produces a different string for the same request'
    },
    {
      name: 'keys in a different order encode identically',
      request: {
        methodDetails: {mints: ['mint.example']},
        currency: 'sat',
        amount: '500',
        id: '0123456789abcdef',
        v: 1
      },
      canonical: jcs(MINIMAL_REQUEST),
      encoded: encodeRequest(MINIMAL_REQUEST),
      note: 'the point of canonicalising: the same request built in any order is the same string'
    }
  ],
  decode: [
    decodeCase('minimal request round-trips', encodeRequest(MINIMAL_REQUEST), true, {
      request: MINIMAL_REQUEST
    }),
    decodeCase(
      'request with a recipient, a memo and an expiry round-trips',
      encodeRequest(FULL_REQUEST),
      true,
      {request: FULL_REQUEST}
    ),
    decodeCase(
      'an expiry still in the future is payable',
      encodeRequest({...FULL_REQUEST, id: 'dead0000beef0002', expires: REQ_NOW + 1}),
      true,
      {request: {...FULL_REQUEST, id: 'dead0000beef0002', expires: REQ_NOW + 1}}
    ),
    decodeCase('expired', encodeRequest(EXPIRED_REQUEST), false, {reason: 'expired'}),
    decodeCase(
      'expiring exactly now is expired',
      encodeRequest({...FULL_REQUEST, id: 'dead0000beef0003', expires: REQ_NOW}),
      false,
      {reason: 'expired'}
    ),
    decodeCase(
      'a bad prefix',
      'creqA' + base64urlnopad.encode(utf8ToBytes(jcs(MINIMAL_REQUEST))),
      false,
      {reason: 'wrong-prefix'}
    ),
    decodeCase(
      'the right payload with no prefix at all',
      base64urlnopad.encode(utf8ToBytes(jcs(MINIMAL_REQUEST))),
      false,
      {reason: 'wrong-prefix'}
    ),
    decodeCase(
      'the payload is not base64url',
      REQ_PREFIX + 'not base64url at all!!',
      false,
      {reason: 'not-base64url'}
    ),
    decodeCase(
      'the payload is not a JSON object',
      REQ_PREFIX + base64urlnopad.encode(utf8ToBytes('["a request"]')),
      false,
      {reason: 'not-json'}
    ),
    decodeCase(
      'a version nobody has published',
      encodeRequest({...MINIMAL_REQUEST, v: 2}),
      false,
      {reason: 'unknown-version'}
    ),
    decodeCase(
      'a non-integer amount',
      encodeRequest({...MINIMAL_REQUEST, amount: '500.5'}),
      false,
      {reason: 'amount-not-an-integer'}
    ),
    decodeCase(
      'an amount in exponent notation',
      encodeRequest({...MINIMAL_REQUEST, amount: '5e2'}),
      false,
      {reason: 'amount-not-an-integer'}
    ),
    decodeCase(
      'an amount of zero',
      encodeRequest({...MINIMAL_REQUEST, amount: '0'}),
      false,
      {reason: 'amount-not-an-integer'}
    ),
    decodeCase(
      'an amount that is a number rather than a string',
      encodeRequest({...MINIMAL_REQUEST, amount: 500}),
      false,
      {reason: 'amount-not-an-integer'}
    ),
    decodeCase(
      'an empty mints array',
      encodeRequest({...MINIMAL_REQUEST, methodDetails: {mints: []}}),
      false,
      {reason: 'no-mints'}
    ),
    decodeCase(
      'no methodDetails at all',
      encodeRequest({v: 1, id: '0123456789abcdef', amount: '500', currency: 'sat'}),
      false,
      {reason: 'no-mints'}
    ),
    decodeCase(
      'a to that is neither an npub nor address-shaped',
      encodeRequest({...MINIMAL_REQUEST, to: 'send it to dave'}),
      false,
      {reason: 'unroutable-to'}
    ),
    decodeCase(
      'a to that looks like an npub but does not decode',
      encodeRequest({...MINIMAL_REQUEST, to: 'npub1thisisnotarealkeyatall'}),
      false,
      {reason: 'unroutable-to'}
    ),
    decodeCase(
      'a Lightning Address shaped to is fine',
      encodeRequest({...MINIMAL_REQUEST, to: 'alice@mint.example'}),
      true,
      {request: {...MINIMAL_REQUEST, to: 'alice@mint.example'}}
    ),
    decodeCase(
      'a currency that is not sat',
      encodeRequest({...MINIMAL_REQUEST, currency: 'msat'}),
      false,
      {reason: 'wrong-currency'}
    ),
    decodeCase(
      'an id that is not 16 hex characters',
      encodeRequest({...MINIMAL_REQUEST, id: 'lunch'}),
      false,
      {reason: 'bad-id'}
    ),
    decodeCase('an empty string', '', false, {reason: 'wrong-prefix'}),
    decodeCase('the prefix and nothing else', REQ_PREFIX, false, {reason: 'not-json'})
  ]
}

// ---- vectors: settling a note for value ----------------------------------

// What a server does when a bearer note arrives as payment. The whole of
// it is a decision table, and the ORDER of the table is the interesting
// part: a note that is wrong in two ways must be refused for the first
// reason, or two servers give a payer two different explanations for the
// same note.
//
// The rotate that settles the note is deliberately last. It is both the
// ownership transfer and the double-spend check, and it must not happen
// until every other reason to refuse has been ruled out - a server that
// rotates first and checks the amount second has taken the money and
// refused the request.

const SETTLE_ORDER = [
  'the note URL parses and names a host',
  'the host is one of acceptedMints',
  'the mint is asked what the note is worth, which is where a spent or in-flight note surfaces',
  'when requireSignature, the note carries a certificate (c) and it verifies against the mint pubkey',
  'the value the mint reports is at least minMsat',
  'rotate: the settlement and the double-spend check in one call'
]

const SETTLE_OUTCOMES = {
  accept: 'the note settles and the server grants what was paid for',
  'wrong-host': 'the note is from a mint this server does not accept, or the server accepts none',
  spent: 'the mint no longer knows the secret - somebody has already had this value',
  pending: 'the note is mid-melt, so its value is committed but not yet gone; a server must not treat this as spent OR as available',
  'missing-signature': 'a signature was required and the note carries none',
  'bad-signature': 'a signature was required and it does not verify against the mint pubkey',
  insufficient: 'the note is worth less than the price'
}

const settleOutcome = c => {
  const hosts = c.acceptedMints.map(h => h.toLowerCase())
  if (!hosts.includes(c.noteHost.toLowerCase())) return 'wrong-host'
  if (c.noteState === 'spent') return 'spent'
  if (c.noteState === 'pending') return 'pending'
  if (c.requireSignature && !c.hasSig) return 'missing-signature'
  if (c.requireSignature && !c.sigValid) return 'bad-signature'
  if (c.maxWithdrawableMsat < c.minMsat) return 'insufficient'
  return 'accept'
}

const settleCase = (name, overrides, note) => {
  const c = {
    name,
    noteHost: 'mint.example',
    acceptedMints: ['mint.example'],
    maxWithdrawableMsat: 21000,
    minMsat: 21000,
    hasSig: true,
    sigValid: true,
    requireSignature: false,
    noteState: 'live',
    ...overrides
  }
  return {...c, outcome: settleOutcome(c), ...(note ? {note} : {})}
}

const settleForValue = {
  version: VERSION,
  spec: SPEC,
  description:
    'The decision table a server works through when a LUD-25 bearer note arrives as payment. Every field is what the server knows at that point: the host the note names, the mints it accepts, what the mint says the note is worth, the price, whether the note carries a signature and whether that signature verifies, whether the server requires one, and what state the mint reports. The order matters as much as the answers: a note wrong in two ways is refused for the first reason in order, or two servers explain the same note two different ways. The rotate that settles the note comes last of all, because it is both the ownership transfer and the double-spend check, and a server that rotates before checking the amount has taken the money and refused the request.',
  order: SETTLE_ORDER,
  outcomes: SETTLE_OUTCOMES,
  hostComparison:
    'Hosts are compared lowercased, port included. A note from mint.example:8899 does not satisfy a server accepting mint.example, because they are not the same service.',
  signaturePolicy:
    'The signature is only consulted when the server requires one. Without requireSignature a note carrying a signature that does not verify is still accepted, and that is not a hole: the value came from asking the mint, which is authoritative, and the signature would only have saved a round trip. A server that wants offline refusal sets requireSignature.',
  cases: [
    settleCase('a good note at an accepted mint', {}),
    settleCase('worth more than the price', {maxWithdrawableMsat: 100000}),
    settleCase('worth exactly the price', {maxWithdrawableMsat: 21000}, 'the boundary: at the price is paid, not short'),
    settleCase('one msat short', {maxWithdrawableMsat: 20999}),
    settleCase('no signature, and none required', {hasSig: false, sigValid: false}),
    settleCase(
      'a signature that does not verify, with none required',
      {hasSig: true, sigValid: false},
      'accepted: the value came from asking the mint, which is authoritative. A server that wants to refuse this sets requireSignature'
    ),
    settleCase('a signature that verifies, and one required', {requireSignature: true}),
    settleCase('no signature, and one required', {requireSignature: true, hasSig: false, sigValid: false}),
    settleCase(
      'a signature that does not verify, and one required',
      {requireSignature: true, sigValid: false}
    ),
    settleCase('a note from a mint this server does not accept', {noteHost: 'other.example'}),
    settleCase(
      'a server that accepts no mints at all',
      {acceptedMints: []},
      'not a wildcard: a server with an empty list takes nothing'
    ),
    settleCase(
      'the same host on a different port',
      {noteHost: 'mint.example:8899'},
      'a port is part of the host; these are two services, not one'
    ),
    settleCase(
      'the same host in a different case',
      {noteHost: 'MINT.EXAMPLE'},
      'hosts are compared lowercased, so this is the same service'
    ),
    settleCase('an already spent note', {noteState: 'spent'}),
    settleCase(
      'a note mid-melt',
      {noteState: 'pending'},
      'not spent and not available: the melt may still fail and hand the value back, so a server must refuse without recording it as burned'
    ),
    settleCase(
      'spent, and from a mint this server does not accept',
      {noteState: 'spent', noteHost: 'other.example'},
      'the host is checked before the mint is asked anything, so this is wrong-host'
    ),
    settleCase(
      'spent, and too small anyway',
      {noteState: 'spent', maxWithdrawableMsat: 1},
      'the mint answers before the amount is compared, so this is spent'
    ),
    settleCase(
      'unsigned, required, and too small anyway',
      {requireSignature: true, hasSig: false, sigValid: false, maxWithdrawableMsat: 1},
      'the signature is checked before the amount'
    ),
    settleCase(
      'accepted from the second mint in the list',
      {noteHost: '127.0.0.1:8899', acceptedMints: ['mint.example', '127.0.0.1:8899']}
    )
  ]
}

// ---- vectors: spends (LUD-25 unified taproot) -----------------------------
//
// Everything a mint or wallet needs to spend and judge a note, beyond the
// five vectors 25.md publishes: bearer notes of both parities, one key's ck1
// at several domains and the domains it must fail at, a three-leaf tree with
// a leaf the leaf policy refuses on each of its two grounds, a signature
// check inside a leaf, the time-claim policy at every threshold, and the
// cw1 payloads that must not decode. Expected verdicts are written out by
// hand; the selfcheck recomputes each with its own reading of the rules.

const SPEND_NOW = 1_800_000_000
const SEQUENCE_FINAL = 0xffffffff
const SEQUENCE_NO_RELATIVE = 0xfffffffe
const SEQUENCE_TIME_FLAG = 1 << 22

const bearerCase = (name, preimage) => {
  const note = bearerNoteOf(preimage)
  return {
    name,
    preimage: bytesToHex(note.preimage),
    h: bytesToHex(note.h),
    leaf: bytesToHex(note.leaf),
    tapleafHash: bytesToHex(note.leafHash),
    tweak: bytesToHex(numberTo32(note.t)),
    Q: bytesToHex(note.Q),
    parity: note.parity,
    controlBlock: bytesToHex(note.controlBlock),
    cp1: bech32mOf('cp', note.Q),
    cw1: cw1Of({script: note.leaf, controlBlock: note.controlBlock, witness: [note.preimage]})
  }
}

// The first preimage in a fixed sequence whose note has an odd-y Q, so the
// control block's parity bit is exercised both ways.
const oddParityPreimage = (() => {
  for (let i = 0; ; i++) {
    const preimage = sha256(utf8ToBytes(`lnurlcash-conformance odd parity ${i}`))
    if (bearerNoteOf(preimage).parity === 1) return preimage
  }
})()

const spendBearers = [
  bearerCase("test vector 5's preimage (even Q)", hexToBytes('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f')),
  bearerCase('an odd-y Q, so the control block starts 0xc1', oddParityPreimage),
  bearerCase('all 0xff', hexToBytes('ff'.repeat(32)))
]

// One key at several domains: vector 1's purpose-0 sk_0, so the mint.example
// ck1 is test vector 3's exactly.
const SPEND_KEY = hexToBytes('3616b02290a133da73e758a54dbff1bf6439b4067a820cb51ca873fa4a13a96a')
const SPEND_KEY_Q = schnorr.getPublicKey(SPEND_KEY)
const keyPathAt = domain => {
  const normalised = domain.toLowerCase()
  const spend = keyPathSpendOf(SPEND_KEY, normalised)
  return {
    domain,
    normalisedDomain: normalised,
    prevoutTxid: bytesToHex(prevoutTxidOf(normalised)),
    sighash: bytesToHex(spend.sighash),
    signature: bytesToHex(spend.signature),
    ck1: spend.ck1
  }
}

// The three-leaf tree the grader rotates a funded note into, under a fixed
// internal key the holder owns: a hashlock that should open it, the same
// shape at an unknown leaf version, and a hashlock followed by OP_SUCCESS80.
// Consensus accepts all three; LUD-25 has a SERVICE refuse the last two.
const TREE_INTERNAL_SECRET = sha256(utf8ToBytes('lnurlcash-conformance tree internal key'))
const treeCase = () => {
  const internalKey = schnorr.getPublicKey(TREE_INTERNAL_SECRET)
  const preimages = ['0a', '0b', '0c'].map(byte => hexToBytes(byte.repeat(32)))
  const leaves = [
    {version: 0xc0, script: bearerLeafOf(sha256(preimages[0])), verdict: 'accept', reason: null},
    {version: 0xc2, script: bearerLeafOf(sha256(preimages[1])), verdict: 'reject', reason: 'unknown tapleaf version'},
    {
      version: 0xc0,
      script: concat(bearerLeafOf(sha256(preimages[2])), Uint8Array.of(0x50)),
      verdict: 'reject',
      reason: 'OP_SUCCESS'
    }
  ]
  const hashes = leaves.map(leaf => tapLeafHash(leaf.script, leaf.version))
  const left = tapBranch(hashes[0], hashes[1])
  const root = tapBranch(left, hashes[2])
  const {t, Q, parity} = taprootOutput(internalKey, root)
  const paths = [[hashes[1], hashes[2]], [hashes[0], hashes[2]], [left]]
  // The key path signs for Q with the tweaked secret: the internal secret,
  // negated first if its point has odd y, plus the tweak.
  const P = secp256k1.Point.BASE.multiply(bytesToNumber(TREE_INTERNAL_SECRET))
  const d = P.y % 2n === 0n ? bytesToNumber(TREE_INTERNAL_SECRET) : CURVE_N - bytesToNumber(TREE_INTERNAL_SECRET)
  const tweakedSecret = numberTo32((d + t) % CURVE_N)
  if (bytesToHex(schnorr.getPublicKey(tweakedSecret)) !== bytesToHex(Q)) throw new Error('tweaked key is not Q')
  const keySighash = keyPathSighashOf(Q, 'mint.example')
  const keySignature = schnorr.sign(keySighash, tweakedSecret, SCHNORR_AUX)
  return {
    internalSecretKey: bytesToHex(TREE_INTERNAL_SECRET),
    internalKey: bytesToHex(internalKey),
    shape: 'root = branch(branch(leaves[0], leaves[1]), leaves[2])',
    merkleRoot: bytesToHex(root),
    tweak: bytesToHex(numberTo32(t)),
    Q: bytesToHex(Q),
    parity,
    cp1: bech32mOf('cp', Q),
    leaves: leaves.map((leaf, i) => {
      const controlBlock = concat(Uint8Array.of(leaf.version | parity), internalKey, ...paths[i])
      return {
        version: leaf.version,
        script: bytesToHex(leaf.script),
        tapleafHash: bytesToHex(hashes[i]),
        controlBlock: bytesToHex(controlBlock),
        witness: [bytesToHex(preimages[i])],
        cw1: cw1Of({script: leaf.script, controlBlock, witness: [preimages[i]]}),
        verdict: leaf.verdict,
        reason: leaf.reason
      }
    }),
    keyPath: {
      domain: 'mint.example',
      tweakedSecretKey: bytesToHex(tweakedSecret),
      sighash: bytesToHex(keySighash),
      signature: bytesToHex(keySignature),
      ck1: bech32mOf('ck', concat(Q, keySignature))
    }
  }
}

// A leaf that checks a signature, so a signer can check its script-path
// sighash: BIP-342's extension appended, and the claimed time signed.
const CHECKSIG_SECRET = sha256(utf8ToBytes('lnurlcash-conformance checksig key'))
const checksigCase = () => {
  const key = schnorr.getPublicKey(CHECKSIG_SECRET)
  const leaf = concat(Uint8Array.of(0x20), key, Uint8Array.of(0xac))
  const {Q, parity} = taprootOutput(NUMS_H, tapLeafHash(leaf))
  const controlBlock = concat(Uint8Array.of(TAPLEAF_VERSION | parity), NUMS_H)
  const domain = 'mint.example'
  const signed = (locktime, sequence) => {
    const fields = sigMsgFieldsOf({Q, domain, locktime, sequence, leaf})
    const sigMsg = concat(...fields.map(([, value]) => value))
    const sighash = tapSighashOf(sigMsg)
    const signature = schnorr.sign(sighash, CHECKSIG_SECRET, SCHNORR_AUX)
    return {
      locktime,
      sequence,
      sigMsg: bytesToHex(sigMsg),
      sighash: bytesToHex(sighash),
      signature: bytesToHex(signature),
      cw1: cw1Of({locktime, sequence, script: leaf, controlBlock, witness: [signature]})
    }
  }
  return {
    secretKey: bytesToHex(CHECKSIG_SECRET),
    pubkey: bytesToHex(key),
    leaf: bytesToHex(leaf),
    controlBlock: bytesToHex(controlBlock),
    Q: bytesToHex(Q),
    cp1: bech32mOf('cp', Q),
    domain,
    spends: [signed(0, SEQUENCE_FINAL), signed(1_700_000_000, SEQUENCE_NO_RELATIVE)]
  }
}

const timeClaim = (name, {locktime = 0, sequence = SEQUENCE_FINAL, lockedAt = SPEND_NOW - 86_400}, verdict, why) => ({
  name,
  locktime,
  sequence,
  now: SPEND_NOW,
  lockedAt,
  verdict,
  why
})

const timeClaims = [
  timeClaim('no claim at all', {}, 'accept', 'locktime 0 and a final sequence claim nothing'),
  timeClaim('a block height', {locktime: 800_000, sequence: SEQUENCE_NO_RELATIVE}, 'reject', 'below 500,000,000 an nLockTime is a block height, which has no meaning without a chain'),
  timeClaim('one below the threshold', {locktime: 499_999_999, sequence: SEQUENCE_NO_RELATIVE}, 'reject', 'still a block height'),
  timeClaim('the threshold itself', {locktime: 500_000_000, sequence: SEQUENCE_NO_RELATIVE}, 'accept', 'at least 500,000,000 is a Unix time, and this one is long past'),
  timeClaim('a Unix time in the past', {locktime: SPEND_NOW - 1, sequence: SEQUENCE_NO_RELATIVE}, 'accept', 'already reached by the mint clock'),
  timeClaim('exactly now', {locktime: SPEND_NOW, sequence: SEQUENCE_NO_RELATIVE}, 'accept', 'not in the future'),
  timeClaim('one second in the future', {locktime: SPEND_NOW + 1, sequence: SEQUENCE_NO_RELATIVE}, 'reject', 'a locktime the mint clock has not reached'),
  timeClaim('the largest locktime', {locktime: 0xffffffff, sequence: SEQUENCE_NO_RELATIVE}, 'reject', 'far in the future'),
  timeClaim('a future locktime under a final sequence', {locktime: SPEND_NOW + 1, sequence: SEQUENCE_FINAL}, 'reject', 'LUD-25 judges any non-zero nLockTime, even where a final sequence would switch it off on chain'),
  timeClaim('a block-count relative lock', {sequence: 10}, 'reject', 'bit 31 clear enables a relative lock, and without the time flag (bit 22) it counts blocks'),
  timeClaim('a relative lock of zero blocks', {sequence: 0}, 'reject', 'still an enabled block-count lock, however short'),
  timeClaim('a relative time lock not yet elapsed', {sequence: SEQUENCE_TIME_FLAG | 1, lockedAt: SPEND_NOW - 511}, 'reject', 'one 512-second unit from when the mint credited the note, one second short'),
  timeClaim('a relative time lock exactly elapsed', {sequence: SEQUENCE_TIME_FLAG | 1, lockedAt: SPEND_NOW - 512}, 'accept', 'one 512-second unit has passed since the mint credited the note'),
  timeClaim('the largest relative time lock', {sequence: SEQUENCE_TIME_FLAG | 0xffff, lockedAt: SPEND_NOW - 86_400}, 'reject', '65535 units is over a year'),
  timeClaim('bits outside the BIP-68 mask', {sequence: SEQUENCE_TIME_FLAG | (1 << 16) | 1, lockedAt: SPEND_NOW - 512}, 'accept', 'only the low 16 bits count units; bits 16 to 21 are ignored, as BIP-68 ignores them'),
  timeClaim('the disable bit set over a block count', {sequence: 0x80000000 + 10}, 'accept', 'bit 31 set switches the relative lock off entirely'),
  timeClaim('both claims, both satisfied', {locktime: SPEND_NOW - 1, sequence: SEQUENCE_TIME_FLAG | 1, lockedAt: SPEND_NOW - 512}, 'accept', 'each rule is checked on its own')
]

// Bitwise operators in JS are signed 32-bit, so a sequence built with one
// can turn negative. Every claim must stay a uint32.
for (const t of timeClaims) {
  if (![t.locktime, t.sequence].every(n => Number.isInteger(n) && n >= 0 && n <= 0xffffffff)) {
    throw new Error(`${t.name}: not a uint32 claim`)
  }
}

const leafPolicy = (name, version, script, verdict, why) => ({name, version, script: bytesToHex(script), verdict, why})
const vector5Leaf = bearerLeafOf(hexToBytes('630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd'))
const leafPolicies = [
  leafPolicy('a bearer hashlock', 0xc0, vector5Leaf, 'allowed', 'the one tapscript leaf version'),
  leafPolicy('the same leaf at version 0xc2', 0xc2, vector5Leaf, 'refused', 'an unknown leaf version succeeds unconditionally under consensus'),
  leafPolicy('the same leaf at version 0xfe', 0xfe, vector5Leaf, 'refused', 'likewise'),
  leafPolicy('OP_SUCCESS80 alone', 0xc0, Uint8Array.of(0x50), 'refused', '0x50 is OP_SUCCESS80 in tapscript'),
  leafPolicy('OP_SUCCESS98', 0xc0, Uint8Array.of(0x51, 0x62), 'refused', '0x62 (OP_VER in legacy script) is OP_SUCCESS98'),
  leafPolicy('OP_SUCCESS187', 0xc0, Uint8Array.of(0xbb), 'refused', 'the first of the 187-254 run'),
  leafPolicy('OP_SUCCESS254', 0xc0, Uint8Array.of(0x51, 0xfe), 'refused', 'the last of it'),
  leafPolicy('0xff is not an OP_SUCCESS', 0xc0, Uint8Array.of(0x51, 0xff), 'allowed', 'OP_INVALIDOPCODE fails under consensus but is no upgrade hook, so the leaf policy has nothing to say'),
  leafPolicy('0x50 inside a direct push', 0xc0, Uint8Array.of(0x01, 0x50, 0x51), 'allowed', 'pushed data is data, not an opcode'),
  leafPolicy('0x50 and 0x62 inside OP_PUSHDATA1', 0xc0, Uint8Array.of(0x4c, 0x02, 0x50, 0x62, 0x51), 'allowed', 'OP_PUSHDATA1 carries a one-byte length'),
  leafPolicy('0xbb and 0xfe inside OP_PUSHDATA2', 0xc0, Uint8Array.of(0x4d, 0x02, 0x00, 0xbb, 0xfe, 0x51), 'allowed', 'OP_PUSHDATA2 carries a two-byte little-endian length'),
  leafPolicy('0x50 inside OP_PUSHDATA4', 0xc0, Uint8Array.of(0x4e, 0x01, 0x00, 0x00, 0x00, 0x50, 0x51), 'allowed', 'OP_PUSHDATA4 carries a four-byte little-endian length'),
  leafPolicy('OP_SUCCESS after pushed data', 0xc0, Uint8Array.of(0x01, 0x51, 0x50), 'refused', 'the scan resumes after the push')
]

// Payloads built from test vector 5's cw1, each broken one way.
const vector5Payload = cw1PayloadOf({
  script: vector5Leaf,
  controlBlock: hexToBytes('c050929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0'),
  witness: [hexToBytes('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f')]
})
const flipParity = payload => {
  const out = payload.slice()
  const controlAt = 8 + 2 + vector5Leaf.length + 2
  out[controlAt] ^= 0x01
  return out
}
const malformedCw1 = [
  {name: 'a trailing byte after the last item', value: bech32mOf('cw', concat(vector5Payload, Uint8Array.of(0x00))), why: 'the length prefixes must consume the payload exactly'},
  {name: 'the last item one byte short', value: bech32mOf('cw', vector5Payload.slice(0, -1)), why: 'a length prefix claims more bytes than remain'},
  {name: 'a length prefix cut in half', value: bech32mOf('cw', concat(vector5Payload.slice(0, 8), Uint8Array.of(0x00))), why: 'one byte where two are needed'},
  {name: 'the script alone', value: bech32mOf('cw', vector5Payload.slice(0, 8 + 2 + vector5Leaf.length)), why: 'no control block'},
  {name: 'the header alone', value: bech32mOf('cw', vector5Payload.slice(0, 8)), why: 'no script and no control block'},
  {name: 'shorter than the header', value: bech32mOf('cw', vector5Payload.slice(0, 7)), why: 'not even a locktime and a sequence'},
  {name: 'a control block of 32 bytes', value: cw1Of({script: vector5Leaf, controlBlock: NUMS_H, witness: []}), why: 'a control block is 33 + 32m bytes'},
  {name: 'a control block of 34 bytes', value: cw1Of({script: vector5Leaf, controlBlock: concat(Uint8Array.of(0xc0), NUMS_H, Uint8Array.of(0)), witness: []}), why: 'a control block is 33 + 32m bytes'},
  {name: 'the wrong parity bit', value: bech32mOf('cw', flipParity(vector5Payload)), why: 'the control block names the other Q parity, so it commits to no key'},
  {name: 'a ck human-readable part', value: bech32mOf('ck', vector5Payload), why: 'a cw1 payload under the ck prefix'},
  {name: 'a bech32 checksum', value: bech32.encode('cw', bech32.toWords(vector5Payload), false), why: 'bech32, not bech32m'}
]

const offCurve = x => ({x, cp1: bech32mOf('cp', hexToBytes(x))})
const invalidCp1 = [
  {...offCurve('0000000000000000000000000000000000000000000000000000000000000005'), why: 'x = 5 is not the x coordinate of any secp256k1 point'},
  {...offCurve('fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f'), why: 'x = p is outside the field'}
]
for (const c of invalidCp1) {
  let onCurve = true
  try {
    liftEven(hexToBytes(c.x))
  } catch {
    onCurve = false
  }
  if (onCurve) throw new Error(`${c.x} is on the curve after all`)
}

const spends = {
  version: VERSION,
  spec: SPEC,
  description:
    'Spending a LUD-25 note (lnurl/luds 6e865b1, "unified taproot verification"; keys per 50d740a). Every note is a BIP-341 output key Q; a ck1 opens it by the key path and a cw1 by one leaf of its script tree, and every signature in either signs the BIP-341 sighash of input 0 of the canonical spend transaction for the mint\'s domain. bearers: bearer notes (NUMS internal key, one OP_SHA256 <h> OP_EQUAL leaf) with every intermediate value. keyPath: one key\'s ck1 at several domains, and crossDomain pairs that must not verify. tree: the three-leaf note the grader rotates a funded note into, with each leaf\'s cw1 and the verdict LUD-25\'s leaf policy gives it, and the key path of the tweaked key. checksig: a <key> OP_CHECKSIG leaf with its script-path SigMsg and sighash at two claimed times. timeClaims, leafPolicy: the two SERVICE-side rules consensus does not decide, each case with the verdict and why. malformedCw1 and invalidCp1 must not decode to a note. shortForms: a 64-hex value names the same note, or makes the same spend, as its long form. Expected verdicts are written by hand; tools/selfcheck.mjs recomputes every one.',
  conventions: {
    domain: "the SERVICE's full domain name, lowercased, never its scheme or port: new URL(noteUrl).hostname.toLowerCase()",
    canonicalSpendTransaction:
      'nVersion 2; vin[0] prevout (tagged_hash("LNURLcash/mint", domain), 0), empty scriptSig, nSequence as claimed; vout[0] value 0, empty scriptPubKey; nLockTime as claimed; spent output (OP_1 <Q>, 0). Serialised with its witness in spec-vectors.json vector3.spendTransaction',
    sigMsg:
      'hash_type 0x00 || nVersion u32le 2 || nLockTime u32le || sha256(prevout txid || u32le 0) || sha256(i64le 0) || sha256(0x22 || 0x51 0x20 || Q) || sha256(u32le nSequence) || sha256(i64le 0 || 0x00) || spend_type (0x00 key path, 0x02 script path) || input_index u32le 0, then for a script path tapleaf_hash(leaf) || 0x00 || 0xffffffff',
    sighash: 'tagged_hash("TapSighash", 0x00 || SigMsg)',
    keyPath: 'ck1 = Q (32) || BIP-340 signature (64) over the key-path sighash with locktime 0 and sequence 0xffffffff; SIGHASH_DEFAULT only; any other payload length is refused',
    cw1Payload: 'u32 locktime || u32 sequence || (u16 len || item)* over the script, the control block, then the witness items bottom of stack first; integers big-endian; the prefixes must consume the payload exactly, and a script and control block are mandatory',
    leafPolicy: {
      leafVersion: 'control_block[0] & 0xfe must be 0xc0',
      opSuccess: [80, 98, '126-129', '131-134', 137, 138, 141, 142, '149-153', '187-254'],
      scan: 'opcodes outside pushed data only: 0x01-0x4b push that many bytes, OP_PUSHDATA1/2/4 (0x4c/0x4d/0x4e) push a 1/2/4-byte little-endian length'
    },
    timeClaims: {
      locktimeThreshold: 500_000_000,
      locktime: 'non-zero: refused below the threshold (a block height), refused above the mint clock',
      sequenceDisableFlag: 0x80000000,
      sequenceTypeFlag: SEQUENCE_TIME_FLAG,
      sequenceValueMask: 0xffff,
      granularitySeconds: 512,
      sequence: 'bit 31 set: no relative lock. Otherwise bit 22 must be set (else a block count, refused), and (sequence & 0xffff) * 512 seconds must have passed since the mint credited the note (lockedAt)'
    }
  },
  nums: bytesToHex(NUMS_H),
  bearers: spendBearers,
  keyPath: {
    secretKey: bytesToHex(SPEND_KEY),
    Q: bytesToHex(SPEND_KEY_Q),
    cp1: bech32mOf('cp', SPEND_KEY_Q),
    spends: ['mint.example', 'moneyer.dev', 'localhost', '127.0.0.1', 'MINT.EXAMPLE'].map(keyPathAt),
    crossDomain: [
      {signedFor: 'mint.example', verifiedAt: 'moneyer.dev', valid: false, why: 'another mint'},
      {signedFor: 'mint.example', verifiedAt: 'mint.example.com', valid: false, why: 'a longer name is a different domain'},
      {signedFor: 'localhost', verifiedAt: '127.0.0.1', valid: false, why: 'the same machine under another name is another domain'},
      {signedFor: 'mint.example', verifiedAt: 'MINT.EXAMPLE', valid: true, why: 'domains are compared lowercased'}
    ]
  },
  domains: [
    {url: 'https://mint.example/w?k1=00', domain: 'mint.example'},
    {url: 'https://Mint.Example/w', domain: 'mint.example'},
    {url: 'http://127.0.0.1:8899/w', domain: '127.0.0.1'},
    {url: 'https://localhost:3338/w', domain: 'localhost'},
    {url: 'lnurlw://moneyer.dev/w?k1=00', domain: 'moneyer.dev'}
  ],
  tree: treeCase(),
  checksig: checksigCase(),
  timeClaims,
  leafPolicy: leafPolicies,
  malformedCw1,
  invalidCp1,
  shortForms: spendBearers.map(b => ({
    Q: b.Q,
    cp1Slot: {hex: b.h, sameAs: b.cp1},
    k1Slot: {hex: b.preimage, sameAs: b.cw1}
  }))
}

// ---- write ---------------------------------------------------------------

const files = [
  write('cash-derivation.json', cashDerivation),
  write('bech32.json', bech32Vectors),
  write('url-admission.json', urlAdmission),
  write('input-resolution.json', inputResolution),
  write('note-url.json', noteUrl),
  write('fees.json', fees),
  write('bolt11.json', bolt11),
  write('callbacks.json', callbacks),
  write('responses.json', responses),
  write('withdraw-info.json', withdrawInfo),
  write('pay-request.json', payRequest),
  write('lifecycle.json', lifecycle),
  write('threat-suite.json', threatSuite),
  write('payment-request.json', paymentRequest),
  write('settle-for-value.json', settleForValue),
  write('retried-mutation.json', retriedMutation),
  write('mint-to-hash.json', mintToHash),
  write('part2.json', part2),
  write('nostr-seed.json', nostrSeed),
  write('spec-vectors.json', specVectors),
  write('spends.json', spends)
]

write('index.json', {
  version: VERSION,
  spec: SPEC,
  generatedBy: 'tools/generate.mjs',
  description:
    'Language-neutral conformance vectors for LNURLcash (LUD-25). Every implementation is expected to load these files directly rather than transcribe them.',
  files: files.filter(f => f !== 'index.json')
})

console.log(`wrote ${files.length + 1} vector files to vectors/`)
