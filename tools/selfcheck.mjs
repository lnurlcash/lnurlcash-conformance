// Checks the vectors against themselves.
//
// A vector file is only useful if it is right, and "right" here means
// internally consistent: every digest recomputes, every valid signature
// verifies, every fee expectation follows from the formula, every declared
// round trip round-trips. This catches a hand-edited expectation before an
// implementation inherits it as gospel.

import {readdirSync, readFileSync} from 'node:fs'
import {dirname, join} from 'node:path'
import {fileURLToPath} from 'node:url'
import {bech32, bech32m, base64urlnopad, createBase58check} from '@scure/base'
import {sha256, sha512} from '@noble/hashes/sha2.js'
import {schnorr, secp256k1} from '@noble/curves/secp256k1.js'
import {hmac} from '@noble/hashes/hmac.js'
import {bytesToHex, hexToBytes, utf8ToBytes} from '@noble/hashes/utils.js'
import {mnemonicToSeedSync, validateMnemonic} from '@scure/bip39'
import {wordlist} from '@scure/bip39/wordlists/english.js'
// The grader's own taproot reading, independent of the generator's: every
// spend value below is recomputed with it, and it in turn is held to the
// numbers 25.md publishes.
import {
  bearerNote,
  bearerSpend,
  decodeCp1,
  decodeNoteRef,
  decodeSpend,
  encodeCk1,
  encodeCp1,
  encodeCw1,
  keyPathSighash,
  keyPathSpend,
  NUMS_H,
  outputKeyOf,
  scriptPathSighash,
  scriptTree,
  spendDomainOf,
  spendPrevout,
  spendSigMsg,
  tapBranchHash,
  tapLeafHash,
  taprootTweak,
  tweakSecretKey
} from '../runner/spend.mjs'
import {
  decodeCx1 as graderDecodeCx1,
  encodeCx1 as graderEncodeCx1,
  registrationMessage,
  shareNoteQ as graderShareNoteQ,
  signRegistration,
  verifyRegistration
} from '../runner/share.mjs'
import {applyMintFee as graderApplyMintFee, meltPaidMsat as graderMeltPaidMsat, minWithdrawableOf as graderMinWithdrawableOf, readFees} from '../runner/index.mjs'

const VECTORS = join(dirname(fileURLToPath(import.meta.url)), '..', 'vectors')
const load = name => JSON.parse(readFileSync(join(VECTORS, name), 'utf8'))

let failures = 0
const check = (name, fn) => {
  try {
    fn()
    console.log(`  ok   ${name}`)
  } catch (err) {
    failures++
    console.log(` FAIL  ${name}\n         ${err.message}`)
  }
}
const assert = (cond, msg) => {
  if (!cond) throw new Error(msg)
}

// ---- the manifest ----

const index = load('index.json')
check('every file in the manifest exists and parses', () => {
  for (const name of index.files) load(name)
})
check('every vector file is in the manifest', () => {
  const onDisk = readdirSync(VECTORS).filter(f => f.endsWith('.json') && f !== 'index.json')
  const missing = onDisk.filter(f => !index.files.includes(f))
  assert(missing.length === 0, `not listed in index.json: ${missing.join(', ')}`)
})
check('every vector file declares a version and a spec', () => {
  for (const name of index.files) {
    const v = load(name)
    assert(v.version === index.version, `${name}: version ${v.version}`)
    assert(typeof v.spec === 'string' && v.spec, `${name}: no spec`)
    assert(typeof v.description === 'string' && v.description, `${name}: no description`)
  }
})

// The bound-mint receipt (mint-to-hash.json) signs LNURLcash:<amount>:<h> by
// the fixed test mint key 11..11.
const noteId = k1 => bytesToHex(sha256(hexToBytes(k1)))
const digestOf = (k1, amountMsat) =>
  sha256(
    sha256(
      new Uint8Array([
        ...utf8ToBytes('Lightning Signed Message:'),
        ...utf8ToBytes(`LNURLcash:${amountMsat}:${noteId(k1)}`)
      ])
    )
  )
const TEST_MINT_PUBKEY = bytesToHex(secp256k1.getPublicKey(hexToBytes('11'.repeat(32)), true))

// ---- bech32 ----

const b32 = load('bech32.json')
check('every bech32 encoding round-trips', () => {
  for (const c of b32.encode) {
    const encoded = bech32
      .encode('lnurl', bech32.toWords(utf8ToBytes(c.url)), 2048)
      .toUpperCase()
    assert(encoded === c.lnurl, `${c.url}: encoding does not match`)
    const decoded = new TextDecoder().decode(
      bech32.fromWords(bech32.decode(c.lnurl.toLowerCase(), 2048).words)
    )
    assert(decoded === c.url, `${c.url}: decoding does not round-trip`)
  }
})

check('every invalid bech32 input really is invalid', () => {
  for (const c of b32.decodeInvalid) {
    let decoded = null
    try {
      const safe = c.input.trim().toUpperCase()
      if (safe.startsWith('LNURL1')) {
        decoded = new TextDecoder().decode(
          bech32.fromWords(bech32.decode(safe.toLowerCase(), 2048).words)
        )
      }
    } catch {
      decoded = null
    }
    assert(decoded === null, `${c.input}: decoded to ${decoded}`)
  }
})

// ---- the retried mutation ----

const retried = load('retried-mutation.json')

check('every retry case follows the declared identity', () => {
  // Reimplemented rather than shared with the generator: identity is the
  // whole content of this file, and a check that calls the function it is
  // checking proves only that the function is deterministic.
  const key = req =>
    JSON.stringify([req.k1.map(k => bytesToHex(decodeSpend(k).outputKey)).sort(), req.p.map(decodeNoteRef), req.amount])
  for (const c of retried.cases) {
    assert(Object.keys(retried.outcomes).includes(c.outcome), `${c.name}: unknown outcome ${c.outcome}`)
    for (const side of [c.recorded, c.retry]) {
      assert(Array.isArray(side.k1) && side.k1.length > 0, `${c.name}: a side names no inputs`)
      assert(side.p.length > 0 && side.p.every(p => decodeNoteRef(p)), `${c.name}: a p names no note`)
      assert(side.amount.length === side.p.length - 1, `${c.name}: not one fewer amount than p`)
    }
    const expected = key(c.recorded) === key(c.retry) ? 'replay' : 'already in use'
    assert(expected === c.outcome, `${c.name}: identity gives ${expected}, not ${c.outcome}`)
  }
  for (const c of retried.mints) {
    const same = decodeNoteRef(c.recorded.comment) === decodeNoteRef(c.retry.comment)
    const expected = same && c.recorded.amount === c.retry.amount ? 'replay' : same ? 'pending' : null
    assert(expected === c.outcome, `${c.name}: ${expected}, not ${c.outcome}`)
  }
})

check('the retry set pins every way a request can differ', () => {
  const replays = retried.cases.filter(c => c.outcome === 'replay')
  const refusals = retried.cases.filter(c => c.outcome === 'already in use')
  assert(replays.length >= 3, 'too few replay cases')
  assert(refusals.length >= 5, 'too few refused cases')
  assert(
    replays.some(c => c.recorded.k1.length > 1 && c.recorded.k1.join() !== c.retry.k1.join()),
    'nothing states that the inputs are a set rather than a sequence'
  )
  assert(replays.some(c => c.recorded.p.length > 1) && replays.some(c => c.recorded.p.length === 1), 'the replay cases do not cover both a split and a rotate')
  for (const [what, differs] of [
    ['the p', c => c.recorded.p.join() !== c.retry.p.join() && [...c.recorded.p].sort().join() !== [...c.retry.p].sort().join()],
    ['the order of the p', c => c.recorded.p.join() !== c.retry.p.join() && [...c.recorded.p].sort().join() === [...c.retry.p].sort().join()],
    ['the amounts', c => c.recorded.amount.join() !== c.retry.amount.join() && c.recorded.p.join() === c.retry.p.join()],
    ['the input set', c => [...c.recorded.k1].sort().join() !== [...c.retry.k1].sort().join()]
  ]) {
    assert(refusals.some(differs), `no refused case turns on ${what} alone being different`)
  }
  for (const outcome of ['replay', 'a new melt', 'pending', 'already in use']) {
    assert(retried.melts.some(c => c.outcome === outcome), `no melt case is answered ${outcome}`)
  }
})

// ---- naming the note you are buying ----
//
// Reimplemented rather than shared with the generator, for the same reason
// the retry rules are: a self-check that calls the function it is checking
// proves only that the function is deterministic.

const mintToHash = load('mint-to-hash.json')

check('every mint-to-hash case follows the declared rule', () => {
  const inUse = Object.entries(mintToHash.idsAlreadyInUse)
    .filter(([key]) => key !== 'why')
    .map(([, id]) => id)
  for (const c of mintToHash.cases) {
    assert(
      Object.keys(mintToHash.outcomes).includes(c.outcome),
      `${c.name}: unknown outcome ${c.outcome}`
    )
    // hex is case-insensitive, so well-formedness is judged on the bytes
    // and the SERVICE compares the lowercase form
    const wellFormed = c.h !== null && /^[0-9a-f]{64}$/i.test(c.h)
    const compared = wellFormed ? c.h.toLowerCase() : null
    assert(
      c.comparedAs === compared,
      `${c.name}: comparedAs is ${JSON.stringify(c.comparedAs)}, not ${JSON.stringify(compared)}`
    )
    const expected =
      c.h === null
        ? 'comment-only'
        : !wellFormed
          ? 'malformed-h'
          : inUse.includes(compared)
            ? 'collision'
            : 'extension-bound'
    assert(expected === c.outcome, `${c.name}: the rule gives ${expected}, not ${c.outcome}`)
    const refused = c.outcome === 'malformed-h' || c.outcome === 'collision'
    assert(c.invoiced === !refused, `${c.name}: invoiced does not follow the outcome`)
    // the pay callback's own response says whether THIS quote was bound,
    // so it is true exactly when the note will land at h
    assert(c.echo === (c.outcome === 'extension-bound'), `${c.name}: the quote echo does not follow the outcome`)
    if (refused) {
      assert(c.noteId === null, `${c.name}: a refusal names a note id`)
      const reason =
        c.outcome === 'malformed-h' ? mintToHash.reasons.malformed : mintToHash.reasons.collision
      assert(c.reason === reason, `${c.name}: reason was ${JSON.stringify(c.reason)}`)
    } else {
      assert(c.reason === null, `${c.name}: an issued quote carries a refusal reason`)
      const landsAt = c.outcome === 'extension-bound' ? compared : mintToHash.settlement.comment
      assert(c.noteId === landsAt, `${c.name}: the note lands at ${c.noteId}`)
      assert(/^[0-9a-f]{64}$/.test(c.comment), `${c.name}: mandatory comment is not 64 lowercase hex`)
      if (c.outcome === 'extension-bound') {
        assert(c.comment === compared, `${c.name}: h and comment name different outputs`)
      }
    }
  }
})

check('the mint-to-hash refusals are the two the wire fixes, and no more', () => {
  const reasons = Object.values(mintToHash.reasons)
  assert(reasons.length === 2, `${reasons.length} refusal reasons`)
  assert(
    mintToHash.reasons.collision === 'Invalid or already spent k1.',
    'the collision reason is not the one the withdraw callback already uses, so a probe could tell the two apart'
  )
  const seen = new Set(mintToHash.cases.map(c => c.outcome))
  for (const outcome of Object.keys(mintToHash.outcomes)) {
    assert(seen.has(outcome), `no case covers the ${outcome} outcome`)
  }
  for (const [what, id] of Object.entries(mintToHash.idsAlreadyInUse)) {
    if (what === 'why') continue
    assert(
      mintToHash.cases.some(c => c.h === id && c.outcome === 'collision'),
      `no collision case for an id already in use as a ${what}`
    )
  }
  assert(
    mintToHash.cases.some(c => c.h === ''),
    'nothing states what an empty h means, so a SERVICE is free to read it as absent'
  )
  // Upper case is a spelling, not a defect. Labelling it malformed would
  // put this file at odds with a reference mint that normalises, which is
  // exactly the quiet divergence a vector exists to prevent.
  assert(
    !mintToHash.cases.some(c => c.outcome === 'malformed-h' && /^[0-9a-fA-F]{64}$/.test(c.h ?? '')),
    'a case calls 32 bytes of hex malformed on its casing alone'
  )
})

check('the two spellings of one hash name one output', () => {
  const rule = mintToHash.caseRule
  assert(/MUST send/.test(rule.wallet), 'the wallet rule is not a MUST')
  assert(/lowercase/.test(rule.wallet), 'the wallet rule does not say lowercase')
  assert(/SHOULD normalise/.test(rule.service), 'the service rule does not say SHOULD normalise')
  assert(/MUST NOT/.test(rule.service), 'the service rule does not forbid two outputs for one hash')

  const n = mintToHash.normalisation
  assert(n.sent !== n.comparedAs, 'the worked pair sends what it compares, so it shows nothing')
  assert(n.comparedAs === n.sent.toLowerCase(), 'comparedAs is not the sent value lowercased')
  assert(n.outputId === n.comparedAs, 'the output does not land at the compared id')
  assert(n.sameOutputAs === n.comparedAs, 'the pair does not name the lowercase output it matches')
  assert(n.comparedAs === noteId(n.walletSecret), 'the compared id is not the hash of the wallet secret')

  // and the cases say it too: one upper-case spelling that binds where its
  // lowercase twin binds, and one that collides where its twin collides
  const upper = mintToHash.cases.filter(c => typeof c.h === 'string' && /[A-F]/.test(c.h))
  assert(upper.length >= 2, 'fewer than two upper-case cases')
  for (const c of upper) {
    const twin = mintToHash.cases.find(
      t => t !== c && t.comparedAs === c.comparedAs && !/[A-F]/.test(t.h ?? '')
    )
    assert(twin, `${c.name}: no lowercase twin to compare against`)
    assert(
      twin.outcome === c.outcome && twin.noteId === c.noteId,
      `${c.name}: answered differently from its lowercase twin (${twin.outcome} vs ${c.outcome})`
    )
  }
  assert(
    upper.some(c => c.outcome === 'extension-bound'),
    'no upper-case case binds, so nothing states that the spellings are one output'
  )
  assert(
    upper.some(c => c.outcome === 'collision'),
    'no upper-case case collides, so nothing states that case is normalised before the collision check'
  )
})

check('the worked settlement recomputes from its own secrets', () => {
  const s = mintToHash.settlement
  assert(s.h === noteId(s.walletSecret), 'h is not the sha256 of the wallet secret')
  assert(s.comment === s.h, 'the extension h differs from the mandatory comment')
  assert(s.paymentHash === noteId(s.preimage), 'paymentHash is not the sha256 of the preimage')
  assert(s.walletSecret !== s.preimage, 'the two secrets are the same value')
  assert(s.extensionBound.noteId === s.h, 'an extension-bound note does not land at h')
  assert(s.extensionBound.k1 === s.walletSecret, 'an extension-bound note is not opened by the wallet secret')
  assert(s.extensionBound.preimageIsAValidK1 === false, 'the preimage still opens an extension-bound note')
  assert(s.commentOnly.noteId === s.comment, 'a comment-only note does not land at the commitment')
  assert(s.commentOnly.k1 === s.walletSecret, 'a comment-only note is not opened by the wallet secret')
  assert(s.commentOnly.preimageIsAValidK1 === false, 'the preimage opens a comment-only note')
})

check('the optional bound receipt is tied to the quote and authenticates the note', () => {
  const {receipt, settlement} = mintToHash
  const quote = receipt.quote
  const pending = receipt.unsettled
  const settled = receipt.settled
  assert(receipt.optional === true, 'the additive receipt is not marked optional')
  assert(receipt.keyEstablishment.payRequest.mintPubkey === TEST_MINT_PUBKEY, 'the receipt key is unavailable before payment')
  assert(quote.mintToHash === true, 'the receipt quote is not explicitly bound')
  assert(quote.mint.h === settlement.h, 'the quote commits a different h')
  assert(Number.isSafeInteger(quote.mint.amount) && quote.mint.amount > 0, 'the quote amount is not positive integer msat')
  assert(quote.mint.sig === undefined, 'the quote is already signed before settlement')
  assert(pending.settled === false && pending.mint.sig === undefined, 'an unsettled response carries a signature')
  assert(settled.settled === true, 'the settled fixture is not settled')
  assert(settled.pr === quote.pr, 'verify names a different invoice')
  assert(settled.mint.h === quote.mint.h, 'verify changes h')
  assert(settled.mint.amount === quote.mint.amount, 'verify changes the net amount')

  const bytes = hexToBytes(settled.mint.sig)
  assert(bytes.length === 65, 'the receipt signature is not recoverable')
  const digest = digestOf(settlement.walletSecret, settled.mint.amount)
  const leading = new Uint8Array([bytes[64], ...bytes.subarray(0, 64)])
  let recovered = null
  for (const candidate of [leading, bytes]) {
    try {
      recovered = bytesToHex(secp256k1.recoverPublicKey(candidate, digest, {prehash: false}))
      if (recovered === TEST_MINT_PUBKEY) break
    } catch {
      // try the other recoverable-signature ordering
    }
  }
  assert(recovered === TEST_MINT_PUBKEY, 'the receipt signature does not authenticate the bound note')

  const invalid = new Map(receipt.invalid.map(c => [c.name, c]))
  assert(invalid.get('quote commits a different h').quote.mint.h !== quote.mint.h, 'no wrong-h case')
  assert(invalid.get('verify changes the net amount').verify.mint.amount !== quote.mint.amount, 'no wrong-amount case')
  assert(invalid.get('signature appears before settlement').verify.mint.sig, 'no premature-signature case')
  assert(invalid.get('settled response has the wrong signature').verify.mint.sig !== settled.mint.sig, 'no bad-signature case')
})

check('the capability is fixed in all three places, and only the boolean true means yes', () => {
  const field = mintToHash.advertisement.field
  const places = mintToHash.advertisement.places.map(p => p.where)
  assert(
    JSON.stringify(places) === JSON.stringify(['payRequest', 'mintAddress', 'quoteResponse']),
    `the advertisement places are ${places.join(', ')}`
  )
  for (const p of mintToHash.advertisement.places) {
    assert(typeof p.read === 'string' && p.read, `${p.where}: does not say where it is read from`)
    assert(typeof p.means === 'string' && p.means, `${p.where}: does not say what it means`)
    assert(
      mintToHash.advertisements.some(c => c.where === p.where && c.offered),
      `${p.where}: no case advertises the capability there`
    )
    assert(
      mintToHash.advertisements.some(
        c => c.where === p.where && c.body[field] === undefined && !c.offered
      ),
      `${p.where}: nothing states that an absent field means no`
    )
    assert(
      mintToHash.advertisements.some(
        c => c.where === p.where && typeof c.body[field] === 'string' && !c.offered
      ),
      `${p.where}: nothing states that a truthy non-boolean is not the capability`
    )
  }
  for (const c of mintToHash.advertisements) {
    assert(places.includes(c.where), `${c.name}: unknown place ${c.where}`)
    assert(
      c.offered === (c.body[field] === true),
      `${c.where}/${c.name}: offered does not follow the field`
    )
  }
  // the payRequest is the one every mint publishes, so it is the one a
  // wallet decides from
  const payRequest = mintToHash.advertisement.places.find(p => p.where === 'payRequest')
  assert(/decide/.test(payRequest.why), 'the payRequest is not named as the one to decide from')
  assert(
    mintToHash.walletRules.some(r => /payRequest/.test(r)),
    'no wallet rule sends a wallet to the payRequest'
  )
})

check('every contradiction between the three carries a verdict', () => {
  const verdicts = mintToHash.contradictions.map(c => c.verdict)
  for (const c of mintToHash.contradictions) {
    assert(typeof c.what === 'string' && c.what, `${c.name}: does not say what it is`)
    assert(typeof c.why === 'string' && c.why.length > 40, `${c.name}: does not say why it matters`)
  }
  assert(verdicts.includes('broken'), 'nothing says that claiming it and not binding is broken')
  assert(
    verdicts.includes('not implemented'),
    'nothing says that saying nothing anywhere is simply not implemented'
  )
})

// ---- payment requests ----
//
// The rules are reimplemented here rather than shared with the generator:
// a self-check that calls the same function it is checking proves only
// that the function is deterministic.

const paymentRequest = load('payment-request.json')

const canonical = value => {
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']'
  if (value !== null && typeof value === 'object') {
    return (
      '{' +
      Object.keys(value)
        .filter(key => value[key] !== undefined)
        .sort()
        .map(key => JSON.stringify(key) + ':' + canonical(value[key]))
        .join(',') +
      '}'
    )
  }
  return JSON.stringify(value)
}

const looksLikeNpub = value => {
  if (typeof value !== 'string' || !value.startsWith('npub1')) return false
  try {
    const {prefix, words} = bech32.decode(value, 200)
    return prefix === 'npub' && bech32.fromWords(words).length === 32
  } catch {
    return false
  }
}

const readRequest = (input, now) => {
  const prefix = paymentRequest.prefix
  if (typeof input !== 'string' || !input.startsWith(prefix)) return {reason: 'wrong-prefix'}
  let bytes
  try {
    bytes = base64urlnopad.decode(input.slice(prefix.length))
  } catch {
    return {reason: 'not-base64url'}
  }
  let request
  try {
    request = JSON.parse(new TextDecoder().decode(bytes))
  } catch {
    return {reason: 'not-json'}
  }
  if (request === null || typeof request !== 'object' || Array.isArray(request)) {
    return {reason: 'not-json'}
  }
  if (request.v !== 1) return {reason: 'unknown-version'}
  if (typeof request.id !== 'string' || !/^[0-9a-f]{16}$/.test(request.id)) {
    return {reason: 'bad-id'}
  }
  if (typeof request.amount !== 'string' || !/^[1-9][0-9]*$/.test(request.amount)) {
    return {reason: 'amount-not-an-integer'}
  }
  if (request.currency !== 'sat') return {reason: 'wrong-currency'}
  const mints = request.methodDetails?.mints
  if (!Array.isArray(mints) || mints.length === 0) return {reason: 'no-mints'}
  if (
    request.to !== undefined &&
    !looksLikeNpub(request.to) &&
    !(typeof request.to === 'string' && /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(request.to))
  ) {
    return {reason: 'unroutable-to'}
  }
  if (request.expires !== undefined && now >= request.expires) return {reason: 'expired'}
  return {request}
}

check('every payment request encodes to the string it declares', () => {
  for (const c of paymentRequest.encode) {
    assert(canonical(c.request) === c.canonical, `${c.name}: canonical form does not match`)
    const encoded =
      paymentRequest.prefix +
      base64urlnopad.encode(utf8ToBytes(canonical(c.request)))
    assert(encoded === c.encoded, `${c.name}: encoding does not match`)
  }
})

check('canonicalisation makes key order irrelevant', () => {
  const same = paymentRequest.encode.filter(c => c.encoded === paymentRequest.encode[0].encoded)
  assert(same.length >= 2, 'no two differently-ordered requests encode identically')
  const orders = same.map(c => Object.keys(c.request).join(','))
  assert(new Set(orders).size > 1, 'the identical encodings came from identically-ordered objects')
})

check('every payment request decodes exactly as declared', () => {
  for (const c of paymentRequest.decode) {
    const result = readRequest(c.input, paymentRequest.evaluatedAt)
    assert(
      (result.reason === undefined) === c.valid,
      `${c.name}: expected valid=${c.valid}, got ${result.reason ?? 'valid'}`
    )
    if (c.valid) {
      assert(c.request !== undefined, `${c.name}: a valid case states no request`)
      assert(
        canonical(result.request) === canonical(c.request),
        `${c.name}: decoded to something other than the stated request`
      )
    } else {
      assert(result.reason === c.reason, `${c.name}: refused as ${result.reason}, not ${c.reason}`)
    }
  }
})

check('every declared refusal reason is exercised, and no other is used', () => {
  const declared = Object.keys(paymentRequest.reasons)
  const used = new Set(paymentRequest.decode.filter(c => !c.valid).map(c => c.reason))
  for (const reason of used) assert(declared.includes(reason), `undeclared reason ${reason}`)
  for (const reason of declared) assert(used.has(reason), `no case refuses with ${reason}`)
})

check('the payment request set covers what the brief asks of it', () => {
  const valid = paymentRequest.decode.filter(c => c.valid)
  assert(valid.length >= 2, 'too few decodable cases')
  assert(
    valid.some(c => c.request.memo && c.request.expires),
    'no case carries both a memo and an expiry'
  )
  assert(
    paymentRequest.encode.some(c => /[^\x00-\x7f]/.test(c.canonical)),
    'no case carries a non-ASCII character, so nothing pins the escaping'
  )
  assert(Number.isInteger(paymentRequest.evaluatedAt), 'no fixed clock for the expiry cases')
})

// ---- settling a note for value ----

const settle = load('settle-for-value.json')

check('every settlement case follows the declared order', () => {
  const decide = c => {
    const accepted = c.acceptedMints.map(h => h.toLowerCase())
    if (!accepted.includes(c.noteHost.toLowerCase())) return 'wrong-host'
    if (c.noteState === 'spent') return 'spent'
    if (c.noteState === 'pending') return 'pending'
    if (c.requireSignature && !c.hasSig) return 'missing-signature'
    if (c.requireSignature && !c.sigValid) return 'bad-signature'
    if (c.maxWithdrawableMsat < c.minMsat) return 'insufficient'
    return 'accept'
  }
  for (const c of settle.cases) {
    assert(
      Object.keys(settle.outcomes).includes(c.outcome),
      `${c.name}: unknown outcome ${c.outcome}`
    )
    assert(decide(c) === c.outcome, `${c.name}: the order gives ${decide(c)}, not ${c.outcome}`)
    for (const key of [
      'noteHost',
      'acceptedMints',
      'maxWithdrawableMsat',
      'minMsat',
      'hasSig',
      'sigValid',
      'requireSignature',
      'noteState'
    ]) {
      assert(c[key] !== undefined, `${c.name}: no ${key}`)
    }
  }
})

check('every settlement outcome is reachable', () => {
  for (const outcome of Object.keys(settle.outcomes)) {
    assert(
      settle.cases.some(c => c.outcome === outcome),
      `no case reaches the ${outcome} outcome`
    )
  }
})

check('the settlement table pins its own precedence', () => {
  const both = settle.cases.filter(
    c => c.noteState !== 'live' && !c.acceptedMints.includes(c.noteHost)
  )
  assert(
    both.some(c => c.outcome === 'wrong-host'),
    'nothing pins the host check as coming before the mint is asked'
  )
  assert(
    settle.cases.some(
      c => c.noteState === 'spent' && c.maxWithdrawableMsat < c.minMsat && c.outcome === 'spent'
    ),
    'nothing pins the mint answer as coming before the amount comparison'
  )
  assert(
    settle.cases.some(
      c =>
        c.requireSignature &&
        !c.hasSig &&
        c.maxWithdrawableMsat < c.minMsat &&
        c.outcome === 'missing-signature'
    ),
    'nothing pins the signature check as coming before the amount comparison'
  )
  assert(
    settle.cases.some(
      c => !c.requireSignature && c.hasSig && !c.sigValid && c.outcome === 'accept'
    ),
    'nothing states what an unrequired signature that does not verify does'
  )
  assert(
    settle.cases.some(c => c.acceptedMints.length === 0 && c.outcome === 'wrong-host'),
    'nothing states that an empty mint list accepts nothing'
  )
  assert(
    settle.cases.some(c => c.maxWithdrawableMsat === c.minMsat && c.outcome === 'accept'),
    'nothing pins the boundary where the note is worth exactly the price'
  )
})

// ---- fees ----

const fees = load('fees.json')
const proportional = (g, ppm) =>
  Math.floor(g / 1e6) * ppm + Math.floor(((g % 1e6) * ppm) / 1e6)
const applyFee = (g, f) => g - f.baseFeeMsat - proportional(g, f.feePpm)
const grossUp = (net, f) => {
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

// The grader reads lnurlcash.fees with its own parser; it must read every
// case exactly as the vectors say a WALLET does.
check("the grader's fees reader reads every parse case as fees.json says", () => {
  for (const c of fees.parse) {
    const got = readFees({lnurlcash: c.lnurlcash})
    assert(
      JSON.stringify(got) === JSON.stringify(c.expect),
      `${JSON.stringify(c.lnurlcash)}: expected ${JSON.stringify(c.expect)}, the grader reads ${JSON.stringify(got)}`
    )
  }
})

check('every apply expectation follows from the formula, and the grader computes it the same', () => {
  for (const c of fees.apply) {
    const credit = applyFee(c.grossMsat, c.fee)
    if (c.error) assert(c.error === 'insufficient value' && credit < 1000, `${c.grossMsat}: credits ${credit}, no reason to refuse`)
    else assert(credit === c.expect && credit >= 1000, `${c.grossMsat} with ${JSON.stringify(c.fee)}: expected ${c.expect}, formula gives ${credit}`)
    assert(graderApplyMintFee(c.grossMsat, c.fee) === credit, `${c.grossMsat}: the grader computes ${graderApplyMintFee(c.grossMsat, c.fee)}`)
  }
})

check('every gross-up expectation is the true minimum', () => {
  for (const c of fees.grossUp) {
    assert(grossUp(c.netMsat, c.fee) === c.expect, `${c.netMsat}: expected ${c.expect}`)
    if (c.netMsat > 0) {
      assert(applyFee(c.expect, c.fee) === c.netMsat, `${c.netMsat}: does not credit exactly the net`)
      assert(applyFee(c.expect - 1, c.fee) < c.netMsat, `${c.netMsat}: not minimal`)
    }
  }
})

check('the gross-up round trip holds for every listed fee and amount', () => {
  for (const fee of fees.grossUpRoundTrip.fees) {
    for (const net of fees.grossUpRoundTrip.netAmountsMsat) {
      const gross = grossUp(net, fee)
      assert(applyFee(gross, fee) === net, `${net} with ${JSON.stringify(fee)}: credits ${applyFee(gross, fee)}`)
      assert(applyFee(gross - 1, fee) < net, `${net} with ${JSON.stringify(fee)}: not minimal`)
    }
  }
})

check('the overflow case really does exceed a naive 64-bit multiply', () => {
  const big = fees.apply.find(c => c.grossMsat >= 1e15)
  assert(big, 'no large-amount case present')
  assert(
    big.grossMsat * big.fee.feePpm > Number.MAX_SAFE_INTEGER,
    'the large case does not actually stress the multiply'
  )
})

// ---- callbacks ----

const callbacks = load('callbacks.json')
check('every callback case is consistent with its declared parameters', () => {
  for (const c of callbacks.cases) {
    if (c.op === 'melt') {
      assert(c.method === 'GET', `${c.name}: a melt is a GET`)
      const k1s = c.expectQuery.filter(([k]) => k === 'k1').map(([, v]) => v)
      assert(JSON.stringify(k1s) === JSON.stringify(c.params.k1) && k1s.length === 1, `${c.name}: a melt names exactly one k1`)
      assert(c.expectQuery.some(([k, v]) => k === 'pr' && v === c.params.pr), `${c.name}: pr missing`)
      assert(!c.expectQuery.some(([k]) => k === 'amount' || k === 'p'), `${c.name}: a melt carries an amount or p`)
      continue
    }
    assert(c.method === 'POST', `${c.name}: a swap is a POST`)
    const body = c.expectBody
    const values = key => body.filter(([k]) => k === key).map(([, v]) => v)
    assert(JSON.stringify(values('k1')) === JSON.stringify(c.params.k1), `${c.name}: k1 list does not match`)
    assert(JSON.stringify(values('p')) === JSON.stringify(c.params.p), `${c.name}: p list does not match`)
    assert(JSON.stringify(values('amount')) === JSON.stringify(c.params.amountsMsat.map(String)), `${c.name}: amounts do not match`)
    assert(c.params.amountsMsat.length === c.params.p.length - 1, `${c.name}: not one fewer amount than p`)
    assert(!values('pr').length, `${c.name}: a swap carries pr`)
    const qs = c.params.p.map(decodeNoteRef)
    assert(qs.every(Boolean) && new Set(qs).size === qs.length, `${c.name}: its p are not distinct notes`)
    const kind = c.params.p.length === c.params.k1.length ? 'rotate' : c.params.p.length < c.params.k1.length ? 'merge' : 'split'
    assert(kind === c.op, `${c.name}: ${c.params.k1.length} k1 and ${c.params.p.length} p is a ${kind}, not a ${c.op}`)
    if (c.expectQuery) assert(!c.expectQuery.some(([k]) => ['k1', 'p', 'amount'].includes(k)), `${c.name}: a swap's parameters travel in the body`)
  }
})

check('every rejected callback case states why', () => {
  for (const c of callbacks.rejected) {
    assert(typeof c.why === 'string' && c.why.length > 10, `${c.name}: no reason given`)
  }
})

// ---- responses ----

const responses = load('responses.json')
check('every response case declares a known outcome', () => {
  const known = Object.keys(responses.outcomes)
  for (const c of responses.cases) {
    assert(known.includes(c.expect), `${c.name}: unknown outcome ${c.expect}`)
  }
  for (const outcome of known) {
    assert(
      responses.cases.some(c => c.expect === outcome),
      `no case covers the ${outcome} outcome`
    )
  }
})

// A consumer drives these cases through a real call, and which call it is
// changes the answer: a melt mints nothing and so returns no signature,
// while a rotate that returns none is the unverifiable outcome. An untagged
// case would be driven through whatever the consumer happened to pick.
check('every response case names the call it is driven through', () => {
  const ops = ['mutation', 'split', 'melt']
  for (const c of responses.cases) {
    if (c.expect === 'ok' && c.op !== 'melt') {
      assert(Array.isArray(c.body.c) && JSON.stringify(c.body.c) === JSON.stringify(c.certificates), `${c.name}: an ok swap carries its certificates in c, an array`)
    }
  }
  for (const c of responses.cases) {
    assert(ops.includes(c.op), `${c.name}: op must be one of ${ops.join(', ')}`)
  }
  assert(
    responses.cases.some(c => c.op === 'melt'),
    'no case is driven through a melt, so nothing proves a melt needs no signature'
  )
})

// The signature is what makes a note checkable by whoever receives it, so
// the vectors have to state it as a requirement rather than leave it as one
// accepted shape among several.
check('every accepted withdrawRequest publishes lnurlcash.mintPubkey, fees and payLink', () => {
  const withdrawInfo = load('withdraw-info.json')
  for (const c of withdrawInfo.accepted) {
    assert(typeof c.body.lnurlcash?.mintPubkey === 'string', `${c.name}: an accepted withdrawRequest must carry lnurlcash.mintPubkey`)
    assert(readFees(c.body), `${c.name}: an accepted withdrawRequest must carry valid lnurlcash.fees`)
    assert(typeof c.body.payLink === 'string', `${c.name}: an accepted withdrawRequest must carry payLink`)
  }
  for (const name of ['no mintPubkey', 'mintPubkey that is not a compressed secp256k1 key', 'no lnurlcash object', 'no fees', 'no payLink']) {
    assert(
      withdrawInfo.rejected.some(c => c.name === name),
      `no rejected case covers "${name}"`
    )
  }
})

check('the pending case uses the exact reason string the spec names', () => {
  const pending = responses.cases.find(c => c.expect === 'pending')
  assert(pending.body.reason === 'pending', `reason was ${JSON.stringify(pending.body.reason)}`)
})

// ---- withdraw info and pay request ----

for (const name of ['withdraw-info.json', 'pay-request.json']) {
  const v = load(name)
  check(`${name} has both accepted and rejected cases`, () => {
    const groups = [
      [v.accepted, v.rejected],
      [v.invoice?.accepted, v.invoice?.rejected],
      [v.mintCallback?.accepted, v.mintCallback?.rejected],
      [v.verify?.accepted, v.verify?.rejected]
    ].filter(([a]) => a)
    for (const [accepted, rejected] of groups) {
      assert(accepted.length > 0, 'no accepted cases')
      assert(rejected.length > 0, 'no rejected cases')
      for (const c of [...accepted, ...rejected]) {
        assert(typeof c.name === 'string' && c.name, 'a case has no name')
      }
    }
  })
}

check('pay-request.json covers both legal withdrawLink spellings', () => {
  const pay = load('pay-request.json')
  const links = pay.accepted.map(c => c.withdrawLink).filter(Boolean)
  assert(links.some(l => /^lnurlw:\/\//.test(l)), 'no lnurlw:// withdrawLink case')
  assert(links.some(l => /^https:\/\//.test(l)), 'no plain https:// withdrawLink case')
  for (const c of pay.accepted) {
    assert((c.body.lnurlcash?.withdrawLink ?? null) === c.withdrawLink, `${c.name}: withdrawLink is not lnurlcash.withdrawLink`)
    assert(JSON.stringify(readFees(c.body)) === JSON.stringify(c.mintFee), `${c.name}: the grader reads fees ${JSON.stringify(readFees(c.body))}`)
  }
})

check('a mint payRequest is lnurlcash plus a commentAllowed of at least 64', () => {
  const pay = load('pay-request.json')
  for (const c of pay.accepted) {
    const isMint = c.body.lnurlcash !== undefined && c.body.commentAllowed >= 64
    assert(isMint === c.mintPayRequest, `${c.name}: mintPayRequest is ${c.mintPayRequest}`)
    if (isMint) assert(c.commentAllowed === c.body.commentAllowed && typeof c.body.lnurlcash.mintPubkey === 'string', `${c.name}: expectation`)
  }
  assert(pay.accepted.some(c => !c.mintPayRequest && c.body.lnurlcash), 'no Lightning Address case: lnurlcash without commentAllowed')
  const named = pay.mintCallback.accepted.filter(c => c.result === 'invoice')
  assert(named.some(c => /^[0-9a-f]{64}$/.test(c.comment)) && named.some(c => /^cp1/.test(c.comment)), 'the accepted mints do not name a note both by hex h and by cp1')
  for (const c of named) assert(decodeNoteRef(c.comment), `${c.name}: the comment names no note`)
  for (const c of named.filter(c => c.noteId)) assert(c.noteId === c.comment, `${c.name}: does not land at the committed hash`)
  for (const c of named) assert(c.paymentPreimageIsBearerK1 === false, `${c.name}: payment preimage still opens the minted note`)
  for (const c of pay.mintCallback.rejected) {
    assert(c.result === 'error-before-invoice', `${c.name}: rejection happens after invoicing`)
  }
  for (const reason of ['already in use', 'pending', 'insufficient value']) {
    assert(pay.mintCallback.rejected.some(c => c.reason === reason), `no mint request refused as "${reason}"`)
  }
  const fee = readFees({lnurlcash: {fees: pay.invoice.fees}})
  for (const c of pay.invoice.accepted) {
    assert(c.body.lnurlcash.credit === c.credit && c.credit >= graderApplyMintFee(c.requestedMsat, fee), `${c.name}: credit ${c.credit} below the fees`)
  }
})

// ---- lifecycle ----

const lifecycle = load('lifecycle.json')
check('every lifecycle scenario states a requirement', () => {
  for (const s of lifecycle.scenarios) {
    assert(Array.isArray(s.steps) && s.steps.length > 0, `${s.name}: no steps`)
    assert(
      typeof s.requirement === 'string' && s.requirement.length > 40,
      `${s.name}: no requirement`
    )
  }
})

// ---- threat suite ----

const threatSuite = load('threat-suite.json')
const THREAT_KINDS = ['attack', 'control', 'property', 'gap']
const THREAT_STATUSES = [
  'pins-current',
  'inverts-when-option-B',
  'inverts-when-option-D',
  'spec-gap',
  'arithmetic',
  'privacy-axis'
]

check('the threat suite covers T1 through T11 in order', () => {
  assert(
    threatSuite.scenarios.map(s => s.id).join(',') === 'T1,T2,T3,T4,T5,T6,T7,T8,T9,T10,T11',
    'scenario ids are not T1..T11 in order'
  )
})

check('every threat-suite scenario is well formed', () => {
  const letters = Object.keys(threatSuite.options)
  for (const s of threatSuite.scenarios) {
    assert(THREAT_KINDS.includes(s.kind), `${s.id}: unknown kind ${s.kind}`)
    assert(THREAT_STATUSES.includes(s.status), `${s.id}: unknown status ${s.status}`)
    assert(typeof s.name === 'string' && s.name, `${s.id}: no name`)
    assert(typeof s.adversary === 'string' && s.adversary, `${s.id}: no adversary`)
    assert(Array.isArray(s.steps) && s.steps.length > 0, `${s.id}: no steps`)
    assert(
      typeof s.currentBehavior === 'string' && s.currentBehavior.length > 10,
      `${s.id}: no current behavior`
    )
    assert(typeof s.notes === 'string' && s.notes, `${s.id}: no notes`)
    for (const key of ['closedBy', 'notClosedBy', 'preservedBy', 'brokenBy', 'holdsUnder']) {
      for (const letter of s.options[key] || []) {
        assert(letters.includes(letter), `${s.id}: ${key} names unknown option ${letter}`)
      }
    }
  }
})

check('threat-suite options beyond the status quo are marked as proposals', () => {
  assert(threatSuite.options.A.status === 'current-draft', 'option A must be the current draft')
  for (const [letter, option] of Object.entries(threatSuite.options)) {
    if (letter === 'A') continue
    assert(option.status === 'proposal', `option ${letter} is not marked as a proposal`)
  }
})

check('every inverting scenario names the option its status names', () => {
  for (const s of threatSuite.scenarios) {
    const m = /^inverts-when-option-([A-Z])$/.exec(s.status)
    if (m) {
      assert(
        (s.options.closedBy || []).includes(m[1]),
        `${s.id}: status names option ${m[1]} but closedBy does not`
      )
    }
  }
})

check('the merge URL budget arithmetic recomputes', () => {
  const a = threatSuite.scenarios.find(s => s.id === 'T10').arithmetic
  const url = (param, chars, n) =>
    a.exampleCallback +
    '?' +
    Array.from({length: n}, () => `${param}=` + 'a'.repeat(chars)).join('&') +
    '&h=' +
    'a'.repeat(64)
  const cap = (param, chars) => {
    let n = 0
    while (url(param, chars, n + 1).length <= a.budgetChars) n++
    return n
  }
  assert(
    4 * Math.ceil(a.encryptedK1.bytes / 3) === a.encryptedK1.base64Chars,
    'encrypted k1 base64 length does not follow from its byte count'
  )
  assert(
    url('k1', a.plaintextK1Chars, 25).length === a.mergeOf25.plaintextChars,
    'plaintext merge length does not recompute'
  )
  assert(
    url('p', a.encryptedK1.base64Chars, 25).length === a.mergeOf25.encryptedChars,
    'encrypted merge length does not recompute'
  )
  assert(
    a.mergeOf25.plaintextFits && a.mergeOf25.plaintextChars <= a.budgetChars,
    'a plaintext merge of 25 must fit the budget'
  )
  assert(
    !a.mergeOf25.encryptedFits && a.mergeOf25.encryptedChars > a.budgetChars,
    'an encrypted merge of 25 must exceed the budget'
  )
  assert(
    cap('k1', a.plaintextK1Chars) === a.mergeCapacity.plaintext,
    'plaintext merge capacity does not recompute'
  )
  assert(
    cap('p', a.encryptedK1.base64Chars) === a.mergeCapacity.encrypted,
    'encrypted merge capacity does not recompute'
  )
  assert(
    a.mergeCapacity.plaintext < a.mergeCapacity.advertisedMaxK1s,
    'the scenario requires advertised max_k1s to exceed the plaintext capacity'
  )
})

check('the threat suite cross-references its executable companion', () => {
  assert(
    threatSuite.policy.redGreen.includes('test_bearer_threat_suite_poc.py'),
    'policy.redGreen does not name the lnurl-mint companion file'
  )
})

// ---- LUD-26 key-path notes (part2.json) ----

const part2 = load('part2.json')
const N2 = secp256k1.Point.Fn.ORDER
const HARD = 0x80000000
const toNum = bytes => BigInt(`0x${bytesToHex(bytes)}`)
const to32 = n => hexToBytes(n.toString(16).padStart(64, '0'))
const be32 = n => {
  const out = new Uint8Array(4)
  new DataView(out.buffer).setUint32(0, n, false)
  return out
}
const cat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let o = 0
  for (const p of parts) {
    out.set(p, o)
    o += p.length
  }
  return out
}
// Strict, as BIP-350 and the reference mint read them: bech32m only, one
// case, the right prefix, the right length, zero padding.
const decode2 = (hrp, value, length) => {
  try {
    const d = bech32m.decode(value, false)
    if (d.prefix.toLowerCase() !== hrp) return null
    const bytes = bech32m.fromWords(d.words)
    return bytes.length === length ? bytes : null
  } catch {
    return null
  }
}
// A cx1 is chainCode || P with P a valid compressed point.
const decodeCx1 = value => {
  const bytes = decode2('cx', value, 65)
  if (!bytes || (bytes[32] !== 2 && bytes[32] !== 3)) return null
  try {
    secp256k1.Point.fromBytes(bytes.subarray(32))
  } catch {
    return null
  }
  return {chainCode: bytes.slice(0, 32), publicKey: bytes.slice(32)}
}
const AMOUNT_MSAT_PER_UNIT = {'': 100_000_000_000, m: 100_000_000, u: 100_000, n: 100, p: 0.1}
const decodeAmountSuffix = suffix => {
  const match = suffix.match(/^(\d+)([munp])?$/)
  if (!match) return null
  if (/^0[0-9]/.test(match[1])) return null
  const amount = Number(match[1]) * AMOUNT_MSAT_PER_UNIT[match[2] ?? '']
  // a positive whole number of millisatoshis (luds fda194d)
  return Number.isSafeInteger(amount) && amount > 0 ? amount : null
}
// BIP-340's tagged hash, written again here.
const tagged = (tag, message) => {
  const t = sha256(utf8ToBytes(tag))
  return sha256(cat(t, t, utf8ToBytes(message)))
}
// A cs1 since luds fd80cdd: r || s || recovery-id || u32 t, 69 bytes.
const decodeCertificate = value => {
  if (typeof value !== 'string') return null
  const lower = value.toLowerCase()
  const sep = lower.lastIndexOf('1')
  if (sep < 3 || !lower.startsWith('cs')) return null
  const amountMsat = decodeAmountSuffix(lower.slice(2, sep))
  if (amountMsat === null) return null
  const payload = decode2(lower.slice(0, sep), value, 69)
  if (!payload || payload[64] > 3) return null
  const t = new DataView(payload.buffer, payload.byteOffset).getUint32(65, false)
  return {amountMsat, signature: payload.slice(0, 65), t}
}
const lsmDigest = message =>
  sha256(sha256(cat(utf8ToBytes('Lightning Signed Message:'), utf8ToBytes(message))))
const recoverX = (signature, digest) => {
  const recIdFirst = cat(signature.subarray(64), signature.subarray(0, 64))
  return secp256k1.recoverPublicKey(recIdFirst, digest, {prehash: false}).slice(1)
}
const pubOf = key => secp256k1.Point.BASE.multiply(toNum(key)).toBytes(true)

// BIP-32, written again here so every key is re-derived by code the
// generator never ran.
const ckd = (node, index) => {
  const data = index >= HARD ? cat(Uint8Array.of(0), node.key) : pubOf(node.key)
  const I = hmac(sha512, node.chainCode, cat(data, be32(index)))
  const key = (toNum(I.subarray(0, 32)) + toNum(node.key)) % N2
  return {key: to32(key), chainCode: I.slice(32)}
}
const ckdPub = ({publicKey, chainCode}, index) => {
  assert(index < HARD, `CKDpub at hardened ${index}`)
  const I = hmac(sha512, chainCode, cat(publicKey, be32(index)))
  const point = secp256k1.Point.fromBytes(publicKey).add(secp256k1.Point.BASE.multiply(toNum(I.subarray(0, 32))))
  return {publicKey: point.toBytes(true), chainCode: I.slice(32)}
}
const masterOf = seed => {
  const I = hmac(sha512, utf8ToBytes('Bitcoin seed'), seed)
  return {key: I.slice(0, 32), chainCode: I.slice(32)}
}
// LUD-26's root S for a domain: LUD-05's steps 1-3 under m/139'.
const rootOf = (seed, domain) => {
  const cashRoot = ckd(masterOf(seed), HARD + 139)
  const hashingKey = ckd(cashRoot, 0).key
  const material = hmac(sha256, hashingKey, utf8ToBytes(domain))
  const view = new DataView(material.buffer, material.byteOffset, material.byteLength)
  const indices = [0, 4, 8, 12].map(offset => view.getUint32(offset, false))
  return {hashingKey, indices, node: indices.reduce(ckd, cashRoot)}
}
const pathString = (indices, below) =>
  `m/139'/${indices.join('/')}` + below.map(i => (i >= HARD ? `/${i - HARD}'` : `/${i}`)).join('')

// Some other domain the branch is not at, to prove a signature is bound.
const elsewhere = domain => (domain === 'moneyer.dev' ? 'mint.example' : 'moneyer.dev')

// Every note record, in part2.json's and nostr-seed.json's shape.
const checkNote = (label, root, below, n, domain) => {
  const node = below.concat(n.index).reduce(ckd, root.node)
  assert(n.index < HARD, `${label}: a hardened note index`)
  assert(n.path === pathString(root.indices, below.concat(n.index)), `${label}: path ${n.path}`)
  assert(bytesToHex(node.key) === n.noteSecretKey, `${label}: noteSecretKey`)
  const pk = pubOf(node.key)
  assert(bytesToHex(pk) === n.notePubkeyCompressed, `${label}: notePubkeyCompressed`)
  assert(bytesToHex(pk.slice(1)) === n.notePubkey, `${label}: Q is not x(pk)`)
  assert(encodeCp1(pk.slice(1)) === n.cp1, `${label}: cp1`)
  const sighash = keyPathSighash(pk.slice(1), domain)
  assert(bytesToHex(sighash) === n.sighash, `${label}: sighash`)
  const ck1 = decode2('ck', n.ck1, 96)
  assert(ck1 && bytesToHex(ck1.subarray(0, 32)) === n.notePubkey, `${label}: ck1 key`)
  assert(bytesToHex(ck1.subarray(32)) === n.keyPathSignature, `${label}: ck1 signature`)
  assert(schnorr.verify(ck1.subarray(32), sighash, pk.slice(1)), `${label}: does not verify at ${domain}`)
  assert(
    !schnorr.verify(ck1.subarray(32), keyPathSighash(pk.slice(1), elsewhere(domain)), pk.slice(1)),
    `${label}: verifies at ${elsewhere(domain)} too`
  )
  assert(keyPathSpend(node.key, domain) === n.ck1, `${label}: not the zero-aux ck1`)
}

const checkAccounts = (label, root, accounts, domain) => {
  const keys = []
  for (const a of accounts) {
    for (const [chain, notes] of [[0, a.wallet], [1, a.change]]) {
      for (const n of notes) {
        checkNote(`${label} ${a.account}'/${chain}/${n.index}`, root, [a.account + HARD, chain], n, domain)
        keys.push(n.notePubkey)
      }
    }
    for (const s of a.shares) {
      const below = [a.account + HARD, 2, s.share + HARD]
      const SL = `${label} ${a.account}'/2/${s.share}'`
      assert(s.path === pathString(root.indices, below), `${SL}: path`)
      const node = below.reduce(ckd, root.node)
      assert(bytesToHex(node.key) === s.sharePrivateKey, `${SL}: sharePrivateKey`)
      assert(bytesToHex(pubOf(node.key)) === s.sharePubkey, `${SL}: sharePubkey`)
      assert(bytesToHex(node.chainCode) === s.chainCode, `${SL}: chainCode`)
      const cx1 = decodeCx1(s.cx1)
      assert(cx1, `${SL}: cx1 does not decode as 65 bytes`)
      assert(bytesToHex(cx1.chainCode) === s.chainCode && bytesToHex(cx1.publicKey) === s.sharePubkey, `${SL}: cx1 is not chainCode || P`)
      assert(s.cx1.length === 113, `${SL}: cx1 is ${s.cx1.length} characters`)
      for (const n of s.notes) {
        checkNote(`${SL}/${n.index}`, root, below, n, domain)
        // what a SERVICE holding only the cx1 derives
        assert(bytesToHex(ckdPub(cx1, n.index).publicKey) === n.notePubkeyCompressed, `${SL}/${n.index}: CKDpub from the cx1`)
        keys.push(n.notePubkey)
      }
    }
  }
  assert(new Set(keys).size === keys.length, `${label}: two notes share a key`)
}

check('part2: every branch is bound to its host without the port, and its root re-derives', () => {
  assert(/TapSighash/.test(part2.conventions.ck1Signs), 'ck1Signs does not name the sighash')
  for (const b of part2.branches) {
    assert(b.domain === spendDomainOf(`http://${b.host}`), `${b.host}: domain ${b.domain}`)
    assert(!b.domain.includes(':'), `${b.host}: the domain carries a port`)
    const seed = mnemonicToSeedSync(b.mnemonic)
    assert(bytesToHex(seed) === b.seedHex, `${b.host}: seed`)
    const root = rootOf(seed, b.domain)
    assert(bytesToHex(root.hashingKey) === b.cashHashingKey, `${b.host}: cashHashingKey`)
    assert(root.indices.join() === b.domainIndices.join(), `${b.host}: domain indices`)
    assert(bytesToHex(root.node.key) + bytesToHex(root.node.chainCode) === b.serviceRoot, `${b.host}: serviceRoot`)
  }
  assert(part2.branches.some(b => b.host !== b.domain), 'no branch host carries a port, so the stripping goes untested')
})

check('part2: every wallet, change and share note re-derives, and every share note from its cx1 alone', () => {
  for (const b of part2.branches) {
    checkAccounts(b.host, rootOf(hexToBytes(b.seedHex), b.domain), b.accounts, b.domain)
  }
})

check('part2: both y parities, a second account, two shares and the largest note index are exercised', () => {
  const notes = part2.branches.flatMap(b =>
    b.accounts.flatMap(a => [...a.wallet, ...a.change, ...a.shares.flatMap(s => s.notes)])
  )
  assert(notes.some(n => n.notePubkeyCompressed.startsWith('02')), 'no even-y note')
  assert(notes.some(n => n.notePubkeyCompressed.startsWith('03')), 'no odd-y note, so the signer negation goes untested')
  assert(notes.some(n => n.index === HARD - 1), 'no note at index 2^31 - 1')
  for (const b of part2.branches) {
    assert(b.accounts.some(a => a.account === 1), `${b.host}: no second account`)
    assert(b.accounts[0].shares.length >= 2, `${b.host}: fewer than two shares`)
  }
})

check('part2: every certificate is the mint key over its domain, amount and Q', () => {
  const mintX = bytesToHex(hexToBytes(part2.mint.mintPubkey).slice(1))
  assert(
    bytesToHex(secp256k1.getPublicKey(hexToBytes(part2.mint.privateKey), true)) === part2.mint.mintPubkey,
    'mint key pair'
  )
  for (const c of part2.certificates) {
    assert(c.message === `LNURLcash:${c.domain}:${c.amountMsat}:${c.notePubkey}:${c.t}`, `${c.amountMsat}: message`)
    assert(bytesToHex(lsmDigest(c.message)) === c.digest, `${c.amountMsat}: digest`)
    const decoded = decodeCertificate(c.cs1)
    assert(decoded && decoded.amountMsat === c.amountMsat, `${c.amountMsat}: cs1 amount`)
    assert(decoded.t === c.t, `${c.amountMsat}: cs1 t`)
    assert(bytesToHex(decoded.signature) === c.signature, `${c.amountMsat}: cs1 signature`)
    assert(bytesToHex(recoverX(decoded.signature, hexToBytes(c.digest))) === mintX, `${c.amountMsat}: recovers to the mint key`)
    // bound to its domain and its t: the same signature recovers to another key under either changed
    const other = lsmDigest(`LNURLcash:${elsewhere(c.domain)}:${c.amountMsat}:${c.notePubkey}:${c.t}`)
    assert(bytesToHex(recoverX(decoded.signature, other)) !== mintX, `${c.amountMsat}: verifies at ${elsewhere(c.domain)} too`)
    const later = lsmDigest(`LNURLcash:${c.domain}:${c.amountMsat}:${c.notePubkey}:${c.t + 1}`)
    assert(bytesToHex(recoverX(decoded.signature, later)) !== mintX, `${c.amountMsat}: verifies at another t too`)
  }
  const [first] = part2.certificates
  assert(
    part2.certificates.some(c => c.notePubkey === first.notePubkey && c.amountMsat === first.amountMsat && c.domain !== first.domain),
    'no certificate for the same note and amount at a second domain'
  )
  assert(
    part2.certificates.some(c => c.notePubkey === first.notePubkey && c.amountMsat === first.amountMsat && c.domain === first.domain && c.t !== first.t),
    'no certificate for the same note, amount and domain at a second t'
  )

})

check("part2: every address proof is by the share's own key, over action, domain, lowercased username and cx1", () => {
  const share = cx1 =>
    part2.branches.flatMap(b => b.accounts.flatMap(a => a.shares)).find(s => s.cx1 === cx1)
  for (const p of part2.addressProofs) {
    const label = `${p.action} ${p.username}@${p.domain}${p.role ? ` (${p.role})` : ''}`
    const expected =
      p.action === 'unregister' ? `${p.domain}:${p.username.toLowerCase()}` : `${p.domain}:${p.username.toLowerCase()}:${p.cx1}`
    assert(['register', 'update', 'unregister'].includes(p.action), `${label}: action`)
    assert(p.tag === `LNURLcash/${p.action}`, `${label}: tag`)
    assert(p.message === expected, `${label}: message`)
    assert(bytesToHex(tagged(p.tag, p.message)) === p.digest, `${label}: digest`)
    const signer = share(p.signerCx1)
    assert(signer, `${label}: signerCx1 names no share`)
    assert(p.signerPubkey === signer.sharePubkey.slice(2), `${label}: signerPubkey is not x(P)`)
    assert(schnorr.verify(hexToBytes(p.signature), hexToBytes(p.digest), hexToBytes(p.signerPubkey)), `${label}: does not verify`)
    assert(
      bytesToHex(schnorr.sign(hexToBytes(p.digest), hexToBytes(signer.sharePrivateKey), new Uint8Array(32))) === p.signature,
      `${label}: not the zero-aux signature by the share key`
    )
    // the superseded sha256 of LNURLcash:<action>:<message> must not verify
    const old = sha256(utf8ToBytes(`LNURLcash:${p.action}:${p.message}`))
    assert(!schnorr.verify(hexToBytes(p.signature), old, hexToBytes(p.signerPubkey)), `${label}: verifies over the message before luds 139c239`)
  }
  const proofs = part2.addressProofs
  const by = (action, username, domain, role) =>
    proofs.find(p => p.action === action && p.username === username && p.domain === domain && p.role === role)
  const register = by('register', 'alice', 'mint.example')
  const update = by('update', 'alice', 'mint.example', 'sig')
  const newsig = by('register', 'alice', 'mint.example', 'newsig')
  assert(register && update && newsig, 'no register, update and newsig for alice@mint.example')
  assert(update.signerCx1 === register.cx1 && update.cx1 === newsig.cx1 && newsig.signerCx1 === newsig.cx1, 'the update is not by the key on file to the new cx1')
  assert(register.signature !== by('register', 'bob', 'mint.example').signature, 'username separation')
  assert(register.signature !== by('register', 'alice', 'moneyer.dev').signature, 'domain separation')
})

check('part2: the legacy schemes recompute and match no LUD-26 key', () => {
  const tag = sha256(utf8ToBytes('LNURLcash/derive'))
  const current = new Set(
    part2.branches.flatMap(b => b.accounts.flatMap(a => [...a.wallet, ...a.change, ...a.shares.flatMap(s => s.notes)])).map(n => n.notePubkey)
  )
  assert(part2.legacy.superseded === true, 'the legacy record is not marked superseded')
  assert(part2.legacy.branches.some(b => b.branchParity === 'odd'), 'no odd-parity legacy branch, so its negation goes untested')
  for (const b of part2.legacy.branches) {
    // the node hashed the host as stored, port included
    const cashRoot = ckd(masterOf(mnemonicToSeedSync(b.mnemonic)), HARD + 139)
    const material = hmac(sha256, ckd(cashRoot, 0).key, utf8ToBytes(b.host))
    const view = new DataView(material.buffer, material.byteOffset, material.byteLength)
    const node = [0, 4, 8, 12].map(o => view.getUint32(o, false)).reduce(ckd, cashRoot)
    assert(bytesToHex(node.key) + bytesToHex(node.chainCode) === b.addressNode, `legacy ${b.host}: node`)
    const P = secp256k1.Point.BASE.multiply(toNum(node.key))
    const x = P.toBytes(true).slice(1)
    assert(bytesToHex(x) === b.branchPubkey && (P.y % 2n === 0n ? 'even' : 'odd') === b.branchParity, `legacy ${b.host}: P`)
    assert(bytesToHex(decode2('cx', b.cx1, 64) ?? new Uint8Array()) === b.branchPubkey + b.chainCode, `legacy ${b.host}: 64-byte cx1`)
    const lifted = secp256k1.Point.fromBytes(cat(Uint8Array.of(0x02), x))
    const p = toNum(node.key)
    const derive = (label, parts, n) => {
      const t = toNum(sha256(cat(tag, tag, x, node.chainCode, ...parts))) % N2
      assert(bytesToHex(lifted.add(secp256k1.Point.BASE.multiply(t)).toBytes(true).slice(1)) === n.notePubkey, `${label}: watch-only pk`)
      const sk = ((P.y % 2n === 0n ? p : N2 - p) + t) % N2
      assert(bytesToHex(to32(sk)) === n.noteSecretKey, `${label}: sk`)
      assert(encodeCp1(hexToBytes(n.notePubkey)) === n.cp1, `${label}: cp1`)
      assert(!current.has(n.notePubkey), `${label}: collides with a LUD-26 key`)
    }
    for (const n of b.notes) derive(`legacy ${b.host} ${n.purpose}/${n.index}`, [be32(n.purpose), be32(n.index)], n)
    for (const n of b.prePurpose) derive(`pre-purpose ${b.host} ${n.index}`, [be32(n.index)], n)
  }
})

check('part2: the valid strings decode and the invalid ones do not, for the reason given', () => {
  const decodeAs = (type, value) => {
    if (type === 'cs1') return decodeCertificate(value)?.signature ?? null
    if (type === 'cx1') {
      const cx1 = decodeCx1(value)
      return cx1 ? cat(cx1.chainCode, cx1.publicKey) : null
    }
    const [hrp, length] = {cp1: ['cp', 32], ck1: ['ck', 96]}[type]
    return decode2(hrp, value, length)
  }
  for (const v of part2.valid) {
    const bytes = decodeAs(v.type, v.value)
    assert(bytes && bytesToHex(bytes) === v.bytes, `valid ${v.type}: ${v.why}`)
  }
  for (const v of part2.invalid) {
    assert(decodeAs(v.type, v.value) === null, `invalid ${v.type} decoded: ${v.why}`)
    assert(typeof v.why === 'string' && v.why.length > 0, `invalid ${v.type}: no reason given`)
  }
})

// ---- the Nostr-key branch extension ----

const nostrSeed = load('nostr-seed.json')

check('nostr-seed: marked as an extension, not LUD-25/26', () => {
  assert(nostrSeed.extension === true && nostrSeed.label === 'LNURLcash/nostr-seed', 'extension/label')
})

check('nostr-seed: every seed, root and note recomputes', () => {
  for (const c of nostrSeed.cases) {
    const identity = hexToBytes(c.identity)
    const seed = hmac(sha256, identity, utf8ToBytes(nostrSeed.label))
    assert(bytesToHex(seed) === c.seed, `${c.host}: seed`)
    assert(bytesToHex(pubOf(identity).slice(1)) === c.identityPubkey, `${c.host}: identityPubkey`)
    assert(c.domain === spendDomainOf(`http://${c.host}`), `${c.host}: domain ${c.domain}`)
    const root = rootOf(seed, c.domain)
    assert(bytesToHex(root.node.key) + bytesToHex(root.node.chainCode) === c.serviceRoot, `${c.host}: serviceRoot`)
    checkAccounts(`nostr ${c.host}`, root, c.accounts, c.domain)
  }
})

// ---- LUD-25's and LUD-26's own test vectors ----
//
// spec-vectors.json is produced by the generator from the primitives. Two
// independent checks hold it to the spec: every value is compared with the
// typed copy of lnurl/luds' own 25-vectors.json and 26-vectors.json in
// tools/luds/ (the one place in this repo those numbers are written down
// rather than computed), and every value is recomputed with the grader's own
// primitives and the code here.

const LUDS_DIR = join(dirname(fileURLToPath(import.meta.url)), 'luds')
const LUDS_25 = JSON.parse(readFileSync(join(LUDS_DIR, '25-vectors.json'), 'utf8'))
const LUDS_26 = JSON.parse(readFileSync(join(LUDS_DIR, '26-vectors.json'), 'utf8'))
const specVectors = load('spec-vectors.json')

// Every value luds publishes must be in the file with the same value;
// descriptions are prose and may differ.
const sameAsSpec = (label, fromFile, fromSpec) => {
  if (Array.isArray(fromSpec)) {
    assert(Array.isArray(fromFile) && fromFile.length === fromSpec.length, `${label}: length`)
    fromSpec.forEach((value, i) => sameAsSpec(`${label}[${i}]`, fromFile[i], value))
  } else if (fromSpec !== null && typeof fromSpec === 'object') {
    assert(fromFile !== null && typeof fromFile === 'object', `${label}: missing`)
    for (const key of Object.keys(fromSpec)) {
      if (key !== 'description') sameAsSpec(`${label}.${key}`, fromFile[key], fromSpec[key])
    }
  } else {
    assert(fromFile === fromSpec, `${label}: ${JSON.stringify(fromFile)}, luds says ${JSON.stringify(fromSpec)}`)
  }
}

check("spec-vectors: lud25 is luds' 25-vectors.json", () => {
  sameAsSpec('lud25', specVectors.lud25, LUDS_25)
})
check("spec-vectors: lud26 is luds' 26-vectors.json", () => {
  sameAsSpec('lud26', specVectors.lud26, LUDS_26)
})

check('spec-vectors: lud26 derivation re-derives from its seeds, every share note from its cx1', () => {
  for (const dv of LUDS_26.derivation) {
    const root = rootOf(hexToBytes(dv.seed), dv.domain)
    assert(bytesToHex(root.hashingKey) === dv.cashHashingKey, `${dv.domain}: cashHashingKey`)
    assert(root.indices.join() === dv.d.join(), `${dv.domain}: d`)
    const checkLudNote = (label, below, n) => {
      const node = below.concat(n.i).reduce(ckd, root.node)
      assert(n.path === pathString(root.indices, below.concat(n.i)), `${label}: path`)
      assert(bytesToHex(node.key) === n.sk, `${label}: sk`)
      const pk = pubOf(node.key)
      assert(bytesToHex(pk) === n.pk && bytesToHex(pk.slice(1)) === n.Q, `${label}: pk/Q`)
      assert(encodeCp1(pk.slice(1)) === n.cp1, `${label}: cp1`)
    }
    for (const a of dv.accounts) {
      for (const [chain, c] of [[0, a.wallet], [1, a.change]]) {
        assert(c.path === `${pathString(root.indices, [a.account + HARD, chain])}/i`, `${dv.domain} ${a.account}/${chain}: path`)
        for (const n of c.notes) checkLudNote(`${dv.domain} ${a.account}'/${chain}/${n.i}`, [a.account + HARD, chain], n)
      }
      for (const s of a.shareable) {
        const below = [a.account + HARD, 2, s.share + HARD]
        const node = below.reduce(ckd, root.node)
        assert(bytesToHex(node.key) === s.p && bytesToHex(pubOf(node.key)) === s.P && bytesToHex(node.chainCode) === s.chaincode, `${dv.domain} share ${s.share}: p/P/chaincode`)
        const cx1 = decodeCx1(s.cx1)
        assert(cx1 && bytesToHex(cx1.publicKey) === s.P && bytesToHex(cx1.chainCode) === s.chaincode, `${dv.domain} share ${s.share}: cx1`)
        for (const n of s.notes) {
          checkLudNote(`${dv.domain} share ${s.share}/${n.i}`, below, n)
          assert(bytesToHex(ckdPub(cx1, n.i).publicKey) === n.pk, `${dv.domain} share ${s.share}/${n.i}: CKDpub`)
        }
      }
    }
  }
  const parities = LUDS_26.derivation.flatMap(dv => dv.accounts.flatMap(a => a.wallet.notes.map(n => n.pk.slice(0, 2))))
  assert(parities.includes('02') && parities.includes('03'), 'the wallet notes do not cover both y parities')
})

// The canonical spend transaction with its witness, serialised by hand
// here rather than by anything the generator or the grader uses.
const le32 = n => {
  const out = new Uint8Array(4)
  new DataView(out.buffer).setUint32(0, n, true)
  return out
}
const canonicalTx = (domain, locktime, sequence, stack) =>
  cat(
    le32(2),
    Uint8Array.of(0, 1, 1),
    spendPrevout(domain),
    le32(0),
    Uint8Array.of(0),
    le32(sequence),
    Uint8Array.of(1),
    new Uint8Array(8),
    Uint8Array.of(0, stack.length),
    ...stack.flatMap(item => [Uint8Array.of(item.length), item]),
    le32(locktime)
  )

const checkKeyPathSpend = (label, v, sk) => {
  const Q = hexToBytes(v.Q)
  assert(bytesToHex(schnorr.getPublicKey(sk)) === v.Q, `${label}: Q is not x(sk·G)`)
  assert(encodeCp1(Q) === v.cp1, `${label}: cp1`)
  assert(bytesToHex(spendPrevout(v.domain)) === v.prevout_txid, `${label}: prevout`)
  assert(v.spent_script_pubkey === `5120${v.Q}`, `${label}: spent scriptPubKey`)
  const sigMsg = spendSigMsg({outputKey: Q, domain: v.domain, locktime: 0, sequence: 0xffffffff})
  assert(sigMsg.length === 174, `${label}: SigMsg is ${sigMsg.length} bytes`)
  assert(bytesToHex(sigMsg) === v.sigmsg, `${label}: SigMsg`)
  assert(Object.values(v.sigmsg_fields).join('') === v.sigmsg, `${label}: the named fields do not concatenate to SigMsg`)
  const sighash = keyPathSighash(Q, v.domain)
  assert(bytesToHex(sighash) === v.sighash, `${label}: sighash`)
  assert(bytesToHex(schnorr.sign(sighash, sk, new Uint8Array(32))) === v.sig, `${label}: zero-aux signature`)
  assert(schnorr.verify(hexToBytes(v.sig), sighash, Q), `${label}: signature`)
  assert(bytesToHex(canonicalTx(v.domain, 0, 0xffffffff, [hexToBytes(v.sig)])) === v.spend_tx, `${label}: spend transaction`)
  assert(encodeCk1(Q, hexToBytes(v.sig)) === v.ck1, `${label}: ck1`)
  assert(keyPathSpend(sk, v.domain) === v.ck1, `${label}: the grader's own ck1 differs`)
  assert(!schnorr.verify(hexToBytes(v.sig), keyPathSighash(Q, elsewhere(v.domain)), Q), `${label}: verifies at another domain`)
}

check('spec-vectors: lud25 key_path_spend recomputes, from the prevout to the serialised spend', () => {
  checkKeyPathSpend('lud25', LUDS_25.key_path_spend, hexToBytes(LUDS_25.key_path_spend.sk))
})

check('spec-vectors: lud26 key_path_spend signs with the negated key of an odd-y note', () => {
  const v = LUDS_26.key_path_spend
  const note = LUDS_26.derivation[0].accounts[0].wallet.notes.find(n => n.path === v.path)
  assert(note && note.sk === v.sk && note.pk === v.pk, 'key_path_spend names no derived note')
  assert(v.pk.startsWith('03'), 'the spend vector pk has even y, so the negation goes untested')
  assert(bytesToHex(to32(N2 - toNum(hexToBytes(v.sk)))) === v.signing_sk, 'signing_sk is not n - sk')
  checkKeyPathSpend('lud26', v, hexToBytes(v.sk))
})

const checkCertificate = (label, c, domain, qHex, mintPubkey) => {
  assert(Number.isInteger(c.t) && c.t >= 0 && c.t < 2 ** 32, `${label}: t`)
  assert(c.message === `LNURLcash:${domain}:${c.amount_msat}:${qHex}:${c.t}`, `${label}: message`)
  assert(bytesToHex(lsmDigest(c.message)) === c.digest, `${label}: digest`)
  const decoded = decodeCertificate(c.cs1)
  assert(decoded && decoded.amountMsat === c.amount_msat && bytesToHex(decoded.signature) === c.signature, `${label}: cs1`)
  assert(decoded.t === c.t, `${label}: cs1 t`)
  assert(bytesToHex(recoverX(decoded.signature, hexToBytes(c.digest))) === mintPubkey.slice(2), `${label}: recovers`)
}

check("spec-vectors: lud25's certificates recover to its mintPubkey and bind the domain", () => {
  const v = LUDS_25.certificates
  assert(bytesToHex(secp256k1.getPublicKey(hexToBytes(v.service_sk), true)) === v.mintPubkey, 'mint key pair')
  assert(bytesToHex(sha256(utf8ToBytes('LUD-25 test vector mint node'))) === v.service_sk, 'mint seed label')
  for (const c of v.cases) checkCertificate(`certificate ${c.amount_msat}`, c, v.domain, v.Q, v.mintPubkey)
})

check('spec-vectors: lud25 bearer note recomputes, and its certificate is over hex(Q) at its domain', () => {
  const v = LUDS_25.bearer_note
  const preimage = hexToBytes(v.preimage)
  assert(bytesToHex(sha256(preimage)) === v.h, 'h')
  const note = bearerNote(hexToBytes(v.h))
  assert(bytesToHex(note.leaf) === v.leaf, 'leaf')
  assert(bytesToHex(tapLeafHash(note.leaf)) === v.tapleaf_hash, 'tapleaf hash')
  assert(bytesToHex(NUMS_H) === v.H, 'H')
  const tweaked = taprootTweak(NUMS_H, tapLeafHash(note.leaf))
  assert(tweaked.tweak.toString(16).padStart(64, '0') === v.tweak, 'tweak')
  assert(bytesToHex(note.outputKey) === v.Q, 'Q')
  assert(bytesToHex(note.controlBlock) === v.control_block, 'control block')
  assert(encodeCp1(note.outputKey) === v.cp1, 'cp1')
  assert(bearerSpend(preimage) === v.cw1, 'cw1')
  assert(bytesToHex(decodeSpend(v.cw1).outputKey) === v.Q, 'the cw1 opens another Q')
  assert(bytesToHex(decodeSpend(v.preimage).outputKey) === v.Q, 'the preimage opens another Q')
  assert(decodeNoteRef(v.h) === v.Q && decodeNoteRef(v.cp1) === v.Q, 'the short forms name another note')
  const url = new URL(v.note_url.replace(/^lnurlw:/, 'https:'))
  checkCertificate('bearer certificate', v.certificate, url.hostname, v.Q, LUDS_25.certificates.mintPubkey)
  assert(url.searchParams.get('k1') === v.preimage && url.searchParams.get('c') === v.certificate.cs1, 'certified note URL')
})

check('spec-vectors: lud25 timelock_note recomputes, and each spend gets its verdict from the CLTV rule', () => {
  const v = LUDS_25.timelock_note
  const sk = hexToBytes(v.sk)
  assert(bytesToHex(sha256(utf8ToBytes('LUD-25 test vector timelock key'))) === v.sk, 'timelock key label')
  // <T> OP_CHECKLOCKTIMEVERIFY OP_DROP <pk> OP_CHECKSIG, T a minimal CScriptNum
  const T = []
  for (let n = v.T; n > 0; n = Math.floor(n / 256)) T.push(n % 256)
  if (T[T.length - 1] & 0x80) T.push(0)
  const leaf = cat(Uint8Array.of(T.length), Uint8Array.from(T), Uint8Array.of(0xb1, 0x75, 0x20), schnorr.getPublicKey(sk), Uint8Array.of(0xac))
  assert(bytesToHex(leaf) === v.leaf, 'leaf')
  assert(bytesToHex(outputKeyOf(leaf, hexToBytes(v.control_block))) === v.Q, 'Q from leaf and control block')
  assert(encodeCp1(hexToBytes(v.Q)) === v.cp1, 'cp1')
  assert(v.spends.some(s => s.locktime >= v.T) && v.spends.some(s => s.locktime < v.T), 'spends do not straddle T')
  for (const s of v.spends) {
    const d = decodeSpend(s.cw1)
    assert(d && d.kind === 'script' && d.locktime === s.locktime && d.sequence === s.sequence, `${s.locktime}: cw1 header`)
    assert(bytesToHex(d.script) === v.leaf && bytesToHex(d.outputKey) === v.Q, `${s.locktime}: cw1 opens another note`)
    const sighash = scriptPathSighash(hexToBytes(v.Q), v.domain, leaf, s.locktime, s.sequence)
    assert(bytesToHex(sighash) === s.sighash, `${s.locktime}: sighash`)
    assert(d.witness.length === 1 && schnorr.verify(d.witness[0], sighash, schnorr.getPublicKey(sk)), `${s.locktime}: signature`)
    for (const [clock, verdict] of Object.entries(s.expect)) {
      // CLTV: the claimed nLockTime reaches T, nSequence enables it, and the claim is due by the SERVICE's clock
      const accepted = s.locktime >= v.T && s.sequence !== 0xffffffff && Number(clock) >= s.locktime
      assert(verdict === (accepted ? 'accepted' : 'refused'), `${s.locktime} at ${clock}: ${verdict}`)
    }
  }
})

check('spec-vectors: lud25 domains are the withdrawLink host, lowercased, A-label, without port, userinfo or trailing dot', () => {
  const cases = Object.entries(LUDS_25.domains.cases)
  assert(cases.length >= 5, 'too few domain cases')
  for (const [link, domain] of cases) {
    let url = link
    if (/^lnurl1/i.test(url)) url = new TextDecoder().decode(bech32.fromWords(bech32.decode(url.toLowerCase(), 2000).words))
    url = url.replace(/^lnurlw:\/\//i, 'https://')
    assert(spendDomainOf(url) === domain, `${link}: the grader reads ${spendDomainOf(url)}`)
    assert(domain === domain.toLowerCase() && !domain.endsWith('.') && !domain.includes(':') && /^[\x21-\x7e]+$/.test(domain), `${link}: ${domain} is not canonical`)
  }
})

// The lud25 fees and transcripts, and lud26's registration, transcript and
// refused proofs, are checked at the end of this file.

check('spec-vectors: lud26 descriptors carry each chain and share, with a BIP-380 checksum', () => {
  const INPUT = "0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~ijklmnopqrstuvwxyzABCDEFGH`#\"\\ "
  const CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'
  const GEN = [0xf5dee51989n, 0xa9fdca3312n, 0x1bab10e32dn, 0x3706b1677an, 0x644d626ffdn]
  const polymod = (c, val) => {
    const c0 = c >> 35n
    c = ((c & 0x7ffffffffn) << 5n) ^ BigInt(val)
    GEN.forEach((g, i) => {
      if ((c0 >> BigInt(i)) & 1n) c ^= g
    })
    return c
  }
  const checksum = desc => {
    let c = 1n
    const groups = []
    for (const ch of desc) {
      const pos = INPUT.indexOf(ch)
      assert(pos >= 0, `${desc}: ${ch}`)
      c = polymod(c, pos & 31)
      groups.push(pos >> 5)
      if (groups.length === 3) {
        c = polymod(c, groups[0] * 9 + groups[1] * 3 + groups[2])
        groups.length = 0
      }
    }
    if (groups.length) c = polymod(c, groups.reduce((a, g) => a * 3 + g, 0))
    for (let i = 0; i < 8; i++) c = polymod(c, 0)
    c ^= 1n
    return Array.from({length: 8}, (_, j) => CHARSET[Number((c >> BigInt(5 * (7 - j))) & 31n)]).join('')
  }
  assert(checksum('raw(deadbeef)') === '89f8spxm', 'BIP-380 example')
  const b58 = createBase58check(sha256)
  const split = desc => {
    const [body, sum] = desc.split('#')
    assert(sum === checksum(body), `${body}: checksum`)
    return body
  }
  for (const dv of LUDS_26.derivation) {
    const master = masterOf(hexToBytes(dv.seed))
    for (const a of dv.accounts) {
      for (const [chain, c] of [[0, a.wallet], [1, a.change]]) {
        const body = split(c.descriptor)
        const m = body.match(/^rawtr\(([1-9A-HJ-NP-Za-km-z]+)\/(.+)\/\*\)$/)
        assert(m, `${body}: shape`)
        const x = b58.decode(m[1])
        assert(bytesToHex(x.slice(0, 4)) === '0488ade4' && x.slice(4, 13).every(b => b === 0), `${body}: not a depth-0 xprv`)
        assert(bytesToHex(x.slice(13, 45)) === bytesToHex(master.chainCode) && bytesToHex(x.slice(46)) === bytesToHex(master.key), `${body}: not the seed's master`)
        const steps = [139 + HARD, ...dv.d, a.account + HARD, chain].map(i => (i >= HARD ? `${i - HARD}h` : `${i}`)).join('/')
        assert(m[2] === steps, `${body}: path`)
      }
      for (const s of a.shareable) {
        const body = split(s.descriptor)
        const m = body.match(/^rawtr\(([1-9A-HJ-NP-Za-km-z]+)\/\*\)$/)
        assert(m, `${body}: shape`)
        const x = b58.decode(m[1])
        assert(bytesToHex(x.slice(0, 4)) === '0488b21e' && x.slice(4, 13).every(b => b === 0), `${body}: not a depth-0 xpub`)
        assert(bytesToHex(x.slice(13, 45)) === s.chaincode && bytesToHex(x.slice(45)) === s.P, `${body}: not the share's cx1`)
      }
    }
  }
})

// ---- spends ----

const spends = load('spends.json')

// The two rules consensus leaves to the SERVICE, written here on their own
// from 25.md's text rather than copied from any implementation.
const OP_SUCCESS_RANGES = [[80, 80], [98, 98], [126, 129], [131, 134], [137, 138], [141, 142], [149, 153], [187, 254]]
const isOpSuccess = op => OP_SUCCESS_RANGES.some(([lo, hi]) => op >= lo && op <= hi)
const judgeLeaf = (version, script) => {
  if ((version & 0xfe) !== 0xc0) return {verdict: 'refused', reason: 'unknown tapleaf version'}
  let i = 0
  while (i < script.length) {
    const op = script[i++]
    let pushed = 0
    if (op >= 0x01 && op <= 0x4b) pushed = op
    else if (op === 0x4c) pushed = 1 + (script[i] ?? 0)
    else if (op === 0x4d) pushed = 2 + ((script[i] ?? 0) | ((script[i + 1] ?? 0) << 8))
    else if (op === 0x4e) pushed = 4 + new DataView(cat(script.slice(i, i + 4), new Uint8Array(4)).buffer).getUint32(0, true)
    else if (isOpSuccess(op)) return {verdict: 'refused', reason: 'OP_SUCCESS'}
    i += pushed
  }
  return {verdict: 'allowed', reason: null}
}
const judgeTime = ({locktime, sequence, now, lockedAt}) => {
  if (locktime !== 0 && (locktime < 500_000_000 || locktime > now)) return 'reject'
  if (sequence >= 2 ** 31) return 'accept'
  if (Math.floor(sequence / 2 ** 22) % 2 === 0) return 'reject'
  return now - lockedAt >= (sequence % 2 ** 16) * 512 ? 'accept' : 'reject'
}

check('spends: every bearer note recomputes from its preimage', () => {
  for (const b of spends.bearers) {
    const preimage = hexToBytes(b.preimage)
    assert(bytesToHex(sha256(preimage)) === b.h, `${b.name}: h`)
    const note = bearerNote(hexToBytes(b.h))
    assert(bytesToHex(note.leaf) === b.leaf, `${b.name}: leaf`)
    assert(bytesToHex(tapLeafHash(note.leaf)) === b.tapleafHash, `${b.name}: tapleaf hash`)
    const tweaked = taprootTweak(NUMS_H, tapLeafHash(note.leaf))
    assert(tweaked.tweak.toString(16).padStart(64, '0') === b.tweak, `${b.name}: tweak`)
    assert(bytesToHex(tweaked.outputKey) === b.Q && tweaked.parity === b.parity, `${b.name}: Q and parity`)
    assert(bytesToHex(note.controlBlock) === b.controlBlock, `${b.name}: control block`)
    assert((hexToBytes(b.controlBlock)[0] & 1) === b.parity, `${b.name}: parity bit`)
    assert(bytesToHex(outputKeyOf(note.leaf, note.controlBlock)) === b.Q, `${b.name}: control block commits to Q`)
    assert(encodeCp1(hexToBytes(b.Q)) === b.cp1, `${b.name}: cp1`)
    assert(bearerSpend(preimage) === b.cw1, `${b.name}: cw1`)
  }
  assert(spends.bearers.some(b => b.parity === 1) && spends.bearers.some(b => b.parity === 0), 'both parities')
})

check("spends: every domain is its URL's lowercase hostname", () => {
  for (const d of spends.domains) assert(spendDomainOf(d.url.replace(/^lnurlw:/, 'https:')) === d.domain, d.url)
})

check('spends: every key-path ck1 verifies at its own domain and no other', () => {
  const k = spends.keyPath
  const Q = hexToBytes(k.Q)
  assert(bytesToHex(schnorr.getPublicKey(hexToBytes(k.secretKey))) === k.Q && encodeCp1(Q) === k.cp1, 'key')
  const byDomain = new Map()
  for (const s of k.spends) {
    assert(s.normalisedDomain === s.domain.toLowerCase(), `${s.domain}: normalised`)
    assert(bytesToHex(spendPrevout(s.normalisedDomain)) === s.prevoutTxid, `${s.domain}: prevout`)
    const sighash = keyPathSighash(Q, s.normalisedDomain)
    assert(bytesToHex(sighash) === s.sighash, `${s.domain}: sighash`)
    assert(schnorr.verify(hexToBytes(s.signature), sighash, Q), `${s.domain}: signature`)
    assert(encodeCk1(Q, hexToBytes(s.signature)) === s.ck1, `${s.domain}: ck1`)
    assert(keyPathSpend(hexToBytes(k.secretKey), s.normalisedDomain) === s.ck1, `${s.domain}: not the zero-aux ck1`)
    byDomain.set(s.domain, s)
  }
  assert(byDomain.get('mint.example').ck1 === LUDS_25.key_path_spend.ck1, "mint.example's ck1 is not LUD-25's key_path_spend")
  assert(byDomain.get('MINT.EXAMPLE').ck1 === byDomain.get('mint.example').ck1, 'case changed the ck1')
  for (const c of k.crossDomain) {
    const signature = hexToBytes(byDomain.get(c.signedFor).signature)
    const verifies = schnorr.verify(signature, keyPathSighash(Q, c.verifiedAt.toLowerCase()), Q)
    assert(verifies === c.valid, `${c.signedFor} at ${c.verifiedAt}: ${verifies}`)
  }
})

check("spends: the tree's Q, control blocks and cw1s recompute, and each leaf gets its verdict", () => {
  const tree = spends.tree
  const internalKey = hexToBytes(tree.internalKey)
  assert(bytesToHex(schnorr.getPublicKey(hexToBytes(tree.internalSecretKey))) === tree.internalKey, 'internal key')
  const leaves = tree.leaves.map(l => ({script: hexToBytes(l.script), version: l.version}))
  const hashes = leaves.map(l => tapLeafHash(l.script, l.version))
  hashes.forEach((h, i) => assert(bytesToHex(h) === tree.leaves[i].tapleafHash, `leaf ${i}: tapleaf hash`))
  assert(bytesToHex(tapBranchHash(tapBranchHash(hashes[0], hashes[1]), hashes[2])) === tree.merkleRoot, 'merkle root')
  const built = scriptTree(internalKey, leaves)
  assert(bytesToHex(built.outputKey) === tree.Q, 'Q')
  assert(built.tweak.toString(16).padStart(64, '0') === tree.tweak, 'tweak')
  assert(encodeCp1(built.outputKey) === tree.cp1, 'cp1')
  tree.leaves.forEach((leaf, i) => {
    assert(bytesToHex(built.controlBlock(i)) === leaf.controlBlock, `leaf ${i}: control block`)
    assert(built.spend(i, leaf.witness.map(hexToBytes)) === leaf.cw1, `leaf ${i}: cw1`)
    assert(bytesToHex(decodeSpend(leaf.cw1).outputKey) === tree.Q, `leaf ${i}: the cw1 opens another Q`)
    const judged = judgeLeaf(leaf.version, hexToBytes(leaf.script))
    if (leaf.verdict === 'accept') {
      assert(judged.verdict === 'allowed', `leaf ${i}: refused by ${judged.reason}`)
      const script = hexToBytes(leaf.script)
      assert(bytesToHex(sha256(hexToBytes(leaf.witness[0]))) === bytesToHex(script.subarray(2, 34)), `leaf ${i}: the witness does not open the hashlock`)
    } else {
      assert(judged.verdict === 'refused' && judged.reason === leaf.reason, `leaf ${i}: ${judged.verdict} (${judged.reason}), expected ${leaf.reason}`)
    }
  })
})

check("spends: the tree's key path signs for the tweaked Q", () => {
  const tree = spends.tree
  const k = tree.keyPath
  const tweaked = tweakSecretKey(hexToBytes(tree.internalSecretKey), BigInt(`0x${tree.tweak}`))
  assert(bytesToHex(tweaked) === k.tweakedSecretKey, 'tweaked secret key')
  assert(bytesToHex(schnorr.getPublicKey(tweaked)) === tree.Q, 'tweaked key is not Q')
  const Q = hexToBytes(tree.Q)
  const sighash = keyPathSighash(Q, k.domain)
  assert(bytesToHex(sighash) === k.sighash, 'sighash')
  assert(schnorr.verify(hexToBytes(k.signature), sighash, Q), 'signature')
  assert(encodeCk1(Q, hexToBytes(k.signature)) === k.ck1, 'ck1')
})

check("spends: the CHECKSIG leaf's signatures verify over its script-path sighash", () => {
  const c = spends.checksig
  const key = hexToBytes(c.pubkey)
  assert(bytesToHex(schnorr.getPublicKey(hexToBytes(c.secretKey))) === c.pubkey, 'key')
  const leaf = hexToBytes(c.leaf)
  assert(bytesToHex(leaf) === '20' + c.pubkey + 'ac', 'leaf is not <key> OP_CHECKSIG')
  const tweaked = taprootTweak(NUMS_H, tapLeafHash(leaf))
  assert(bytesToHex(tweaked.outputKey) === c.Q, 'Q')
  assert(bytesToHex(outputKeyOf(leaf, hexToBytes(c.controlBlock))) === c.Q, 'control block')
  const Q = hexToBytes(c.Q)
  for (const s of c.spends) {
    const sigMsg = spendSigMsg({outputKey: Q, domain: c.domain, locktime: s.locktime, sequence: s.sequence, leafScript: leaf})
    assert(sigMsg.length === 211 && bytesToHex(sigMsg) === s.sigMsg, `${s.locktime}: SigMsg`)
    const sighash = scriptPathSighash(Q, c.domain, leaf, s.locktime, s.sequence)
    assert(bytesToHex(sighash) === s.sighash, `${s.locktime}: sighash`)
    assert(schnorr.verify(hexToBytes(s.signature), sighash, key), `${s.locktime}: signature`)
    assert(!schnorr.verify(hexToBytes(s.signature), keyPathSighash(Q, c.domain), key), `${s.locktime}: signs the key path`)
    const cw1 = encodeCw1({locktime: s.locktime, sequence: s.sequence, script: leaf, controlBlock: hexToBytes(c.controlBlock), witness: [hexToBytes(s.signature)]})
    assert(cw1 === s.cw1, `${s.locktime}: cw1`)
    const decoded = decodeSpend(s.cw1)
    assert(decoded.locktime === s.locktime && decoded.sequence === s.sequence, `${s.locktime}: the claimed time`)
  }
  assert(c.spends[0].sighash !== c.spends[1].sighash, 'the claimed time is not signed')
})

check('spends: every time claim gets its verdict from an independent reading of the rules', () => {
  for (const t of spends.timeClaims) {
    assert(judgeTime(t) === t.verdict, `${t.name}: ${judgeTime(t)}, expected ${t.verdict}`)
    assert(typeof t.why === 'string' && t.why.length > 0, `${t.name}: no reason given`)
  }
  for (const verdict of ['accept', 'reject']) {
    assert(spends.timeClaims.some(t => t.verdict === verdict), `no ${verdict} case`)
  }
  assert(spends.conventions.timeClaims.locktimeThreshold === 500_000_000, 'threshold')
})

check('spends: every leaf-policy case gets its verdict from an independent scanner', () => {
  for (const l of spends.leafPolicy) {
    const judged = judgeLeaf(l.version, hexToBytes(l.script))
    assert(judged.verdict === l.verdict, `${l.name}: ${judged.verdict}, expected ${l.verdict}`)
  }
})

check('spends: no malformed cw1 decodes to a note', () => {
  for (const m of spends.malformedCw1) {
    assert(decodeSpend(m.value) === null, `${m.name} decoded`)
    assert(typeof m.why === 'string' && m.why.length > 0, `${m.name}: no reason given`)
  }
})

check('spends: no off-curve cp1 decodes', () => {
  for (const c of spends.invalidCp1) {
    let onCurve = true
    try {
      secp256k1.Point.fromBytes(cat(Uint8Array.of(0x03), hexToBytes(c.x)))
    } catch {
      onCurve = false
    }
    assert(!onCurve, `${c.x} is on the curve`)
    assert(decode2('cp', c.cp1, 32) !== null, `${c.x}: the cp1 itself is malformed, so it proves nothing`)
    assert(decodeCp1(c.cp1) === null && decodeNoteRef(c.cp1) === null, `${c.x}: decoded`)
  }
})

check('spends: each short form names the same note as its long form', () => {
  for (const f of spends.shortForms) {
    assert(decodeNoteRef(f.cp1Slot.hex) === f.Q && decodeNoteRef(f.cp1Slot.sameAs) === f.Q, `${f.Q}: cp1 slot`)
    assert(bytesToHex(decodeSpend(f.k1Slot.hex).outputKey) === f.Q, `${f.Q}: preimage`)
    assert(bytesToHex(decodeSpend(f.k1Slot.sameAs).outputKey) === f.Q, `${f.Q}: cw1`)
    assert(bearerSpend(hexToBytes(f.k1Slot.hex)) === f.k1Slot.sameAs, `${f.Q}: the preimage is not that cw1`)
  }
})

// ---- LUD-25's and LUD-26's own vectors: what changed since luds fd80cdd ----

check("spec-vectors: lud25's cs1 amounts read as BOLT-11 reads them, positive whole msat or refused", () => {
  const v = LUDS_25.certificates
  for (const [hrp, msat] of Object.entries(v.hrp)) {
    assert(decodeAmountSuffix(hrp.slice(2)) === msat, `${hrp}: read as ${decodeAmountSuffix(hrp.slice(2))}, luds says ${msat}`)
  }
  const first = v.cases[0]
  const same = decodeCertificate(v.same_as_first)
  assert(same && same.amountMsat === first.amount_msat && bytesToHex(same.signature) === first.signature && same.t === first.t, 'same_as_first is not the first certificate in p')
  assert(v.same_as_first.startsWith('cs10000p1'), 'same_as_first is not written in p')
  assert(decodeCertificate(v.refused) === null, 'the recovery-id 4 certificate decodes')
  const raw = decode2('cs10n', v.refused, 69)
  assert(raw && raw[64] === 4 && bytesToHex(raw.slice(0, 64)) === first.signature.slice(0, 128), 'refused is not the first certificate with recovery-id 4')
})

check("spec-vectors: lud25's bearer claims get SERVICE's verdict from an independent reading of the clock rules", () => {
  const v = LUDS_25.bearer_note
  const credited = 1799999000
  for (const c of v.claims) {
    const d = decodeSpend(c.cw1)
    assert(d && bytesToHex(d.outputKey) === v.Q && d.locktime === c.locktime && d.sequence === c.sequence, `${c.cw1.slice(0, 20)}: not the bearer note's spend at its claim`)
    assert(bytesToHex(d.witness[0]) === v.preimage && bytesToHex(d.script) === v.leaf, 'another witness or leaf')
    const verdicts = typeof c.expect === 'string' ? {[LUDS_25.timelock_note.T]: c.expect} : c.expect
    for (const [clock, verdict] of Object.entries(verdicts)) {
      const ok = judgeTime({locktime: c.locktime, sequence: c.sequence, now: Number(clock), lockedAt: credited}) === 'accept'
      assert(verdict === (ok ? 'accepted' : 'refused'), `${c.locktime}/${c.sequence} at ${clock}: ${verdict}`)
    }
  }
})

check("spec-vectors: lud25's script tree recomputes, and each leaf gets SERVICE's verdict from the leaf rules", () => {
  const v = LUDS_25.script_tree
  const leafHashes = {}
  for (const sp of v.spends) {
    const version = parseInt(sp.leaf_version, 16)
    const script = hexToBytes(sp.script)
    leafHashes[sp.leaf] = bytesToHex(tapLeafHash(script, version))
    assert(leafHashes[sp.leaf] === v.tapleaf_hashes[sp.leaf], `${sp.leaf}: tapleaf hash`)
    const cb = hexToBytes(sp.control_block)
    assert((cb[0] & 0xfe) === version && bytesToHex(cb.slice(1, 33)) === bytesToHex(NUMS_H), `${sp.leaf}: control block head`)
    assert(bytesToHex(outputKeyOf(script, cb)) === v.Q, `${sp.leaf}: opens another Q`)
    const d = decodeSpend(sp.cw1)
    assert(d && bytesToHex(d.outputKey) === v.Q && bytesToHex(d.controlBlock) === sp.control_block && d.witness.map(bytesToHex).join() === sp.witness.join(), `${sp.leaf}: cw1`)
    const policy = judgeLeaf(version, script).verdict === 'allowed' ? 'accepted' : 'refused'
    assert(policy === sp.expect, `${sp.leaf}: SERVICE's leaf rules say ${policy}, luds says ${sp.expect}`)
    assert(sp.consensus === 'accepted', `${sp.leaf}: consensus`)
  }
  const h = v.tapleaf_hashes
  const root = tapBranchHash(hexToBytes(h.hashlock), tapBranchHash(hexToBytes(h.op_success), tapBranchHash(hexToBytes(h.leaf_version), hexToBytes(h.pubkey_type))))
  assert(bytesToHex(root) === v.merkle_root, 'merkle root')
  const tweaked = taprootTweak(NUMS_H, root)
  assert(tweaked.tweak.toString(16).padStart(64, '0') === v.tweak && bytesToHex(tweaked.outputKey) === v.Q, 'tweak and Q')
  assert(encodeCp1(hexToBytes(v.Q)) === v.cp1, 'cp1')
  // the hashlock leaf is bearer-shaped but not the bearer note of its h
  const hashlock = v.spends.find(sp => sp.leaf === 'hashlock')
  const hHex = hashlock.script.slice(4, 68)
  assert(bytesToHex(sha256(hexToBytes(hashlock.witness[0]))) === hHex && hHex.includes('50'), "the hashlock's h is not sha256 of its witness, or carries no 0x50")
  assert(decodeNoteRef(hHex) !== v.Q, 'the hashlock leaf is the bearer note of its h')
})

check('spec-vectors: lud25 fees follow from the formula, and the grader computes them the same', () => {
  const f = LUDS_25.fees
  for (const c of f.mint) {
    const credit = Number(BigInt(c.amount_msat) - BigInt(c.base_msat) - (BigInt(c.amount_msat) * BigInt(c.ppm)) / 1_000_000n)
    assert(graderApplyMintFee(c.amount_msat, {baseFeeMsat: c.base_msat, feePpm: c.ppm}) === credit, `mint ${c.amount_msat}: the grader computes another credit`)
    if (c.error) assert(c.error === 'insufficient value' && credit < 1000, `mint ${c.amount_msat}: credits ${credit}, no reason to refuse`)
    else assert(credit === c.credited_msat && credit >= 1000, `mint ${c.amount_msat}: ${credit}, luds says ${c.credited_msat}`)
  }
  assert(f.mint.some(c => c.credited_msat % 1000 !== 0), 'no credit in whole millisatoshis')
  for (const c of f.swap) {
    const rest = c.values_in_msat.reduce((a, b) => a + b, 0) - c.amounts_msat.reduce((a, b) => a + b, 0)
    if (c.error) assert(c.error === 'insufficient value' && rest < 1000, `swap ${JSON.stringify(c.amounts_msat)}: rest ${rest}, no reason to refuse`)
    else assert(JSON.stringify(c.values_out_msat) === JSON.stringify([...c.amounts_msat, rest]), `swap ${JSON.stringify(c.amounts_msat)}: outputs`)
  }
  for (const c of f.melt) {
    const label = `melt of ${c.value_msat} into ${c.pr_amount_msat ?? 'no amount'}`
    const min = c.value_msat - (c.value_msat % 1000)
    assert(c.maxWithdrawable === c.value_msat && c.minWithdrawable === min && graderMinWithdrawableOf(c.value_msat) === min, `${label}: bounds`)
    const asked = c.pr_amount_msat
    const paid = asked === null ? c.value_msat : asked >= min && asked <= c.value_msat ? asked : null
    assert(graderMeltPaidMsat(c.value_msat, asked) === paid, `${label}: the grader pays another amount`)
    if (c.error) assert(c.error === true && paid === null, `${label}: no reason to reject`)
    else assert(c.paid_msat === paid && c.kept_msat === c.value_msat - paid && c.kept_msat < 1000, `${label}: paid ${paid}`)
  }
  assert(f.melt.some(c => c.kept_msat > 0) && f.melt.some(c => c.error), 'no melt keeps a remainder, or none is rejected')
})

// A request line of a transcript: method, URL and its form body.
const stepRequest = step => {
  const method = step.request.split(' ', 1)[0]
  const target = step.request.slice(method.length + 1)
  const url = target.startsWith('http') ? new URL(target) : null
  return {method, target, url, form: new URLSearchParams(step.body ?? '')}
}

check('spec-vectors: lud25 transcripts hold together: every note state, value, certificate and reason', () => {
  const v = LUDS_25
  const domain = v.certificates.domain
  const mintX = v.certificates.mintPubkey.slice(2)
  const steps = v.transcripts.steps
  const fees = {baseFeeMsat: 1000, feePpm: 0}
  const certOk = (cs1, qHex, value) => {
    const d = decodeCertificate(cs1)
    return d && d.amountMsat === value && bytesToHex(recoverX(d.signature, lsmDigest(`LNURLcash:${domain}:${value}:${qHex}:${d.t}`))) === mintX
  }
  // Q -> {state: outstanding | pending | burned, value, via?: 'mint' | 'melt'}
  const notes = new Map()
  const mintInvoices = new Map() // Q -> amount
  const swaps = new Map() // identity -> c
  const melts = new Map() // Q -> verify placeholder
  let melting = null
  const fixed = ['unknown note', 'already in use', 'pending', '<reason>']
  const qOfSpend = (label, k1) => {
    const d = decodeSpend(k1)
    assert(d, `${label}: ${k1.slice(0, 16)} is no spend`)
    if (d.kind === 'key') assert(schnorr.verify(d.signature, keyPathSighash(d.outputKey, domain), d.outputKey), `${label}: a ck1 that does not verify`)
    return bytesToHex(d.outputKey)
  }
  const stateOf = q => notes.get(q)?.state ?? 'unknown'
  for (const [i, step] of steps.entries()) {
    const label = `step ${i}`
    if (step.event) {
      if (step.event === '<mint pr> is paid') {
        for (const [q] of mintInvoices) notes.set(q, {state: 'outstanding', value: notes.get(q).value})
        mintInvoices.clear()
      } else if (step.event === 'the payment fails') {
        notes.get(melting).state = 'outstanding'
        melts.delete(melting)
      } else if (step.event === 'the payment settles') {
        notes.get(melting).state = 'burned'
      } else throw new Error(`${label}: an event the check does not know: ${step.event}`)
      continue
    }
    const r = step.response
    if (r.status === 'ERROR') assert(fixed.includes(r.reason), `${label}: ${r.reason} is not a fixed reason`)
    const {method, target, url, form} = stepRequest(step)
    if (target === '<verify>' || target === '<verify 2>') {
      const q = [...melts].find(([, placeholder]) => placeholder === target)?.[0]
      if (!q) assert(r.status === 'ERROR', `${label}: ${target} of a failed melt answers an error`)
      else if (stateOf(q) === 'pending') assert(r.settled === false && r.preimage === null && r.pr === '<pr>', `${label}: in flight`)
      else assert(r.settled === true && r.preimage === '<preimage>' && r.pr === '<pr>', `${label}: settled`)
      continue
    }
    if (r.tag === 'payRequest') {
      assert(r.commentAllowed >= 64 && r.lnurlcash.mintPubkey === v.certificates.mintPubkey, `${label}: mint payRequest`)
      assert(JSON.stringify(r.lnurlcash.fees) === '{"base_msat":1000,"ppm":0}' && spendDomainOf(r.lnurlcash.withdrawLink) === domain, `${label}: fees and withdrawLink`)
      continue
    }
    if (url.pathname === '/lnurlp/mint/cb') {
      const q = decodeNoteRef(url.searchParams.get('comment'))
      const amount = Number(url.searchParams.get('amount'))
      assert(q, `${label}: the comment names no note`)
      if (r.pr) {
        const credit = graderApplyMintFee(amount, fees)
        assert(r.lnurlcash.credit === credit && r.pr === '<mint pr>' && Array.isArray(r.routes), `${label}: quotes ${r.lnurlcash.credit}, the fees give ${credit}`)
        if (mintInvoices.has(q)) assert(mintInvoices.get(q) === amount, `${label}: a second invoice for a pending Q`)
        else assert(stateOf(q) === 'unknown', `${label}: an invoice naming a used Q`)
        mintInvoices.set(q, amount)
        notes.set(q, {state: 'pending', value: credit})
      } else if (r.reason === 'pending') assert(stateOf(q) === 'pending' && mintInvoices.get(q) !== amount, `${label}: pending, but it is no other request for a pending Q`)
      else assert(r.reason === 'already in use' && ['outstanding', 'burned'].includes(stateOf(q)), `${label}: already in use, but the Q is ${stateOf(q)}`)
      continue
    }
    if (url.pathname === '/w') {
      const byP = url.searchParams.has('p')
      const q = byP ? decodeNoteRef(url.searchParams.get('p')) : qOfSpend(label, url.searchParams.get('k1'))
      const state = stateOf(q)
      if (state === 'unknown') {
        assert(r.reason === 'unknown note', `${label}: an unknown Q answers "unknown note"`)
        continue
      }
      const value = state === 'outstanding' ? notes.get(q).value : 0
      assert(r.tag === 'withdrawRequest' && r.minWithdrawable === value - (value % 1000) && r.maxWithdrawable === value, `${label}: worth ${value}`)
      assert(byP ? r.k1 === undefined : r.k1 === url.searchParams.get('k1'), `${label}: k1`)
      assert(r.lnurlcash.mintPubkey === v.certificates.mintPubkey && JSON.stringify(r.lnurlcash.fees) === '{"base_msat":1000,"ppm":0}' && r.payLink, `${label}: lnurlcash and payLink`)
      assert(value ? certOk(r.lnurlcash.c, q, value) : r.lnurlcash.c === undefined, `${label}: certificate`)
      continue
    }
    assert(url.pathname === '/w/cb', `${label}: ${url.pathname}`)
    const params = method === 'POST' ? form : url.searchParams
    const k1s = params.getAll('k1')
    const qs = k1s.map(k1 => qOfSpend(label, k1))
    // a melt is a GET with pr, a swap a POST without; anything else is refused
    if (method === 'GET' ? !params.has('pr') : params.has('pr')) {
      assert(r.status === 'ERROR', `${label}: a ${method} ${params.has('pr') ? 'with' : 'without'} pr is refused`)
      continue
    }
    if (method === 'GET') {
      const q = qs[0]
      if (r.status === 'OK') {
        assert(/^<verify( 2)?>$/.test(r.verify), `${label}: a melt without its verify`)
        if (melts.has(q)) assert(melts.get(q) === r.verify, `${label}: a retried melt gets another verify`)
        else {
          assert(stateOf(q) === 'outstanding' && ![...melts.values()].includes(r.verify), `${label}: a new melt reuses a verify, or melts a ${stateOf(q)} note`)
          melts.set(q, r.verify)
          notes.get(q).state = 'pending'
          melting = q
        }
      }
      continue
    }
    const ps = params.getAll('p').map(decodeNoteRef)
    const amounts = params.getAll('amount').map(Number)
    const malformed = ps.length === 0 || amounts.length !== ps.length - 1 || new Set(qs).size !== qs.length || new Set(ps).size !== ps.length
    const identity = [[...qs].sort().join(), ps.join(), amounts.join()].join('|')
    if (r.status === 'ERROR') {
      if (r.reason === '<reason>') assert(malformed, `${label}: refused with any reason, but the swap is well-formed`)
      if (r.reason === 'already in use') assert(qs.some(q => stateOf(q) === 'burned') || ps.some(q => ['outstanding', 'burned'].includes(stateOf(q))), `${label}: already in use, but nothing is used`)
      if (r.reason === 'pending') assert(qs.some(q => stateOf(q) === 'pending') || ps.some(q => stateOf(q) === 'pending'), `${label}: pending, but nothing is`)
      continue
    }
    assert(!malformed, `${label}: a malformed swap accepted`)
    if (swaps.has(identity)) {
      assert(JSON.stringify(r.c) === JSON.stringify(swaps.get(identity)), `${label}: a retry answers other certificates`)
      continue
    }
    assert(qs.every(q => stateOf(q) === 'outstanding') && ps.every(q => stateOf(q) === 'unknown'), `${label}: a swap of used notes accepted`)
    const valueIn = qs.reduce((sum, q) => sum + notes.get(q).value, 0)
    const values = [...amounts, valueIn - amounts.reduce((a, b) => a + b, 0)]
    assert(Array.isArray(r.c) && r.c.length === ps.length, `${label}: one certificate per p`)
    ps.forEach((q, j) => assert(certOk(r.c[j], q, values[j]), `${label}: p ${j} worth ${values[j]}`))
    for (const q of qs) notes.get(q).state = 'burned'
    ps.forEach((q, j) => notes.set(q, {state: 'outstanding', value: values[j]}))
    swaps.set(identity, r.c)
  }
  assert([...notes.values()].filter(n => n.state === 'burned').length >= 8, 'the transcript burns too little')
  assert(stateOf(melting) === 'burned', 'the transcript does not end with its melt settled')
})

check("spec-vectors: lud26 registration proofs verify under each share's x(P), bound to domain and cx1", () => {
  const r = LUDS_26.registration
  const shares = LUDS_26.derivation[1].accounts[0].shareable
  const [old, renewed] = shares
  assert(r.domain === LUDS_26.derivation[1].domain && r.cx1 === old.cx1 && r.new_cx1 === renewed.cx1, 'proofs name other shares')
  const verify = (label, proof, tag, message, share) => {
    assert(proof.tag === tag && proof.message === message, `${label}: tag and message`)
    assert(bytesToHex(tagged(tag, message)) === proof.digest, `${label}: digest`)
    assert(schnorr.verify(hexToBytes(proof.sig), hexToBytes(proof.digest), hexToBytes(share.P).slice(1)), `${label}: does not verify`)
    assert(bytesToHex(schnorr.sign(hexToBytes(proof.digest), hexToBytes(share.p), new Uint8Array(32))) === proof.sig, `${label}: not zero-aux`)
  }
  const at = `${r.domain}:${r.username}`
  verify('register', r.register, 'LNURLcash/register', `${at}:${r.cx1}`, old)
  verify('update sig', r.update.sig, 'LNURLcash/update', `${at}:${r.new_cx1}`, old)
  verify('update newsig', r.update.newsig, 'LNURLcash/register', `${at}:${r.new_cx1}`, renewed)
  verify('unregister', r.unregister, 'LNURLcash/unregister', at, renewed)

  // The two refused registers, at derivation[0]'s domain.
  const [eve0, eve1] = LUDS_26.derivation[0].accounts[0].shareable
  const u = r.refused_username
  assert(u.domain === LUDS_26.derivation[0].domain && u.cx1 === eve0.cx1 && u.error === true, 'refused_username names another share')
  verify('refused_username', u, 'LNURLcash/register', `${u.domain}:${u.username}:${u.cx1}`, eve0)
  assert(!/^[a-z0-9\-_.]+$/.test(u.username) && /^[a-z0-9\-_.]+$/.test(u.username.split('+')[0]), 'refused_username is not refused for its +label alone')
  const g = r.refused_sig
  assert(g.domain === LUDS_26.derivation[0].domain && g.cx1 === eve1.cx1 && g.error === true, 'refused_sig names another share')
  assert(g.message === `${g.domain}:${g.username}:${g.cx1}` && bytesToHex(tagged(g.tag, g.message)) === g.digest, 'refused_sig: the message its SERVICE builds')
  assert(g.signed_message === `${r.domain}:${g.username}:${g.cx1}` && bytesToHex(tagged(g.tag, g.signed_message)) === g.signed_digest, 'refused_sig: the message it signs')
  const x = hexToBytes(eve1.P).slice(1)
  assert(schnorr.verify(hexToBytes(g.sig), hexToBytes(g.signed_digest), x), 'refused_sig: does not verify for the other domain')
  assert(!schnorr.verify(hexToBytes(g.sig), hexToBytes(g.digest), x), 'refused_sig: verifies for its own domain')
})

// The grader's own LUD-26 reading, held to luds' numbers: every share's cx1
// and every registration proof, reproduced byte for byte with the zero
// aux_rand 26-vectors.json signs with.
check("the grader's cx1s and registration proofs are luds' own", () => {
  for (const derivation of LUDS_26.derivation) {
    for (const account of derivation.accounts) {
      for (const share of account.shareable) {
        assert(graderEncodeCx1(hexToBytes(share.chaincode), hexToBytes(share.P)) === share.cx1, `${share.path}: cx1`)
        const decoded = graderDecodeCx1(share.cx1)
        assert(decoded && bytesToHex(decoded.chainCode) === share.chaincode && bytesToHex(decoded.pubkey) === share.P, `${share.path}: cx1 decodes`)
        for (const n of share.notes) assert(bytesToHex(graderShareNoteQ(decoded, n.i)) === n.Q, `${share.path}/${n.i}: the grader's share key`)
      }
    }
  }
  const r = LUDS_26.registration
  const [old, renewed] = LUDS_26.derivation[1].accounts[0].shareable
  const zero = new Uint8Array(32)
  for (const [label, action, proof, message, share] of [
    ['register', 'register', r.register, registrationMessage('register', r.domain, r.username, r.cx1), old],
    ['update sig', 'update', r.update.sig, registrationMessage('update', r.domain, r.username, r.new_cx1), old],
    ['update newsig', 'register', r.update.newsig, registrationMessage('register', r.domain, r.username, r.new_cx1), renewed],
    ['unregister', 'unregister', r.unregister, registrationMessage('unregister', r.domain, r.username), renewed]
  ]) {
    assert(message === proof.message, `${label}: message`)
    assert(signRegistration(action, message, hexToBytes(share.p), zero) === proof.sig, `${label}: signature`)
    assert(verifyRegistration(action, message, proof.sig, hexToBytes(share.P).slice(1)), `${label}: does not verify`)
  }
  assert(registrationMessage('register', 'Cash.Example.COM', 'Alice', r.cx1) === r.register.message, 'domain and username are lowercased')
  assert(graderDecodeCx1(bech32m.encode('cx', bech32m.toWords(hexToBytes(old.chaincode + old.P.slice(2))), 200)) === null, 'the 64-byte pre-a6c4652 shape decodes as a cx1')
})

check('spec-vectors: the lud26 transcript holds together: registration, the cx1 check, crediting, a transfer and the refusals', () => {
  const v = LUDS_26
  const r = v.registration
  const domain = r.domain
  const [share0, share1] = v.derivation[1].accounts[0].shareable
  const shares = Object.fromEntries([share0, share1].map(s => [s.cx1, s]))
  const mintPubkey = LUDS_25.certificates.mintPubkey
  const fees = {baseFeeMsat: 1000, feePpm: 0}
  const xOf = cx1 => bytesToHex(decodeCx1(cx1).publicKey.slice(1))
  const shareQ = (share, i) => bytesToHex(ckdPub(decodeCx1(share.cx1), i).publicKey.slice(1))
  let onFile = null
  let paid = false
  const used = new Set()
  const credited = new Map() // Q -> value
  let pendingPay = null
  const steps = v.transcripts.steps
  for (const [i, step] of steps.entries()) {
    const label = `step ${i}`
    if (step.event) {
      if (step.event === '<fee pr> is paid') paid = true
      else if (step.event === '<pay pr> is paid') {
        const share = shares[onFile]
        let n = 0
        while (credited.has(shareQ(share, n))) n++
        credited.set(shareQ(share, n), pendingPay)
        pendingPay = null
      } else throw new Error(`${label}: ${step.event}`)
      continue
    }
    const res = step.response
    const {method, url, form} = stepRequest(step)
    const name = decodeURIComponent(url.pathname.split('/').pop())
    if (url.pathname === '/.well-known/lnurlp/mint' && url.searchParams.has('cx1')) {
      const cx1 = url.searchParams.get('cx1')
      if (onFile === cx1) assert(res.status === 'OK' && res.username === r.username, `${label}: the check of the cx1 on file`)
      else assert(res.reason === (used.has(xOf(cx1)) ? 'cx1 already used' : 'unknown cx1'), `${label}: the check answers ${res.reason}`)
      continue
    }
    if (url.pathname === '/.well-known/lnurlp/mint') {
      assert(res.commentAllowed >= 64 && res.lnurlcash.mintPubkey === mintPubkey && spendDomainOf(res.lnurlcash.withdrawLink) === domain, `${label}: mint payRequest`)
      continue
    }
    if (url.pathname.startsWith('/.well-known/lnurlp/')) {
      assert(name === r.username, `${label}: ${name}`)
      if (method === 'GET') {
        if (!onFile || !paid) assert(res.reason === 'unknown user', `${label}: a free or held username is "unknown user"`)
        else {
          assert(res.tag === 'payRequest' && res.commentAllowed === undefined, `${label}: an address is no mint payRequest`)
          assert(res.lnurlcash.mintPubkey === mintPubkey && JSON.stringify(res.lnurlcash.fees) === '{"base_msat":1000,"ppm":0}' && spendDomainOf(res.lnurlcash.withdrawLink) === domain, `${label}: mint@'s lnurlcash object`)
        }
        continue
      }
      const cx1 = form.get('cx1')
      const sigOk = (action, sig, message, x) => schnorr.verify(hexToBytes(sig), tagged(`LNURLcash/${action}`, message), hexToBytes(x))
      if (method === 'POST') {
        assert(sigOk('register', form.get('sig'), `${domain}:${name}:${cx1}`, xOf(cx1)), `${label}: the register proof does not verify`)
        const expected = onFile === cx1 ? (paid ? 'OK' : '<fee pr>') : used.has(xOf(cx1)) ? 'cx1 already used' : onFile ? 'already registered' : '<fee pr>'
        const got = res.status === 'OK' ? res.pr ?? 'OK' : res.reason
        assert(got === expected, `${label}: answered ${got}, rules 1-3 give ${expected}`)
        if (expected === '<fee pr>') {
          onFile = cx1
          used.add(xOf(cx1))
        }
      } else if (method === 'PUT') {
        const retry = onFile === cx1
        if (!retry) {
          assert(sigOk('update', form.get('sig'), `${domain}:${name}:${cx1}`, xOf(onFile)), `${label}: sig is not by the key on file`)
        }
        assert(sigOk('register', form.get('newsig'), `${domain}:${name}:${cx1}`, xOf(cx1)), `${label}: newsig`)
        assert(res.status === 'OK', `${label}: a valid update or its retry`)
        onFile = cx1
        used.add(xOf(cx1))
      } else {
        if (!onFile) assert(res.reason === 'unknown user', `${label}: a DELETE for a free username`)
        else {
          assert(sigOk('unregister', form.get('sig'), `${domain}:${name}`, xOf(onFile)) && res.status === 'OK', `${label}: unregister by the key on file`)
          onFile = null
          paid = false
        }
      }
      continue
    }
    if (url.pathname === `/lnurlp/${r.username}/cb`) {
      if (method === 'GET') {
        const amount = Number(url.searchParams.get('amount'))
        assert(res.pr === '<pay pr>' && res.lnurlcash.credit === graderApplyMintFee(amount, fees), `${label}: an address invoice quotes its credit`)
        pendingPay = res.lnurlcash.credit
      } else {
        const d = decodeSpend(form.get('k1'))
        assert(bytesToHex(d.outputKey) === LUDS_25.bearer_note.Q && Number(form.get('amount')) === 5000000 && res.status === 'OK', `${label}: the internal transfer of LUD-25's bearer note`)
        const share = shares[onFile]
        let n = 0
        while (credited.has(shareQ(share, n))) n++
        credited.set(shareQ(share, n), 5000000)
      }
      continue
    }
    if (url.pathname === '/w') {
      const q = decodeNoteRef(url.searchParams.get('p'))
      const value = credited.get(q)
      assert(value && res.maxWithdrawable === value && res.minWithdrawable === value - (value % 1000), `${label}: worth ${value}`)
      const c = decodeCertificate(res.lnurlcash.c)
      assert(c && c.amountMsat === value && bytesToHex(recoverX(c.signature, lsmDigest(`LNURLcash:${domain}:${value}:${q}:${c.t}`))) === mintPubkey.slice(2), `${label}: certificate`)
      continue
    }
    if (url.pathname === '/lnurlp/mint/cb') {
      const q = decodeNoteRef(url.searchParams.get('comment'))
      assert(q === shareQ(shares[onFile], 0) && res.status === 'ERROR', `${label}: a mint comment naming the share's next key is refused`)
      continue
    }
    throw new Error(`${label}: ${step.request}`)
  }
  assert(credited.get(share0.notes[0].Q) === 10000000 && credited.get(share0.notes[1].Q) === 5000000, "the credits did not land on luds' share notes 0 and 1")
  assert(onFile === null, 'the transcript does not end unregistered')
})

// ---- the runner ----

check("the runner's own ck1 is LUD-25's key_path_spend, and binds its domain", () => {
  const sk0 = hexToBytes(LUDS_25.key_path_spend.sk)
  const ck1 = keyPathSpend(sk0, 'mint.example')
  assert(ck1 === LUDS_25.key_path_spend.ck1, 'keyPathSpend(sk, "mint.example") is not LUD-25\'s key_path_spend ck1')
  const proof = decode2('ck', ck1, 96)
  assert(proof, 'the runner ck1 does not decode')
  const pk = proof.subarray(0, 32)
  assert(!schnorr.verify(proof.subarray(32), keyPathSighash(pk, 'moneyer.dev'), pk), 'verifies at another domain')
  assert(
    !schnorr.verify(proof.subarray(32), sha256(utf8ToBytes('LNURLcash')), pk),
    'still signs the retired fixed message'
  )
})

console.log(
  failures === 0
    ? '\nvectors are self-consistent'
    : `\n${failures} check(s) failed`
)
process.exit(failures === 0 ? 0 : 1)
