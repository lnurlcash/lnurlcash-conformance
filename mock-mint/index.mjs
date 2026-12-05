// An LNURLcash SERVICE that can be told to misbehave.
//
// The point is not to be a good mint. It is to be a mint that reproduces,
// on demand, every failure a real one can inflict on a holder: an
// interrupted mutation whose outcome is unknowable, a signature in the
// wrong byte order, a note whose declared value is a lie, a melt that
// never settles, a callback that quietly declines to confirm anything.
// A wallet that survives all of these has earned the right to hold
// somebody's money.
//
// Usable as a library (createMockMint) or standalone (npm start).

import {createServer} from 'node:http'
import {bech32, bech32m} from '@scure/base'
import {sha256, sha512} from '@noble/hashes/sha2.js'
import {hmac} from '@noble/hashes/hmac.js'
import {schnorr, secp256k1} from '@noble/curves/secp256k1.js'
import {bytesToHex, hexToBytes, utf8ToBytes} from '@noble/hashes/utils.js'
import {randomBytes} from 'node:crypto'
import {realpathSync} from 'node:fs'
import {pathToFileURL} from 'node:url'
import {bearer, encodeCp1, encodeCs1, hOf, judge, noteOf, spendOf, timeRulesSkipped} from './spend.mjs'

const LSM_PREFIX = 'Lightning Signed Message:'

const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((size, part) => size + part.length, 0))
  let offset = 0
  for (const part of parts) {
    out.set(part, offset)
    offset += part.length
  }
  return out
}

const ser32 = value => {
  const out = new Uint8Array(4)
  new DataView(out.buffer).setUint32(0, value, false)
  return out
}

const noteId = k1 => bytesToHex(sha256(hexToBytes(k1)))

// The Lightning-signed-message digest. A certificate signs
// LNURLcash:<domain>:<amount>:<hex(Q)>:<t> (luds fd80cdd; the domain since
// 92abbb3); the optional bound-mint receipt keeps the LNURLcash:<amount>:<h>
// it has always signed.
const lsmDigestOf = message =>
  sha256(sha256(new Uint8Array([...utf8ToBytes(LSM_PREFIX), ...utf8ToBytes(message)])))
const sigDigest = (subjectHex, amountMsat) => lsmDigestOf(`LNURLcash:${amountMsat}:${subjectHex}`)
const certificateDigest = (domain, subjectHex, amountMsat, t = null) =>
  lsmDigestOf(`LNURLcash:${domain}:${amountMsat}:${subjectHex}${t === null ? '' : `:${t}`}`)

const nowSecs = () => Math.floor(Date.now() / 1000)

// msat -> the amount part of a bolt11 human-readable part, exactly. 'n' is
// 100 msat per unit, 'p' is 0.1, so anything not a multiple of 100 msat
// goes out in pico units.
const encodeAmountHrp = msat =>
  msat % 100 === 0 ? `${msat / 100}n` : `${msat * 10}p`

const fakeInvoice = (amountMsat, preimage) => {
  // Not a payable invoice: a valid human-readable part (which is all a
  // WALLET parses to check the amount), a fixed timestamp, the payment hash
  // as BOLT-11's `p` field, and an all-zero signature no node would accept.
  // It decodes, so a grader can read its payment hash; nothing pays it, and
  // a conformance run must never be mistakable for a mainnet one.
  const hashWords = bech32.toWords(sha256(hexToBytes(preimage)))
  const words = [...new Array(7).fill(0), 1, 1, 20, ...hashWords, ...new Array(104).fill(0)]
  return bech32.encode(`lnbc${encodeAmountHrp(amountMsat)}`, words, 10_000)
}

// The msat a BOLT-11 invoice states, or null where it states none (or is no
// invoice the mock can read).
const bolt11AmountMsat = pr => {
  const m = String(pr).toLowerCase().match(/^ln(?:bc|tb|bcrt|tbs|sb)(\d+)([munp]?)1/)
  if (!m) return null
  const per = {'': 1e11, m: 1e8, u: 1e5, n: 100, p: 0.1}[m[2]]
  const msat = Number(m[1]) * per
  return Number.isInteger(msat) ? msat : null
}

const DEFAULTS = {
  username: 'mint',
  minSendableMsat: 1000,
  maxSendableMsat: 100_000_000,
  // fee withheld on minting, advertised as lnurlcash.fees {base_msat, ppm}
  // and quoted as each mint invoice's lnurlcash.credit (luds 3751008)
  baseFeeMsat: 0,
  feePpm: 0,
  // Put LUD-25's fields in one lnurlcash object, as luds 3751008 does.
  // 'flat' spells them at the top level, as every mint did before, with a
  // "Mint fees:" metadata token. Non-compliant.
  shape: 'lnurlcash',
  // Advertise lnurlcash.fees, a MUST. Off is non-compliant.
  feesAdvertised: true,
  // Quote lnurlcash.credit with every mint invoice, a MUST. Off is
  // non-compliant.
  quotesCredit: true,
  // Serve the mint payRequest at _@ as well as mint@, as LUD-26 has a
  // SERVICE do (luds f3440f5). Off is non-compliant for LUD-26.
  underscoreMint: true,
  // 'trailing' is the LUD-25 wire format (r || s || recovery id). 'leading'
  // reproduces the layout lnurl-mint once emitted, forwarding its node's
  // signmessage output unreordered.
  signatureLayout: 'trailing',
  // Certify every note it issues with a cs1 over hex(Q), a bearer note
  // included. LUD-25 makes that a MUST (luds fd80cdd); false withholds c
  // entirely, as a SERVICE with no signer does. Non-compliant.
  signatures: true,
  // The time a certificate carries (luds fd80cdd). 'now' is compliant;
  // 'none' signs the 65-byte form without t, as every mint did before;
  // 'future' signs an hour ahead of the clock; 'unsigned' carries t but
  // signs the message without it. All but 'now' are non-compliant.
  certificateTime: 'now',
  // How a burned note is answered at the callback. LUD-25 fixes it as
  // exactly "already in use"; older mints said "Note already spent.".
  // Non-compliant otherwise.
  burnedReason: 'already in use',
  // How a burned note, and one whose melt is in flight, is answered at the
  // informational GET. 'zero' is LUD-25 since luds fd80cdd: a
  // withdrawRequest worth 0 with no certificate. 'error' is the earlier
  // answer, burnedReason and "pending" as errors. Non-compliant.
  goneAtInfo: 'zero',
  // The reason a note SERVICE never credited gets, at the informational GET
  // and the callback. LUD-25 fixes it as exactly "unknown note" (luds
  // fd80cdd); older mints said "Unknown note.". Non-compliant otherwise.
  unknownReason: 'unknown note',
  // Publish lnurlcash.mintPubkey on the mint payRequest, a MUST since luds
  // fd80cdd.
  payRequestMintPubkey: true,
  // Answer the withdraw endpoint and the callback with Cache-Control:
  // no-store, which LUD-25 has a SERVICE do where spends travel (a SHOULD).
  noStore: true,
  // Name every verify URL by an unguessable token, as LUD-25 requires since
  // luds fd80cdd. true names it by the invoice's payment hash instead, which
  // anyone holding the invoice knows. Non-compliant.
  verifyByPaymentHash: false,
  // Refuse a swap amount that is not whole satoshis, as LUD-25 did from
  // luds fd80cdd until 67fbf61. Non-compliant: amounts are whole msat.
  refusesMsatAmounts: false,
  // Charge swaps the fee algebra LUD-25 had before luds 9f2f8b5: a split's
  // base fee out of its change, a merge refunding (n - 1) base fees.
  // Non-compliant: swaps are free.
  chargesSwapFees: false,
  // Take a swap sent by GET with its parameters in the query string, as
  // before luds bea9255. Non-compliant: a GET without pr is refused.
  swapsByGet: false,
  // Answer a swap's POST without Access-Control-Allow-Origin: *.
  // Non-compliant.
  noSwapCors: false,
  // What a second mint invoice for a Q an open one names gets: 'pending',
  // as LUD-25 fixes it, or 'issued', a second invoice. Non-compliant.
  pendingQuote: 'pending',
  // What a retried mint request gets: 'replay', the original invoice, or
  // 'fresh', a new one. Non-compliant.
  quoteRetry: 'replay',
  // The hosts a spend's signature may be bound to. Unset, the mock takes
  // the hostname it was reached at, which is what a note URL for it names.
  domains: undefined,
  // how the payRequest spells its withdrawLink. 'plain' is the fetchable
  // https:// URL the reference mint emits and the spec's diagram shows;
  // 'lnurlw' is the LUD-17 scheme form some mints emitted under the
  // draft's looser wording. Both are legal raw, non-bech32 URLs, and a
  // WALLET that handles one but not the other fails against real mints.
  // Run your client against both.
  withdrawLinkForm: 'plain',
  // LUD-21 verify endpoint. Off means 404, not merely unadvertised, so the
  // mock can exercise mints that provide no settlement polling. A melt
  // MUST carry verify since luds fd80cdd, so off is non-compliant.
  verify: true,
  // Publish LUD-19 `payLink` on a note's informational GET, a MUST since
  // luds fd80cdd: it tells a WALLET the link is a note. Off is non-compliant.
  noteInfoPayLink: true,
  // ---- misbehaviour ----
  // point `payLink` at a DIFFERENT origin, nominating a third party to
  // vouch for this mint's key history. A client must ignore it.
  payLinkOffOrigin: false,
  // answer the informational GET with a k1 other than the one queried
  echoWrongK1: false,
  // report a maxWithdrawable that is not what the note is worth
  lieAboutValue: 0,
  exactMinWithdrawable: false,
  // hang up mid-mutation, leaving the outcome genuinely unknown to the
  // caller while the mutation itself still lands
  dropAfterMutation: false,
  // reply 200 with a body that confirms nothing
  unconfirmedMutation: false,
  // reply with a body that is not JSON at all
  malformedJson: false,
  // hold every melt in flight forever, so the note stays locked as pending
  meltNeverSettles: false,
  // fail every melt's payment, restoring the note
  meltAlwaysFails: false,
  // non-compliant: generate the replacement secret SERVICE-side and hand
  // it back, the exposure LUD-25's p exists to close
  serverGeneratedSecrets: false,
  // non-compliant: round the credit down to whole satoshis, as LUD-25 had
  // it from luds fd80cdd until 67fbf61, quoting and crediting less than
  // the fees promise
  creditRoundedToSat: false,
  // non-compliant: quote and credit this much less than the fees give
  extraFeeMsat: 0,
  // non-compliant: credit this much less than the invoice quoted
  creditBelowQuote: 0,
  // non-compliant: serve the preimage from /verify before settlement. On
  // a mint that value IS the bearer secret of the note the payment will
  // create, so this hands the note to anyone holding the payment hash
  verifyLeaksEarly: false,
  // delay before responding, in milliseconds
  slowMs: 0,
  // ---- misbehaviour: the unified taproot model ----
  //
  // Each of these is a rule LUD-25 (luds 6e865b1) states and a real mint
  // could plausibly skip. The grader must catch every one.
  //
  // accept a leaf version other than 0xc0, as consensus alone does, so
  // anyone who sees such a leaf can spend it
  leafVersionUnchecked: false,
  // accept a leaf carrying an OP_SUCCESSx opcode, likewise
  opSuccessUnchecked: false,
  // ignore a script path's time claim: true for every rule, or one or more
  // of 'blockHeight', 'future', 'blockCount' and 'relative' (a list, or
  // comma-separated), so each refusal can be shown to matter on its own
  ignoresTimeClaims: false,
  // over-strict: refuse every non-zero locktime, a past Unix time included
  refusesLocktimes: false,
  // accept any ck1 whose Q is outstanding without checking its signature,
  // so a spend bound to another mint's domain, or to none, opens the note
  unverifiedCk1: false,
  // answer the informational GET for a k1 from its Q alone, never checking
  // that the spend opens it
  infoSkipsVerification: false,
  // match a retried swap on the raw k1 and p strings rather than
  // the notes they decode to, so a retry spelling the same spend another
  // way is refused as already spent
  replayMatchesStrings: false,
  // the reason a p naming a note already outstanding or burned gets.
  // LUD-25 fixes it as exactly "already in use"
  alreadyInUseReason: 'already in use',
  // refuse a cp1 wherever one may go, as a mint that never took up key
  // path notes does
  refusesCp1Outputs: false,
  // accept a cp1 whose Q is not the x coordinate of a curve point
  acceptsOffCurveCp1: false,
  // reject splits and mints, as a mint winding down does
  sunset: false,
  // expose /_test/ endpoints so out-of-process test suites can fund a
  // note and settle an invoice. Never enable against anything real.
  testHooks: false,
  // ---- optional, non-spec extensions ----
  //
  // None of these is in LUD-25 and none is on by default. Every one is
  // absent from the wire unless it is set, so a client that has never
  // heard of them sees exactly the responses it saw before.
  //
  // Mint info on the experimental discovery endpoint: who runs this, how
  // to reach them, what the terms are, and what the operator wants
  // holders to know today.
  name: undefined,
  description: undefined,
  // {nostr?: npub, email?: string, url?: string}, or the same as a JSON
  // string so the CLI can pass one
  contact: undefined,
  tosUrl: undefined,
  motd: undefined,
  version: undefined,
  // Compressed hex pubkeys this SERVICE has signed under before. A mint
  // that rotates its signing key keeps publishing the old ones so notes
  // it already issued still verify. Emitted only when the list is not
  // empty; previousPrivateKey's own pubkey joins it automatically.
  previousPubkeys: undefined,
  // An old signing key the mock still holds, so a case can issue one note
  // under it and the rest under the current key. Per note:
  // state.creditNote(k1, amount, {previousKey: true}).
  previousPrivateKey: undefined,
  // Sign EVERY note this mock issues under previousPrivateKey while still
  // advertising the current key as mintPubkey. That is the mid-rotation
  // state a real mint passes through when the advertisement moves before
  // the signer does, and it is the only way a note the mint issues on
  // demand can carry an old key's signature.
  signWithPreviousKey: false,
  // What a retried swap or melt gets. A connection dropped mid-request
  // leaves a WALLET to send it again, so a SERVICE sees the same request
  // twice. 'replay' is the conforming default. 'refuse' is retained as the
  // adversarial fixture.
  retriedMutation: 'replay',
  // Liabilities. Off means 404, exactly as before; on serves GET /stats.
  stats: false,
  // What the node behind a stats-publishing mock claims to hold. Read
  // only when stats is on, and the reason a mock can be told to look
  // under-covered.
  localBalanceMsat: 100_000_000_000,
  // fees are emitted on the discovery endpoint whenever one is configured
  // (baseFeeMsat or feePpm above zero); a fee-free mint publishes nothing
  //
  // ---- naming the note you are buying ----
  //
  // Off means only the additive `h` spelling is absent: it is not advertised
  // and the pay callback does not read it. Mandatory comment-bound minting
  // remains active independently.
  //
  // On, a WALLET MAY repeat the mandatory comment hash as
  // h=<64 lowercase hex> on the LUD-06 pay callback. This enables the
  // earlier ForgeSworn/Moneyer capability and receipt vocabulary without
  // changing which output the normative comment names.
  //
  // The capability is claimed in three places and they say different
  // things. `mintToHash: true` on the payRequest means "I accept an h on
  // my pay callback", and since every mint publishes a payRequest while
  // the mint address document is experimental, that is the one a wallet
  // decides from. The mint address document repeats it, as corroboration.
  // The pay callback's own response echoes it when THAT quote was bound,
  // which is the one that matters at the moment money moves: the other
  // two can be cached or stale.
  mintToHash: false,
  // LUD-25 "Checking a note without exposing it": answer the informational
  // GET by `?p=` (a cp1, or a bearer note's hex h) as well as by `?k1=`, so
  // a wallet can look a note up without putting its spend in a query
  // string. LUD-25 makes this a MUST.
  //   true             - compliant
  //   'echoesK1'       - non-compliant: fills in k1, putting the secret back
  //                      on the wire the lookup existed to keep it off
  //   'answersUnknown' - non-compliant: answers for a hash it never
  //                      registered, instead of the unknown-note refusal
  //   'hidesSpent'     - non-compliant: hides a retained burned h as unknown
  //   'acceptsBoth'    - non-compliant: accepts k1 and h together
  // Set false only to model an older SERVICE, which the grader now fails.
  hashLookup: true,
  // LUD-25 lets a SERVICE cap how many k1 and how many p a swap carries,
  // refusing more with "too many k1" or "too many p". 0 is no cap.
  mergeCap: 0,
  // non-compliant: answer OK to an oversized swap whatever its inputs. It
  // has minted an output against notes it never saw.
  acceptsOversizedMerge: false,
  // Add the optional bound LUD-21 receipt to an honestly bound quote and
  // its verify response. Requires mintToHash, verify and signatures; off
  // by default so the baseline mock remains the current LUD-25 wire.
  mintReceipt: false,
  // non-compliant, and only reachable with mintToHash on: issue an
  // invoice for an `h` that is not 64 lowercase hex, so a wallet pays for
  // a quote this mint was always going to refuse
  mintToHashAcceptsMalformedH: false,
  // non-compliant, mintToHash on: issue an invoice for an `h` that
  // already names a note, an invoice or another quote's output, so two
  // payers' money points at one id
  mintToHashAcceptsUsedH: false,
  // non-compliant, mintToHash on: accept h and mandatory comment even when
  // they name different outputs. The comment still binds the note, but the
  // extension claim is false and a receipt-watching signer follows the
  // other commitment.
  mintToHashIgnoresH: false,
  // Which of the three the mock actually says it in. Undefined means all
  // three, which is what an honest mint publishes. Narrowing it changes
  // only what is CLAIMED, never what the mint does: 'quote' alone is the
  // mint that shipped the feature before the advertisement, and
  // 'payRequest,mintAddress' is the one that binds without confirming at
  // the moment money moves. Read only when mintToHash is on. Accepts an
  // array or a comma-separated string, so the CLI can pass one.
  mintToHashAdvertisedOn: undefined,

  // The mandatory minting commitment in the spelling LUD-25 specifies:
  // `comment = hex(sha256(secret))` (LUD-12), advertised as a
  // `commentAllowed` of at least 64. A number advertises that many
  // characters and reads `comment` as the output name. The conforming
  // default is 64. Setting it false or below 64 deliberately models a
  // SERVICE that cannot mint under the current draft.
  //
  // `h` remains an additive Moneyer compatibility field. When supplied it
  // must be well formed and equal the mandatory comment; it never replaces
  // the comment and cannot make an otherwise unnamed quote valid.
  commentAllowed: 64,
  // non-compliant, commentAllowed on: fall back to a preimage-keyed note
  // when the comment is missing or malformed, instead of refusing. This was
  // the draft's line 80 behaviour and is now the defect - see
  // docs/COMMENT-IS-MANDATORY.md.
  commentFallsBack: false,
  // ---- LUD-26 Lightning Address ----
  //
  // Registration (POST, PUT, DELETE on /.well-known/lnurlp/<username>) is
  // always served. registeredAddress pre-registers registeredUsername
  // against 26-vectors.json's first share (derivation[1], account 0, share
  // 0), already paid for, so a grade or a test can pay an address without
  // registering one first and check the notes it credits against luds' own.
  registeredAddress: false,
  registeredUsername: 'alice',
  // the LUD-26 address fee per registration, charged with the registration's
  // own pr and advertised nowhere else (luds e9535ec); 0 is free
  addressFeeMsat: 0,
  // non-compliant: serve the address before its fee settles
  publishesUnpaidAddress: false,
  // non-compliant: accept any sig and newsig, never verifying either
  registrationUnverified: false,
  // non-compliant: verify proofs over sha256 of the messages before luds
  // 139c239, LNURLcash:<action>:<domain>:<username>[:<cx1>], not their
  // tagged hash
  legacyProofs: false,
  // non-compliant: answer a repeated registration "already registered",
  // not as a retry
  refusesRegistrationRetry: false,
  // non-compliant: serve no cx1 check at mint@?cx1=
  noCx1Check: false,
  // non-compliant: issue a mint invoice for a comment naming a registered
  // share's next keys
  acceptsShareKeyComments: false,
  // non-compliant: let a POST replace a registration
  overwritesRegistration: false,
  // non-compliant: true accepts any cx1 again; 'afterUnregister' forgets a
  // cx1 once its username is unregistered; 'byCx1' compares the cx1 string
  // rather than x(P), so another chain code or parity walks past
  reusesCx1: false,
  // non-compliant: register the reserved usernames mint and _, or one
  // outside a-z0-9-_.
  acceptsReservedUsernames: false,
  // non-compliant: verify only one of an update's two proofs, 'sig' or
  // 'newsig' being the one checked
  updateChecksOnly: undefined,
  // non-compliant: let the key on file be anything on unregister
  unregisterUnverified: false,
  // non-compliant: refuse with reasons other than LUD-26's exact strings
  // ('Unknown user.' and the like)
  registrationReasons: 'lud26',
  // non-compliant: leave Access-Control-Allow-Origin off POST, PUT and
  // DELETE responses, or refuse the OPTIONS preflight
  noMutationCors: false,
  noPreflight: false,
  // non-compliant: an address payRequest that sets commentAllowed, takes a
  // +tag as an unknown user, advertises other fees than mint@'s, or still
  // publishes the share's cx1 as the retired text/cpub hint
  addressCommentAllowed: false,
  plusTagUnknown: false,
  addressFeesDiffer: false,
  addressHint: false,
  // non-compliant, and narrower: refuse a malformed comment - an empty value
  // included - but fall back when the key is absent entirely. That is the
  // distinction the malformed loop cannot reach, and the commonest way to
  // arrive unnamed, since it is what every ordinary LUD-06 wallet sends.
  commentFallsBackWhenAbsent: false,
  // non-compliant, commentAllowed on: serve LUD-21 verify even on the
  // no-comment fallback, where the preimage it hands out IS the note
  verifyOnUnnamedMint: false
}

export const createMockMint = async (options = {}) => {
  const opts = {...DEFAULTS, ...options}
  const priv = opts.privateKey
    ? hexToBytes(opts.privateKey)
    : hexToBytes('1111111111111111111111111111111111111111111111111111111111111111')
  const pubkey = bytesToHex(secp256k1.getPublicKey(priv, true))

  // An old signing key, kept only so a case can issue a note under it. A
  // real mint that has rotated does NOT keep the old private key on the
  // box - verifying an old signature needs the public half and nothing
  // more - which is why previousPubkeys can also be set on its own.
  const previousPriv = opts.previousPrivateKey ? hexToBytes(opts.previousPrivateKey) : null
  const asList = value =>
    value === undefined || value === null
      ? []
      : Array.isArray(value)
        ? value
        : String(value).split(',').map(v => v.trim()).filter(Boolean)
  const previousPubkeys = [
    ...(previousPriv ? [bytesToHex(secp256k1.getPublicKey(previousPriv, true))] : []),
    ...asList(opts.previousPubkeys)
  ].filter((key, i, all) => all.indexOf(key) === i)
  const contact =
    typeof opts.contact === 'string' ? JSON.parse(opts.contact) : opts.contact

  // Where this mock claims to accept an `h` on its pay callback. All three
  // unless told otherwise, and empty when the capability is off, so a mock
  // started with no options claims nothing anywhere.
  const mintToHashPlaces = new Set(
    opts.mintToHash
      ? opts.mintToHashAdvertisedOn === undefined
        ? ['payRequest', 'mintAddress', 'quote']
        : asList(opts.mintToHashAdvertisedOn)
      : []
  )

  // Every note is a taproot output key Q, stored under hex(Q), and nothing
  // secret is ever kept: a bearer note's h is remembered only for the
  // bound-mint receipt. lockedAt is
  // when the mock credited the note, where a relative lock starts counting.
  const notes = new Map() // hex(Q) -> {amountMsat, state, lockedAt, h?}
  const invoices = new Map() // paymentHash -> {amountMsat, preimage, settled}
  // The note a mint invoice would be keyed under if it fell back to its
  // payment preimage: the bearer note of its payment hash. Spoken for from
  // the moment the invoice exists, so nothing can be minted over it.
  const invoiceNotes = new Set()
  // Provenance for retried mutations: which outputs a given set of inputs
  // minted. Recorded, never inferred - matching on "a note exists at Q"
  // alone would let anyone holding a burned spend and any outstanding note
  // pull a success out of the mint.
  const swaps = new Map() // identity -> [{q, amountMsat, sig}]
  // a melt's answer, by `${Q}|${pr}`, so a retry gets the same verify
  const melts = new Map()
  // verify token -> payment hash. Unguessable unless verifyByPaymentHash.
  const verifyTokens = new Map()
  const verifyTokenOf = paymentHash => {
    for (const [token, hash] of verifyTokens) if (hash === paymentHash) return token
    const token = opts.verifyByPaymentHash ? paymentHash : bytesToHex(randomBytes(16))
    verifyTokens.set(token, paymentHash)
    return token
  }
  // Outputs a mint quote has already claimed: hex(Q) -> the payment hash of
  // the invoice that will credit it.
  const boundOutputs = new Map()

  // A Q is spoken for if it is a note in any state, the fallback note of an
  // invoice this mint issued, or the output a bound quote is waiting to
  // credit. Minting over any of them hands the output to somebody who
  // already knows how to spend it, or bricks a payment that can no longer
  // land.
  const outputInUse = qHex =>
    notes.has(qHex) || invoiceNotes.has(qHex) || boundOutputs.has(qHex)

  // What makes a swap the same swap: the same set of notes burned, the
  // same p and amount in the same order. Matched on the Qs they decode to,
  // since one note may be opened by more than one valid spend and named by
  // more than one spelling (luds 6e865b1). The inputs are a set, because a
  // merge naming the same notes in a different order is the same merge.
  // Anything else naming a burned input is a double-spend and gets the
  // ordinary refusal, so no oracle appears.
  const swapIdentity = (inputs, outputs, amounts) =>
    [[...inputs].sort().join(','), outputs.join(','), amounts.join(',')].join('|')

  const signWith = (digest, key) => {
    const lead = secp256k1.sign(digest, key, {format: 'recovered', prehash: false})
    return opts.signatureLayout === 'leading' ? lead : new Uint8Array([...lead.subarray(1), lead[0]])
  }

  // A cs1 over (hex(Q), amount), the certificate LUD-25 has a SERVICE
  // hand out for every note it issues. Undefined when signatures are off.
  // The domain a certificate names: the first the mock was told, or the
  // hostname the current request reached it at.
  let certificateDomain = opts.domains ? asList(opts.domains)[0].toLowerCase() : '127.0.0.1'
  const certify = (qHex, amountMsat, {h = null, previousKey = opts.signWithPreviousKey} = {}) => {
    if (!opts.signatures) return undefined
    const key = previousKey && previousPriv ? previousPriv : priv
    const t = opts.certificateTime === 'none' ? null : nowSecs() + (opts.certificateTime === 'future' ? 3600 : 0)
    const signature = signWith(
      certificateDigest(certificateDomain, qHex, amountMsat, opts.certificateTime === 'unsigned' ? null : t),
      key
    )
    return encodeCs1(amountMsat, signature, t)
  }

  // The optional bound-mint receipt keeps its own signature: raw hex over
  // LUD-25's earlier message LNURLcash:<amount>:<h> (docs/BOUND-MINT-RECEIPTS.md).
  const signReceipt = (h, amountMsat) =>
    opts.signatures ? bytesToHex(signWith(sigDigest(h, amountMsat), priv)) : undefined

  const mintNote = (qHex, amountMsat, options = {}) => {
    notes.set(qHex, {amountMsat, state: 'outstanding', lockedAt: nowSecs(), ...(options.h ? {h: options.h} : {})})
    return certify(qHex, amountMsat, options)
  }

  // ---- LUD-26 registrations ----
  //
  // username (lowercase) -> {cx1, chainCode, pubkey, paid, paymentHash?}.
  // usedKeys holds x(P) of every cx1 ever accepted, registered now or not,
  // so a share is registered once and a captured proof never applies again.
  const registrations = new Map()
  const usedKeys = new Set()
  const usedCx1s = new Set()

  const decodeCx1 = value => {
    try {
      const {prefix, words} = bech32m.decode(String(value).toLowerCase(), 200)
      if (prefix !== 'cx') return null
      const bytes = bech32m.fromWords(words)
      if (bytes.length !== 65) return null
      const pubkey = bytes.slice(32)
      secp256k1.Point.fromBytes(pubkey)
      return {chainCode: bytes.slice(0, 32), pubkey, xOnly: bytesToHex(pubkey.slice(1))}
    } catch {
      return null
    }
  }

  // BIP-32 CKDpub, the one derivation a SERVICE ever does: note i of a
  // share is x(point(IL) + P), IL the left half of HMAC-SHA512(chain code,
  // P || ser32(i)). An index whose IL is out of range, or lands on the
  // point at infinity, is skipped, as BIP-32 says.
  const shareNote = (registration, index) => {
    const I = hmac(sha512, registration.chainCode, concat(registration.pubkey, ser32(index)))
    const il = BigInt(`0x${bytesToHex(I.slice(0, 32))}`)
    if (il === 0n || il >= secp256k1.Point.Fn.ORDER) return null
    const child = secp256k1.Point.fromBytes(registration.pubkey).add(secp256k1.Point.BASE.multiply(il))
    if (child.equals(secp256k1.Point.ZERO)) return null
    return bytesToHex(child.toBytes(true).slice(1))
  }

  // LUD-26 picks pk_i when the payment settles, never when the invoice is
  // issued, and skips any index already outstanding or burned.
  const creditShare = (registration, amountMsat) => {
    for (let index = 0; ; index++) {
      const q = shareNote(registration, index)
      if (q === null || outputInUse(q)) continue
      mintNote(q, amountMsat)
      return q
    }
  }

  const registerShare = (username, cx1, {paid}) => {
    const decoded = decodeCx1(cx1)
    registrations.set(username, {cx1, chainCode: decoded.chainCode, pubkey: decoded.pubkey, xOnly: decoded.xOnly, paid})
    usedKeys.add(decoded.xOnly)
    usedCx1s.add(cx1.toLowerCase())
    return registrations.get(username)
  }

  // public test material: 26-vectors.json, derivation[1], account 0, share 0
  const FIXTURE_CX1 =
    'cx18aghckkhav720au2580rzzp22htwhk93lk2nasejseld6xnlswfs87hlh8emj9p4mg3mkrqyqhlufhj2lk0pjnfufwd89xz3cz9lt0csjgye9y'
  if (opts.registeredAddress) registerShare(opts.registeredUsername.toLowerCase(), FIXTURE_CX1, {paid: true})

  const cx1Used = decoded =>
    opts.reusesCx1 === true
      ? false
      : opts.reusesCx1 === 'afterUnregister'
        ? [...registrations.values()].some(r => r.xOnly === decoded.xOnly)
        : opts.reusesCx1 === 'byCx1'
          ? usedCx1s.has(encodeCx1Of(decoded))
          : usedKeys.has(decoded.xOnly)
  const encodeCx1Of = decoded => bech32m.encode('cx', bech32m.toWords(concat(decoded.chainCode, decoded.pubkey)), 200)

  // A registration proof: BIP-340 over tagged_hash("LNURLcash/<action>",
  // message) (luds 139c239), or under legacyProofs over sha256 of the
  // message before it.
  const taggedHash = (tag, message) => {
    const t = sha256(utf8ToBytes(tag))
    return sha256(concat(t, t, utf8ToBytes(message)))
  }
  const verifyProof = (action, domain, username, cx1, sigHex, xOnlyHex) => {
    if (opts.registrationUnverified) return true
    const message = action === 'unregister' ? `${domain}:${username}` : `${domain}:${username}:${String(cx1).toLowerCase()}`
    const digest = opts.legacyProofs ? sha256(utf8ToBytes(`LNURLcash:${action}:${message}`)) : taggedHash(`LNURLcash/${action}`, message)
    try {
      return schnorr.verify(hexToBytes(sigHex), digest, hexToBytes(xOnlyHex))
    } catch {
      return false
    }
  }

  const REASONS = {
    lud26: {unknown: 'unknown user', taken: 'already registered', used: 'cx1 already used'},
    other: {unknown: 'Unknown user.', taken: 'Username taken.', used: 'Key already registered.'}
  }
  const reasons = REASONS[opts.registrationReasons] ?? REASONS.lud26

  // The address fee invoice, held against a registration until it settles.
  const addressFeeInvoice = username => {
    if (!(opts.addressFeeMsat > 0)) return null
    const preimage = bytesToHex(randomBytes(32))
    const paymentHash = noteId(preimage)
    const pr = fakeInvoice(opts.addressFeeMsat, preimage)
    invoices.set(paymentHash, {amountMsat: opts.addressFeeMsat, preimage, settled: false, pr, registrationFor: username})
    return {pr, paymentHash}
  }

  // A LUD-16 username: a-z0-9-_. only, and neither mint nor _, which serve
  // the mint payRequest (luds f3440f5).
  const usernameAllowed = username =>
    opts.acceptsReservedUsernames || (/^[a-z0-9\-_.]+$/.test(username) && username !== opts.username && username !== 'mint' && username !== '_')

  // The cx1 check at mint@?cx1= (luds edaecdf): the username while that cx1
  // is registered or held, "cx1 already used" if its x(P) was accepted
  // before, "unknown cx1" otherwise.
  const checkCx1 = cx1 => {
    const decoded = decodeCx1(cx1)
    if (!decoded) return {status: 'ERROR', reason: 'invalid cx1'}
    const same = r => bytesToHex(r.chainCode) === bytesToHex(decoded.chainCode) && bytesToHex(r.pubkey) === bytesToHex(decoded.pubkey)
    for (const [username, r] of registrations) if (same(r)) return {status: 'OK', username}
    return {status: 'ERROR', reason: usedKeys.has(decoded.xOnly) ? reasons.used : 'unknown cx1'}
  }

  // What a registration request does, given its method and form. The
  // domains are the ones a proof may be bound to: the SERVICE's own.
  const handleRegistration = (method, rawUsername, form, domains) => {
    const username = rawUsername
    const current = registrations.get(username)
    const cx1 = form.get('cx1')?.trim() ?? ''
    const sig = form.get('sig')?.trim() ?? ''
    const verified = (action, boundCx1, sigHex, xOnly) =>
      domains.some(domain => verifyProof(action, domain, username, boundCx1, sigHex, xOnly))
    const sameShare = (r, decoded) =>
      bytesToHex(r.chainCode) === bytesToHex(decoded.chainCode) && bytesToHex(r.pubkey) === bytesToHex(decoded.pubkey)

    if (method === 'POST') {
      if (!usernameAllowed(username)) return {status: 'ERROR', reason: 'username not allowed'}
      const decoded = decodeCx1(cx1)
      if (!decoded) return {status: 'ERROR', reason: 'invalid cx1'}
      if (!verified('register', cx1, sig, decoded.xOnly)) return {status: 'ERROR', reason: 'invalid signature'}
      // 1. a retry: the same username for the same share, held or registered
      if (current && sameShare(current, decoded) && !opts.refusesRegistrationRetry) {
        return current.paid ? {status: 'OK'} : {status: 'OK', pr: invoices.get(current.paymentHash)?.pr}
      }
      // 2. a share accepted before; 3. a username taken
      if (cx1Used(decoded)) return {status: 'ERROR', reason: reasons.used}
      if (current && !opts.overwritesRegistration) return {status: 'ERROR', reason: reasons.taken}
      const fee = addressFeeInvoice(username)
      const registration = registerShare(username, cx1, {paid: fee === null})
      if (fee) {
        registration.paymentHash = fee.paymentHash
        return {status: 'OK', pr: fee.pr}
      }
      return {status: 'OK'}
    }

    if (method === 'PUT') {
      if (!current || !current.paid) return {status: 'ERROR', reason: reasons.unknown}
      const decoded = decodeCx1(cx1)
      if (!decoded) return {status: 'ERROR', reason: 'invalid cx1'}
      const newsig = form.get('newsig')?.trim() ?? ''
      // the PUT's newsig is the register proof a POST would carry: a
      // repeated PUT is a retry, answered by 1 and 2 first
      if (!verified('register', cx1, newsig, decoded.xOnly) && opts.updateChecksOnly !== 'sig') {
        return {status: 'ERROR', reason: 'invalid signature'}
      }
      if (sameShare(current, decoded)) return {status: 'OK'}
      if (cx1Used(decoded)) return {status: 'ERROR', reason: reasons.used}
      if (!verified('update', cx1, sig, current.xOnly) && opts.updateChecksOnly !== 'newsig') {
        return {status: 'ERROR', reason: 'invalid signature'}
      }
      registerShare(username, cx1, {paid: true})
      return {status: 'OK'}
    }

    // DELETE: a free or held username is "unknown user", sig unchecked
    if (!current || !current.paid) return {status: 'ERROR', reason: reasons.unknown}
    const ok = opts.unregisterUnverified || verified('unregister', null, sig, current.xOnly)
    if (!ok) return {status: 'ERROR', reason: 'invalid signature'}
    registrations.delete(username)
    return {status: 'OK'}
  }

  // The keys a mint comment must not name: the 20 after each registered
  // share's highest used index (luds 2551fbd).
  const nextShareKeys = () => {
    const keys = new Set()
    for (const r of registrations.values()) {
      if (!r.paid) continue
      let highest = -1
      for (let i = 0; i < 1000; i++) {
        const q = shareNote(r, i)
        if (q !== null && notes.has(q)) highest = i
        else if (i > highest + 20) break
      }
      for (let i = highest + 1; i <= highest + 20; i++) {
        const q = shareNote(r, i)
        if (q !== null) keys.add(q)
      }
    }
    return keys
  }

  // Settling an invoice: what a node would report, and what the test hook
  // and in-process tests use. A mint quote credits its note, an address
  // payment credits the share's next unused key, and an address fee
  // publishes the registration it holds.
  const settleInvoice = paymentHash => {
    const invoice = invoices.get(paymentHash)
    if (!invoice) return null
    if (invoice.settled) return invoice
    invoice.settled = true
    if (invoice.registrationFor !== undefined) {
      const registration = registrations.get(invoice.registrationFor)
      if (registration?.paymentHash === paymentHash) registration.paid = true
      return invoice
    }
    if (invoice.share !== undefined) {
      const registration = registrations.get(invoice.share)
      if (registration) invoice.creditedTo = creditShare(registration, invoice.amountMsat)
      return invoice
    }
    // Paying a mint invoice brings its comment-bound note into existence.
    // The payment-preimage fallback is reachable only under deliberate
    // legacy defect flags that allowed an unnamed quote.
    const target = invoice.boundTo ?? bearer(hexToBytes(paymentHash)).q
    if (!notes.has(target)) mintNote(target, invoice.amountMsat, {h: invoice.boundH ?? (invoice.boundTo ? null : paymentHash)})
    if (invoice.boundTo) boundOutputs.delete(invoice.boundTo)
    return invoice
  }

  // The note a k1 opens, by its Q, whatever spelling the k1 takes. Also
  // takes a cp1 or a hex h, for the helpers below that only name a note.
  const qOfK1 = k1 => spendOf(k1)?.q ?? null

  // The credit a mint of `gross` msat is quoted: gross - base -
  // floor(gross * ppm / 1e6), whole msat (luds 67fbf61).
  const applyFee = gross => {
    const proportional =
      Math.floor(gross / 1e6) * opts.feePpm +
      Math.floor(((gross % 1e6) * opts.feePpm) / 1e6)
    const net = gross - opts.baseFeeMsat - proportional - opts.extraFeeMsat
    return opts.creditRoundedToSat ? Math.floor(net / 1000) * 1000 : net
  }
  const MIN_NOTE_MSAT = 1000
  const minSendableMsat = opts.minSendableMsat

  // The fees a mint payRequest and a withdrawRequest advertise, the same in
  // both (luds cbe3ffb).
  const feesObject = (extra = 0) => ({base_msat: opts.baseFeeMsat + extra, ppm: opts.feePpm})
  // LUD-25's fields on another LUD's response: one lnurlcash object, or
  // under shape 'flat' the top-level spelling from before luds 3751008.
  const cashFields = fields => {
    const present = Object.fromEntries(Object.entries(fields).filter(([, v]) => v !== undefined))
    return opts.shape === 'flat' ? present : {lnurlcash: present}
  }

  const state = {
    notes,
    invoices,
    pubkey,
    opts,
    // test hooks
    previousPubkeys,
    // creditNote(k1, amount) credits the note a spend opens: a 64-hex
    // preimage (the usual case, and the bearer note it names), a ck1 or a
    // cw1. Pass {previousKey: true} to certify it under previousPrivateKey
    // instead, which is how a case puts one note under the old key and
    // the rest under the new. Returns the note's cs1, if it gets one.
    creditNote(k1, amountMsat, options = {}) {
      const spend = spendOf(k1)
      if (!spend) throw new Error('creditNote takes a spend: a 64-hex preimage, a ck1 or a cw1')
      const h = /^[0-9a-f]{64}$/i.test(k1.trim()) ? noteId(k1.trim().toLowerCase()) : null
      return mintNote(spend.q, amountMsat, {...options, ...(h ? {h} : {})})
    },
    // creditOutput(ref, amount) credits a note by what names it: a cp1 or a
    // bearer note's hex h, as a WALLET discloses it.
    creditOutput(ref, amountMsat, options = {}) {
      const q = noteOf(ref)
      if (!q) throw new Error('creditOutput takes a cp1 or a 64-hex h')
      return mintNote(q, amountMsat, {...options, ...(hOf(ref) ? {h: hOf(ref)} : {})})
    },
    noteState(k1) {
      return notes.get(qOfK1(k1))?.state ?? null
    },
    // settleMelt(k1) / failMelt(k1) resolve the melt in flight on a note,
    // as its node would: settled burns it, failed restores it, and its
    // verify answers settled or Not found accordingly.
    // the payment hash behind a verify URL this mock handed out
    paymentHashOfVerify(verifyUrl) {
      return verifyTokens.get(String(verifyUrl).split('/').pop().toLowerCase()) ?? null
    },
    settleMelt(k1) {
      const q = qOfK1(k1)
      const note = notes.get(q)
      if (note) note.state = 'burned'
      for (const [key, body] of melts) {
        if (!key.startsWith(`${q}|`)) continue
        const invoice = invoices.get(verifyTokens.get(body.verify?.split('/').pop()))
        if (invoice) invoice.settled = true
      }
    },
    failMelt(k1) {
      const q = qOfK1(k1)
      const note = notes.get(q)
      if (note) note.state = 'outstanding'
      for (const [key, body] of melts) {
        if (!key.startsWith(`${q}|`)) continue
        const invoice = invoices.get(verifyTokens.get(body.verify?.split('/').pop()))
        if (invoice) invoice.failed = true
        melts.delete(key)
      }
    },
    // settle(paymentHash) settles an invoice this mock issued, as its node
    // would: a mint quote's note, an address payment's share note (its Q
    // returned as creditedTo) or an address fee's registration.
    settle(paymentHash) {
      return settleInvoice(paymentHash.toLowerCase())
    },
    registrations
  }

  // ---- test hooks ----
  //
  // Not part of LUD-25 and off unless --testHooks is passed. An in-process
  // test can reach into `state` directly; a test suite in another language
  // cannot, and would otherwise have no way to fund a note or settle an
  // invoice - the mock invents its invoices, so nothing can ever pay one.
  // These exist so the Python, Rust, Go and Kotlin suites can drive exactly
  // the same flows the TypeScript one drives in-process.
  const handleTestHook = (url, q, send) => {
    if (!opts.testHooks) {
      return send({status: 'ERROR', reason: 'test hooks are disabled'}, 404)
    }
    const fail = reason => send({status: 'ERROR', reason})
    if (url.pathname === '/_test/credit') {
      // k1 names the note by a spend of it, p by its cp1 or hex h.
      const k1 = q.get('k1')?.trim()
      const p = q.get('p')?.trim()
      const amount = Number(q.get('amount'))
      const qHex = k1 ? qOfK1(k1) : p ? noteOf(p) : null
      if (!qHex || !Number.isFinite(amount)) {
        return fail('need k1 (a 64-hex preimage, ck1 or cw1) or p (a cp1 or 64-hex h), and amount')
      }
      const previousKey = q.get('key') === 'previous'
      const h = k1 && /^[0-9a-f]{64}$/i.test(k1) ? noteId(k1.toLowerCase()) : p ? hOf(p) : null
      const sig = mintNote(qHex, amount, {previousKey, ...(h ? {h} : {})})
      return send({status: 'OK', ...(k1 ? {k1} : {p}), amount, c: sig ?? null})
    }
    if (url.pathname === '/_test/settle') {
      // the payment hash, or the verify token a quote handed out for it
      const asked = q.get('payment_hash')?.toLowerCase()
      const hash = asked ? verifyTokens.get(asked) ?? asked : null
      const invoice = hash ? settleInvoice(hash) : null
      if (!invoice) return fail('unknown payment hash')
      return send({status: 'OK', settled: true, ...(invoice.creditedTo ? {p: encodeCp1(invoice.creditedTo)} : {})})
    }
    if (url.pathname === '/_test/state') {
      const k1 = q.get('k1')?.trim()
      if (!k1) return fail('need k1')
      return send({status: 'OK', state: notes.get(qOfK1(k1))?.state ?? null})
    }
    return fail('unknown test hook')
  }

  const server = createServer(async (req, res) => {
    const url = new URL(req.url, `http://${req.headers.host}`)
    const q = url.searchParams
    // the domain every certificate this request issues names, test hooks
    // included: they fund notes a caller then checks offline
    certificateDomain = opts.domains
      ? asList(opts.domains)[0].toLowerCase()
      : url.hostname.toLowerCase().replace(/\.$/, '')

    // Test hooks answer before any misbehaviour is applied: they are fixture
    // plumbing, not part of the protocol under test, and a suite cannot set
    // up a scenario through an endpoint that is busy being slow or emitting
    // broken JSON on purpose.
    const sendRaw = (body, status = 200) => {
      res.writeHead(status, {
        'content-type': 'application/json',
        'access-control-allow-origin': '*'
      })
      res.end(JSON.stringify(body))
    }
    if (url.pathname.startsWith('/_test/')) {
      return handleTestHook(url, q, sendRaw)
    }

    // LUD-26 registration: POST, PUT and DELETE at the Lightning Address
    // itself, form-encoded, answered in JSON with CORS on every response,
    // and the preflight a PUT or DELETE needs.
    const registrationMatch = url.pathname.match(/^\/\.well-known\/lnurlp\/([^/]+)$/)
    if (registrationMatch && req.method === 'OPTIONS' && !opts.noPreflight) {
      res.writeHead(204, {
        'access-control-allow-origin': '*',
        'access-control-allow-methods': 'GET, POST, PUT, DELETE, OPTIONS',
        'access-control-allow-headers': 'content-type',
        'access-control-max-age': '86400'
      })
      return res.end()
    }
    // A form body, for every request that carries one.
    const readForm = async () => {
      const chunks = []
      for await (const chunk of req) chunks.push(chunk)
      return new URLSearchParams(Buffer.concat(chunks).toString('utf8'))
    }
    const domainsOf = () =>
      opts.domains ? asList(opts.domains).map(d => d.toLowerCase()) : [new URL(`http://${req.headers.host}`).hostname.toLowerCase()]
    if (registrationMatch && ['POST', 'PUT', 'DELETE'].includes(req.method)) {
      const form = await readForm()
      let username
      try {
        username = decodeURIComponent(registrationMatch[1])
      } catch {
        username = ''
      }
      const body = handleRegistration(req.method, username, form, domainsOf())
      res.writeHead(200, {
        'content-type': 'application/json',
        ...(opts.noMutationCors ? {} : {'access-control-allow-origin': '*'})
      })
      return res.end(JSON.stringify(body))
    }

    // A swap and an internal transfer are form-encoded POSTs (luds bea9255);
    // every other protocol endpoint is a GET. An OPTIONS request must never
    // reach a handler that mutates - the grader checks exactly this.
    const postable = url.pathname === '/w/cb' || /^\/p\/cb\/[^/]+$/.test(url.pathname)
    if (req.method !== 'GET' && !(req.method === 'POST' && postable)) {
      return sendRaw({status: 'ERROR', reason: 'Not found.'}, req.method === 'OPTIONS' ? 204 : 404)
    }
    const form = req.method === 'POST' ? await readForm() : null

    if (opts.slowMs) await new Promise(r => setTimeout(r, opts.slowMs))
    const send = (body, status = 200) => {
      if (opts.malformedJson) {
        res.writeHead(status, {'content-type': 'application/json'})
        res.end('{ this is not json')
        return
      }
      const cors = !(req.method === 'POST' && opts.noSwapCors)
      res.writeHead(status, {
        'content-type': 'application/json',
        ...(cors ? {'access-control-allow-origin': '*'} : {}),
        ...(opts.noStore && (url.pathname === '/w' || url.pathname === '/w/cb') ? {'cache-control': 'no-store'} : {})
      })
      res.end(JSON.stringify(body))
    }
    const fail = reason => send({status: 'ERROR', reason})
    const origin = `http://${req.headers.host}`

    // ---- LUD-16 payRequest (minting) ----
    // Both shapes are in the wild. A Lightning Address mint lives under
    // /.well-known/lnurlp/<name>; an LNbits extension serves the same
    // payRequest at a plain path with no well-known anywhere, which is the
    // case a grader must not mistake for a missing mint address document.
    const lnurlpMatch =
      url.pathname.match(/^\/\.well-known\/lnurlp\/(.+)$/) ??
      url.pathname.match(/^\/lnurlp\/(.+)$/)
    if (lnurlpMatch) {
      let user
      try {
        user = decodeURIComponent(lnurlpMatch[1]).toLowerCase()
      } catch {
        user = ''
      }
      // LUD-16's +tag is stripped: <name>+<tag> pays <name>'s share.
      const name = opts.plusTagUnknown ? user : user.split('+')[0]
      const withdrawLink =
        opts.withdrawLinkForm === 'plain' ? `${origin}/w` : `lnurlw://${req.headers.host}/w`
      const fees = opts.feesAdvertised ? feesObject() : undefined
      // the flat shape's fee advertisement, as it was before luds 3751008
      const flatFee = () =>
        opts.shape === 'flat' && (opts.baseFeeMsat > 0 || opts.feePpm > 0) ? [['text/plain', `Mint fees: ${opts.baseFeeMsat},${opts.feePpm}`]] : []
      const servesMint = name === opts.username || (name === '_' && opts.underscoreMint)
      // The cx1 check (luds edaecdf): mint@?cx1=<cx1>.
      if (servesMint && q.has('cx1') && !opts.noCx1Check) return send(checkCx1(q.get('cx1')))
      const registration = registrations.get(name)
      if (!servesMint) {
        if (!registration || !(registration.paid || opts.publishesUnpaidAddress)) {
          return send({status: 'ERROR', reason: reasons.unknown})
        }
        // A LUD-26 Lightning Address: mint@'s lnurlcash object, no
        // commentAllowed, minting into the share's next unused key.
        const metadata = [
          ['text/plain', `Pay ${name}@${req.headers.host}`],
          ['text/identifier', `${name}@${req.headers.host}`],
          ...flatFee()
        ]
        if (opts.addressHint) metadata.push(['text/cpub', `${registration.cx1}:0`])
        return send({
          tag: 'payRequest',
          callback: `${origin}/p/cb/${encodeURIComponent(name)}`,
          minSendable: minSendableMsat,
          maxSendable: opts.maxSendableMsat,
          metadata: JSON.stringify(metadata),
          ...cashFields({
            withdrawLink,
            mintPubkey: opts.payRequestMintPubkey ? pubkey : undefined,
            fees: opts.feesAdvertised ? feesObject(opts.addressFeesDiffer ? 1000 : 0) : undefined
          }),
          ...(opts.addressCommentAllowed ? {commentAllowed: 64} : {})
        })
      }
      const metadata = [['text/plain', `Mint a note at ${req.headers.host}`], ...flatFee()]
      return send({
        tag: 'payRequest',
        callback: `${origin}/p/cb`,
        minSendable: minSendableMsat,
        maxSendable: opts.maxSendableMsat,
        metadata: JSON.stringify(metadata),
        // LUD-25: a mint payRequest carries a lnurlcash object and a
        // commentAllowed of at least 64, so the comment can name the note.
        ...(opts.commentAllowed ? {commentAllowed: opts.commentAllowed} : {}),
        ...cashFields({
          withdrawLink,
          mintPubkey: opts.payRequestMintPubkey || (opts.mintReceipt && opts.verify && opts.signatures) ? pubkey : undefined,
          fees
        }),
        // "I accept an h on my pay callback". Spread in last and only when
        // the option is on, so a mock started with no options answers
        // exactly what it always answered.
        ...(mintToHashPlaces.has('payRequest') ? {mintToHash: true} : {})
      })
    }

    // ---- LUD-25 mint address (experimental) ----
    const lnurlwMatch = url.pathname.match(/^\/\.well-known\/lnurlw\/(.+)$/)
    if (lnurlwMatch) {
      const user = lnurlwMatch[1]
      if (user !== opts.username && user !== '_') {
        return send({status: 'ERROR', reason: 'Unknown user.'}, 404)
      }
      const address = {
        tag: 'withdrawRequest',
        callback: `${origin}/w`,
        minWithdrawable: opts.minSendableMsat,
        maxWithdrawable: applyFee(opts.maxSendableMsat),
        defaultDescription: 'mock mint',
        payLink: `${origin}/.well-known/lnurlp/${user}`,
        mintPubkey: pubkey,
        nodeAlias: 'mock-mint',
        nodeUri: `${pubkey}@127.0.0.1:9735`,
        nodeColor: '#ff9900',
        // The node stats lnurl-mint advertises. `nodeCapacity` is msat, like
        // every other amount, and is named without the suffix on the wire -
        // an implementation that renames it on its own side has to map it,
        // and one that spreads the response through will read undefined.
        nodeCapacity: 500_000_000,
        nodeNumChannels: 4,
        nodeNumPeers: 6
      }
      // Optional mint info, appended so the fields above keep their order
      // and a mock started with no options answers byte for byte what it
      // answered before any of this existed.
      if (opts.name !== undefined) address.name = opts.name
      if (opts.description !== undefined) address.description = opts.description
      if (contact !== undefined) address.contact = contact
      if (opts.tosUrl !== undefined) address.tosUrl = opts.tosUrl
      if (opts.motd !== undefined) address.motd = opts.motd
      if (opts.version !== undefined) address.version = opts.version
      // The structured twin of the fee line in the payRequest metadata.
      // Both are emitted; neither replaces the other.
      if (opts.baseFeeMsat > 0 || opts.feePpm > 0) {
        address.fees = {baseFeeMsat: opts.baseFeeMsat, feePpm: opts.feePpm}
      }
      if (previousPubkeys.length > 0) address.previousPubkeys = previousPubkeys
      // The same fact the payRequest states, kept here for consistency
      // with the other capability fields. Appended last, so a mock
      // started with no options answers byte for byte what it answered
      // before any of this existed.
      if (mintToHashPlaces.has('mintAddress')) address.mintToHash = true
      return send(address)
    }

    // ---- liabilities (optional, outside LUD-25) ----
    //
    // Notes here are not blinded, so a mint can state what it owes exactly
    // - no epochs, no blinded sums. Off by default, and when off this
    // falls through to the same 404 every unknown path gets.
    if (url.pathname === '/stats' && opts.stats) {
      let outstandingMsat = 0
      let outstandingNotes = 0
      let pendingMsat = 0
      let pendingMelts = 0
      let oldestPendingSince = null
      for (const note of notes.values()) {
        if (note.state === 'outstanding') {
          outstandingMsat += note.amountMsat
          outstandingNotes++
        } else if (note.state === 'pending') {
          pendingMsat += note.amountMsat
          pendingMelts++
          const since = note.pendingSince ?? Date.now()
          if (oldestPendingSince === null || since < oldestPendingSince) {
            oldestPendingSince = since
          }
        }
      }
      const at = new Date().toISOString()
      const body = {
        at,
        // what the mint owes to notes it can still be asked to honour. A
        // note mid-melt is counted under pending instead: its value is
        // committed, not free, and it comes back if the payment fails.
        outstandingMsat,
        outstandingNotes,
        pendingMsat,
        pendingMelts,
        oldestPendingMeltAgeSecs:
          oldestPendingSince === null
            ? null
            : Math.floor((Date.now() - oldestPendingSince) / 1000)
      }
      if (Number.isFinite(opts.localBalanceMsat)) {
        body.localBalanceMsat = opts.localBalanceMsat
        // a ratio with nothing owed says nothing, so it is omitted rather
        // than reported as infinite
        if (outstandingMsat > 0) {
          body.coverage =
            Math.round((opts.localBalanceMsat / outstandingMsat) * 10_000) / 10_000
        }
      }
      body.reconciledAt = at
      return send(body)
    }

    // The hosts a spend's signature may be bound to: what the mock was told,
    // or the hostname it was reached at, never the port.
    const domains = opts.domains
      ? asList(opts.domains).map(d => d.toLowerCase())
      : [new URL(origin).hostname.toLowerCase()]
    const lax = {
      unverifiedCk1: opts.unverifiedCk1,
      leafVersion: opts.leafVersionUnchecked,
      opSuccess: opts.opSuccessUnchecked,
      timeClaims: timeRulesSkipped(opts.ignoresTimeClaims)
    }
    // Does this spend open this note, right now? The mock's clock is the
    // only one there is: a timelock it honours is its own assertion.
    const opens = (spend, note) => {
      if (opts.refusesLocktimes && spend.kind === 'script' && spend.locktime !== 0) {
        return {ok: false, reason: 'locktimes are not supported here', specific: true}
      }
      return judge(spend, {domains, now: nowSecs(), lockedAt: note.lockedAt, lax})
    }
    const offCurveOk = opts.acceptsOffCurveCp1
    const outputOf = ref =>
      ref === null || (opts.refusesCp1Outputs && !hOf(ref)) ? null : noteOf(ref, {offCurveOk})

    // ---- LUD-26 Lightning Address pay callback ----
    //
    // A GET asks for an invoice: no comment is read, the note lands at the
    // share's next unused key, picked when the invoice settles, never now.
    // A POST is an internal transfer (luds f3440f5): one note burned, its
    // full value credited there, no fees.
    const addressCallback = url.pathname.match(/^\/p\/cb\/([^/]+)$/)
    if (addressCallback) {
      let name
      try {
        name = decodeURIComponent(addressCallback[1]).toLowerCase()
      } catch {
        name = ''
      }
      const registration = registrations.get(name)
      if (!registration || !(registration.paid || opts.publishesUnpaidAddress)) return fail(reasons.unknown)
      const params = form ?? q
      const amount = Number(params.get('amount'))
      if (form) {
        const k1s = form.getAll('k1').map(v => v.trim())
        if (k1s.length !== 1 || form.has('p') || form.has('pr')) return fail('an internal transfer carries exactly one k1, and no p or pr')
        const spend = spendOf(k1s[0])
        if (!spend) return fail('That k1 is no spend.')
        const note = notes.get(spend.q)
        if (!note) return fail(boundOutputs.has(spend.q) ? 'pending' : opts.unknownReason)
        const verdict = opens(spend, note)
        if (!verdict.ok) return fail(verdict.specific ? verdict.reason : 'That spend does not open the note.')
        const retryKey = `transfer|${spend.q}|${name}`
        if (opts.retriedMutation === 'replay' && swaps.has(retryKey)) return send({status: 'OK'})
        if (note.state === 'burned') return fail(opts.burnedReason)
        if (note.state === 'pending') return fail('pending')
        if (amount !== note.amountMsat) return fail(`amount must be the note's value, ${note.amountMsat} msat`)
        note.state = 'burned'
        creditShare(registration, note.amountMsat)
        swaps.set(retryKey, [])
        return send({status: 'OK'})
      }
      if (q.has('k1')) return fail('a k1 is sent to a Lightning Address only as an internal transfer, by POST')
      if (opts.sunset) return fail('This mint is sunsetting - minting is disabled.')
      if (!Number.isSafeInteger(amount) || amount <= 0) return fail('Invalid amount.')
      if (amount < minSendableMsat || amount > opts.maxSendableMsat) return fail('Amount out of range.')
      const credit = applyFee(amount)
      if (credit < MIN_NOTE_MSAT) return fail('insufficient value')
      const preimage = bytesToHex(randomBytes(32))
      const paymentHash = noteId(preimage)
      const pr = fakeInvoice(amount, preimage)
      invoices.set(paymentHash, {amountMsat: credit - opts.creditBelowQuote, preimage, settled: false, pr, share: name})
      const body = {pr, routes: [], ...(opts.quotesCredit ? cashFields({credit}) : {})}
      if (opts.verify) body.verify = `${origin}/verify/${verifyTokenOf(paymentHash)}`
      return send(body)
    }

    // ---- LUD-06 pay callback: mint a note ----
    if (url.pathname === '/p/cb') {
      if (opts.sunset) {
        return fail('This mint is sunsetting - minting is disabled.')
      }
      // a k1 at a pay callback is an internal transfer, which only a
      // registered address takes, by POST (luds f3440f5)
      if (q.has('k1')) return fail('a mint payRequest takes no k1')
      const amount = Number(q.get('amount'))
      if (!Number.isSafeInteger(amount) || amount <= 0) {
        return fail('Invalid amount.')
      }
      if (amount < minSendableMsat || amount > opts.maxSendableMsat) {
        return fail('Amount out of range.')
      }
      const credit = applyFee(amount)
      if (credit < MIN_NOTE_MSAT) return fail('insufficient value')

      // A mint request naming a Q is answered by that Q's state (luds
      // 4c4719b): a retry of an open invoice's request gets that invoice,
      // any other request naming its Q "pending", an outstanding or burned
      // note "already in use".
      const answerUsed = named => {
        const open = boundOutputs.get(named)
        if (open) {
          const invoice = invoices.get(open)
          if (invoice?.requestAmount === amount && opts.quoteRetry === 'replay') return send(invoice.body)
          if (opts.pendingQuote === 'issued' || opts.mintToHashAcceptsUsedH) return null
          return fail('pending')
        }
        if (opts.mintToHashAcceptsUsedH) return null
        const note = notes.get(named)
        if (note) return fail(note.state === 'pending' ? 'pending' : opts.alreadyInUseReason)
        if (invoiceNotes.has(named) && !opts.mintToHashAcceptsUsedH) return fail(opts.alreadyInUseReason)
        return null
      }

      // ---- naming the note you are buying ----
      //
      // With mintToHash off this whole branch is skipped and `h` is not
      // read at all, so the callback answers exactly what it answered
      // before the option existed.
      let boundTo = null
      let boundH = null
      let echoBound = false
      let requested = null
      if (opts.mintToHash) {
        // absent is not the same as empty: a wallet that sent `h=` meant
        // to bind, and must not be handed an unbound quote in silence
        const sent = q.get('h')
        if (sent !== null) {
          // Hex is case-insensitive, so both spellings are the same 32
          // bytes and name one output, not two, normalised here, before
          // the collision check.
          const wellFormed = /^[0-9a-f]{64}$/i.test(sent)
          // Both refusals come BEFORE an invoice exists: a wallet must
          // never pay for a quote this mint was always going to reject.
          if (!wellFormed && !opts.mintToHashAcceptsMalformedH) {
            return fail('Invalid h.')
          }
          const named = wellFormed ? noteOf(sent) : null
          if (wellFormed) {
            requested = named
            // The echo says "this quote is bound", so an honest mint
            // sets it exactly when it did bind.
            echoBound = mintToHashPlaces.has('quote')
            if (!opts.mintToHashIgnoresH) {
              boundTo = named
              boundH = sent.toLowerCase()
            }
          }
        }
      }

      // The LUD-25 spelling, mandatory for every mint request: a cp1<Q>, or
      // a bearer note's hex h. The additive `h` spelling may corroborate
      // it, but never substitutes for it and must name the same note.
      if (opts.commentAllowed >= 64) {
        const sent = q.get('comment')
        const hex = sent === null ? null : hOf(sent)
        const named =
          sent === null || (opts.refusesCp1Outputs && !hex)
            ? null
            : noteOf(sent, {offCurveOk: opts.acceptsOffCurveCp1})
        if (named) {
          if (requested !== null && requested !== named && !opts.mintToHashIgnoresH) {
            return fail('h and comment must name the same output.')
          }
          // a registered share's next keys are never named by a WALLET
          if (!opts.acceptsShareKeyComments && nextShareKeys().has(named)) {
            return fail("that key belongs to a registered share")
          }
          boundTo = named
          boundH = hex
        } else if (
          !opts.commentFallsBack &&
          !(opts.commentFallsBackWhenAbsent && sent === null)
        ) {
          // A mint quote without the mandatory comment can only fall back
          // to the payment preimage, which the current draft forbids.
          return fail(
            "Missing or malformed comment: a cp1<Q>, or a bearer note's hex-encoded h, is required to mint."
          )
        }
      }
      if (boundTo) {
        const used = answerUsed(boundTo)
        if (used !== null) return used
      }

      const preimage = bytesToHex(randomBytes(32))
      const paymentHash = noteId(preimage)
      const pr = fakeInvoice(amount, preimage)
      const invoice = {amountMsat: credit - opts.creditBelowQuote, preimage, settled: false, pr, requestAmount: amount}
      if (boundTo) {
        invoice.boundTo = boundTo
        invoice.boundH = boundH
        boundOutputs.set(boundTo, paymentHash)
      }
      invoices.set(paymentHash, invoice)
      invoiceNotes.add(bearer(hexToBytes(paymentHash)).q)
      const body = {pr, routes: [], ...(opts.quotesCredit ? cashFields({credit}) : {})}
      // Verify is safe for every conforming quote because comment-bound
      // minting makes the payment preimage ordinary settlement proof. The
      // conditional remains only so the mock can reproduce the retired
      // preimage-backed behaviour when commentAllowed is deliberately off.
      const verifySafe =
        !(opts.commentAllowed >= 64) || Boolean(boundTo) || opts.verifyOnUnnamedMint
      if (opts.verify && verifySafe) body.verify = `${origin}/verify/${verifyTokenOf(paymentHash)}`
      if (echoBound) body.mintToHash = true
      if (echoBound && boundH && opts.mintReceipt && opts.verify && opts.signatures) {
        body.mint = {h: boundH, amount: invoice.amountMsat}
      }
      invoice.body = body
      return send(body)
    }

    // ---- LUD-21 verify ----
    const verifyMatch = url.pathname.match(/^\/verify\/([0-9a-f]{32,64})$/i)
    if (verifyMatch) {
      if (!opts.verify) {
        res.writeHead(404, {'content-type': 'application/json'})
        return res.end(JSON.stringify({status: 'ERROR', reason: 'Not found.'}))
      }
      // LUD-21's Not found: no such payment, or a melt whose payment failed
      // and whose note is outstanding again (luds fd80cdd)
      const invoice = invoices.get(verifyTokens.get(verifyMatch[1].toLowerCase()))
      if (!invoice || invoice.failed) return fail('Not found')
      const body = {
        status: 'OK',
        settled: invoice.settled,
        // For a conforming comment-bound quote this is ordinary payment
        // proof and never the bearer secret. It becomes a bearer secret only
        // in the mock's deliberately non-compliant legacy mode.
        preimage: invoice.settled || opts.verifyLeaksEarly ? invoice.preimage : null,
        pr: invoice.pr ?? fakeInvoice(invoice.amountMsat, invoice.preimage)
      }
      if (invoice.boundH && opts.mintReceipt && opts.signatures) {
        body.mint = {
          h: invoice.boundH,
          amount: invoice.amountMsat,
          ...(invoice.settled
            ? {sig: signReceipt(invoice.boundH, invoice.amountMsat)}
            : {})
        }
      }
      return send(body)
    }

    // ---- LUD-03 informational GET ----
    //
    // Every Q is answered by its state (luds 4c4719b): outstanding with its
    // value and certificate, pending (mid-melt, or named by an open mint
    // invoice) and burned worth 0 with no certificate, unknown as
    // "unknown note".
    if (url.pathname === '/w') {
      const k1 = q.has('k1') ? q.get('k1').trim() : null
      // The lookup that keeps the spend off the wire: `p` names the note by
      // its cp1 or a bearer note's hex h. Only ever read here, never in
      // place of a spend at the callback.
      const asked = q.has('p') ? q.get('p').trim() : null
      if (k1 !== null && asked !== null && opts.hashLookup !== 'acceptsBoth') return fail('Specify exactly one of k1 or p.')
      const answer = (qHex, held, echo) => {
        const live = held && held.state === 'outstanding'
        const value = live ? held.amountMsat : held ? 0 : boundOutputs.has(qHex) ? 0 : 21000
        const sig = live ? certify(qHex, value, {h: held.h}) : undefined
        return send({
          tag: 'withdrawRequest',
          callback: `${origin}/w/cb`,
          ...(echo === undefined ? {} : {k1: echo}),
          defaultDescription: 'an LNURLcash note',
          // the value rounded down to whole sats (luds b071263), unless a
          // fixture keeps the pre-b071263 shape
          minWithdrawable: opts.exactMinWithdrawable ? value : value - (value % 1000),
          maxWithdrawable: value + opts.lieAboutValue,
          // LUD-19 payLink, a MUST: it tells a WALLET the link is a note.
          ...(opts.noteInfoPayLink
            ? {
                payLink: opts.payLinkOffOrigin
                  ? 'https://elsewhere.example/.well-known/lnurlp/mint'
                  : `${origin}/.well-known/lnurlp/${opts.username}`
              }
            : {}),
          ...cashFields({mintPubkey: pubkey, fees: opts.feesAdvertised ? feesObject() : undefined, c: sig})
        })
      }
      // a Q named by an open mint invoice is pending, as a melting one is
      const goneAsError = held => {
        if (opts.goneAtInfo !== 'error') return null
        if (held?.state === 'burned') return opts.burnedReason
        if (held?.state === 'pending') return 'pending'
        return null
      }
      if (k1 === null && asked !== null && opts.hashLookup) {
        const qHex = outputOf(asked)
        if (!qHex) return fail(opts.unknownReason)
        const held = notes.get(qHex)
        const known = held || boundOutputs.has(qHex)
        if (!known && opts.hashLookup !== 'answersUnknown') return fail(opts.unknownReason)
        if (held?.state === 'burned' && opts.hashLookup === 'hidesSpent') return fail(opts.unknownReason)
        const refused = goneAsError(held)
        if (refused) return fail(refused)
        // k1 is omitted: a wallet asking by p already holds the spend, or
        // asks on behalf of someone who does.
        return answer(qHex, held, opts.hashLookup === 'echoesK1' ? 'c'.repeat(64) : undefined)
      }
      if (!k1) return fail('Specify exactly one of k1 or p.')
      const spend = spendOf(k1)
      if (!spend) return fail('That k1 is no spend.')
      const note = notes.get(spend.q)
      if (!note && !boundOutputs.has(spend.q)) return fail(opts.unknownReason)
      // LUD-25: the spend is verified in full before anything is said, so
      // a holder checking a note learns whether the spend it holds really
      // opens it. A script path's own reason is safe to pass on.
      if (!opts.infoSkipsVerification) {
        const verdict = opens(spend, note ?? {lockedAt: nowSecs()})
        if (!verdict.ok) return fail(verdict.specific ? verdict.reason : 'That spend does not open the note.')
      }
      const refused = goneAsError(note)
      if (refused) return fail(refused)
      // echoed as it came, so a wallet can copy it straight into a note URL
      return answer(spend.q, note, opts.echoWrongK1 ? 'f'.repeat(64) : k1)
    }

    // ---- the callback: a melt is LUD-03's GET, a swap a POST ----
    if (url.pathname === '/w/cb') {
      const finish = body => {
        if (opts.dropAfterMutation) {
          // the mutation has already been applied by this point: the caller
          // learns nothing, which is exactly the ambiguity a WALLET must
          // survive without discarding its fresh secrets
          req.destroy()
          return
        }
        if (opts.unconfirmedMutation) return send({acknowledged: true})
        return send(body)
      }
      // The note a spend opens, checked: {q, note} or a refusal already sent.
      const opened = spend => {
        const note = notes.get(spend.q)
        if (!note) return {refusal: boundOutputs.has(spend.q) ? 'pending' : opts.unknownReason}
        const verdict = opens(spend, note)
        if (!verdict.ok) return {refusal: verdict.specific ? verdict.reason : 'Invalid or already spent k1.'}
        return {q: spend.q, note}
      }

      // ---- melt ----
      if (req.method === 'GET' && q.has('pr')) {
        const k1s = q.getAll('k1').map(v => v.trim())
        const pr = q.get('pr')
        if (k1s.length !== 1) return fail('a melt spends exactly one k1')
        const spend = spendOf(k1s[0])
        if (!spend) return fail('Invalid or already spent k1.')
        const found = opened(spend)
        if (found.refusal) return fail(found.refusal)
        const {note} = found
        const meltKey = `${spend.q}|${pr}`
        // A retried melt, the same note into the same pr, pending or
        // settled, gets its original answer and the same verify.
        if (opts.retriedMutation === 'replay' && melts.has(meltKey)) return send(melts.get(meltKey))
        if (note.state === 'burned') return fail(opts.burnedReason)
        if (note.state === 'pending') return fail('pending')
        // a melt pays a pr from the value rounded down to whole sats up to
        // the value, or an amountless pr the value; the rest is kept
        const asked = bolt11AmountMsat(pr)
        const floorSat = note.amountMsat - (note.amountMsat % 1000)
        if (asked !== null && (asked < floorSat || asked > note.amountMsat)) return fail(`pr must be for ${floorSat} to ${note.amountMsat} msat, or carry no amount`)
        note.state = 'pending'
        note.pendingSince = Date.now()
        const body = {status: 'OK'}
        // The melt's own payment preimage, which is NOT the note's spend.
        const meltPreimage = bytesToHex(randomBytes(32))
        const paymentHash = noteId(meltPreimage)
        invoices.set(paymentHash, {amountMsat: asked ?? note.amountMsat, preimage: meltPreimage, settled: false, pr})
        // a melt MUST carry verify (luds fd80cdd), and a retry gets it again
        if (opts.verify) body.verify = `${origin}/verify/${verifyTokenOf(paymentHash)}`
        melts.set(meltKey, body)
        if (!opts.meltNeverSettles) {
          // a real melt settles asynchronously; the note is only burned
          // once the outgoing payment actually does
          setTimeout(() => {
            const inv = invoices.get(paymentHash)
            if (opts.meltAlwaysFails) {
              note.state = 'outstanding'
              if (inv) inv.failed = true
              melts.delete(meltKey)
            } else {
              note.state = 'burned'
              if (inv) inv.settled = true
            }
          }, 20)
        }
        return finish(body)
      }

      // ---- swap ----
      if (req.method === 'GET' && !opts.swapsByGet) return fail('a swap is a POST, with its parameters in the body; a GET is a melt and carries pr')
      const params = form ?? q
      if (params.has('pr')) return fail('a melt is a GET; a POST is a swap and carries no pr')
      const k1s = params.getAll('k1').map(v => v.trim())
      const ps = params.getAll('p').map(v => v.trim())
      const amountsRaw = params.getAll('amount').map(v => v.trim())

      if (k1s.length === 0) return fail('Missing k1.')
      if (opts.acceptsOversizedMerge && k1s.length > 20) return send({status: 'OK', c: []})
      if (opts.mergeCap > 0 && k1s.length > opts.mergeCap) return fail('too many k1')
      if (opts.mergeCap > 0 && ps.length > opts.mergeCap) return fail('too many p')
      if (ps.length === 0) return fail('missing p')
      if (amountsRaw.length !== ps.length - 1) return fail('a swap carries exactly one fewer amount than p')
      if (!amountsRaw.every(a => /^[0-9]+$/.test(a) && Number.isSafeInteger(Number(a)) && Number(a) > 0)) return fail('Invalid amount.')
      const amounts = amountsRaw.map(Number)
      if (opts.refusesMsatAmounts && amounts.some(a => a % 1000 !== 0)) return fail('amount must be whole satoshis')
      if (opts.sunset && ps.length > k1s.length) return fail('This mint is sunsetting - splits are disabled.')

      const spends = k1s.map(spendOf)
      if (spends.some(spend => spend === null)) return fail('Invalid or already spent k1.')
      const inputs = spends.map(spend => spend.q)
      // One note named twice, in any two spellings, would count its value
      // twice into the output - refused atomically.
      if (new Set(inputs).size !== inputs.length) return fail('Invalid or already spent k1.')
      const outputs = ps.map(outputOf)
      if (outputs.some(o => o === null)) return fail('invalid p')
      if (new Set(outputs).size !== outputs.length) return fail('two p name the same note')

      // Every spend is verified against its note, burned or not, so a
      // retried burn can still be recognised as one.
      const found = []
      for (const spend of spends) {
        const f = opened(spend)
        if (f.refusal) return fail(f.refusal)
        found.push(f)
      }

      // The retry branch, before anything is refused for a burned input.
      // This path is a READ: it burns nothing and mints nothing.
      const identity = opts.replayMatchesStrings ? swapIdentity(k1s, ps, amountsRaw) : swapIdentity(inputs, outputs, amountsRaw)
      if (opts.retriedMutation === 'replay') {
        const minted = swaps.get(identity)
        if (minted) {
          const replay = {status: 'OK'}
          if (minted.every(o => o.sig)) replay.c = minted.map(o => o.sig)
          if (opts.serverGeneratedSecrets) replay.k1 = 'a'.repeat(64)
          return send(replay)
        }
      }

      for (const {note} of found) {
        if (note.state === 'burned') return fail(opts.burnedReason)
        if (note.state === 'pending') return fail('pending')
      }
      // A p naming a used Q is refused by its state: an outstanding or
      // burned note "already in use", a pending one "pending".
      for (const output of outputs) {
        const held = notes.get(output)
        if (held) return fail(held.state === 'pending' ? 'pending' : opts.alreadyInUseReason)
        if (boundOutputs.has(output)) return fail('pending')
        if (invoiceNotes.has(output)) return fail(opts.alreadyInUseReason)
      }

      // Swaps are free (luds 9f2f8b5): each p but the last is worth its
      // amount, the last the rest. chargesSwapFees is the algebra before:
      // value_out = value_in + (#in - #out) * base.
      const total = found.reduce((sum, f) => sum + f.note.amountMsat, 0)
      const fee = opts.chargesSwapFees ? (k1s.length - ps.length) * opts.baseFeeMsat : 0
      const last = total - amounts.reduce((a, b) => a + b, 0) + fee
      if (last < MIN_NOTE_MSAT) return fail('insufficient value')
      const values = [...amounts, last]

      for (const {note} of found) note.state = 'burned'
      const minted = outputs.map((output, i) => ({q: output, amountMsat: values[i], sig: mintNote(output, values[i], {h: hOf(ps[i])})}))
      swaps.set(identity, minted)
      const body = {status: 'OK'}
      if (minted.every(o => o.sig)) body.c = minted.map(o => o.sig)
      if (opts.serverGeneratedSecrets) body.k1 = 'a'.repeat(64)
      return finish(body)
    }

    res.writeHead(404, {'content-type': 'application/json'})
    res.end(JSON.stringify({status: 'ERROR', reason: 'Not found.'}))
  })

  await new Promise(resolve => server.listen(options.port ?? 0, '127.0.0.1', resolve))
  const {port} = server.address()

  return {
    url: `http://127.0.0.1:${port}`,
    port,
    state,
    close: () => new Promise(resolve => server.close(resolve))
  }
}

// Is this file the entry point?
//
// The obvious `import.meta.url === \`file://${process.argv[1]}\`` is wrong
// wherever the path reaches node through a symlink: node resolves a module's
// URL to its real path, while argv[1] stays exactly as it was typed. A
// checkout symlinked into a sibling workspace - which is how the language
// ports pick this repo up locally - then fails the comparison, and the mint
// exits silently, printing nothing at all. Every test that waits for the
// "listening on" line hangs to EOF and reports the mint as never having
// announced itself, which says nothing about the real cause.
const isEntryPoint = () => {
  const entry = process.argv[1]
  if (!entry) return false
  try {
    return import.meta.url === pathToFileURL(realpathSync(entry)).href
  } catch {
    return false
  }
}

// standalone
if (isEntryPoint()) {
  const flags = {}
  // A flag's value becomes a number only when it really is one. A 64-hex
  // key made of nothing but digits parses as a Number and loses every
  // digit past the seventeenth, so anything outside the safe integer
  // range stays the string it was typed as.
  const coerce = value => {
    if (value === 'true') return true
    if (value === 'false') return false
    if (!/^-?\d+(\.\d+)?$/.test(value)) return value
    const n = Number(value)
    return Number.isSafeInteger(n) || (!Number.isInteger(n) && Number.isFinite(n)) ? n : value
  }
  for (const arg of process.argv.slice(2)) {
    const [key, value = 'true'] = arg.replace(/^--/, '').split('=')
    flags[key] = coerce(value)
  }
  const mint = await createMockMint(flags)
  const k1 = bytesToHex(randomBytes(32))
  mint.state.creditNote(k1, 21000)
  console.log(`mock mint listening on ${mint.url}`)
  console.log(`  lightning address: ${flags.username ?? 'mint'}@127.0.0.1:${mint.port}`)
  if (flags.registeredAddress) {
    console.log(`  registered address: ${flags.registeredUsername ?? 'alice'}@127.0.0.1:${mint.port}`)
  }
  console.log(`  a 21 sat note:     lnurlw://127.0.0.1:${mint.port}/w?k1=${k1}&amount=21000`)
  console.log(`  its output key:    ${encodeCp1(bearer(sha256(hexToBytes(k1))).q)}`)
  console.log(`  mint pubkey:       ${mint.state.pubkey}`)
  console.log('\nnothing here is payable - this mint invents its invoices')
}
