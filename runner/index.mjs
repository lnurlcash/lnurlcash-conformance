// Grades a live LNURLcash SERVICE against the spec.
//
// Deliberately written with nothing but fetch and @noble - no lnurlcash
// library of any kind. A conformance runner that shared an implementation
// with the thing it grades would agree with that implementation's mistakes,
// which is the one thing it must never do.

import {bech32, bech32m} from '@scure/base'
import {sha256} from '@noble/hashes/sha2.js'
import {schnorr, secp256k1} from '@noble/curves/secp256k1.js'
import {bytesToHex, hexToBytes, utf8ToBytes} from '@noble/hashes/utils.js'
import {randomBytes} from 'node:crypto'
import {
  bearerLeaf,
  bearerNote,
  bearerSpend,
  decodeSpend,
  encodeCk1,
  encodeCp1,
  isXOnlyPoint,
  keyPathSpend,
  scriptTree,
  spendDomainOf,
  tweakSecretKey
} from './spend.mjs'
import {encodeCx1, freshShare, registrationMessage, shareNoteQ, signRegistration} from './share.mjs'

export {keyPathSpend}
export {decodeCx1, encodeCx1, registrationDigest, registrationMessage, shareNoteQ, signRegistration, verifyRegistration} from './share.mjs'

const noteId = k1 => bytesToHex(sha256(hexToBytes(k1)))

// The "Lightning Signed Message" digest every LUD-25 certificate is over.
const signedMessageDigest = message =>
  sha256(sha256(new Uint8Array([...utf8ToBytes('Lightning Signed Message:'), ...utf8ToBytes(message)])))

// Does a 65-byte recoverable signature recover to that key? Both byte
// orderings are tried: the spec wants r || s || recovery-id, a node's
// signmessage emits the recovery id first, and a mint that forgot to
// reorder is still signing with its own key.
const recoversTo = (digest, sig, pubkeyHex) => {
  if (sig.length !== 65) return false
  const leading = new Uint8Array([sig[64], ...sig.subarray(0, 64)])
  for (const candidate of [leading, sig]) {
    try {
      const recovered = secp256k1.recoverPublicKey(candidate, digest, {
        prehash: false
      })
      if (bytesToHex(recovered) === pubkeyHex.toLowerCase()) return true
    } catch {
      // wrong ordering - try the other
    }
  }
  return false
}

// A certificate: cs1 over "LNURLcash:<domain>:<amount_msat>:<hex(Q)>:<t>",
// bound to the mint's domain (luds 92abbb3) and to its time of signing
// (luds fd80cdd). A null `t` is the message before fd80cdd, which the
// grader only ever names as a mistake.
const certificateMessage = (qHex, amountMsat, domain, t) =>
  t === null ? `LNURLcash:${domain}:${amountMsat}:${qHex}` : `LNURLcash:${domain}:${amountMsat}:${qHex}:${t}`
const verifyCertificate = (qHex, amountMsat, sig, mintPubkeyHex, domain, t = null) =>
  recoversTo(signedMessageDigest(certificateMessage(qHex, amountMsat, domain, t)), sig, mintPubkeyHex)

// The payment hash of a BOLT-11 invoice, hex, or null: the first `p` tagged
// field of the data part (52 data words of 5 bits).
const paymentHashOf = pr => {
  try {
    const {words} = bech32.decode(String(pr).toLowerCase(), 10_000)
    let i = 7 // the timestamp
    while (i + 3 <= words.length - 104) {
      const tag = words[i]
      const len = words[i + 1] * 32 + words[i + 2]
      if (tag === 1 && len === 52) return bytesToHex(Uint8Array.from(bech32.fromWordsUnsafe(words.slice(i + 3, i + 3 + 52)) ?? []).slice(0, 32))
      i += 3 + len
    }
  } catch {
    // not an invoice the grader can read
  }
  return null
}

// How far ahead of the grader's clock a t may be before it is a mint signing
// the future rather than two clocks disagreeing.
const CLOCK_SKEW_S = 300

// cs1 and cx1 are bech32m. cs1 has a variable HRP: "cs" plus the amount
// under BOLT-11's amount rules. Longer than BIP-173's 90 characters by
// design.
const BECH32M_LIMIT = 200
const decodeCash = (hrp, value, length) => {
  if (typeof value !== 'string') return null
  try {
    const {prefix, words} = bech32m.decode(value, BECH32M_LIMIT)
    if (prefix !== hrp) return null
    const bytes = bech32m.fromWords(words)
    return bytes.length === length ? bytes : null
  } catch {
    return null
  }
}

const AMOUNT_MSAT_PER_UNIT = {'': 1e11, m: 1e8, u: 1e5, n: 100, p: 0.1}
const amountSuffixMsat = suffix => {
  const match = suffix.match(/^(\d+)([munp])?$/)
  if (!match) return null
  const amount = Number(match[1]) * AMOUNT_MSAT_PER_UNIT[match[2] ?? '']
  return Number.isSafeInteger(amount) ? amount : null
}

// A cs1: r || s || recovery-id || u32 t, 69 bytes (luds fd80cdd). The
// 65-byte form before it decodes with t null, so it can be named.
const decodeCertificate = value => {
  if (typeof value !== 'string') return null
  const lower = value.trim().toLowerCase()
  const sep = lower.lastIndexOf('1')
  if (sep < 3 || !lower.startsWith('cs')) return null
  const amountMsat = amountSuffixMsat(lower.slice(2, sep))
  if (amountMsat === null) return null
  const payload = decodeCash(lower.slice(0, sep), lower, 69)
  if (payload) {
    const t = new DataView(payload.buffer, payload.byteOffset).getUint32(65, false)
    return {amountMsat, signature: payload.slice(0, 65), t}
  }
  const legacy = decodeCash(lower.slice(0, sep), lower, 65)
  return legacy ? {amountMsat, signature: legacy, t: null} : null
}

// An x that is on no curve point: the cp1 of it names a note nobody could
// ever spend, which LUD-25 has a SERVICE refuse wherever a cp1 goes. Probed
// only as a mint comment, before any invoice exists: as a p it would
// destroy the note under grade on a mint that got it wrong.
const OFF_CURVE_CP1 = (() => {
  for (let i = 1; ; i++) {
    const x = new Uint8Array(32)
    x[31] = i
    if (!isXOnlyPoint(x)) return encodeCp1(x)
  }
})()

// LUD-17: lnurlw://host/path is https://host/path, or http:// when the host
// is an onion service (the spec) or loopback (development). A plain
// https:// or http:// URL passes through untouched, so a caller can hand
// this either form a SERVICE emits.
export const fromLud17 = value => {
  const v = String(value).trim()
  if (!/^lnurl[wpc]:\/\//i.test(v)) return v
  const rest = v.slice(v.indexOf('://') + 3)
  const host = rest.split(/[/?#]/, 1)[0].replace(/:\d+$/, '').toLowerCase()
  const plain = ['localhost', '127.0.0.1', '0.0.0.0'].includes(host) || host.endsWith('.onion')
  return (plain ? 'http://' : 'https://') + rest
}

const isAllowedUrl = value => {
  let url
  try {
    url = new URL(value)
  } catch {
    return false
  }
  if (url.protocol === 'https:') return true
  if (url.protocol !== 'http:') return false
  const host = url.hostname
  return (
    ['127.0.0.1', '0.0.0.0', 'localhost'].includes(host) || host.endsWith('.onion')
  )
}

// A 33-byte compressed secp256k1 point in hex, which is what every pubkey
// on this wire is.
const isCompressedPubkey = value =>
  typeof value === 'string' && /^0[23][0-9a-f]{64}$/i.test(value)

// NIP-19 npub: bech32 with the npub hrp over exactly 32 bytes. Decoded
// rather than pattern-matched, because a string that merely starts with
// "npub1" is not a key anyone can send to.
const isNpub = value => {
  if (typeof value !== 'string' || !value.toLowerCase().startsWith('npub1')) return false
  try {
    const {prefix, words} = bech32.decode(value.toLowerCase(), 200)
    return prefix === 'npub' && bech32.fromWords(words).length === 32
  } catch {
    return false
  }
}

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms))

// A mint may rate limit, and the good ones do: every mint quote issues a
// real invoice on a real node, so a grader firing a dozen of them looks
// exactly like the abuse the limiter exists to stop. An HTTP 429 is the
// grade failing to complete, NOT a verdict on the mint, so it is waited
// out (honouring Retry-After) and retried. Without this the mint is
// accused of whatever the check happened to be probing when the bucket
// ran dry - a conforming mint graded as broken, which is worse than no
// grade at all.
const get = async (url, timeoutMs = 15_000, retriesLeft = 2) => {
  const res = await fetch(url.toString(), {signal: AbortSignal.timeout(timeoutMs)})
  const text = await res.text()
  let body
  try {
    body = JSON.parse(text)
  } catch {
    throw new Error(`response was not JSON: ${text.slice(0, 120)}`)
  }
  if (res.status === 429) {
    if (retriesLeft > 0) {
      const after = Number(res.headers.get('retry-after'))
      const waitMs = Math.min(Number.isFinite(after) && after > 0 ? after * 1000 : 10_000, 30_000)
      await sleep(waitMs + 250)
      return get(url, timeoutMs, retriesLeft - 1)
    }
    throw soft(
      `the mint rate limited this grade (HTTP 429${body?.reason ? `: ${body.reason}` : ''}) - space the run out and grade again; nothing here is a verdict on the mint`
    )
  }
  return body
}

export const createReport = () => {
  const results = []
  return {
    results,
    pass: (name, detail) => results.push({status: 'pass', name, detail}),
    fail: (name, detail) => results.push({status: 'fail', name, detail}),
    warn: (name, detail) => results.push({status: 'warn', name, detail}),
    skip: (name, detail) => results.push({status: 'skip', name, detail}),
    async check(name, fn) {
      try {
        const detail = await fn()
        results.push({status: 'pass', name, detail})
      } catch (err) {
        results.push({
          status: err.warning ? 'warn' : 'fail',
          name,
          detail: err.message
        })
      }
    },
    get failed() {
      return results.filter(r => r.status === 'fail').length
    }
  }
}

const soft = message => {
  const err = new Error(message)
  err.warning = true
  return err
}

const assert = (condition, message) => {
  if (!condition) throw new Error(message)
}

// The msat amount encoded in a bolt11 invoice's human-readable part, or
// null when the invoice carries none (or none expressible in whole msat).
export const invoiceAmountMsat = pr => {
  if (typeof pr !== 'string') return null
  const lower = pr.toLowerCase()
  const sep = lower.lastIndexOf('1')
  if (sep < 0) return null
  const m = lower.slice(0, sep).match(/^ln(?:bc|tb|bcrt|tbs|sb)(\d+)?([munp])?$/)
  if (!m?.[1]) return null
  const per = {'': 1e11, m: 1e8, u: 1e5, n: 100, p: 0.1}[m[2] || '']
  const msat = Number(m[1]) * per
  return Number.isInteger(msat) ? msat : null
}

// The LUD-25 fee formula, msat-exact (luds 67fbf61): a mint of `gross`
// msat credits gross - base - floor(gross * ppm / 1e6). The proportional
// term is split so it cannot overflow at realistic amounts.
const proportionalFee = (gross, ppm) =>
  Math.floor(gross / 1e6) * ppm + Math.floor(((gross % 1e6) * ppm) / 1e6)
export const applyMintFee = (gross, fee) => gross - (fee?.baseFeeMsat ?? 0) - proportionalFee(gross, fee?.feePpm ?? 0)

// No note is worth less than this: a mint or swap that would credit less is
// refused as "insufficient value".
const MIN_NOTE_MSAT = 1000

// A melt's bounds (luds b071263): maxWithdrawable is the note's value and
// minWithdrawable that value rounded down to whole satoshis. A pr without
// an amount (null) is paid the value; SERVICE keeps what a pr leaves. null
// where the pr is out of bounds.
export const minWithdrawableOf = value => Math.floor(value / 1000) * 1000
export const meltPaidMsat = (value, asked) =>
  asked === null ? value : asked >= minWithdrawableOf(value) && asked <= value ? asked : null

// lnurlcash.fees, {"base_msat", "ppm"} (luds 3751008), out of a mint
// payRequest or a withdrawRequest, as {baseFeeMsat, feePpm}: null where it
// is missing or is not two non-negative integers, ppm under a million.
export const readFees = response => {
  const fees = response?.lnurlcash?.fees
  if (fees === null || typeof fees !== 'object') return null
  const {base_msat: base, ppm} = fees
  if (!Number.isSafeInteger(base) || base < 0 || !Number.isSafeInteger(ppm) || ppm < 0 || ppm >= 1_000_000) return null
  return {baseFeeMsat: base, feePpm: ppm}
}
const feeText = fee => `${fee.baseFeeMsat} msat + ${fee.feePpm} ppm`

// The smallest amount a payRequest takes that credits at least 1000 msat
// under `fee`, or null if none does.
const mintableAmount = (pay, fee) => {
  let amount = Math.max(Number(pay.minSendable) || 0, MIN_NOTE_MSAT)
  if (fee) amount = Math.max(amount, Math.ceil((MIN_NOTE_MSAT + fee.baseFeeMsat) / (1 - fee.feePpm / 1e6)))
  while (applyMintFee(amount, fee) < MIN_NOTE_MSAT) amount++
  return amount <= pay.maxSendable ? amount : null
}

// A payRequest is a mint payRequest when it carries a lnurlcash object and
// a commentAllowed of at least 64 (luds 3751008).
const isMintPayRequest = pay =>
  pay?.lnurlcash !== null && typeof pay?.lnurlcash === 'object' && Number.isFinite(pay.commentAllowed) && pay.commentAllowed >= 64

// Resolves what the user typed - a Lightning Address, a bare domain, or a
// URL - to the payRequest URL to grade.
export const resolveMint = input => {
  const trimmed = input.trim().replace(/^@/, '')
  if (/^https?:\/\//i.test(trimmed)) return trimmed
  const [name, domain] = trimmed.includes('@')
    ? trimmed.split('@')
    : ['mint', trimmed]
  const host = domain.split(':')[0]
  const scheme =
    ['127.0.0.1', '0.0.0.0', 'localhost'].includes(host) || host.endsWith('.onion')
      ? 'http'
      : 'https'
  return `${scheme}://${domain}/.well-known/lnurlp/${name}`
}

// ---- read-only checks -----------------------------------------------------

// `registeredAddress` grades the target as a LUD-26 Lightning Address with
// a cx1 registered against it rather than as a mint payLink. Both carry a
// withdrawLink and both mint on payment, but an address mints into its
// share's next unused key, so it MUST NOT set commentAllowed (a comment
// could never reach the WALLET) and takes a plain LUD-16 payment, where a
// payLink refuses every quote that does not name its note.
//
// Still a flag and not a probe. A payRequest with a withdrawLink and no
// commentAllowed is also what a mint that falls back to a preimage-keyed
// note looks like, and that mint is dangerous - the preimage race LUD-25's
// Security considerations describe. The two differ only in what key the
// note lands under, which nothing shows before settlement, so the strict
// payLink rules stay the default and an address is declared.
export const gradeMint = async (payUrl, report, {registeredAddress = false} = {}) => {
  let pay
  let mintAddress
  await report.check('payRequest resolves and is well-formed', async () => {
    pay = await get(payUrl)
    assert(pay.tag === 'payRequest', `tag was ${JSON.stringify(pay.tag)}`)
    assert(typeof pay.callback === 'string', 'no callback')
    assert(isAllowedUrl(pay.callback), `callback is not a fetchable URL: ${pay.callback}`)
    assert(typeof pay.metadata === 'string', 'no metadata')
    assert(Number.isFinite(pay.minSendable), 'no minSendable')
    assert(Number.isFinite(pay.maxSendable), 'no maxSendable')
    assert(pay.minSendable <= pay.maxSendable, 'minSendable exceeds maxSendable')
    return `${pay.minSendable}-${pay.maxSendable} msat`
  })
  if (!pay) return

  // Every field LUD-25 and LUD-26 add to another LUD's response sits in
  // one lnurlcash object (luds 3751008).
  const cash = pay.lnurlcash !== null && typeof pay.lnurlcash === 'object' ? pay.lnurlcash : {}
  await report.check('carries a lnurlcash object (LUD-25)', async () => {
    assert(
      pay.lnurlcash !== null && typeof pay.lnurlcash === 'object' && !Array.isArray(pay.lnurlcash),
      typeof pay.withdrawLink === 'string'
        ? 'withdrawLink, mintPubkey and fees sit at the top level - since luds 3751008 they are in one lnurlcash object, and a WALLET finds no mint here'
        : 'no lnurlcash object - this is an ordinary payRequest, not an LNURLcash mint'
    )
    if (!registeredAddress) {
      assert(
        isMintPayRequest(pay),
        `commentAllowed is ${JSON.stringify(pay.commentAllowed)} - a mint payRequest is one with a lnurlcash object and a commentAllowed of at least 64, so the comment can name the note`
      )
    }
    return Object.keys(pay.lnurlcash).join(', ')
  })

  let withdrawLink = null
  await report.check('advertises lnurlcash.withdrawLink (LUD-25)', async () => {
    assert(typeof cash.withdrawLink === 'string', 'no lnurlcash.withdrawLink - a WALLET cannot tell where the notes it mints are redeemed')
    const link = cash.withdrawLink.trim()
    assert(!/^lnurl1/i.test(link), 'withdrawLink is bech32-encoded - LUD-25 wants the raw URL, not an LNURL')
    const form = /^lnurlw:\/\//i.test(link) ? 'lnurlw:// form' : 'plain URL form'
    assert(/^(lnurlw|https?):\/\//i.test(link), `withdrawLink has an unexpected scheme: ${link}`)
    assert(isAllowedUrl(fromLud17(link)), `withdrawLink is not fetchable: ${link}`)
    withdrawLink = fromLud17(link)
    // A Lightning Address's domain is its withdrawLink's (luds 2551fbd):
    // a WALLET refuses to register where the two differ.
    if (new URL(payUrl).pathname.startsWith('/.well-known/lnurlp/')) {
      const own = spendDomainOf(payUrl)
      const linked = spendDomainOf(withdrawLink)
      assert(own === linked, `served at ${own} with a withdrawLink on ${linked} - a Lightning Address's domain MUST equal its withdrawLink's, and a WALLET will not register here`)
    }
    // luds fd80cdd: the https:// URL (http:// for an onion service); a
    // WALLET still accepts lnurlw://, so this is not a failure
    if (form === 'lnurlw:// form') {
      throw soft(`${link} (${form}) - withdrawLink is the https:// URL of the withdrawRequest endpoint since luds fd80cdd; wallets still accept lnurlw://`)
    }
    const linkHost = /^http:\/\//i.test(link) ? new URL(link).hostname.toLowerCase() : null
    if (linkHost && !linkHost.endsWith('.onion') && !['localhost', '127.0.0.1', '0.0.0.0', '[::1]'].includes(linkHost)) {
      throw soft(`${link} - plain http:// is for an onion service only`)
    }
    return `${link} (${form})`
  })

  await report.check('publishes lnurlcash.mintPubkey (LUD-25)', async () => {
    assert(
      isCompressedPubkey(cash.mintPubkey),
      `no 33-byte compressed lnurlcash.mintPubkey (got ${JSON.stringify(cash.mintPubkey)}) - a SERVICE MUST publish it, so a WALLET knows the key before it pays`
    )
    return cash.mintPubkey
  })

  let fee = null
  await report.check('advertises lnurlcash.fees (LUD-25)', async () => {
    fee = readFees(pay)
    assert(
      fee,
      `lnurlcash.fees is ${JSON.stringify(cash.fees)} - a SERVICE MUST advertise {"base_msat": integer, "ppm": integer}, so a WALLET knows what a mint credits before asking for an invoice${/Mint fees:/.test(pay.metadata ?? '') ? ' (the Mint fees metadata token is gone since luds 3751008)' : ''}`
    )
    return feeText(fee)
  })

  // The smallest amount this mint credits a note for; every quote below
  // asks for it, so nothing is refused as "insufficient value" by accident.
  const amount = mintableAmount(pay, fee)

  let verifyUrl
  await report.check('issues an invoice quoting what it will credit', async () => {
    assert(amount !== null, `no amount between minSendable and maxSendable credits at least ${MIN_NOTE_MSAT} msat under ${fee ? feeText(fee) : 'its fees'}`)
    const url = new URL(pay.callback)
    url.searchParams.set('amount', String(amount))
    // A mint payRequest refuses a quote that names no note, so name one the
    // way a LUD-25 wallet does. An address picks the note itself.
    if (!registeredAddress) url.searchParams.set('comment', encodeCp1(schnorr.getPublicKey(secp256k1.utils.randomSecretKey())))
    const body = await get(url)
    assert(body.status !== 'ERROR', `refused: ${body.reason}`)
    assert(typeof body.pr === 'string', 'no pr in the response')
    const invoiced = invoiceAmountMsat(body.pr)
    if (invoiced !== null) assert(invoiced === amount, `asked for ${amount} msat, invoiced ${invoiced} msat`)
    const credit = body.lnurlcash?.credit
    assert(
      Number.isSafeInteger(credit),
      `no lnurlcash.credit (got ${JSON.stringify(credit)}) - every mint invoice quotes what its note will be worth, and a WALLET shows it before paying (luds 3751008)`
    )
    if (fee) {
      const formula = applyMintFee(amount, fee)
      assert(credit >= formula, `quotes a credit of ${credit} msat for ${amount} msat, below the ${formula} its fees promise - a quote MAY be higher than fees give, never lower`)
    }
    assert(credit >= MIN_NOTE_MSAT && credit <= amount, `quotes a credit of ${credit} msat for ${amount} msat paid`)
    if (body.verify) {
      assert(isAllowedUrl(body.verify), `verify URL is not fetchable: ${body.verify}`)
      // luds fd80cdd: every verify URL is unguessable, never derived from pr
      // or its payment hash, which the payee and anyone shown the invoice know
      const hash = paymentHashOf(body.pr)
      assert(
        !hash || !body.verify.toLowerCase().includes(hash),
        `the verify URL carries the invoice's payment hash - anyone holding the invoice can poll it and read the preimage; it MUST be unguessable (luds fd80cdd)`
      )
      verifyUrl = body.verify
    }
    return `${amount} msat, credit ${credit} msat${body.verify ? ', with LUD-21 verify' : ''}`
  })

  // A mint invoice that would credit less than 1000 msat is refused before
  // it exists (luds 9f2f8b5).
  await report.check('refuses an invoice that would credit under 1000 msat, as "insufficient value"', async () => {
    if (!fee) throw soft('no fees to work the credit out from')
    let small = Math.max(pay.minSendable, 1)
    if (applyMintFee(small, fee) >= MIN_NOTE_MSAT) throw soft(`minSendable ${pay.minSendable} msat already credits ${applyMintFee(small, fee)} msat`)
    while (applyMintFee(small + 1, fee) < MIN_NOTE_MSAT) small++
    const url = new URL(pay.callback)
    url.searchParams.set('amount', String(small))
    if (!registeredAddress) url.searchParams.set('comment', encodeCp1(schnorr.getPublicKey(secp256k1.utils.randomSecretKey())))
    const body = await get(url)
    assert(body.status === 'ERROR' && !body.pr, `issued an invoice of ${small} msat, which ${feeText(fee)} leaves at ${applyMintFee(small, fee)} msat`)
    assert(body.reason === 'insufficient value', `refused as ${JSON.stringify(body.reason)}, not exactly "insufficient value"`)
    return `${small} msat refused`
  })

  await report.check('verify serves no secret before settlement', async () => {
    if (!verifyUrl) throw soft('no LUD-21 verify URL to probe')
    const body = await get(verifyUrl)
    assert(body.status !== 'ERROR', `refused its own verify URL: ${body.reason}`)
    assert(body.settled === false, `an invoice nothing has paid reports settled: ${JSON.stringify(body.settled)}`)
    assert(body.preimage == null, 'served a payment preimage before the invoice settled')
    return 'settled: false, no preimage'
  })

  await report.check('reports an unknown note as "unknown note"', async () => {
    if (!withdrawLink) throw soft('no withdrawLink to probe')
    const answers = []
    for (const [key, value] of [
      ['p', encodeCp1(schnorr.getPublicKey(secp256k1.utils.randomSecretKey()))],
      ['k1', bytesToHex(randomBytes(32))]
    ]) {
      const url = new URL(withdrawLink)
      url.searchParams.set(key, value)
      const body = await get(url)
      assert(body.status === 'ERROR', `a note that cannot exist was answered: ${JSON.stringify(body).slice(0, 120)}`)
      assert(
        body.reason === 'unknown note',
        `reason ${JSON.stringify(body.reason)} by ${key} - a note SERVICE never credited is answered exactly "unknown note", the fixed string a WALLET and a LUD-26 recovery scan act on`
      )
      answers.push(key)
    }
    return `"unknown note" by ${answers.join(' and by ')}`
  })

  // A k1 at a pay callback is an internal transfer, which LUD-26 allows only
  // as a POST to a registered username's Lightning Address (luds f3440f5).
  await report.check('refuses a k1 at its pay callback', async () => {
    if (amount === null) throw soft('no amount to ask for')
    const url = new URL(pay.callback)
    url.searchParams.set('amount', String(amount))
    url.searchParams.set('k1', bytesToHex(randomBytes(32)))
    if (!registeredAddress) url.searchParams.set('comment', encodeCp1(schnorr.getPublicKey(secp256k1.utils.randomSecretKey())))
    const body = await get(url)
    assert(body.status === 'ERROR' && !body.pr, `answered a pay callback carrying a k1 with ${JSON.stringify(body).slice(0, 120)} - SERVICE MUST refuse a k1 at any pay callback but an internal transfer's POST`)
    return body.reason
  })

  // A LUD-26 Lightning Address is graded by its own rules from here: it
  // carries the mint's withdrawLink and fees but mints into a share, so
  // the mint address document, the liabilities and the comment rules are
  // mint@'s to answer for, not its.
  if (registeredAddress) {
    await gradeAddressRules(payUrl, pay, report)
    return pay
  }

  await report.check('publishes a mint address (experimental, optional)', async () => {
    const mirror = payUrl.replace('/.well-known/lnurlp/', '/.well-known/lnurlw/')
    // The document only has a canonical location on a LUD-16 Lightning
    // Address, where it mirrors the payRequest's own well-known path. A
    // mint served from a plain path - an LNbits extension, say - has
    // nowhere to publish it, and the swap above leaves the URL untouched:
    // probing it anyway re-fetches the payRequest and reads its
    // tag as a malformed mint address.
    if (mirror === payUrl) {
      throw soft('not published - this mint is not served from a Lightning Address, so there is no well-known lnurlw path to mirror')
    }
    let body
    try {
      body = await get(mirror)
    } catch {
      throw soft('not published - optional, and carries no LUD number')
    }
    if (body.status === 'ERROR') throw soft(`not published: ${body.reason}`)
    assert(body.tag === 'withdrawRequest', 'wrong tag')
    assert(typeof body.payLink === 'string', 'no payLink back to the payRequest')
    mintAddress = body

    // Mint info: who runs this, how to reach them, the terms, the message
    // of the day, the structured fee, and the keys this mint has signed
    // under before. Every one is optional and none is in any LUD, so
    // absence is never a failure - but a field that IS published and is
    // the wrong shape is worth saying out loud, because a wallet will try
    // to render it. Malformed means a warning, not a fail.
    //
    // previousPubkeys in particular: LUD-25 carried it briefly and dropped
    // it on 2026-09-04, replacing it with "SERVICE SHOULD NOT rotate
    // mintPubkey" plus a WALLET-side MUST to pin per origin and require
    // explicit holder approval for any replacement. So it is now purely a
    // convention between the implementations that already emit and read it,
    // and it is graded here as one: shape only, never presence. Nothing in
    // this suite asks a SERVICE to publish it, and a wallet must not treat
    // it as permission to move a pin by itself.
    const problems = []
    for (const key of ['name', 'description', 'tosUrl', 'motd', 'version']) {
      const value = body[key]
      if (value === undefined) continue
      if (typeof value !== 'string' || value === '') problems.push(`${key} is not a non-empty string`)
    }
    if (typeof body.tosUrl === 'string' && body.tosUrl && !isAllowedUrl(body.tosUrl)) {
      problems.push('tosUrl is not a fetchable URL')
    }
    if (body.contact !== undefined) {
      if (typeof body.contact !== 'object' || body.contact === null || Array.isArray(body.contact)) {
        problems.push('contact is not an object')
      } else {
        if (body.contact.nostr !== undefined && !isNpub(body.contact.nostr)) {
          problems.push('contact.nostr does not decode as an npub')
        }
        if (
          body.contact.email !== undefined &&
          !(typeof body.contact.email === 'string' && /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(body.contact.email))
        ) {
          problems.push('contact.email is not an address')
        }
        if (body.contact.url !== undefined && !isAllowedUrl(body.contact.url)) {
          problems.push('contact.url is not a fetchable URL')
        }
      }
    }
    if (body.fees !== undefined) {
      const fees = body.fees
      if (
        typeof fees !== 'object' ||
        fees === null ||
        !Number.isFinite(fees.baseFeeMsat) ||
        !Number.isFinite(fees.feePpm)
      ) {
        problems.push('fees is not {baseFeeMsat, feePpm} in numbers')
      } else if (fees.baseFeeMsat < 0 || fees.feePpm < 0) {
        problems.push('fees are negative')
      }
    }
    if (body.previousPubkeys !== undefined) {
      if (!Array.isArray(body.previousPubkeys)) {
        problems.push('previousPubkeys is not an array')
      } else if (!body.previousPubkeys.every(isCompressedPubkey)) {
        problems.push('previousPubkeys holds something that is not a 33-byte compressed pubkey in hex')
      } else if (body.mintPubkey && body.previousPubkeys.includes(body.mintPubkey)) {
        problems.push('previousPubkeys lists the current mintPubkey, which says nothing')
      }
    }
    // The node capacity is msat like every other amount here, and the wire
    // name carries no suffix. A mint spelling it nodeCapacityMsat reads as
    // undefined to anything mapping the documented name.
    if (body.nodeCapacityMsat !== undefined && body.nodeCapacity === undefined) {
      problems.push('node capacity is published as nodeCapacityMsat; the wire name is nodeCapacity')
    }
    if (problems.length > 0) throw soft(problems.join('; '))

    const published = [
      'name',
      'description',
      'contact',
      'tosUrl',
      'motd',
      'version',
      'fees',
      'previousPubkeys'
    ].filter(key => body[key] !== undefined)
    const base = body.mintPubkey ? `node ${body.mintPubkey.slice(0, 16)}...` : 'published'
    return published.length > 0 ? `${base}, info: ${published.join(', ')}` : base
  })

  // Liabilities. Outside LUD-25 entirely, and a mint that publishes
  // nothing is not being graded down for it. Notes here are not blinded,
  // so a mint that wants to can state what it owes exactly, and a holder
  // can compare that against what the node behind it holds.
  await report.check('publishes liabilities (optional)', async () => {
    const stats = new URL(payUrl)
    stats.pathname = '/stats'
    stats.search = ''
    let body
    try {
      body = await get(stats)
    } catch {
      throw soft('no /stats endpoint - optional, and outside LUD-25')
    }
    if (body?.status === 'ERROR') throw soft(`not published: ${body.reason}`)
    // /stats is a common enough path that something unrelated may answer
    // on it. Nothing here treats that as a broken liabilities endpoint.
    if (typeof body !== 'object' || body === null || body.outstandingMsat === undefined) {
      throw soft('/stats answered without an outstandingMsat - not a liabilities endpoint')
    }
    assert(
      Number.isFinite(body.outstandingMsat) && body.outstandingMsat >= 0,
      `outstandingMsat was ${JSON.stringify(body.outstandingMsat)}`
    )
    if (body.coverage !== undefined) {
      assert(Number.isFinite(body.coverage), `coverage was ${JSON.stringify(body.coverage)}`)
    }
    if (body.localBalanceMsat !== undefined) {
      assert(
        Number.isFinite(body.localBalanceMsat),
        `localBalanceMsat was ${JSON.stringify(body.localBalanceMsat)}`
      )
    }
    const detail =
      `owes ${body.outstandingMsat} msat` +
      (Number.isFinite(body.localBalanceMsat) ? `, node holds ${body.localBalanceMsat}` : '') +
      (Number.isFinite(body.coverage) ? `, coverage ${body.coverage}` : '')
    // Under-coverage is a warning and never a failure. Whether a mint is
    // fully backed is the operator's to disclose, and a mint that
    // publishes an uncomfortable number is behaving better than one that
    // publishes nothing at all.
    if (
      Number.isFinite(body.localBalanceMsat) &&
      body.localBalanceMsat < body.outstandingMsat
    ) {
      throw soft(`${detail} - the node holds less than the mint owes`)
    }
    return detail
  })

  // Naming the note being bought is mandatory in the current LUD-25 draft:
  // `comment = hex(sha256(secret))`, with `commentAllowed` large enough for
  // all 64 characters. `mintToHash` is the additive parameter spelling one
  // mint shipped first. It may corroborate the comment, never replace it.
  //
  // The claim lives in three places. The payRequest is the one to decide
  // from, since every mint publishes one while the mint address document
  // is experimental; the mint address repeats it as corroboration; and the
  // pay callback's own response echoes `mintToHash` when THAT quote was
  // bound. LUD-25 defines no echo for the comment spelling, so a missing
  // echo is only held against a mint claiming `mintToHash`.
  //
  // The two spellings are not symmetric:
  //
  //   `h` is a parameter invented for exactly this purpose, so a malformed
  //   one is a wallet error and MUST be refused before an invoice exists.
  //
  //   `comment` is the normative commitment and MUST be present and valid
  //   before any invoice exists. For an `h` probe the same hash is therefore
  //   carried in both fields.
  await report.check('requires comment-bound minting and honours the mintToHash extension', async () => {
    assert(amount !== null, 'no amount credits a note at all')
    assert(
      Number.isFinite(pay.commentAllowed) && pay.commentAllowed >= 64,
      `minting payRequest must advertise commentAllowed: 64, got ${JSON.stringify(pay.commentAllowed)}`
    )

    // Current LUD-25 minting requires commentAllowed of at least 64.
    // Anything shorter cannot carry the output commitment at all.
    const spellingsOf = source => {
      const found = []
      if (source?.mintToHash === true) found.push('h')
      if (Number.isFinite(source?.commentAllowed) && source.commentAllowed >= 64) found.push('comment')
      return found
    }
    const quoteAt = async (spelling, value, msat = amount) => {
      const url = new URL(pay.callback)
      url.searchParams.set('amount', String(msat))
      url.searchParams.set(spelling, value)
      if (spelling === 'h') {
        // `h` is an additive compatibility field. A conforming quote still
        // carries the mandatory LUD-12 comment, and both name one output.
        url.searchParams.set(
          'comment',
          /^[0-9a-f]{64}$/i.test(value) ? value : noteId(bytesToHex(randomBytes(32)))
        )
      }
      return get(url)
    }
    const spelt = spelling => (spelling === 'comment' ? 'a LUD-12 comment' : 'an h parameter')

    const advertised = spellingsOf(pay)
    const corroborated = spellingsOf(mintAddress)
    const claimed = [...new Set([...advertised, ...corroborated])]

    // Asked of every mint, advertisement or not: a mint that echoes the
    // capability without publishing it is still claiming it, and a wallet
    // reading the echo would believe it. Nothing pays the invoice that
    // comes back, so this is read-only - an unpaid quote costs a mint an
    // invoice and nothing else.
    // A fresh secret per spelling, never one shared between them: a mint
    // that accepts both and binds an output id uniquely - as it should,
    // and as the repeat probe below asserts - would rightly refuse the
    // second spelling for naming an output the first just took.
    // Probe h even when it was not advertised: a quote echoing mintToHash
    // is itself a claim, and is otherwise impossible to discover.
    const probed = [...new Set([...claimed, 'h'])]
    const named = Object.fromEntries(
      probed.map(spelling => {
        const secret = bytesToHex(randomBytes(32))
        return [spelling, {secret, h: noteId(secret)}]
      })
    )
    const bound = {}
    for (const spelling of probed) bound[spelling] = await quoteAt(spelling, named[spelling].h)
    const echoedIn = probed.filter(spelling => bound[spelling].mintToHash === true)
    const hClaimed = claimed.includes('h') || echoedIn.includes('h')

    const problems = []
    const claimedBy = [
      advertised.length > 0 && `the payRequest (${advertised.join(', ')})`,
      corroborated.length > 0 && `the mint address (${corroborated.join(', ')})`,
      echoedIn.length > 0 && 'the quote itself'
    ].filter(Boolean)

    for (const spelling of probed) {
      const body = bound[spelling]
      assert(
        body.status !== 'ERROR',
        `claims this capability (${claimedBy.join(', ')}) and refused a well-formed hash sent as ${spelt(spelling)}: ${body.reason}`
      )
      assert(typeof body.pr === 'string', `no pr in the response to ${spelt(spelling)}`)
      const invoiced = invoiceAmountMsat(body.pr)
      if (invoiced !== null) {
        assert(invoiced === amount, `asked for ${amount} msat, invoiced ${invoiced} msat`)
      }
    }

    // A quote is not a note. Crediting one before its invoice settles
    // would hand out money for nothing; the Q an open mint invoice names is
    // pending, worth 0 at the informational GET (luds 4c4719b).
    if (withdrawLink) {
      for (const spelling of probed) {
        const probe = new URL(withdrawLink)
        probe.searchParams.set('p', named[spelling].h)
        const early = await get(probe)
        assert(
          early.status === 'ERROR' || !(Number(early.maxWithdrawable) > 0),
          'the note holds value before anything paid for it - a quote is not a note'
        )
        if (spelling === 'comment') {
          assert(
            early.status !== 'ERROR' && early.maxWithdrawable === 0,
            `the note an open mint invoice names answered ${JSON.stringify(early).slice(0, 120)} - it is pending, and the informational GET answers it worth 0`
          )
        }
      }
    }

    // Malformed means not 32 bytes of hex, in any casing. Upper case is a
    // spelling, not a defect, and it is deliberately not probed: a WALLET
    // MUST send lowercase and every client here does, a SERVICE SHOULD
    // normalise before comparing, and one that refuses upper case outright
    // is strict rather than wrong - the wallet learns before it pays.
    const malformed = [
      ['not hex', 'z'.repeat(64)],
      ['a character short', '0'.repeat(63)],
      ['a character long', '0'.repeat(65)],
      ['empty', ''],
      // LUD-25: a cp1 whose Q is not the x coordinate of a curve point
      // names a note no spend could ever open, and MUST be refused.
      ['a cp1 whose key is not on the curve', OFF_CURVE_CP1]
    ]

    for (const spelling of probed) {
      for (const [what, value] of malformed) {
        const body = await quoteAt(spelling, value)
        if (spelling === 'h') {
          if (!hClaimed) continue
          // A wallet that pays a quote the mint was always going to reject
          // has bought nothing, and the mint keeps the sats.
          assert(
            body.status === 'ERROR' && !body.pr,
            `issued an invoice for an h that is ${what} - a wallet would pay for a quote this mint cannot honour`
          )
          continue
        }
        // The normative comment spelling. A malformed commitment is refused
        // before invoice creation; there is no preimage-backed fallback.
        assert(
          body.status === 'ERROR' && !body.pr,
          `issued an invoice for a comment that is ${what} - current LUD-25 requires a well-formed wallet commitment before invoice creation`
        )
      }
    }

    // The canonical spelling of the comment is cp1<Q>; the 64-hex h probed
    // above is only a bearer note's short form. A note keyed from a seed
    // has nothing but its cp1, so a mint taking only hex cannot mint one.
    const keyed = await quoteAt('comment', encodeCp1(schnorr.getPublicKey(secp256k1.utils.randomSecretKey())))
    assert(
      keyed.status !== 'ERROR' && typeof keyed.pr === 'string',
      `refused a comment naming its note as cp1<Q>: ${keyed.reason} - LUD-25 mints to a cp1 or a bearer note's hex h, and a note keyed from a seed has only the first`
    )

    // The malformed loop can only probe values; explicitly cover absence.
    const bare = new URL(pay.callback)
    bare.searchParams.set('amount', String(amount))
    const unnamed = await get(bare)
    assert(
      unnamed.status === 'ERROR' && !unnamed.pr,
      'issued an invoice for a quote carrying no comment - current LUD-25 requires rejection before invoicing'
    )

    if (hClaimed) {
      const mismatch = new URL(pay.callback)
      mismatch.searchParams.set('amount', String(amount))
      mismatch.searchParams.set('comment', noteId(bytesToHex(randomBytes(32))))
      mismatch.searchParams.set('h', noteId(bytesToHex(randomBytes(32))))
      const body = await get(mismatch)
      assert(
        body.status === 'ERROR' && !body.pr,
        'issued an invoice when h and the mandatory comment named different outputs'
      )
    }

    // The claims must agree. None of these disagreements loses anyone
    // money on its own - a wallet reading a missing field as false falls
    // back to the preimage flow, which is safe - so each is named rather
    // than failed. Whether the mint really binds is the one thing this
    // check cannot see, because that needs a settlement: it is graded
    // separately, and failed rather than warned.
    if (advertised.includes('h') && !echoedIn.includes('h')) {
      problems.push(
        'bound quotes carry no mintToHash in the response, so a wallet cannot confirm at the one moment it is worth confirming, and falls back to racing the preimage'
      )
    }
    if (echoedIn.includes('h') && !advertised.includes('h')) {
      problems.push(
        'echoes mintToHash on a quote but does not advertise it on the payRequest, which is the endpoint every mint publishes and the one a wallet decides from'
      )
    }
    // Only the `mintToHash` spelling belongs in both documents. LUD-25 asks
    // a mint *payLink* to advertise `commentAllowed`, and the mint address
    // document is a withdrawRequest, where a LUD-12 comment has nowhere to
    // go - its absence there is correct, not a disagreement.
    if (advertised.includes('h') && mintAddress && !corroborated.includes('h')) {
      problems.push('the payRequest advertises mintToHash and the mint address document does not')
    }

    // The same request again is a retry, answered with the original
    // invoice; the same note at another amount is a second payment pointed
    // at a pending Q, refused as exactly "pending" (luds 4c4719b).
    const retried = await quoteAt('comment', named.comment.h)
    assert(
      retried.status !== 'ERROR' && retried.pr === bound.comment.pr,
      `a retried mint request answered ${JSON.stringify(retried).slice(0, 120)} - a repeat of an open mint invoice's request returns that invoice`
    )
    const otherAmount = Math.min(pay.maxSendable, amount * 2)
    if (otherAmount !== amount) {
      const twice = await quoteAt('comment', named.comment.h, otherAmount)
      assert(
        twice.status === 'ERROR' && !twice.pr && twice.reason === 'pending',
        `a second invoice for a note an open one names answered ${JSON.stringify(twice).slice(0, 120)} - its Q is pending, refused as exactly "pending"; whichever payment settled first would take it`
      )
      if (hClaimed) {
        const viaH = await quoteAt('h', named.h.h, otherAmount)
        if (viaH.status !== 'ERROR') {
          problems.push(`issued a second quote against an output already named by ${spelt('h')}`)
        }
      }
    }
    if (problems.length > 0) throw soft(problems.join('; '))
    return `named by ${probed.join(' and ')}; claimed by ${claimedBy.join(', ')}; bound a quote to a hash of the runner's own secret and to a cp1, replayed its retry, refused a second quote as "pending" and five malformed ones`
  })

  // LUD-26 has a SERVICE serve its mint payRequest at mint@ and at _@, so a
  // WALLET reaches the mint from the domain alone (luds f3440f5).
  await report.check('serves the mint payRequest at mint@ and _@ (LUD-26)', async () => {
    const origin = new URL(payUrl).origin
    const missing = []
    for (const name of ['mint', '_']) {
      let body
      try {
        body = await get(lnurlpUrl(origin, name))
      } catch (err) {
        body = {reason: err.message}
      }
      if (!isMintPayRequest(body) || fromLud17(String(body.lnurlcash.withdrawLink ?? '')) !== withdrawLink) missing.push(`${name}@ (${JSON.stringify(body).slice(0, 80)})`)
    }
    if (missing.length > 0) throw soft(`no mint payRequest with this withdrawLink at ${missing.join(' or ')} - LUD-26 serves it at both; a SERVICE implementing only LUD-25 need not`)
    return 'both'
  })

  // The payRequest, with the mint address the checks above fetched hung
  // off it: a caller grading a note afterwards needs previousPubkeys from
  // it, and fetching the same endpoint twice to get them would be silly.
  if (pay && mintAddress) pay.mintAddress = mintAddress
  return pay
}

// ---- LUD-26 Lightning Address -------------------------------------------

// A request that is not a GET: what LUD-26's registration needs. The body
// is form-encoded, so a browser WALLET's POST needs no preflight, and the
// response is graded on its headers as well as its JSON. A 429 is waited
// out as `get` does: a verdict on a rate limiter is not a verdict on the
// registration rules.
const call = async (method, url, {form, headers = {}} = {}, retriesLeft = 2) => {
  const res = await fetch(url.toString(), {
    method,
    headers: {
      ...(form ? {'content-type': 'application/x-www-form-urlencoded'} : {}),
      ...headers
    },
    body: form ? new URLSearchParams(form).toString() : undefined,
    signal: AbortSignal.timeout(15_000)
  })
  const text = await res.text()
  let body
  try {
    body = text === '' ? null : JSON.parse(text)
  } catch {
    body = undefined
  }
  if (res.status === 429) {
    if (retriesLeft > 0) {
      const after = Number(res.headers.get('retry-after'))
      await sleep(Math.min(Number.isFinite(after) && after > 0 ? after * 1000 : 10_000, 30_000) + 250)
      return call(method, url, {form, headers}, retriesLeft - 1)
    }
    throw soft('the mint rate limited this grade (HTTP 429) - space the run out and grade again; nothing here is a verdict on the mint')
  }
  return {status: res.status, headers: res.headers, body, text}
}

const describe = response =>
  response.body === undefined ? `a non-JSON answer: ${response.text.slice(0, 80)}` : JSON.stringify(response.body).slice(0, 160)

// LUD-26 fixes its refusals as exact strings, which a WALLET acts on:
// "unknown user" says a username is free, "cx1 already used" moves a
// recovering WALLET on to its next share.
const refusedWith = (response, reason) => response.body?.status === 'ERROR' && response.body.reason === reason
const refused = response => response.body?.status === 'ERROR' && !response.body.pr
const accepted = response => response.body?.status === 'OK'

const lnurlpUrl = (origin, username) => `${origin}/.well-known/lnurlp/${username}`

// A cx1 anywhere a payer can read it hands the share's every note to anyone
// who looks. LUD-26 removed the text/cpub hint for exactly this: an
// internal transfer now goes to the callback, and pk_i never leaves the
// SERVICE.
const CX1_PATTERN = /\bcx1[02-9ac-hj-np-z]{100,}/i

// The address-only rules, run on a payRequest already fetched and graded
// for shape. `mintPay` is mint@'s payRequest when the caller has it.
const gradeAddressRules = async (payUrl, pay, report, {mintPay = null} = {}) => {
  const origin = new URL(payUrl).origin
  const username = decodeURIComponent(new URL(payUrl).pathname.split('/').pop() ?? '')

  await report.check('a Lightning Address sets no commentAllowed (LUD-26)', async () => {
    assert(
      pay.commentAllowed === undefined || pay.commentAllowed === 0 || pay.commentAllowed === null,
      `advertises commentAllowed: ${JSON.stringify(pay.commentAllowed)} - an address mints into its share's next key, so it is no mint payRequest and MUST NOT set it`
    )
    return 'no commentAllowed'
  })

  await report.check("a Lightning Address carries mint@'s lnurlcash object (LUD-26)", async () => {
    let mint = mintPay
    if (!mint) {
      mint = await get(lnurlpUrl(origin, 'mint'))
      assert(
        isMintPayRequest(mint),
        `mint@ serves no mint payRequest (${JSON.stringify(mint).slice(0, 120)}) - LUD-26 has a SERVICE serve it there, so a WALLET reaches the mint from the domain alone`
      )
    }
    const own = pay.lnurlcash ?? {}
    const mints = mint.lnurlcash
    assert(typeof own.withdrawLink === 'string', 'no lnurlcash.withdrawLink - a WALLET cannot tell which mint the address credits')
    assert(
      fromLud17(own.withdrawLink.trim()) === fromLud17(String(mints.withdrawLink).trim()),
      `withdrawLink ${own.withdrawLink} is not mint@'s ${mints.withdrawLink} - a payer would take the address for another mint and never transfer internally`
    )
    assert(own.mintPubkey === mints.mintPubkey, `mintPubkey ${own.mintPubkey} is not mint@'s ${mints.mintPubkey}`)
    const ownFee = readFees(pay)
    const mintFee = readFees(mint)
    assert(
      ownFee && mintFee && ownFee.baseFeeMsat === mintFee.baseFeeMsat && ownFee.feePpm === mintFee.feePpm,
      `advertises fees ${JSON.stringify(own.fees)} where mint@ advertises ${JSON.stringify(mints.fees)} - the address carries the same lnurlcash object as the mint payRequest`
    )
    return `${own.withdrawLink}, ${feeText(mintFee)}`
  })

  await report.check('a +tag pays the same Lightning Address (LUD-26)', async () => {
    if (username.includes('+') || username === '_') throw soft(`graded at ${username}, which a tag cannot be added to`)
    const tagged = await get(lnurlpUrl(origin, `${username}+conformance`))
    assert(
      tagged.tag === 'payRequest',
      `${username}+conformance answered ${JSON.stringify(tagged).slice(0, 120)} - LUD-16 lets a payer add a +tag, and LUD-26 strips it`
    )
    assert(
      typeof tagged.lnurlcash?.withdrawLink === 'string' && fromLud17(tagged.lnurlcash.withdrawLink) === fromLud17(pay.lnurlcash?.withdrawLink ?? ''),
      `${username}+conformance carries another withdrawLink: ${tagged.lnurlcash?.withdrawLink}`
    )
    return `${username}+conformance serves the same address`
  })

  await report.check("publishes no watch-only key for the address's share", async () => {
    const leaks = []
    let entries = []
    try {
      entries = JSON.parse(pay.metadata)
    } catch {
      // graded as malformed above
    }
    for (const entry of Array.isArray(entries) ? entries : []) {
      if (!Array.isArray(entry)) continue
      if (entry[0] === 'text/cpub' || entry[0] === 'text/xpub') leaks.push(`a ${entry[0]} metadata entry`)
      else if (typeof entry[1] === 'string' && CX1_PATTERN.test(entry[1])) leaks.push(`a cx1 in its ${entry[0]} entry`)
    }
    const {metadata: _metadata, ...rest} = pay
    if (CX1_PATTERN.test(JSON.stringify(rest))) leaks.push('a cx1 in the payRequest')
    if (leaks.length > 0) {
      throw soft(
        `publishes ${leaks.join(' and ')} - anyone can then watch every note the share receives; LUD-26 sends an internal transfer to the callback instead, so pk_i never leaves the SERVICE`
      )
    }
    return 'none'
  })
}

// ---- the registration checks ----------------------------------------------
//
// MUTATING, and not on the note: it registers a throwaway username on the
// SERVICE with a share only the grader holds, updates it to a second share
// and unregisters it, probing every refusal LUD-26 requires along the way.
// The shares are random keys, so nothing the grade leaves behind can ever
// be spent, and the cx1s it registered are spent too - LUD-26 never
// accepts the same x(P) twice.
//
// Against a SERVICE that charges an address fee the registration is held
// on an invoice nobody pays, so the update and unregister half is skipped
// and the username comes free again when the invoice expires.
export const gradeRegistration = async (mintInput, report, {username: chosen} = {}) => {
  const mintUrl = resolveMint(mintInput)
  const origin = new URL(mintUrl).origin
  const domain = spendDomainOf(mintUrl)
  const username = (chosen ?? `conformance${bytesToHex(randomBytes(4))}`).toLowerCase()
  const addressUrl = lnurlpUrl(origin, username)
  const checkUrl = cx1 => `${lnurlpUrl(origin, 'mint')}?cx1=${cx1}`
  const mutations = []
  const mutate = async (method, url, form) => {
    const response = await call(method, url, {form, headers: {origin: 'https://wallet.example'}})
    mutations.push({method, response})
    return response
  }
  const proof = (action, share, name = username, cx1 = share.cx1) =>
    signRegistration(action, registrationMessage(action, domain, name, action === 'unregister' ? null : cx1), share.secretKey)
  const register = (share, name = username, sig = proof('register', share, name)) =>
    mutate('POST', lnurlpUrl(origin, name), {cx1: share.cx1, sig})
  const update = (from, to, name = username) =>
    mutate('PUT', lnurlpUrl(origin, name), {cx1: to.cx1, sig: proof('update', from, name, to.cx1), newsig: proof('register', to, name)})

  let mintPay
  await report.check('serves the mint payRequest at mint@ and _@ (LUD-26)', async () => {
    mintPay = await get(lnurlpUrl(origin, 'mint'))
    assert(
      isMintPayRequest(mintPay),
      `mint@${new URL(mintUrl).host} answered ${JSON.stringify(mintPay).slice(0, 120)} - LUD-26 has a SERVICE serve its mint payRequest there, so a WALLET reaches the mint from the domain alone`
    )
    const linked = spendDomainOf(fromLud17(String(mintPay.lnurlcash.withdrawLink)))
    assert(linked === domain, `mint@${domain}'s withdrawLink is on ${linked} - a WALLET MUST NOT register where the two differ`)
    const underscore = await get(lnurlpUrl(origin, '_'))
    assert(
      isMintPayRequest(underscore) && underscore.lnurlcash.withdrawLink === mintPay.lnurlcash.withdrawLink,
      `_@ answered ${JSON.stringify(underscore).slice(0, 120)} - LUD-26 serves the mint payRequest at LUD-16's default identifier too`
    )
    return `mint@ and _@, withdrawLink on ${linked}`
  })
  if (!isMintPayRequest(mintPay)) return

  await report.check('answers "unknown user" for a free username (LUD-26)', async () => {
    const response = await call('GET', addressUrl)
    assert(
      refusedWith(response, 'unknown user'),
      `${username}@ answered ${describe(response)} - a WALLET learns a username is free from exactly {"status": "ERROR", "reason": "unknown user"}`
    )
    if (response.status !== 200) {
      throw soft(`"unknown user", but with HTTP ${response.status} - LNURL answers an error in its JSON, never an HTTP status code (LUD-01)`)
    }
    return 'unknown user'
  })

  await report.check('answers the CORS preflight a PUT or DELETE needs (LUD-26)', async () => {
    const problems = []
    for (const method of ['PUT', 'DELETE']) {
      const response = await call('OPTIONS', addressUrl, {
        headers: {
          origin: 'https://wallet.example',
          'access-control-request-method': method,
          'access-control-request-headers': 'content-type'
        }
      })
      const allowOrigin = response.headers.get('access-control-allow-origin')
      const allowMethods = (response.headers.get('access-control-allow-methods') ?? '').toUpperCase()
      if (response.status < 200 || response.status >= 300) problems.push(`${method}: HTTP ${response.status}`)
      else if (allowOrigin !== '*' && allowOrigin !== 'https://wallet.example') problems.push(`${method}: no Access-Control-Allow-Origin`)
      else if (allowMethods !== '*' && !allowMethods.split(/\s*,\s*/).includes(method)) {
        problems.push(`${method}: Access-Control-Allow-Methods ${JSON.stringify(allowMethods)} leaves it out`)
      }
    }
    assert(problems.length === 0, `a browser WALLET could never send these: ${problems.join('; ')}`)
    return 'PUT and DELETE'
  })

  // The share registered first, and the one it moves to.
  const first = freshShare()
  const second = freshShare()

  // The check finds a share's username from its cx1 alone (luds edaecdf).
  const checkAnswers = async (cx1, expected, why) => {
    const response = await call('GET', checkUrl(cx1))
    const body = response.body ?? {}
    const ok = expected.username ? body.status === 'OK' && body.username === expected.username : refusedWith(response, expected.reason)
    assert(ok, `the check of ${why} answered ${describe(response)}, not ${expected.username ? `{"status": "OK", "username": "${expected.username}"}` : `exactly "${expected.reason}"`}`)
  }
  await report.check('answers the cx1 check of a share it never saw "unknown cx1" (LUD-26)', async () => {
    await checkAnswers(first.cx1, {reason: 'unknown cx1'}, 'a fresh cx1')
    return 'unknown cx1'
  })

  await report.check('answers PUT and DELETE for a free username "unknown user" (LUD-26)', async () => {
    const put = await update(first, second)
    assert(refusedWith(put, 'unknown user'), `a PUT for ${username}, free, answered ${describe(put)} - exactly "unknown user"`)
    const del = await mutate('DELETE', addressUrl, {sig: '00'.repeat(64)})
    assert(refusedWith(del, 'unknown user'), `a DELETE for ${username}, free, answered ${describe(del)} - exactly "unknown user", without checking its sig`)
    return 'unknown user, both'
  })

  await report.check('refuses a registration proof that does not bind its key, domain and cx1', async () => {
    const stranger = freshShare()
    const legacy = `LNURLcash:register:${domain}:${username}:${first.cx1}`
    const probes = [
      ["signed by a key that is not the cx1's", proof('register', stranger, username, first.cx1)],
      ['signed for another domain', signRegistration('register', registrationMessage('register', `not-${domain}`, username, first.cx1), first.secretKey)],
      ['signed for another username', proof('register', first, `${username}x`)],
      ['under the update tag', signRegistration('update', registrationMessage('register', domain, username, first.cx1), first.secretKey)],
      ['over sha256 of the message before luds 139c239, not its tagged hash', bytesToHex(schnorr.sign(sha256(utf8ToBytes(legacy)), first.secretKey))],
      ['not a signature', '00'.repeat(64)]
    ]
    for (const [what, sig] of probes) {
      const response = await register(first, username, sig)
      assert(refused(response), `accepted a proof ${what}: ${describe(response)} - LUD-26 verifies sig against x(P) of the cx1, over tagged_hash("LNURLcash/register", domain:username:cx1)`)
    }
    const after = await call('GET', addressUrl)
    assert(refusedWith(after, 'unknown user'), `a refused registration left the username taken: ${describe(after)}`)
    return `${probes.length} bad proofs refused, the username still free`
  })

  await report.check('refuses the usernames mint, _ and any outside a-z0-9-_. (LUD-26)', async () => {
    for (const name of ['mint', '_', `${username}+tag`, `${username.slice(0, 4).toUpperCase()}${username.slice(4)}x`, `${username}~`]) {
      const share = freshShare()
      const response = await register(share, name)
      if (accepted(response)) {
        await mutate('DELETE', lnurlpUrl(origin, name), {sig: proof('unregister', share, name)}).catch(() => {})
      }
      assert(
        refused(response),
        name === 'mint' || name === '_'
          ? `registered ${name}: ${describe(response)} - ${name}@ is the mint payRequest a WALLET reaches the mint at`
          : `registered ${JSON.stringify(name)}: ${describe(response)} - a username is LUD-16's, a-z0-9-_. only`
      )
    }
    return '5 refused'
  })

  let registered = false
  let held = false
  let heldPr = null
  let onFile = null
  let addressFeeMsat = null
  await report.check('registers a username with a valid proof (LUD-26)', async () => {
    const response = await register(first)
    assert(accepted(response), `refused a valid registration: ${describe(response)}`)
    registered = true
    onFile = first
    const pr = response.body.pr
    if (pr === undefined || pr === null) return `${username}@${new URL(mintUrl).host}, free`
    assert(typeof pr === 'string', `answered with a pr that is no invoice: ${JSON.stringify(pr)}`)
    held = true
    heldPr = pr
    addressFeeMsat = invoiceAmountMsat(pr)
    assert(addressFeeMsat !== null, 'the address fee invoice carries no amount: the pr is the quote, and a WALLET shows its amount before paying')
    return `${username}@${new URL(mintUrl).host}, held on an address fee of ${addressFeeMsat} msat`
  })

  if (registered) {
    await report.check('answers a repeated registration as a retry (LUD-26)', async () => {
      const response = await register(first)
      if (held) {
        assert(accepted(response) && response.body.pr === heldPr, `a retry of a held registration answered ${describe(response)} - the same pr, so the WALLET pays one invoice`)
        return 'the same pr'
      }
      assert(accepted(response) && !response.body.pr, `a retry of a registration answered ${describe(response)} - {"status": "OK"} once registered`)
      return 'OK'
    })

    await report.check('answers the cx1 check with the username registered (LUD-26)', async () => {
      await checkAnswers(first.cx1, {username}, `the cx1 ${held ? 'held' : 'registered'} for ${username}`)
      return username
    })

    await report.check('refuses a second registration of a taken username (LUD-26)', async () => {
      const response = await register(freshShare())
      assert(
        refusedWith(response, 'already registered'),
        `answered ${describe(response)} - a registration is never overwritten by a POST, and LUD-26 refuses it with exactly "already registered"${held ? ', held for an unpaid fee included' : ''}`
      )
      return 'already registered'
    })

    await report.check('refuses a cx1 it has accepted before (LUD-26)', async () => {
      const other = `${username}b`
      // The same x(P) under another chain code and parity is the same key:
      // the proof binds the cx1, but the rule binds x(P).
      const flipped = Uint8Array.from(first.pubkey)
      flipped[0] = flipped[0] === 2 ? 3 : 2
      const twin = {...first, chainCode: randomBytes(32)}
      twin.cx1 = encodeCx1(twin.chainCode, flipped)
      for (const [what, share] of [['the same cx1', first], ['the same x(P) under another chain code and parity', twin]]) {
        const response = await register(share, other)
        if (accepted(response)) {
          await mutate('DELETE', lnurlpUrl(origin, other), {sig: proof('unregister', share, other)}).catch(() => {})
        }
        assert(
          refusedWith(response, 'cx1 already used'),
          `registered ${what} again under another username: ${describe(response)} - LUD-26 refuses any x(P) it has accepted with exactly "cx1 already used"`
        )
      }
      return 'cx1 already used, by cx1 and by x(P)'
    })
  }

  const skipped = [
    'publishes the registered address',
    "refuses a mint comment naming the share's next keys (LUD-26)",
    'refuses an update without both proofs (LUD-26)',
    'moves a username to a new cx1 with a PUT, and replays its retry (LUD-26)',
    'refuses an unregister not signed by the key on file (LUD-26)',
    'unregisters with the key on file, and answers a repeat "unknown user" (LUD-26)',
    'never accepts an unregistered cx1 again (LUD-26)'
  ]
  if (held) {
    await report.check('publishes no address before its fee settles (LUD-26)', async () => {
      const response = await call('GET', addressUrl)
      assert(
        refusedWith(response, 'unknown user'),
        `${username}@, held for an unpaid address fee, answered ${describe(response)} - exactly "unknown user" until the invoice settles`
      )
      const put = await update(first, second)
      assert(refusedWith(put, 'unknown user'), `a PUT for a held username answered ${describe(put)} - exactly "unknown user"`)
      const del = await mutate('DELETE', addressUrl, {sig: proof('unregister', first)})
      assert(refusedWith(del, 'unknown user'), `a DELETE for a held username answered ${describe(del)} - exactly "unknown user", releasing no hold`)
      await checkAnswers(first.cx1, {username}, 'the held cx1, after a DELETE')
      return 'unknown user to GET, PUT and DELETE; the hold stands'
    })
    for (const name of skipped) {
      report.skip(name, `the registration is held on an address fee the grader does not pay; ${username} comes free when the invoice expires`)
    }
  } else if (registered) {
    await report.check('publishes the registered address', async () => {
      const pay = await get(addressUrl)
      assert(pay.tag === 'payRequest', `${username}@ answered ${JSON.stringify(pay).slice(0, 120)} after registering`)
      assert(typeof pay.callback === 'string' && isAllowedUrl(pay.callback), `callback is not a fetchable URL: ${pay.callback}`)
      await gradeAddressRules(addressUrl, pay, report, {mintPay})
      return `${username}@`
    })

    // Anyone holding a cx1 can compute its share's keys: a mint comment
    // naming one would make SERVICE skip it (luds 2551fbd).
    await report.check("refuses a mint comment naming the share's next keys (LUD-26)", async () => {
      const amount = mintableAmount(mintPay, readFees(mintPay))
      if (amount === null) throw soft('the mint payRequest takes no amount that credits a note')
      for (const i of [0, 19]) {
        const quote = new URL(mintPay.callback)
        quote.searchParams.set('amount', String(amount))
        quote.searchParams.set('comment', encodeCp1(shareNoteQ(onFile, i)))
        const body = await get(quote)
        assert(body.status === 'ERROR' && !body.pr, `issued a mint invoice naming note ${i} of ${username}'s share - SERVICE MUST refuse the 20 keys after a registered share's highest used index`)
      }
      return 'notes 0 and 19 refused'
    })

    await report.check('refuses an update without both proofs (LUD-26)', async () => {
      const stranger = freshShare()
      const probes = [
        ['sig not by the key on file', proof('update', stranger, username, second.cx1), proof('register', second)],
        ["newsig not by the new cx1's key", proof('update', first, username, second.cx1), proof('register', stranger, username, second.cx1)],
        ['sig binding another cx1', proof('update', first, username, stranger.cx1), proof('register', second)],
        ['no newsig', proof('update', first, username, second.cx1), null]
      ]
      for (const [what, sig, newsig] of probes) {
        const response = await mutate('PUT', addressUrl, {cx1: second.cx1, sig, ...(newsig ? {newsig} : {})})
        assert(refused(response), `accepted an update with ${what}: ${describe(response)} - LUD-26 verifies sig by the key on file and newsig by the new cx1's`)
      }
      return `${probes.length} refused`
    })

    await report.check('moves a username to a new cx1 with a PUT, and replays its retry (LUD-26)', async () => {
      const response = await update(first, second)
      assert(accepted(response), `refused a valid update: ${describe(response)}`)
      onFile = second
      assert(!response.body.pr, 'charged for an update - LUD-26 charges no address fee to move a username')
      const retry = await update(first, second)
      assert(accepted(retry), `a repeated PUT answered ${describe(retry)} - it is a retry, answered {"status": "OK"}`)
      const back = await update(second, first)
      if (accepted(back)) onFile = first
      assert(
        refusedWith(back, 'cx1 already used'),
        `moved the username back to its first cx1: ${describe(back)} - a PUT is held to "cx1 already used" like a POST`
      )
      await checkAnswers(first.cx1, {reason: 'cx1 already used'}, 'the cx1 moved away from')
      await checkAnswers(second.cx1, {username}, 'the cx1 moved to')
      return 'updated, no fee, the retry replayed, the first cx1 refused and checked "cx1 already used"'
    })

    await report.check('refuses an unregister not signed by the key on file (LUD-26)', async () => {
      const stale = onFile === second ? first : freshShare()
      for (const [what, sig] of [
        ['by a key no longer on file', proof('unregister', stale)],
        ['for another domain', signRegistration('unregister', registrationMessage('unregister', `not-${domain}`, username), onFile.secretKey)]
      ]) {
        const response = await mutate('DELETE', addressUrl, {sig})
        assert(refused(response), `unregistered on a proof ${what}: ${describe(response)}`)
      }
      const still = await get(addressUrl)
      assert(still.tag === 'payRequest', `a refused unregister took the address down: ${JSON.stringify(still).slice(0, 120)}`)
      return 'refused, still published'
    })

    await report.check('unregisters with the key on file, and answers a repeat "unknown user" (LUD-26)', async () => {
      const response = await mutate('DELETE', addressUrl, {sig: proof('unregister', onFile)})
      assert(accepted(response), `refused a valid unregister: ${describe(response)}`)
      registered = false
      const after = await call('GET', addressUrl)
      assert(refusedWith(after, 'unknown user'), `${username}@ answered ${describe(after)} after unregistering - it is free again`)
      const again = await mutate('DELETE', addressUrl, {sig: proof('unregister', onFile)})
      assert(refusedWith(again, 'unknown user'), `a repeated DELETE answered ${describe(again)} - exactly "unknown user", which a WALLET takes as done`)
      return 'unregistered; unknown user'
    })

    await report.check('never accepts an unregistered cx1 again (LUD-26)', async () => {
      if (registered) throw soft('the username is still registered, so this cannot be told apart from "already registered"')
      const response = await register(first)
      if (accepted(response)) {
        registered = true
        onFile = first
      }
      assert(
        refusedWith(response, 'cx1 already used'),
        `registered a cx1 it accepted once before: ${describe(response)} - LUD-26 refuses any x(P) it has ever accepted, so a captured proof never applies again`
      )
      return 'cx1 already used'
    })
  }

  await report.check('answers every POST, PUT and DELETE with CORS (LUD-26)', async () => {
    assert(mutations.length > 0, 'nothing was sent')
    const bare = mutations.filter(({response}) => response.headers.get('access-control-allow-origin') !== '*')
    assert(
      bare.length === 0,
      `${[...new Set(bare.map(m => m.method))].join(', ')} answered without Access-Control-Allow-Origin: * - LUD-26 requires it on every POST, PUT and DELETE, so a browser WALLET can read the answer`
    )
    const coded = mutations.filter(({response}) => response.status !== 200)
    if (coded.length > 0) {
      throw soft(`${coded.length} answered with an HTTP status other than 200 (${[...new Set(coded.map(m => m.response.status))].join(', ')}) - LUD-26 answers in JSON, never with a status code`)
    }
    return `${mutations.length} responses`
  })

  // Leave nothing registered behind that the grade can still take down.
  if (registered && !held && onFile) {
    await mutate('DELETE', addressUrl, {sig: proof('unregister', onFile)}).catch(() => {})
  }
  return {username, domain, addressFeeMsat}
}

// ---- the minted-value check ----------------------------------------------
//
// Read-only, but it needs something the runner cannot make on its own: a
// real payment. Given a freshly minted, never-swapped note and the msat its
// mint invoice was paid at, checks the note is worth what the invoice
// quoted, or failing a quote at least what the advertised fees give: a
// SERVICE MAY quote higher than its fees, never lower (luds 3751008).
export const gradeMintedValue = async (noteUrl, report, {mintFee = null, paidMsat, credit = null}) => {
  await report.check('a minted note is worth what its invoice quoted', async () => {
    assert(Number.isFinite(paidMsat) && paidMsat > 0, `paidMsat was ${paidMsat}`)
    const url = new URL(fromLud17(noteUrl))
    const info = await get(url)
    assert(info.status !== 'ERROR', `refused: ${info.reason}`)
    assert(Number.isFinite(info.maxWithdrawable), 'no maxWithdrawable')
    if (Number.isSafeInteger(credit)) {
      assert(info.maxWithdrawable === credit, `the invoice quoted a credit of ${credit} msat and the note holds ${info.maxWithdrawable} - SERVICE MUST credit exactly what it quoted`)
      return `${paidMsat} msat paid -> ${credit} msat, as quoted`
    }
    const fee = mintFee ?? readFees(info)
    const formula = applyMintFee(paidMsat, fee)
    assert(
      info.maxWithdrawable >= formula,
      `paid ${paidMsat} msat against ${fee ? feeText(fee) : 'no advertised fee'}: the note holds ${info.maxWithdrawable} msat, below the ${formula} the fees give - a quote MAY be higher, never lower`
    )
    return `${paidMsat} msat paid -> ${info.maxWithdrawable} msat note (${fee ? feeText(fee) : 'no fee'}, formula ${formula})`
  })
}

// ---- the bound mint check -------------------------------------------------
//
// Read-only, and like the minted-value check it needs something the runner
// cannot make on its own: a note somebody has actually paid for. Given a
// note minted against a hash the WALLET chose - the note URL carries the
// wallet's own secret - and the payment preimage of the invoice that funded
// it, this checks the two things binding exists to buy: the note really is
// at the secret the wallet named, and the preimage is not a second key to
// it. The preimage matters because everyone on the payment's route learns
// it, and so does anyone who saw the invoice and polled LUD-21 verify.
//
// options.payCallback: the mint's LUD-06 callback, when the caller has it.
// With it, the runner also checks that the id the note now occupies cannot
// be sold again as a mint quote.
export const gradeBoundMint = async (noteUrl, report, {preimage, payCallback = null}) => {
  await report.check('a bound mint credits the hash the wallet named (optional)', async () => {
    const url = new URL(fromLud17(noteUrl))
    const k1 = url.searchParams.get('k1')?.toLowerCase()
    assert(k1 && /^[0-9a-f]{64}$/.test(k1), 'that note carries no 32-byte hex k1')
    assert(
      typeof preimage === 'string' && /^[0-9a-f]{64}$/i.test(preimage),
      'pass the payment preimage of the invoice that minted this note'
    )
    const paid = preimage.toLowerCase()
    assert(
      paid !== k1,
      'the note secret IS the payment preimage - this note was never bound to a hash the wallet named'
    )

    const info = await get(url)
    assert(
      info.status !== 'ERROR',
      `there is no note at the secret the wallet named its hash for: ${info.reason}. A mint claiming mintToHash and crediting somewhere else has taken money for a note the wallet cannot spend`
    )
    assert(Number.isFinite(info.maxWithdrawable), 'no maxWithdrawable')

    const byPreimage = new URL(url)
    byPreimage.searchParams.set('k1', paid)
    const leaked = await get(byPreimage)
    assert(
      leaked.status === 'ERROR',
      'the payment preimage is still a valid secret for this payment - a mint that claims mintToHash and then does not bind is worse than one that never claimed it, because the wallet stopped rotating on sight. Every routing node on the route, and anyone who saw the invoice, can spend this note'
    )

    // The id is now a live note. Selling a mint quote against it would
    // point a payer's money at somebody else's money.
    let quoteDetail = ''
    if (payCallback) {
      const quote = new URL(payCallback)
      quote.searchParams.set('amount', '1000')
      quote.searchParams.set('comment', noteId(k1))
      quote.searchParams.set('h', noteId(k1))
      const body = await get(quote)
      assert(
        body.status === 'ERROR' && !body.pr,
        'sold a mint quote against an h that already names a live note - the payer would be buying a note somebody else can spend'
      )
      quoteDetail = `, and refused a quote at the id it occupies (${body.reason})`
    }

    return `${info.maxWithdrawable} msat at the wallet's own secret, and the preimage opens nothing${quoteDetail}`
  })
}

// ---- mutating checks ------------------------------------------------------
//
// These SPEND. They burn the note they are given and leave the value in a
// fresh note the runner prints at the end.
//
// Every note is a taproot output key Q (luds 6e865b1). The note given may
// be named by any spend of it - a bearer note's 64-hex preimage, a ck1 or a
// cw1 - and every note the grader makes along the way is its own: bearer
// notes it holds the preimage of, a three-leaf script tree, and a key-path
// note. It never holds anything the mint generated, and whatever happens it
// ends holding a spend of all the value it started with.
//
// A swap (luds bea9255) is one form-encoded POST to the callback: every k1
// is burned, and a note is minted at every p, each but the last worth its
// amount in order, the last the rest. Swaps are free (luds 9f2f8b5), so
// every swap here is graded to conserve value exactly.

// options.previousPubkeys: keys this mint has signed under before, from
// the discovery endpoint. A note issued before a signing-key rotation
// still verifies against one of them, and grading that as a bad signature
// would punish a mint for rotating properly. Not a LUD-25 field - the spec
// dropped it on 2026-09-04 and now says a SERVICE SHOULD NOT rotate at all
// - so this is a convention the grader honours where a mint offers it,
// never something it asks for.
export const gradeNote = async (noteUrl, report, options = {}) => {
  const previousPubkeys = Array.isArray(options.previousPubkeys)
    ? options.previousPubkeys.filter(isCompressedPubkey)
    : []
  const url = new URL(fromLud17(noteUrl))
  const k1 = url.searchParams.get('k1')?.trim()
  const given = k1 ? decodeSpend(k1) : null
  assert(given, 'that note carries no spend: its k1 must be a 64-hex preimage, a ck1 or a cw1')
  // A signature in a spend is bound to the domain of the note's own URL:
  // its host, lowercased, A-label, without port, userinfo or trailing dot.
  const domain = spendDomainOf(url.href)
  const originalQ = bytesToHex(given.outputKey)
  // The note given, in every spelling the grader can name it by: its cp1,
  // and its hex h when it is a bearer note given by its preimage.
  const originalRefs = [
    ['cp1', encodeCp1(given.outputKey)],
    ...(given.h ? [['hex h', bytesToHex(given.h)]] : [])
  ]

  // The note URL with nothing on it, for every lookup that follows. The
  // amount and any certificate are claims the informational GET ignores.
  const base = new URL(url)
  for (const key of ['k1', 'amount', 'c', 'p']) base.searchParams.delete(key)
  const infoBy = (key, value) => {
    const u = new URL(base)
    u.searchParams.set(key, value)
    return get(u)
  }
  const lookup = spend => infoBy('k1', spend)
  // A burned or pending note answers the informational GET worth 0, not
  // with an error (luds fd80cdd): live means an answer with value in it.
  const isLive = body => body.status !== 'ERROR' && Number(body.maxWithdrawable) > 0
  const whyNotLive = body => (body.status === 'ERROR' ? body.reason : `worth ${body.maxWithdrawable}`)
  const lookupRef = ref => infoBy('p', ref)

  const freshBearer = () => {
    const preimage = randomBytes(32)
    const h = sha256(preimage)
    const q = bytesToHex(bearerNote(h).outputKey)
    return {k1: bytesToHex(preimage), h: bytesToHex(h), q, cp1: encodeCp1(hexToBytes(q))}
  }
  // A bearer note's full cw1, the long form of its 64-hex preimage.
  const respell = spend => {
    const decoded = decodeSpend(spend)
    return decoded?.preimage ? bearerSpend(decoded.preimage) : null
  }

  // The note the grader holds right now: a spend of it, and its Q.
  let current = k1
  let currentQ = originalQ
  const adopt = spend => {
    current = spend
    currentQ = bytesToHex(decodeSpend(spend).outputKey)
  }

  // Every certificate the mint hands back, with the note it should be for:
  // graded where it arrives when a check is about it, and all together at
  // the end. A withdrawRequest carries its note's in lnurlcash.c, a swap one
  // per p in its top-level c, in the order of the request (luds 3751008).
  const certificates = []
  const infoCertificate = body => body?.lnurlcash?.c ?? null
  const swapCertificate = (body, i) => (Array.isArray(body?.c) ? body.c[i] ?? null : null)
  const noteCertificate = (where, sig, qHex, amountMsat) => {
    certificates.push({where, sig, qHex, amountMsat})
  }

  let info
  await report.check('informational GET echoes the k1 it was queried with', async () => {
    info = await get(url)
    assert(info.status !== 'ERROR', `refused: ${info.reason}`)
    assert(info.tag === 'withdrawRequest', `tag was ${JSON.stringify(info.tag)}`)
    assert(typeof info.callback === 'string', 'no callback')
    assert(isAllowedUrl(info.callback), `callback is not fetchable: ${info.callback}`)
    assert(Number.isFinite(info.maxWithdrawable), 'no maxWithdrawable')
    assert(
      String(info.k1 ?? '').toLowerCase() === k1.toLowerCase(),
      'the response k1 differs from the one queried - it must be the spend itself, echoed, never a derived id'
    )
    assert(
      info.lnurlcash && typeof info.lnurlcash === 'object',
      `no lnurlcash object${isCompressedPubkey(info.mintPubkey) ? ' - mintPubkey and c sit at the top level, the shape before luds 3751008' : ''}: a withdrawRequest without one is a plain LUD-03 voucher, and a WALLET MUST NOT take it as a note`
    )
    assert(
      isCompressedPubkey(info.lnurlcash.mintPubkey),
      'no 33-byte compressed lnurlcash.mintPubkey - a SERVICE MUST publish it in its withdrawRequest response, and a WALLET MUST refuse a note it cannot verify'
    )
    assert(
      typeof info.payLink === 'string' && isAllowedUrl(info.payLink),
      'no payLink - the withdrawRequest MUST carry LUD-19 payLink to the mint payRequest'
    )
    noteCertificate('the informational GET of the note given', infoCertificate(info), originalQ, info.maxWithdrawable)
    return `${info.maxWithdrawable} msat`
  })
  if (!info?.callback) return

  await report.check('offers a melt from the value rounded down to whole sats (minWithdrawable)', async () => {
    const want = minWithdrawableOf(info.maxWithdrawable)
    assert(
      info.minWithdrawable === want,
      `minWithdrawable is ${info.minWithdrawable} for a note worth ${info.maxWithdrawable} msat; LUD-25 says ${want}, so a WALLET that invoices only in whole sats can melt it`
    )
    return want === info.maxWithdrawable ? `${want} msat, a whole number of sats` : `${want} to ${info.maxWithdrawable} msat`
  })

  const value = info.maxWithdrawable
  const mintPubkey = info.lnurlcash?.mintPubkey

  // A swap: k1s, then p and amount interleaved in order, as 25.md writes it.
  // Only the order among the p and among the amounts matters.
  const swapForm = ({k1s = [], ps = [], amounts = [], extra = []}) => {
    const form = new URLSearchParams()
    for (const spend of k1s) form.append('k1', spend)
    ps.forEach((p, i) => {
      form.append('p', p)
      if (i < amounts.length) form.append('amount', String(amounts[i]))
    })
    for (const amount of amounts.slice(ps.length)) form.append('amount', String(amount))
    for (const [key, v] of extra) form.append(key, v)
    return form
  }
  // POSTs a swap; resolves to its JSON body, with the response headers
  // alongside for the checks that grade them.
  const swapRaw = async params => {
    const response = await call('POST', info.callback, {form: swapForm(params)})
    if (response.body === undefined) throw new Error(`the swap was answered with ${describe(response)}`)
    return response
  }
  const swap = async params => (await swapRaw(params)).body ?? {}
  // The same request as a GET with its parameters in the query string:
  // what a swap looked like before luds bea9255, and now refused.
  const swapByGet = params => {
    const cb = new URL(info.callback)
    for (const [key, v] of swapForm(params)) cb.searchParams.append(key, v)
    return get(cb)
  }

  // A mint that has rotated its signing key may publish the old ones as
  // previousPubkeys, so notes it issued before the rotation still verify.
  const signers = () => [mintPubkey, ...previousPubkeys].filter(isCompressedPubkey)
  const describeSigner = (signedBy, t = null) =>
    (signedBy === mintPubkey
      ? 'verified offline'
      : `verified offline against a previous signing key (${signedBy.slice(0, 16)}...)`) +
    (t === null ? '' : `, signed ${Math.max(0, Math.floor(Date.now() / 1000) - t)} s ago`)
  const unverified = () =>
    previousPubkeys.length > 0
      ? 'the certificate verifies against neither the advertised mintPubkey nor any published previous key'
      : 'the certificate does not verify against the advertised mintPubkey'
  // Is `sig` a cs1 for this note at this value? {signedBy, t} or {problem}.
  const judgeCertificate = (sig, qHex, amountMsat) => {
    if (!isCompressedPubkey(mintPubkey)) {
      return {problem: 'a certificate with no 33-byte compressed mintPubkey advertised verifies against nothing'}
    }
    const certificate = decodeCertificate(sig)
    if (!certificate) {
      return {problem: `not an amount-bearing cs1 certificate (got ${JSON.stringify(sig).slice(0, 48)})`}
    }
    if (certificate.amountMsat !== amountMsat) {
      return {problem: `the cs1 says ${certificate.amountMsat} msat but the note is worth ${amountMsat} msat`}
    }
    const signedBy =
      certificate.t !== null && signers().find(key => verifyCertificate(qHex, amountMsat, certificate.signature, key, domain, certificate.t))
    if (signedBy) {
      const ahead = certificate.t - Math.floor(Date.now() / 1000)
      if (ahead > CLOCK_SKEW_S) {
        return {problem: `the cs1 is signed at t = ${certificate.t}, ${ahead} s ahead of the grader's clock - a SERVICE MUST NOT sign a t ahead of its own clock`}
      }
      return {signedBy, t: certificate.t}
    }
    if (signers().some(key => verifyCertificate(qHex, amountMsat, certificate.signature, key, domain))) {
      return {
        problem:
          certificate.t === null
            ? 'the cs1 is the 65-byte form without t - since luds fd80cdd a certificate signs LNURLcash:<domain>:<amount_msat>:<hex(Q)>:<t> and carries u32 t, so a wallet checking this one offline rejects it'
            : 'the cs1 carries t but signs the message without it - LNURLcash:<domain>:<amount_msat>:<hex(Q)>:<t> since luds fd80cdd'
      }
    }
    if (certificate.t === null) return {problem: 'the cs1 is 65 bytes, with no t - since luds fd80cdd it is r || s || recovery-id || u32 t'}
    return {problem: unverified()}
  }

  await report.check('the informational GET does not burn the note', async () => {
    const again = await get(url)
    assert(again.status !== 'ERROR', `the second GET was refused: ${again.reason}`)
    assert(
      again.maxWithdrawable === value,
      `value changed between two informational GETs: ${value} then ${again.maxWithdrawable}`
    )
    return 'idempotent'
  })

  // The withdrawRequest carries the fees the mint payRequest advertises,
  // the same in both, so a WALLET melting a note sees the routing budget
  // it is owed (luds cbe3ffb).
  await report.check('the withdrawRequest carries the mint payRequest\'s fees', async () => {
    const own = readFees(info)
    assert(own, `no valid lnurlcash.fees (got ${JSON.stringify(info.lnurlcash?.fees)}) - a SERVICE MUST advertise {"base_msat", "ppm"} in its withdrawRequest as in its mint payRequest`)
    const pay = await get(info.payLink)
    const mints = readFees(pay)
    assert(mints, `the payLink's payRequest carries no valid lnurlcash.fees: ${JSON.stringify(pay.lnurlcash?.fees)}`)
    assert(
      own.baseFeeMsat === mints.baseFeeMsat && own.feePpm === mints.feePpm,
      `the withdrawRequest advertises ${feeText(own)} and the mint payRequest ${feeText(mints)} - the two MUST be the same`
    )
    return feeText(own)
  })

  // Spends travel in these URLs: a cached response is a copy of the spend
  // somewhere the holder never sees (luds fd80cdd, Security considerations).
  await report.check('answers with Cache-Control: no-store where spends travel', async () => {
    const lookupRes = await fetch(url.toString(), {signal: AbortSignal.timeout(15_000)})
    await lookupRes.text()
    const cb = new URL(info.callback)
    cb.searchParams.set('k1', freshBearer().k1)
    const callbackRes = await fetch(cb.toString(), {signal: AbortSignal.timeout(15_000)})
    await callbackRes.text()
    const missing = [
      ['the informational GET', lookupRes],
      ['the callback', callbackRes]
    ].filter(([, res]) => !/(^|,)\s*no-store\s*(,|$)/i.test(res.headers.get('cache-control') ?? ''))
    if (missing.length > 0) {
      throw soft(`${missing.map(([where]) => where).join(' and ')} without Cache-Control: no-store - a SERVICE SHOULD send it where spends travel in the URL`)
    }
    return 'no-store on both'
  })

  await report.check('ignores the amount in the note URL', async () => {
    const lying = new URL(url)
    lying.searchParams.set('amount', String(value * 100 + 1))
    const body = await get(lying)
    assert(body.status !== 'ERROR', `refused when amount was inflated: ${body.reason}`)
    assert(
      body.maxWithdrawable === value,
      `the URL's own amount changed the reported value: ${body.maxWithdrawable}`
    )
    return 'maxWithdrawable is authoritative'
  })

  // LUD-25 "Looking up a note without exposing it": `?p=` takes a cp1, or a
  // bearer note's hex h, in place of k1, so a holder can look a note up
  // without putting its spend in a query string. A WALLET looks notes up
  // this way only (luds 97584d0).
  let lookupOffered = false
  await report.check('answers a note lookup by p without the spend', async () => {
    const answered = []
    for (const [spelling, ref] of originalRefs) {
      const body = await lookupRef(ref)
      assert(
        body.status !== 'ERROR' && body.tag === 'withdrawRequest',
        `refused ?p= naming the note by its ${spelling}: ${body.reason ?? JSON.stringify(body).slice(0, 80)} - LUD-25 has a SERVICE accept a cp1 or a bearer note's hex h there`
      )
      assert(
        body.k1 === undefined,
        `the lookup by ${spelling} carried a k1 - it must omit it, or it puts the spend back in the reply the holder asked by p to avoid`
      )
      assert(
        body.maxWithdrawable === value,
        `the same note is worth ${body.maxWithdrawable} by its ${spelling} and ${value} by k1`
      )
      noteCertificate(`the lookup by ${spelling}`, infoCertificate(body), originalQ, body.maxWithdrawable)
      answered.push(spelling)
    }
    lookupOffered = true
    // A note it never credited gets "unknown note", exactly, by p and by a
    // spend alike: a WALLET restoring from seed counts the index unused.
    const nobody = freshBearer()
    for (const [what, body] of [
      ['an unknown p', await lookupRef(nobody.h)],
      ['an unknown spend', await lookup(nobody.k1)],
      ['an unknown cp1', await lookupRef(encodeCp1(schnorr.getPublicKey(secp256k1.utils.randomSecretKey())))]
    ]) {
      assert(
        body.status === 'ERROR' && body.reason === 'unknown note',
        `${what} answered ${JSON.stringify(body).slice(0, 120)} - a note SERVICE never credited is answered exactly "unknown note"`
      )
    }

    // `p` is accepted in place of `k1`, not alongside it.
    const both = new URL(url)
    both.searchParams.set('p', originalRefs[0][1])
    const ambiguous = await get(both)
    assert(
      ambiguous.status === 'ERROR',
      'accepted both k1 and p on one informational lookup - exactly one lookup identity is allowed'
    )
    return `by ${answered.join(' and by ')}, with no k1 in the reply; unknown lookups answered "unknown note", mixed ones refused`
  })

  // A swap carries any number of k1 and p; SERVICE MAY cap them and SHOULD
  // take at least 20 of each. Probed with fabricated inputs: nothing here is
  // a real note, so a compliant SERVICE refuses and must never say yes.
  await report.check('refuses an oversized swap cleanly (optional cap)', async () => {
    const many = 64
    const body = await swap({k1s: Array.from({length: many}, () => bytesToHex(randomBytes(32))), ps: [freshBearer().h]})
    assert(
      body.status !== 'OK',
      `answered OK to a swap of ${many} notes it has never held`
    )
    return /^too many k1$/.test(body.reason ?? '')
      ? `capped: "${body.reason}"`
      : `no cap at ${many} - refused as "${body.reason}"`
  })

  // The still-alive probe the adversarial checks below share: a compliant
  // refusal is ATOMIC, so the note it refused to touch must still be
  // spendable afterwards, and worth what it was.
  const assertStillLive = async (worth = value) => {
    const still = await lookup(current)
    assert(isLive(still), `the refusal burned the note anyway: ${whyNotLive(still)}`)
    assert(still.maxWithdrawable === worth, `the refusal changed the note's value: ${worth} -> ${still.maxWithdrawable}`)
  }

  await report.check('refuses a swap with no p', async () => {
    const body = await swap({k1s: [current]})
    assert(body.status === 'ERROR', 'accepted a swap with no p - a SERVICE must never generate the resulting note')
    await assertStillLive()
    return body.reason
  })

  await report.check('refuses a swap whose amounts are not one fewer than its p', async () => {
    const half = Math.floor(value / 2)
    const probes = [
      ['one p and one amount', {k1s: [current], ps: [freshBearer().h], amounts: [half]}],
      ['two p and no amount', {k1s: [current], ps: [freshBearer().h, freshBearer().h]}],
      ['an amount of 0', {k1s: [current], ps: [freshBearer().h, freshBearer().h], amounts: [0]}]
    ]
    const reasons = []
    for (const [what, params] of probes) {
      const body = await swap(params)
      assert(body.status === 'ERROR', `accepted a swap with ${what} - a swap carries exactly one fewer amount than p, each a positive whole number of millisatoshis`)
      await assertStillLive()
      reasons.push(`${what}: ${body.reason}`)
    }
    return reasons.join('; ')
  })

  // A swap is a POST and a melt a GET (luds bea9255): a GET without pr and
  // a POST with pr are both refused, and neither touches the note.
  await report.check('refuses a swap sent by GET and a melt sent by POST', async () => {
    const out = freshBearer()
    const byGet = await swapByGet({k1s: [current], ps: [out.h]})
    if (byGet.status === 'OK') {
      adopt(out.k1)
      throw new Error('swapped the note on a GET without pr - a swap is a POST with its spends in the body, and a GET without pr MUST be refused')
    }
    await assertStillLive()
    const minted = await lookupRef(out.h)
    assert(minted.status === 'ERROR', 'a refused GET minted its p anyway')
    const byPost = await swap({k1s: [current], extra: [['pr', 'lnbc10n1conformance']]})
    assert(byPost.status === 'ERROR', `accepted a POST carrying pr: ${JSON.stringify(byPost).slice(0, 120)} - a melt is LUD-03's GET`)
    await assertStillLive()
    return `GET: ${byGet.reason}; POST with pr: ${byPost.reason}`
  })

  await report.check('rotate mints a note the service never saw the secret of', async () => {
    const fresh = freshBearer()
    const response = await swapRaw({k1s: [current], ps: [fresh.h]})
    const body = response.body ?? {}
    assert(body.status === 'OK', `refused: ${body.reason}`)
    // Adopt the new note BEFORE asserting anything about compliance. The
    // mutation has already happened, so a runner that throws first would
    // leave every later check pointed at a note this service just burned.
    adopt(fresh.k1)
    noteCertificate('the first rotate', swapCertificate(body, 0), fresh.q, value)
    assert(
      body.k1 === undefined && body.change === undefined,
      'the response carried a secret - a compliant SERVICE returns none, since it generated none'
    )
    assert(
      body.c === undefined || (Array.isArray(body.c) && body.c.length === 1),
      `c is ${JSON.stringify(body.c)?.slice(0, 80)} - a swap answers with one certificate per p, as an array (luds 3751008)`
    )

    const after = await lookup(fresh.k1)
    assert(after.status !== 'ERROR', `the rotated note is not spendable: ${after.reason}`)
    assert(after.maxWithdrawable === value, `value changed across a rotate: ${value} -> ${after.maxWithdrawable}`)

    const dead = await lookup(k1)
    assert(
      dead.status !== 'ERROR' && dead.maxWithdrawable === 0,
      `the rotated-away note must answer worth 0, got ${JSON.stringify(dead).slice(0, 120)}`
    )
    if (response.headers.get('access-control-allow-origin') !== '*') {
      throw soft('rotated, but answered the POST without Access-Control-Allow-Origin: * - a SERVICE MUST send it on a swap\'s answer, or a browser WALLET cannot read it')
    }
    return 'burned the old note, minted the new'
  })

  await report.check('certifies a bearer output over hex(Q)', async () => {
    const first = certificates.find(c => c.where === 'the first rotate')
    if (!first) throw soft('the rotate did not complete, so there is no output to check')
    if (first.sig === null) {
      throw new Error('the rotate returned no certificate - a SERVICE MUST return one per p on every swap')
    }
    const verdict = judgeCertificate(first.sig, first.qHex, first.amountMsat)
    assert(verdict.signedBy, verdict.problem)
    return `cs1 over hex(Q), ${describeSigner(verdict.signedBy, verdict.t)}`
  })

  await report.check('reports a spent note distinguishably from an unknown one', async () => {
    if (!lookupOffered) throw soft('the lookup by p is not offered')
    // A burned note answers the informational GET as a withdrawRequest
    // worth 0 with no certificate (luds fd80cdd).
    const zero = (body, by) => {
      assert(
        body.status !== 'ERROR' && body.tag === 'withdrawRequest',
        `a spent note asked for by ${by} must be answered as a withdrawRequest worth 0, got ${JSON.stringify(body).slice(0, 120)}`
      )
      assert(body.minWithdrawable === 0 && body.maxWithdrawable === 0, `a spent note asked for by ${by} is worth ${body.minWithdrawable}-${body.maxWithdrawable}, not 0`)
      assert(infoCertificate(body) === null && body.c === undefined, `a spent note asked for by ${by} came with a certificate - one attests the note outstanding`)
    }
    for (const [spelling, ref] of originalRefs) zero(await lookupRef(ref), `its ${spelling}`)
    zero(await lookup(k1), 'its spend')
    // ...and the callback still refuses it, with the fixed reason
    const again = await swap({k1s: [k1], ps: [freshBearer().cp1]})
    assert(
      again.status === 'ERROR' && again.reason === 'already in use',
      `a spend of a burned note at the callback must be refused "already in use", got ${JSON.stringify(again)}`
    )
    return 'a spent note is worth 0 at the informational GET and "already in use" at the callback'
  })

  await report.check('a certificate on the informational GET verifies over hex(Q)', async () => {
    const body = await lookup(current)
    assert(body.status !== 'ERROR', `informational GET refused: ${body.reason}`)
    const c = infoCertificate(body)
    if (c === null) {
      throw new Error('no lnurlcash.c for an outstanding note - SERVICE MUST return one on its informational GET')
    }
    const verdict = judgeCertificate(c, currentQ, body.maxWithdrawable)
    assert(verdict.signedBy, verdict.problem)
    return `cs1 for the queried note, ${describeSigner(verdict.signedBy, verdict.t)}`
  })

  // A mint comment names the note an invoice will credit. One naming a
  // used Q is refused before any invoice exists (luds 3751008): "already in
  // use" for an outstanding or burned one.
  await report.check('refuses a mint comment naming a used note, as "already in use"', async () => {
    const pay = await get(info.payLink)
    assert(pay.tag === 'payRequest' && typeof pay.callback === 'string', `the payLink serves no payRequest: ${JSON.stringify(pay).slice(0, 120)}`)
    const amount = mintableAmount(pay, readFees(pay))
    if (amount === null) throw soft('the mint payRequest takes no amount that credits at least 1000 msat')
    const probes = [
      ['the note held now, outstanding', encodeCp1(hexToBytes(currentQ))],
      ...originalRefs.map(([spelling, ref]) => [`the burned note given, by its ${spelling}`, ref])
    ]
    for (const [what, comment] of probes) {
      const quote = new URL(pay.callback)
      quote.searchParams.set('amount', String(amount))
      quote.searchParams.set('comment', comment)
      const body = await get(quote)
      assert(
        body.status === 'ERROR' && !body.pr,
        `issued an invoice for a comment naming ${what} - paying it would credit a note whose spend someone already holds`
      )
      assert(body.reason === 'already in use', `refused a comment naming ${what} as ${JSON.stringify(body.reason)}, not exactly "already in use"`)
    }
    return `${probes.length} refused as "already in use"`
  })

  await report.check('refuses a duplicated k1', async () => {
    // One note named twice in a merge-shaped request. Counting its value
    // twice into the output creates money from nothing - and matching on
    // strings rather than notes misses the same note spelt two ways.
    const probes = [['the same k1 twice', [current, current]]]
    const spelt = respell(current)
    if (spelt) probes.push(['one note as its preimage and its full cw1', [current, spelt]])
    const reasons = []
    for (const [what, k1s] of probes) {
      const fresh = freshBearer()
      const body = await swap({k1s, ps: [fresh.h]})
      if (body.status === 'OK') {
        adopt(fresh.k1)
        const output = await lookup(fresh.k1)
        assert(output.maxWithdrawable !== value * 2, `${what} was counted twice - the output is worth double the note`)
        throw soft(`accepted ${what} (deduplicated to ${output.maxWithdrawable} msat) - LUD-25 refuses it`)
      }
      await assertStillLive()
      reasons.push(`${what}: ${body.reason}`)
    }
    return reasons.join('; ')
  })

  // A p naming a note that already exists, outstanding or burned, would
  // credit value into a note someone else may hold the spend of. LUD-25
  // fixes the refusal as exactly "already in use".
  await report.check('refuses a p naming a burned note, as "already in use"', async () => {
    const reasons = []
    for (const [spelling, ref] of originalRefs) {
      const body = await swap({k1s: [current], ps: [ref]})
      if (body.status === 'OK') {
        adopt(k1)
        throw new Error(
          `minted into a burned note named by its ${spelling} - the output is spendable by a spend every previous holder already knows`
        )
      }
      await assertStillLive()
      assert(
        body.reason === 'already in use',
        `refused a p naming the burned note by its ${spelling}, but as ${JSON.stringify(body.reason)} - LUD-25 fixes the reason as exactly "already in use"`
      )
      reasons.push(spelling)
    }
    return `refused as "already in use" by its ${reasons.join(' and by its ')}`
  })

  await report.check('refuses a swap naming one p twice', async () => {
    const half = Math.floor(value / 2)
    if (half < 1000 || value - half < 1000) throw soft('note too small to attempt')
    const twin = freshBearer()
    const probes = [
      ['the same h twice', twin.h, twin.h],
      ['one note as its hex h and its cp1', twin.h, twin.cp1]
    ]
    const reasons = []
    for (const [what, p1, p2] of probes) {
      const body = await swap({k1s: [current], ps: [p1, p2], amounts: [half]})
      if (body.status === 'OK') {
        adopt(twin.k1)
        const output = await lookup(twin.k1)
        throw new Error(`accepted ${what} - one note now carries ${output.maxWithdrawable ?? 'nothing'} msat of what should be two notes`)
      }
      await assertStillLive()
      reasons.push(`${what}: ${body.reason}`)
    }
    return reasons.join('; ')
  })

  await report.check('never mutates on an OPTIONS request', async () => {
    const fresh = freshBearer()
    await fetch(info.callback, {
      method: 'OPTIONS',
      headers: {'content-type': 'application/x-www-form-urlencoded'},
      body: undefined,
      signal: AbortSignal.timeout(15_000)
    })
      .then(res => res.arrayBuffer())
      .catch(() => {})
    const cb = new URL(info.callback)
    for (const [key, v] of swapForm({k1s: [current], ps: [fresh.h]})) cb.searchParams.append(key, v)
    await fetch(cb.toString(), {method: 'OPTIONS', signal: AbortSignal.timeout(15_000)})
      .then(res => res.arrayBuffer())
      .catch(() => {})
    await assertStillLive()
    const output = await lookupRef(fresh.h)
    assert(output.status === 'ERROR', 'an OPTIONS request minted its output')
    return 'left the note untouched'
  })

  // The last p must be worth at least 1000 msat, or the whole swap fails
  // as "insufficient value" (luds 9f2f8b5).
  await report.check('refuses a swap whose last p would be worth under 1000 msat', async () => {
    if (value < 2000) throw soft('note too small to attempt')
    const reasons = []
    for (const amount of [value - 999, value]) {
      const body = await swap({k1s: [current], ps: [freshBearer().h, freshBearer().h], amounts: [amount]})
      assert(body.status === 'ERROR', `accepted a split of ${amount} msat out of ${value}, leaving ${value - amount} msat on the last p`)
      assert(body.reason === 'insufficient value', `refused as ${JSON.stringify(body.reason)} - LUD-25 fixes it as exactly "insufficient value"`)
      await assertStillLive()
      reasons.push(`${value - amount} msat left`)
    }
    return `insufficient value, ${reasons.join(' and ')}`
  })

  // Swaps are free and amounts are whole millisatoshis (luds 67fbf61): a
  // split into three, at amounts no whole satoshi divides, and back.
  await report.check('a swap conserves value to the millisatoshi', async () => {
    const first = Math.floor(value / 3) + 1
    const second = Math.floor(value / 3) - 1
    if (second < 1000 || value - first - second < 1000) throw soft('note too small to split in three')
    const outs = [freshBearer(), freshBearer(), freshBearer()]
    const body = await swap({k1s: [current], ps: outs.map(o => o.h), amounts: [first, second]})
    assert(body.status === 'OK', `refused a split into ${first}, ${second} and the rest: ${body.reason}`)
    const values = []
    for (const [i, o] of outs.entries()) {
      const r = await lookup(o.k1)
      assert(r.status !== 'ERROR', `split output ${i} is not spendable: ${r.reason}`)
      values.push(r.maxWithdrawable)
      noteCertificate(`a split, output ${i}`, swapCertificate(body, i), o.q, r.maxWithdrawable)
    }
    // whatever happens next, the grader holds what it can merge back
    const merged = freshBearer()
    const mbody = await swap({k1s: outs.map(o => o.k1), ps: [merged.h]})
    if (mbody.status === 'OK') adopt(merged.k1)
    const expected = [first, second, value - first - second]
    assert(
      values.every((v, i) => v === expected[i]),
      `asked for ${expected.join(' + ')}, got ${values.join(' + ')} - each p but the last is worth its amount, the last the rest, and swaps are free`
    )
    assert(mbody.status === 'OK', `the merge back was refused: ${mbody.reason}`)
    const total = (await lookup(merged.k1)).maxWithdrawable
    noteCertificate('a merge', swapCertificate(mbody, 0), merged.q, total)
    assert(total === value, `a merge of ${values.join(' + ')} gave ${total} - swaps are free`)
    return `${values.join(' + ')}, merged back to ${total}`
  })

  // HTTP stacks retry a request whose connection they lost, and a WALLET
  // retries one whose outcome it never heard. A SERVICE answering the retry
  // as an already-spent input tells the holder the swap never happened, and
  // a holder that believes it discards the only copy of a spend the SERVICE
  // really did mint a note against. A MUST: the retry returns the original
  // success, matched on the notes it names, not the strings naming them -
  // and a request that differs is no retry, but a p already in use.
  await report.check('replays a retried swap rather than refusing it', async () => {
    const liveValue = async spend => {
      const r = await lookup(spend)
      return isLive(r) ? r.maxWithdrawable : null
    }

    // --- a rotate, retried ---
    const prior = current
    const fresh = freshBearer()
    const first = await swap({k1s: [prior], ps: [fresh.h]})
    assert(first.status === 'OK', `the rotate itself was refused: ${first.reason}`)
    adopt(fresh.k1)
    const minted = await liveValue(fresh.k1)
    assert(minted !== null, 'the rotate reported OK but minted nothing')
    noteCertificate('a rotate', swapCertificate(first, 0), fresh.q, minted)

    const retried = await swap({k1s: [prior], ps: [fresh.h]})
    const stillThere = await liveValue(fresh.k1)
    assert(stillThere !== null, 'the retried rotate burned the note the first one minted - a retry must never destroy value')
    assert(stillThere === minted, `the retried rotate changed the note's value: ${minted} -> ${stillThere}`)
    assert(
      retried.status === 'OK',
      `a retried rotate is answered "${retried.reason}" while the note it minted is live and worth ${stillThere} msat`
    )
    // a retry MAY carry fresh certificates (luds fd80cdd), never none
    assert(Array.isArray(retried.c) && retried.c.length === 1, `a retried rotate answered c ${JSON.stringify(retried.c)?.slice(0, 60)}, not one certificate per p`)

    // --- the same rotate, retried in other spellings ---
    const respelt = [
      ...(respell(prior) ? [['its note by the full cw1 rather than the preimage', {k1s: [respell(prior)], ps: [fresh.h]}]] : []),
      ['its output by cp1 rather than hex h', {k1s: [prior], ps: [fresh.cp1]}]
    ]
    for (const [what, params] of respelt) {
      const again = await swap(params)
      const unchanged = await liveValue(fresh.k1)
      assert(unchanged === minted, `a retried rotate naming ${what} changed the note it minted: ${minted} -> ${unchanged}`)
      assert(
        again.status === 'OK',
        `a retried rotate naming ${what} is answered "${again.reason}" - LUD-25 matches a retry on the notes it names, not the strings naming them`
      )
    }

    // --- a split, retried, then reordered ---
    const half = Math.floor(minted / 2)
    if (half < 1000 || minted - half < 1000) {
      throw soft('a rotate replays, in every spelling; note too small to exercise a split retry')
    }
    const a = freshBearer()
    const b = freshBearer()
    const split = {k1s: [current], ps: [a.h, b.h], amounts: [half]}
    const splitFirst = await swap(split)
    if (splitFirst.status !== 'OK') throw new Error(`the split itself was refused: ${splitFirst.reason}`)
    const [va, vb] = [await liveValue(a.k1), await liveValue(b.k1)]
    noteCertificate('a split, first output', swapCertificate(splitFirst, 0), a.q, va)
    noteCertificate('a split, change', swapCertificate(splitFirst, 1), b.q, vb)
    const splitRetried = await swap(split)
    const reordered = await swap({k1s: [current], ps: [b.h, a.h], amounts: [minted - half]})
    const [va2, vb2] = [await liveValue(a.k1), await liveValue(b.k1)]

    // put the two halves back together, so the runner ends holding one note
    const merged = freshBearer()
    const mergeBody = await swap({k1s: [a.k1, b.k1], ps: [merged.h]})
    if (mergeBody.status === 'OK') {
      adopt(merged.k1)
      noteCertificate('a merge', swapCertificate(mergeBody, 0), merged.q, await liveValue(merged.k1))
    }

    assert(va2 === va && vb2 === vb, `a retried or reordered split changed its outputs: ${va}/${vb} -> ${va2}/${vb2}`)
    assert(
      splitRetried.status === 'OK',
      `a retried split is answered "${splitRetried.reason}" while both its outputs are live`
    )
    assert(
      Array.isArray(splitRetried.c) && splitRetried.c.length === 2,
      `a retried split answered c ${JSON.stringify(splitRetried.c)?.slice(0, 60)}, not one certificate per p`
    )
    assert(
      reordered.status === 'ERROR' && reordered.reason === 'already in use',
      `the same split with its p in another order answered ${JSON.stringify(reordered).slice(0, 120)} - it is no retry, and its p are outstanding: exactly "already in use"`
    )
    return 'a rotate replays byte for byte and respelt, so does a split, and a reordered split is "already in use"'
  })

  await report.check('refuses a replayed burn', async () => {
    const probes = [['the spend it was given', k1], ...(respell(k1) ? [['its full cw1', respell(k1)]] : [])]
    const reasons = []
    for (const [what, spend] of probes) {
      const fresh = freshBearer()
      const body = await swap({k1s: [spend], ps: [fresh.h]})
      if (body.status === 'OK') {
        adopt(fresh.k1)
        throw new Error(`a note burned earlier was spent again by ${what}`)
      }
      reasons.push(body.reason)
    }
    return reasons.join('; ')
  })

  // ---- script paths: one note, several ways to open it -------------------
  //
  // The value goes into a note of three leaves under an internal key the
  // grader holds:
  //
  //   0  OP_SHA256 <h> OP_EQUAL, leaf version 0xc0  - the way home
  //   1  the same shape at leaf version 0xc2        - an upgrade hook
  //   2  OP_SHA256 <h> OP_EQUAL OP_SUCCESS80        - another
  //
  // Consensus accepts leaves 1 and 2 unconditionally; LUD-25 has a mint
  // refuse both, since anyone who saw one could spend it. Each is in the
  // note's own tree, so its refusal proves a rule rather than an unknown
  // note. The time claims ride on leaf 0, whose script checks no time at
  // all: only the mint's own clock rules can refuse them. And whatever the
  // mint gets wrong, leaf 0 and then the key path bring the value home.
  let tree = null
  const assertTreeLive = async () => {
    const still = lookupOffered ? await lookupRef(tree.cp1) : await lookup(tree.home)
    assert(isLive(still), `the refusal burned the script-tree note anyway: ${whyNotLive(still)}`)
    assert(still.maxWithdrawable === tree.value, `the refusal changed the note's value: ${tree.value} -> ${still.maxWithdrawable}`)
  }
  // Brings the tree note's value home to a fresh bearer note by the first
  // of `ways` the mint accepts. Returns which, or null if none did.
  const leaveTree = async ways => {
    for (const [what, spend] of ways) {
      const home = freshBearer()
      const body = await swap({k1s: [spend], ps: [home.h]})
      if (body.status === 'OK') {
        adopt(home.k1)
        noteCertificate('the rotate out of the script tree', swapCertificate(body, 0), home.q, tree.value)
        tree = null
        return what
      }
    }
    return null
  }

  await report.check("a bearer note's full cw1 is the same spend as its preimage", async () => {
    const decoded = decodeSpend(current)
    if (!decoded?.preimage) throw soft('the note held here is not a bearer preimage, so it has no long form to compare')
    const cw1 = bearerSpend(decoded.preimage)
    const [short, long] = [await lookup(current), await lookup(cw1)]
    assert(short.status !== 'ERROR', `the preimage no longer opens the note: ${short.reason}`)
    assert(
      long.status !== 'ERROR',
      `refused the note's own full cw1 on the informational GET: ${long.reason} - LUD-25 makes the 64-hex preimage nothing but a short form of exactly this spend`
    )
    assert(long.maxWithdrawable === short.maxWithdrawable, `the note is worth ${long.maxWithdrawable} by its cw1 and ${short.maxWithdrawable} by its preimage`)
    assert(String(long.k1 ?? '').toLowerCase() === cw1, 'the informational GET by cw1 did not echo the cw1 it was queried with')

    // Spend it by the cw1, into the three-leaf tree.
    const internal = secp256k1.utils.randomSecretKey()
    const secrets = [randomBytes(32), randomBytes(32), randomBytes(32)]
    const built = scriptTree(schnorr.getPublicKey(internal), [
      {script: bearerLeaf(sha256(secrets[0])), version: 0xc0},
      {script: bearerLeaf(sha256(secrets[1])), version: 0xc2},
      {script: new Uint8Array([...bearerLeaf(sha256(secrets[2])), 0x50]), version: 0xc0}
    ])
    const cp1 = encodeCp1(built.outputKey)
    const body = await swap({k1s: [cw1], ps: [cp1]})
    assert(body.status === 'OK', `refused a rotate spent by the note's full cw1: ${body.reason}`)
    const home = built.spend(0, [secrets[0]])
    const q = bytesToHex(built.outputKey)
    tree = {
      cp1,
      q,
      value: short.maxWithdrawable,
      home,
      secrets,
      built,
      keyPath: keyPathSpend(tweakSecretKey(internal, built.tweak), domain)
    }
    adopt(home)
    noteCertificate('the rotate into the script tree', swapCertificate(body, 0), q, tree.value)

    const inTree = await lookup(home)
    if (inTree.status === 'ERROR') {
      const via = await leaveTree([
        ['the hashlock leaf', home],
        ['the key path', tree.keyPath]
      ])
      throw new Error(
        `credited the script-tree note but refused its own hashlock leaf, two levels down under an internal key: ${inTree.reason} - LUD-25 accepts every spend consensus does. ${via ? `The value came home by ${via}` : `The value is still at ${cp1}, spendable by ${home}`}`
      )
    }
    assert(inTree.maxWithdrawable === tree.value, `value changed going into the script tree: ${tree.value} -> ${inTree.maxWithdrawable}`)
    return 'answered as the preimage does, then spent it into a three-leaf script tree'
  })

  // A spend a mint must refuse, tried at the informational GET and at the
  // callback. The GET must refuse it too: LUD-25 has it verify the spend in
  // full.
  const refusedOnTree = (name, why, spendOf) =>
    report.check(name, async () => {
      if (!tree) throw soft('there is no script-tree note to probe - see the check above')
      const spend = spendOf(tree)
      const asked = await lookup(spend)
      const out = freshBearer()
      const body = await swap({k1s: [spend], ps: [out.h]})
      if (body.status === 'OK') {
        const lost = tree.value
        adopt(out.k1)
        noteCertificate('a rotate the mint should have refused', swapCertificate(body, 0), out.q, lost)
        tree = null
        throw new Error(`spent the note by ${why} - anyone who saw that spend could have taken the value`)
      }
      assert(
        asked.status === 'ERROR',
        `the callback refused ${why}, but the informational GET answered for it as though it opened the note - LUD-25 has that GET verify the spend in full`
      )
      await assertTreeLive()
      return body.reason
    })

  await refusedOnTree('refuses a leaf version other than 0xc0', 'a leaf at version 0xc2', t => t.built.spend(1, [t.secrets[1]]))
  await refusedOnTree('refuses a leaf carrying an OP_SUCCESS opcode', 'a leaf carrying OP_SUCCESS80', t => t.built.spend(2, [t.secrets[2]]))
  await refusedOnTree(
    'refuses a block-height locktime',
    'a spend claiming locktime 800000, a block height',
    t => t.built.spend(0, [t.secrets[0]], {locktime: 800_000, sequence: 0xfffffffe})
  )
  // Ten years out: well clear of any mint's clock skew, and still a u32.
  const future = Math.floor(Date.now() / 1000) + 10 * 365 * 24 * 3600
  await refusedOnTree(
    'refuses a locktime still in the future',
    `a spend claiming locktime ${future}, ten years from now`,
    t => t.built.spend(0, [t.secrets[0]], {locktime: future, sequence: 0xfffffffe})
  )
  await refusedOnTree(
    'refuses a block-count relative lock',
    'a spend claiming a relative lock of 6 blocks',
    t => t.built.spend(0, [t.secrets[0]], {sequence: 6})
  )
  // BIP-68's time flag with the largest count: 0xffff units of 512 s, some
  // 388 days from when the mint credited the note a moment ago.
  await refusedOnTree(
    'refuses a relative lock that has not yet run',
    'a spend claiming a relative lock of 0xffff 512-second units, not yet elapsed',
    t => t.built.spend(0, [t.secrets[0]], {sequence: (1 << 22) | 0xffff})
  )

  // The time rules refuse block heights and the future, nothing else. A
  // mint refusing every non-zero locktime passes all the probes above for
  // the wrong reason, so the way home claims one already past: 500000000,
  // the smallest value that is a Unix time (5 November 1985).
  await report.check('accepts a locktime already past', async () => {
    if (!tree) throw soft('there is no script-tree note to spend - see the checks above')
    const past = tree.built.spend(0, [tree.secrets[0]], {locktime: 500_000_000, sequence: 0xfffffffe})
    const asked = await lookup(past)
    const {cp1, home} = tree
    const first = 'its hashlock leaf, claiming locktime 500000000'
    const via = await leaveTree([
      [first, past],
      ['its hashlock leaf, claiming no time', tree.home],
      ['its key path', tree.keyPath]
    ])
    assert(via, `could not spend the script-tree note by any of its paths - the value is still at ${cp1}, spendable by ${home}`)
    assert(
      via === first,
      `refused a spend claiming locktime 500000000, a Unix time already past - LUD-25 refuses only block heights and the future. The value came home by ${via}`
    )
    assert(
      asked.status !== 'ERROR',
      `the callback took a spend claiming locktime 500000000, but the informational GET refused it: ${asked.reason}`
    )
    return `spent the script-tree note by ${first} (5 November 1985)`
  })

  // ---- key paths: a ck1 is bound to one mint -----------------------------
  //
  // A key-path note is x(sk·G) itself, untweaked, as a WALLET deriving its
  // notes from a seed makes them. Its ck1 signs the canonical transaction
  // whose prevout commits to the note URL's domain, so a signature one mint
  // has seen can never be replayed at another.
  let keyNote = null
  await report.check('credits a key-path note named by its cp1', async () => {
    const secretKey = secp256k1.utils.randomSecretKey()
    const pk = schnorr.getPublicKey(secretKey)
    const q = bytesToHex(pk)
    const before = await lookup(current)
    assert(isLive(before), `the note held here no longer opens: ${whyNotLive(before)}`)
    const body = await swap({k1s: [current], ps: [encodeCp1(pk)]})
    assert(body.status === 'OK', `refused a rotate into a cp1: ${body.reason} - LUD-25 has a SERVICE credit any cp1 it is given`)
    keyNote = {
      secretKey,
      q,
      value: before.maxWithdrawable,
      ck1: keyPathSpend(secretKey, domain),
      elsewhere: keyPathSpend(secretKey, 'other.invalid'),
      // the right key named, but signed by another key over another message
      forged: encodeCk1(pk, schnorr.sign(sha256(utf8ToBytes('not the sighash')), secp256k1.utils.randomSecretKey()))
    }
    adopt(keyNote.ck1)
    noteCertificate('the rotate into a key-path note', swapCertificate(body, 0), q, keyNote.value)
    return `rotated into cp1<${q.slice(0, 12)}...>`
  })

  await report.check('the informational GET refuses a spend that does not verify', async () => {
    if (!keyNote) throw soft('there is no key-path note to probe - see the check above')
    for (const [what, spend] of [
      ['a ck1 signed for another domain', keyNote.elsewhere],
      ['a ck1 whose signature is by another key', keyNote.forged]
    ]) {
      const body = await lookup(spend)
      assert(
        body.status === 'ERROR',
        `answered for ${what} as though it opened the note - LUD-25 has the informational GET verify the spend in full`
      )
    }
    return 'refused a ck1 signed for another domain and one signed by another key'
  })

  await report.check('refuses a ck1 bound to another domain', async () => {
    if (!keyNote) throw soft('there is no key-path note to probe - see the check above')
    const out = freshBearer()
    const body = await swap({k1s: [keyNote.elsewhere], ps: [out.h]})
    if (body.status === 'OK') {
      adopt(out.k1)
      noteCertificate('a rotate the mint should have refused', swapCertificate(body, 0), out.q, keyNote.value)
      keyNote = null
      throw new Error(`spent the note by a ck1 signed for other.invalid, not ${domain} - a signature any mint has seen can be replayed here`)
    }
    const still = await lookup(keyNote.ck1)
    assert(isLive(still), `the refusal burned the key-path note anyway: ${whyNotLive(still)}`)
    return body.reason
  })

  await report.check('spends a key-path note by a ck1 bound to its own domain', async () => {
    if (!keyNote) throw soft('there is no key-path note to spend - see the checks above')
    const byKey = await lookup(keyNote.ck1)
    const home = freshBearer()
    const body = await swap({k1s: [keyNote.ck1], ps: [home.h]})
    if (body.status === 'OK') {
      adopt(home.k1)
      noteCertificate('the rotate out of the key-path note', swapCertificate(body, 0), home.q, keyNote.value)
    } else {
      throw new Error(
        `refused a ck1 signed over the canonical spend transaction for ${domain}: ${body.reason}. The value is still at cp1<${keyNote.q}>, spendable by ${keyNote.ck1}`
      )
    }
    assert(byKey.status !== 'ERROR', `the callback took the ck1, but the informational GET refused it: ${byKey.reason}`)
    assert(byKey.maxWithdrawable === keyNote.value, `the key-path note is worth ${byKey.maxWithdrawable} by its ck1, not ${keyNote.value}`)
    assert(String(byKey.k1 ?? '').toLowerCase() === keyNote.ck1, 'the informational GET by ck1 did not echo the ck1 it was queried with')
    noteCertificate('the informational GET of the key-path note', infoCertificate(byKey), keyNote.q, byKey.maxWithdrawable)
    keyNote = null
    return `bound to ${domain}, and spent home to a bearer note`
  })

  // Every certificate the mint handed back, wherever it came from. A
  // certificate is only any use offline if it signs exactly (hex(Q),
  // value): one that does not is a wallet rejecting a good note, so it
  // fails.
  await report.check('every certificate verifies over the domain, hex(Q) and the note value', async () => {
    const present = certificates.filter(c => c.sig !== null)
    const wrong = []
    const signedBy = new Set()
    for (const c of present) {
      const verdict = judgeCertificate(c.sig, c.qHex, c.amountMsat)
      if (verdict.signedBy) signedBy.add(verdict.signedBy)
      else wrong.push(`${c.where}: ${verdict.problem}`)
    }
    assert(wrong.length === 0, wrong.join('; '))
    const missing = certificates.length - present.length
    if (missing > 0) {
      throw new Error(
        `${missing} of ${certificates.length} notes came back uncertified - a SERVICE MUST certify every outstanding note it answers for${present.length > 0 ? `; the ${present.length} certificates given all verify` : ''}`
      )
    }
    const keys = [...signedBy].map(key => (key === mintPubkey ? 'mintPubkey' : `previous key ${key.slice(0, 16)}...`))
    return `${present.length} certificates, every one over hex(Q) and the note's value, under ${keys.join(' and ') || 'nothing'}`
  })

  return {
    finalSecret: current,
    noteUrl: (() => {
      const u = new URL(url)
      u.searchParams.delete('c')
      u.searchParams.delete('amount')
      u.searchParams.set('k1', current)
      return u.toString()
    })()
  }
}
