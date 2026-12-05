// The grader grades itself: a compliant mock mint must pass clean, and a
// deliberately broken one must be caught. This is the local twin of CI's
// 'grader' job, so the pre-push gate runs what CI would have run - in
// process, no ports or log scraping.

import assert from 'node:assert/strict'
import {bech32} from '@scure/base'
import {sha256} from '@noble/hashes/sha2.js'
import {bytesToHex, hexToBytes, randomBytes} from '@noble/hashes/utils.js'
import {createMockMint} from '../mock-mint/index.mjs'
import {bearerNote, bearerSpend, encodeCp1} from '../runner/spend.mjs'
import {
  createReport,
  gradeBoundMint,
  gradeMint,
  gradeMintedValue,
  gradeNote,
  gradeRegistration
} from '../runner/index.mjs'
import {readFileSync} from 'node:fs'

const grade = async (mockOptions, {previousPubkeys, payPath, registeredAddress} = {}) => {
  const mint = await createMockMint(mockOptions)
  try {
    const k1 = bytesToHex(randomBytes(32))
    mint.state.creditNote(k1, 21_000)
    const report = createReport()
    const payUrl = payPath ? `${mint.url}${payPath}` : `${mint.url}/.well-known/lnurlp/mint`
    const pay = await gradeMint(payUrl, report, {registeredAddress: Boolean(registeredAddress)})
    const options = {}
    // What the CLI does: carry the keys the mint publishes into the note
    // checks, so a note issued before a signing-key rotation still
    // verifies. A caller can override to prove the acceptance is doing
    // work rather than waving everything through.
    const published = previousPubkeys ?? pay?.mintAddress?.previousPubkeys
    if (Array.isArray(published)) options.previousPubkeys = published
    const finished = await gradeNote(`${mint.url}/w?k1=${k1}&amount=21000`, report, options)
    // Where the value ended up, asked while the mock is still up: every
    // run, compliant or not, must end holding a spend of all of it.
    if (finished) report.final = await (await fetch(finished.noteUrl)).json()
    return report
  } finally {
    await mint.close()
  }
}

// The grader spends the note it is given and must bring every msat home,
// whatever the mint gets wrong. Each fixture here starts at 21000 msat, and
// swaps are free.
const conserved = (report, what) => {
  if (report.final?.maxWithdrawable !== 21_000) {
    die(`${what}: the grader ended holding ${JSON.stringify(report.final)} rather than a spend of all 21000 msat`)
  }
}

const statusOf = (report, name) => report.results.find(r => r.name === name)?.status
const detailOf = (report, name) => report.results.find(r => r.name === name)?.detail ?? ''
const die = message => {
  console.error(message)
  process.exit(1)
}

const good = await grade({})
if (good.failed > 0) {
  console.error('a COMPLIANT mint failed grading:')
  for (const r of good.results.filter(r => r.status === 'fail')) {
    console.error(`  FAIL ${r.name} - ${r.detail}`)
  }
  process.exit(1)
}
conserved(good, 'a compliant mint')
console.log(`ok   compliant mock passes (${good.results.length} checks), and the grader ends holding all 21000 msat`)

// A held melt must never look spent before settlement, and a failed melt
// restores the same value. Every lookup form observes the retained state:
// the spend, the note's hex h and its cp1. Since luds
// fd80cdd a pending or burned note answers worth 0, the callback answers
// "pending" or "already in use", and the melt's verify follows it to
// settled or Not found.
const lifecycleMint = await createMockMint({hashLookup: true, meltNeverSettles: true})
try {
  const k1 = bytesToHex(randomBytes(32))
  const h = bytesToHex(sha256(hexToBytes(k1)))
  const cp1 = encodeCp1(bearerNote(hexToBytes(h)).outputKey)
  lifecycleMint.state.creditNote(k1, 3000)
  const lookup = query => fetch(`${lifecycleMint.url}/w?${query}`).then(r => r.json())
  const get = url => fetch(url).then(r => r.json())
  const forms = [`p=${h}`, `p=${cp1}`, `k1=${k1}`, `k1=${bearerSpend(hexToBytes(k1))}`]
  for (const query of forms.slice(0, 2)) {
    const live = await lookup(query)
    assert.equal(live.maxWithdrawable, 3000)
    assert.equal('k1' in live, false)
  }
  const worthZero = body => {
    assert.equal(body.tag, 'withdrawRequest')
    assert.equal(body.minWithdrawable, 0)
    assert.equal(body.maxWithdrawable, 0)
    assert.equal('c' in body, false)
  }
  const melt = (pr = 'mock-invoice') => get(`${lifecycleMint.url}/w/cb?k1=${k1}&pr=${pr}`)
  const rotate = () =>
    fetch(`${lifecycleMint.url}/w/cb`, {
      method: 'POST',
      headers: {'content-type': 'application/x-www-form-urlencoded'},
      body: new URLSearchParams({k1, p: encodeCp1(bearerNote(randomBytes(32)).outputKey)}).toString()
    }).then(r => r.json())
  const first = await melt()
  assert.equal(first.status, 'OK')
  assert.match(first.verify, /\/verify\/[0-9a-f]{32}$/)
  assert.equal(first.verify.includes(h), false)
  assert.deepEqual(await melt(), first, 'a retried melt gets its original answer')
  for (const query of forms) worthZero(await lookup(query))
  assert.deepEqual(await rotate(), {status: 'ERROR', reason: 'pending'})
  assert.equal((await get(first.verify)).settled, false)
  lifecycleMint.state.failMelt(k1)
  assert.deepEqual(await get(first.verify), {status: 'ERROR', reason: 'Not found'})
  assert.equal((await lookup(`p=${cp1}`)).maxWithdrawable, 3000)
  const second = await melt()
  assert.equal(second.status, 'OK')
  assert.notEqual(second.verify, first.verify, 'a new melt gets a new verify')
  lifecycleMint.state.settleMelt(k1)
  const settled = await get(second.verify)
  assert.equal(settled.settled, true)
  assert.match(settled.preimage, /^[0-9a-f]{64}$/)
  for (const query of forms) worthZero(await lookup(query))
  assert.deepEqual(await rotate(), {status: 'ERROR', reason: 'already in use'})
  assert.deepEqual(await lookup(`p=${bytesToHex(randomBytes(32))}`), {status: 'ERROR', reason: 'unknown note'})
  assert.equal(lifecycleMint.state.noteState(k1), 'burned')
  console.log('ok   lookups by spend, h and cp1 follow live, pending, restored and spent states, and verify follows the melt')
} finally {
  await lifecycleMint.close()
}

// The other spelling of withdrawLink: the lnurlw:// scheme form. A WALLET
// still takes it, so it is no failure, but since luds fd80cdd withdrawLink
// is the https:// URL, so it is named as a soft finding.
const plain = await grade({withdrawLinkForm: 'lnurlw'})
if (plain.failed > 0) {
  console.error('a mint with an lnurlw:// withdrawLink failed grading:')
  for (const r of plain.results.filter(r => r.status === 'fail')) {
    console.error(`  FAIL ${r.name} - ${r.detail}`)
  }
  process.exit(1)
}
const forms = [good, plain].map(
  r => r.results.find(x => x.name.startsWith('advertises lnurlcash.withdrawLink')) ?? {}
)
if (!forms[0].detail?.includes('plain URL form') || forms[0].status !== 'pass' || !forms[1].detail?.includes('lnurlw:// form') || forms[1].status !== 'warn') {
  console.error(`the grader did not report the withdrawLink form: ${JSON.stringify(forms)}`)
  process.exit(1)
}
console.log('ok   an lnurlw:// withdrawLink passes with a soft finding, and both forms are named in the report')

const bad = await grade({echoWrongK1: true})
if (bad.failed === 0) {
  console.error('a mint echoing the wrong k1 PASSED - the grader is blind')
  process.exit(1)
}
console.log(`ok   broken mock caught (${bad.failed} failing check${bad.failed === 1 ? '' : 's'})`)

// The minted-value check: pay a mint invoice (via the test hooks - the mock
// invents its invoices), then hold the note to the credit the invoice
// quoted, or failing a quote to the fee formula.
const gradeMintFlow = async (mockOptions, {withCredit = true} = {}) => {
  const mint = await createMockMint({
    testHooks: true,
    baseFeeMsat: 1000,
    feePpm: 1000,
    ...mockOptions
  })
  try {
    const gross = 500_000
    const k1 = bytesToHex(randomBytes(32))
    const comment = bytesToHex(sha256(hexToBytes(k1)))
    const quote = await (
      await fetch(`${mint.url}/p/cb?amount=${gross}&comment=${comment}`)
    ).json()
    const paymentHash = mint.state.paymentHashOfVerify(quote.verify)
    await fetch(`${mint.url}/_test/settle?payment_hash=${paymentHash}`)
    const report = createReport()
    await gradeMintedValue(`${mint.url}/w?k1=${k1}`, report, {
      mintFee: {baseFeeMsat: 1000, feePpm: 1000},
      paidMsat: gross,
      credit: withCredit ? quote.lnurlcash?.credit : null
    })
    return report
  } finally {
    await mint.close()
  }
}

for (const withCredit of [true, false]) {
  const exact = await gradeMintFlow({}, {withCredit})
  if (exact.failed > 0) {
    die(`a formula-exact mint FAILED the minted-value check${withCredit ? ' against its quote' : ''}: ${exact.results.filter(r => r.status === 'fail').map(r => r.detail).join('; ')}`)
  }
}
console.log('ok   a formula-exact mint passes the minted-value check, quoted or not')

// Each way a credit falls short, and the reading that catches it.
for (const [options, withCredit, what] of [
  [{creditBelowQuote: 1}, true, 'a note credited a msat below its quote'],
  [{creditRoundedToSat: true}, false, 'a credit rounded down to whole satoshis'],
  [{extraFeeMsat: 1}, false, 'a msat withheld past the fee']
]) {
  const report = await gradeMintFlow(options, {withCredit})
  if (report.failed === 0) die(`${what} PASSED the minted-value check - it grades nothing`)
  console.log(`ok   ${what} caught`)
}

// Swaps are free and amounts whole msat (luds 9f2f8b5, 67fbf61); the fee
// algebra and the whole-satoshi rule that came before are caught.
const caughtBy = (report, name) =>
  report.results.some(r => r.status === 'fail' && r.name === name)
const SWAP_VALUE = 'a swap conserves value to the millisatoshi'
for (const [options, what] of [
  [{chargesSwapFees: true, baseFeeMsat: 1000}, 'a swap charging the old base fee'],
  [{refusesMsatAmounts: true}, 'a swap refusing an amount in whole millisatoshis']
]) {
  const report = await grade(options)
  if (!caughtBy(report, SWAP_VALUE)) die(`${what} was not caught: ${statusOf(report, SWAP_VALUE)} ${detailOf(report, SWAP_VALUE)}`)
  conserved(report, what)
  console.log(`ok   ${what} caught, and the note brought home`)
}

// A note with a msat remainder offers its melt from the value rounded down
// to whole sats (luds b071263); minWithdrawable equal to the value is caught.
const MIN_WITHDRAWABLE = 'offers a melt from the value rounded down to whole sats (minWithdrawable)'
for (const [options, pass, what] of [
  [{}, true, 'a 21500 msat note offering 21000 to 21500'],
  [{exactMinWithdrawable: true}, false, 'a 21500 msat note offering only 21500']
]) {
  const mint = await createMockMint(options)
  try {
    const k1 = bytesToHex(randomBytes(32))
    mint.state.creditNote(k1, 21_500)
    const report = createReport()
    await gradeNote(`${mint.url}/w?k1=${k1}`, report, {})
    const status = statusOf(report, MIN_WITHDRAWABLE)
    if ((status === 'pass') !== pass) die(`${what}: ${status} ${detailOf(report, MIN_WITHDRAWABLE)}`)
    if (pass && report.failed > 0) die(`${what} FAILED: ${report.results.filter(r => r.status === 'fail').map(r => `${r.name}: ${r.detail}`).join('; ')}`)
  } finally {
    await mint.close()
  }
  console.log(`ok   ${what} ${pass ? 'passes' : 'caught'}`)
}

const leaky = await grade({verifyLeaksEarly: true})
if (leaky.failed === 0) {
  console.error('a mint serving preimages before settlement PASSED - the grader is blind')
  process.exit(1)
}
console.log('ok   pre-settlement verify leak caught')

// ---- the optional extensions -------------------------------------------
//
// Mint info and liabilities are optional. Signing-key rotation is exercised
// here too, because old notes remain valid under published previous keys.

const MINT_INFO_CHECK = 'publishes a mint address (experimental, optional)'
const LIABILITIES_CHECK = 'publishes liabilities (optional)'
const SIGNATURE_CHECK = 'certifies a bearer output over hex(Q)'
const EVERY_CERTIFICATE = 'every certificate verifies over the domain, hex(Q) and the note value'

// a real npub, decoded rather than pattern-matched by the grader
const npub = bech32.encode('npub', bech32.toWords(new Uint8Array(32).fill(2)), 200)
const PREVIOUS_KEY = '3'.repeat(64)

const bare = await grade({})
if (statusOf(bare, LIABILITIES_CHECK) !== 'warn') {
  die(`a mint publishing no liabilities did not warn: ${statusOf(bare, LIABILITIES_CHECK)}`)
}
if (statusOf(bare, MINT_INFO_CHECK) !== 'pass') {
  die(`a mint publishing no info stopped passing the mint address check: ${detailOf(bare, MINT_INFO_CHECK)}`)
}
console.log('ok   a mint publishing none of the optional extensions is not graded down')

const dressed = await grade({
  name: 'Mock Mint',
  description: 'a mint that exists to be graded',
  contact: {nostr: npub, email: 'operator@example.com', url: 'https://mint.example/contact'},
  tosUrl: 'https://mint.example/terms',
  motd: 'fees change on the first',
  version: '0.2.0',
  previousPrivateKey: PREVIOUS_KEY,
  stats: true,
  baseFeeMsat: 1000,
  feePpm: 1000
})
if (dressed.failed > 0) {
  console.error('a mint publishing the optional extensions FAILED grading:')
  for (const r of dressed.results.filter(r => r.status === 'fail')) {
    console.error(`  FAIL ${r.name} - ${r.detail}`)
  }
  process.exit(1)
}
if (statusOf(dressed, MINT_INFO_CHECK) !== 'pass') {
  die(`well-formed mint info did not pass: ${detailOf(dressed, MINT_INFO_CHECK)}`)
}
for (const field of ['name', 'contact', 'tosUrl', 'motd', 'fees', 'previousPubkeys']) {
  if (!detailOf(dressed, MINT_INFO_CHECK).includes(field)) {
    die(`the report does not name the published ${field}: ${detailOf(dressed, MINT_INFO_CHECK)}`)
  }
}
if (statusOf(dressed, LIABILITIES_CHECK) !== 'pass') {
  die(`a well-covered mint's liabilities did not pass: ${detailOf(dressed, LIABILITIES_CHECK)}`)
}
if (!/coverage/.test(detailOf(dressed, LIABILITIES_CHECK))) {
  die(`the liabilities report does not name the coverage: ${detailOf(dressed, LIABILITIES_CHECK)}`)
}
console.log('ok   mint info and liabilities pass and are named in the report')

// A published field of the wrong shape is a warning, never a failure: it
// is worth saying out loud, because a wallet will try to render it.
const malformed = await grade({contact: {nostr: 'npub1notarealkey'}})
if (statusOf(malformed, MINT_INFO_CHECK) !== 'warn') {
  die(`a contact.nostr that is not an npub did not warn: ${statusOf(malformed, MINT_INFO_CHECK)}`)
}
if (malformed.failed > 0) die('a malformed optional field FAILED the grade - it must only warn')
console.log('ok   a malformed optional field warns and never fails')

// Under-coverage is the operator's business to disclose. A mint that
// publishes an uncomfortable number is behaving better than one that
// publishes nothing, so it warns.
const thin = await grade({stats: true, localBalanceMsat: 1})
if (statusOf(thin, LIABILITIES_CHECK) !== 'warn') {
  die(`an under-covered mint did not warn: ${statusOf(thin, LIABILITIES_CHECK)}`)
}
if (thin.failed > 0) die('an under-covered mint FAILED the grade - it must only warn')
console.log('ok   an under-covered mint warns and never fails')

// A mint whose advertisement has rotated ahead of its signer: notes come
// out under the old key, which the mint still publishes.
const rotated = await grade({previousPrivateKey: PREVIOUS_KEY, signWithPreviousKey: true})
if (rotated.failed > 0) {
  console.error('a mint signing under a published previous key FAILED grading:')
  for (const r of rotated.results.filter(r => r.status === 'fail')) {
    console.error(`  FAIL ${r.name} - ${r.detail}`)
  }
  process.exit(1)
}
if (!/previous signing key/.test(detailOf(rotated, SIGNATURE_CHECK))) {
  die(`the report does not say the note was signed under a previous key: ${detailOf(rotated, SIGNATURE_CHECK)}`)
}
console.log('ok   a signature under a published previous key is accepted, and named as one')

// ... and the acceptance has to be doing work. The same mint, graded
// without the keys it publishes, must be caught.
const unpublished = await grade(
  {previousPrivateKey: PREVIOUS_KEY, signWithPreviousKey: true},
  {previousPubkeys: []}
)
if (statusOf(unpublished, SIGNATURE_CHECK) !== 'fail') {
  die('a signature under a key the mint never published PASSED - the grader is blind')
}
console.log('ok   a signature under an unpublished key still caught')

// Certifying is a MUST since luds fd80cdd: a mint issuing no certificates
// fails, and still gives the grader its value back.
const unsigned = await grade({signatures: false})
for (const name of [SIGNATURE_CHECK, EVERY_CERTIFICATE]) {
  if (statusOf(unsigned, name) !== 'fail' || !/MUST/.test(detailOf(unsigned, name))) {
    die(`an uncertified output did not fail "${name}": ${statusOf(unsigned, name)} ${detailOf(unsigned, name)}`)
  }
}
conserved(unsigned, 'a mint issuing no certificates')
console.log('ok   a mint issuing no certificates fails')



// The key path, which the compliant mock serves: a cp1 is credited, a ck1
// bound to its domain spends it, and the certificates cover it too.
for (const name of [
  'credits a key-path note named by its cp1',
  'spends a key-path note by a ck1 bound to its own domain',
  EVERY_CERTIFICATE
]) {
  if (statusOf(good, name) !== 'pass') die(`the compliant mock did not pass "${name}": ${detailOf(good, name)}`)
}
console.log('ok   the compliant mock credits and spends a key-path note, certified throughout')

// ---- the retried mutation ----------------------------------------------
//
// A rotate, split or merge is a GET, and a dropped connection makes an
// HTTP stack send the byte-identical request again. The SERVICE must return
// its original success rather than classifying the retry as a double spend.

const RETRY_CHECK = 'replays a retried swap rather than refusing it'
const REPLAYED_BURN = 'refuses a replayed burn'

const refusing = await grade({retriedMutation: 'refuse', baseFeeMsat: 1000, feePpm: 1000})
if (statusOf(refusing, RETRY_CHECK) !== 'fail') {
  die(`a mint refusing a retried mutation did not fail: ${statusOf(refusing, RETRY_CHECK)}`)
}
// The combined live check stops at the first mandatory failure, so rotate
// is the independently observable shape on this refusal fixture.
if (!detailOf(refusing, RETRY_CHECK).includes('rotate')) {
  die(`the retry report does not mention the retried rotate: ${detailOf(refusing, RETRY_CHECK)}`)
}
if (statusOf(refusing, REPLAYED_BURN) !== 'pass') {
  die(`the replayed-burn check stopped passing: ${detailOf(refusing, REPLAYED_BURN)}`)
}
console.log('ok   a mint refusing a mandatory mutation replay fails without opening a double spend')

const replaying = await grade({retriedMutation: 'replay', baseFeeMsat: 1000, feePpm: 1000})
if (replaying.failed > 0) {
  console.error('a mint replaying a retried mutation FAILED grading:')
  for (const r of replaying.results.filter(r => r.status === 'fail')) {
    console.error(`  FAIL ${r.name} - ${r.detail}`)
  }
  process.exit(1)
}
if (statusOf(replaying, RETRY_CHECK) !== 'pass') {
  die(`a mint replaying a retried mutation did not pass: ${detailOf(replaying, RETRY_CHECK)}`)
}
// The replay must not have become a way to spend a burned note twice: the
// existing double-spend check sends a burned input with a FRESH output
// hash, which is a different request and must still be refused.
if (statusOf(replaying, REPLAYED_BURN) !== 'pass') {
  die(`replaying retries opened a double-spend: ${detailOf(replaying, REPLAYED_BURN)}`)
}
conserved(replaying, 'a fee-advertising mint')
if (!/respelt/.test(detailOf(replaying, RETRY_CHECK))) {
  die(`the retry report does not say respelt retries were tried: ${detailOf(replaying, RETRY_CHECK)}`)
}
console.log('ok   a mint replaying a retried mutation passes, respelt too, and a real double-spend is still refused')

// ---- naming the note you are buying ------------------------------------
//
// A wallet MUST name the output hash in the LUD-12 comment, so the payment
// preimage never becomes the money. `mintToHash` remains an optional,
// additive spelling, but it never replaces the mandatory comment.

const MINT_TO_HASH_CHECK = 'requires comment-bound minting and honours the mintToHash extension'
const BOUND_CHECK = 'a bound mint credits the hash the wallet named (optional)'

if (statusOf(bare, MINT_TO_HASH_CHECK) !== 'pass') {
  die(`the conforming default did not require comment-bound minting: ${statusOf(bare, MINT_TO_HASH_CHECK)}`)
}
if (bare.failed > 0) die('the conforming default failed comment-bound minting')
console.log('ok   the default mock requires comment-bound minting')

const noCommentCapability = await grade({commentAllowed: false})
if (statusOf(noCommentCapability, MINT_TO_HASH_CHECK) !== 'fail') {
  die(`a mint missing commentAllowed did not fail: ${statusOf(noCommentCapability, MINT_TO_HASH_CHECK)}`)
}
console.log('ok   a mint that cannot accept the mandatory comment fails')

// LUD-26: a registered Lightning Address is not a mint payLink. It mints
// into its share's next unused key, so it MUST NOT set commentAllowed and
// takes a plain LUD-16 payment. Graded as a payLink it fails, which is
// what keeps --address from being cosmetic.
const ADDRESS_PATH = '/.well-known/lnurlp/alice'
const addressUngraded = await grade({registeredAddress: true}, {payPath: ADDRESS_PATH})
if (statusOf(addressUngraded, MINT_TO_HASH_CHECK) !== 'fail') {
  die(
    `a registered address graded as a mint payLink did not fail: ${statusOf(addressUngraded, MINT_TO_HASH_CHECK)}`
  )
}
console.log('ok   a registered address graded as a payLink fails, so the flag is not cosmetic')

const address = await grade({registeredAddress: true}, {payPath: ADDRESS_PATH, registeredAddress: true})
if (address.failed > 0) {
  die(`a registered address FAILED the grade: ${address.results.filter(r => r.status === 'fail').map(r => `${r.name} - ${r.detail}`).join('; ')}`)
}
for (const name of ['a Lightning Address sets no commentAllowed (LUD-26)', 'a +tag pays the same Lightning Address (LUD-26)']) {
  if (statusOf(address, name) !== 'pass') die(`a registered address did not pass ${name}: ${detailOf(address, name)}`)
}
conserved(address, 'a registered address')
console.log('ok   a registered address passes under --address')

// Each LUD-26 address rule, broken on its own, and the check that names it.
for (const [options, check, status, what] of [
  [{addressCommentAllowed: true}, 'a Lightning Address sets no commentAllowed (LUD-26)', 'fail', 'an address setting commentAllowed'],
  [{plusTagUnknown: true}, 'a +tag pays the same Lightning Address (LUD-26)', 'fail', 'an address refusing a +tag'],
  [{addressFeesDiffer: true, baseFeeMsat: 1000}, "a Lightning Address carries mint@'s lnurlcash object (LUD-26)", 'fail', "an address advertising other fees than mint@'s"],
  [{addressHint: true}, "publishes no watch-only key for the address's share", 'warn', 'an address publishing its cx1 as text/cpub']
]) {
  const report = await grade({registeredAddress: true, ...options}, {payPath: ADDRESS_PATH, registeredAddress: true})
  if (statusOf(report, check) !== status) die(`${what} was not caught: ${statusOf(report, check)} - ${detailOf(report, check)}`)
  console.log(`ok   ${what} caught`)
}

// The mock credits an address as LUD-26 says: BIP-32 CKDpub from the
// share's cx1, picked at settlement, skipping an index already in use. Its
// fixture is luds' own share, so the notes it credits are luds' own Qs.
{
  const share = JSON.parse(readFileSync(new URL('./luds/26-vectors.json', import.meta.url), 'utf8')).derivation[1].accounts[0].shareable[0]
  const mint = await createMockMint({registeredAddress: true})
  try {
    const pay = async () => {
      const body = await (await fetch(`${mint.url}/p/cb/alice?amount=5000`)).json()
      assert.equal(typeof body.pr, 'string', `the address issued no invoice: ${JSON.stringify(body)}`)
      return [...mint.state.invoices].find(([, invoice]) => invoice.pr === body.pr)[0]
    }
    const first = await pay()
    const second = await pay()
    assert.equal(mint.state.notes.size, 0, 'an address credited a note before its invoice settled')
    // Settled out of order: the index belongs to settlement, not the quote.
    assert.equal(mint.state.settle(second).creditedTo, share.notes[0].Q, 'the first settlement did not land at note 0')
    // A note already outstanding at the next index is skipped.
    mint.state.creditOutput(encodeCp1(hexToBytes(share.notes[1].Q)), 1000)
    const skipped = mint.state.settle(first).creditedTo
    assert(
      skipped !== share.notes[0].Q && skipped !== share.notes[1].Q && mint.state.notes.get(skipped)?.amountMsat === 5000,
      'an index already outstanding was credited over'
    )
  } finally {
    await mint.close()
  }
  console.log("ok   the mock credits an address at luds' own share notes, picked at settlement, skipping one in use")
}

// LUD-26 registration: register, refuse, update, unregister. Mutating, so
// a fresh mock per case.
const registration = async options => {
  const mint = await createMockMint(options)
  try {
    const report = createReport()
    await gradeRegistration(`${mint.url}/.well-known/lnurlp/mint`, report)
    return report
  } finally {
    await mint.close()
  }
}
const registered = await registration({})
if (registered.failed > 0 || registered.results.some(r => r.status !== 'pass')) {
  die(`a compliant mint did not pass registration clean: ${registered.results.filter(r => r.status !== 'pass').map(r => `${r.status} ${r.name} - ${r.detail}`).join('; ')}`)
}
console.log(`ok   a compliant mint passes registration clean (${registered.results.length} checks)`)

const feeHeld = await registration({addressFeeMsat: 21000, baseFeeMsat: 1000, feePpm: 10})
if (feeHeld.failed > 0) {
  die(`a mint charging an address fee failed: ${feeHeld.results.filter(r => r.status === 'fail').map(r => `${r.name} - ${r.detail}`).join('; ')}`)
}
if (!/held on an address fee of 21000 msat/.test(detailOf(feeHeld, 'registers a username with a valid proof (LUD-26)'))) {
  die(`the fee-held registration was not named: ${detailOf(feeHeld, 'registers a username with a valid proof (LUD-26)')}`)
}
if (statusOf(feeHeld, 'unregisters with the key on file, and answers a repeat "unknown user" (LUD-26)') !== 'skip') {
  die('a registration held on an unpaid fee was graded as if published')
}
console.log('ok   a mint charging an address fee passes, and the unpaid half is skipped and named')

for (const [options, check, what] of [
  [{addressFeeMsat: 21000, publishesUnpaidAddress: true}, 'publishes no address before its fee settles (LUD-26)', 'an address published before its fee settles'],
  [{registrationUnverified: true}, 'refuses a registration proof that does not bind its key, domain and cx1', 'a registration that verifies nothing'],
  [{legacyProofs: true}, 'refuses a registration proof that does not bind its key, domain and cx1', 'a registration proof over sha256, not the tagged hash'],
  [{refusesRegistrationRetry: true}, 'answers a repeated registration as a retry (LUD-26)', 'a repeated registration refused'],
  [{noCx1Check: true}, 'answers the cx1 check of a share it never saw "unknown cx1" (LUD-26)', 'no cx1 check'],
  [{acceptsShareKeyComments: true}, "refuses a mint comment naming the share's next keys (LUD-26)", "a mint comment naming a share's next key accepted"],
  [{underscoreMint: false}, 'serves the mint payRequest at mint@ and _@ (LUD-26)', 'no mint payRequest at _@'],
  [{overwritesRegistration: true}, 'refuses a second registration of a taken username (LUD-26)', 'a POST overwriting a registration'],
  [{reusesCx1: true}, 'refuses a cx1 it has accepted before (LUD-26)', 'a cx1 registered twice'],
  [{reusesCx1: 'byCx1'}, 'refuses a cx1 it has accepted before (LUD-26)', 'a cx1 rule comparing strings, not x(P)'],
  [{reusesCx1: 'afterUnregister'}, 'moves a username to a new cx1 with a PUT, and replays its retry (LUD-26)', 'a cx1 forgotten once off file'],
  [{acceptsReservedUsernames: true}, 'refuses the usernames mint, _ and any outside a-z0-9-_. (LUD-26)', 'a reserved username registered'],
  [{updateChecksOnly: 'sig'}, 'refuses an update without both proofs (LUD-26)', 'an update checking sig alone'],
  [{updateChecksOnly: 'newsig'}, 'refuses an update without both proofs (LUD-26)', 'an update checking newsig alone'],
  [{unregisterUnverified: true}, 'refuses an unregister not signed by the key on file (LUD-26)', 'an unregister that verifies nothing'],
  [{registrationReasons: 'other'}, 'answers "unknown user" for a free username (LUD-26)', "refusals other than LUD-26's exact reasons"],
  [{noMutationCors: true}, 'answers every POST, PUT and DELETE with CORS (LUD-26)', 'mutations answered without CORS'],
  [{noPreflight: true}, 'answers the CORS preflight a PUT or DELETE needs (LUD-26)', 'a refused preflight']
]) {
  const report = await registration(options)
  if (statusOf(report, check) !== 'fail') die(`${what} was not caught: ${statusOf(report, check)} - ${detailOf(report, check)}`)
  console.log(`ok   ${what} caught`)
}

const binding = await grade({mintToHash: true})
if (binding.failed > 0) {
  console.error('a mint offering mintToHash FAILED grading:')
  for (const r of binding.results.filter(r => r.status === 'fail')) {
    console.error(`  FAIL ${r.name} - ${r.detail}`)
  }
  process.exit(1)
}
if (statusOf(binding, MINT_TO_HASH_CHECK) !== 'pass') {
  die(`a mint honouring mintToHash did not pass: ${detailOf(binding, MINT_TO_HASH_CHECK)}`)
}
for (const where of ['the payRequest', 'the mint address', 'the quote itself']) {
  if (!detailOf(binding, MINT_TO_HASH_CHECK).includes(where)) {
    die(`the report does not name ${where} as claiming it: ${detailOf(binding, MINT_TO_HASH_CHECK)}`)
  }
}
console.log('ok   a mint offering mintToHash passes, and the report names all three claims')

// A malformed h must be refused before an invoice exists, or a wallet pays
// for a quote the mint was always going to reject and the mint keeps the
// sats. That is damage, so it fails rather than warns.
const sloppy = await grade({mintToHash: true, mintToHashAcceptsMalformedH: true})
if (!caughtBy(sloppy, MINT_TO_HASH_CHECK)) {
  die('a mint invoicing a malformed h PASSED - the grader is blind')
}
console.log('ok   an invoice issued for a malformed h caught')

// The capability is claimed in three places - the payRequest, the mint
// address document and the quote's own response - and they must agree.
// None of the disagreements loses anyone money on its own, so each is
// named rather than failed, but the grader has to notice all three.

const disagreement = async (places, wanted) => {
  const report = await grade({mintToHash: true, mintToHashAdvertisedOn: places})
  if (statusOf(report, MINT_TO_HASH_CHECK) !== 'warn') {
    die(
      `a mint claiming mintToHash only on ${places} did not warn: ${statusOf(report, MINT_TO_HASH_CHECK)}`
    )
  }
  if (report.failed > 0) {
    die(`a mint claiming mintToHash only on ${places} FAILED - a disagreement is named, never failed`)
  }
  const detail = detailOf(report, MINT_TO_HASH_CHECK)
  if (!wanted.test(detail)) die(`the report does not name the disagreement: ${detail}`)
  return detail
}

await disagreement('payRequest,mintAddress', /no mintToHash in the response/)
console.log('ok   a mint that binds without confirming on the quote warns and names it')

// A mint that echoes on the quote and advertises nowhere is still
// claiming the capability, so the grader must engage rather than report
// it unimplemented.
await disagreement('quote', /does not advertise it on the payRequest/)
console.log('ok   a mint echoing on the quote alone is graded, not written off as unimplemented')

await disagreement('payRequest,quote', /mint address document does not/)
console.log('ok   a mint address that contradicts the payRequest warns and names it')

// Two quotes against one output id: its Q is pending once the first exists,
// and the second is refused as exactly "pending" (luds 4c4719b); a retry of
// the first gets the first invoice.
for (const [options, what] of [
  [{mintToHash: true, mintToHashAcceptsUsedH: true}, 'a second quote against one output id'],
  [{pendingQuote: 'issued'}, 'a second invoice for a pending Q'],
  [{quoteRetry: 'fresh'}, 'a retried mint request answered with a new invoice']
]) {
  const report = await grade(options)
  if (!caughtBy(report, MINT_TO_HASH_CHECK)) die(`${what} was not caught: ${statusOf(report, MINT_TO_HASH_CHECK)} ${detailOf(report, MINT_TO_HASH_CHECK)}`)
  console.log(`ok   ${what} caught`)
}

// ---- the same capability, spelt the way LUD-25 actually spells it ------
//
// `comment = hex(sha256(secret))` (LUD-12), advertised as commentAllowed
// >= 64. A suite that knows only `mintToHash` reports a mint naming notes
// in this spelling as offering nothing, which tells a wallet author the
// safe mint is the unsafe one.

const byComment = await grade({commentAllowed: 64})
if (statusOf(byComment, MINT_TO_HASH_CHECK) !== 'pass') {
  die(`a mint naming outputs by LUD-12 comment did not pass: ${detailOf(byComment, MINT_TO_HASH_CHECK)}`)
}
if (!/named by comment/.test(detailOf(byComment, MINT_TO_HASH_CHECK))) {
  die(`the report does not say which spelling was used: ${detailOf(byComment, MINT_TO_HASH_CHECK)}`)
}
if (byComment.failed > 0) die('a mint naming outputs by comment FAILED the grade')
console.log('ok   a mint naming outputs by LUD-12 comment passes, and the report names the spelling')

// commentAllowed under 64 cannot carry a hex-encoded 32-byte hash and
// therefore cannot mint under the current draft.
const shortComment = await grade({commentAllowed: 32})
if (statusOf(shortComment, MINT_TO_HASH_CHECK) !== 'fail') {
  die(`commentAllowed of 32 did not fail minting: ${statusOf(shortComment, MINT_TO_HASH_CHECK)}`)
}
console.log('ok   a commentAllowed too short to hold a hash fails')

// Current LUD-25 requires a mint advertising comment protection to refuse a missing or malformed
// comment, not fall back to keying the note by the payment preimage: a
// preimage-keyed note is only as safe as every routing hop's honesty, and a
// funding source that settles without a preimage at all (Spark) cannot mint
// one. Refusing is now the compliant answer.
const refusesText = await grade({commentAllowed: 64})
if (statusOf(refusesText, MINT_TO_HASH_CHECK) !== 'pass') {
  die(`a mint refusing an unnamed mint did not pass: ${detailOf(refusesText, MINT_TO_HASH_CHECK)}`)
}
console.log('ok   a mint requiring comment protection passes')

// And the inverse is now the failure: a mint that quietly issues a
// preimage-keyed note for a quote nobody named.
const fallsBack = await grade({commentAllowed: 64, commentFallsBack: true})
if (statusOf(fallsBack, MINT_TO_HASH_CHECK) !== 'fail') {
  die(`a mint falling back to a preimage-keyed note did not fail: ${statusOf(fallsBack, MINT_TO_HASH_CHECK)}`)
}
console.log('ok   a mint falling back to a preimage-keyed note caught')

// Both spellings at once, which is what a mint that shipped mintToHash
// first and then adopted the draft looks like.
const bothSpellings = await grade({mintToHash: true, commentAllowed: 64})
if (statusOf(bothSpellings, MINT_TO_HASH_CHECK) !== 'pass') {
  die(`a mint offering both spellings did not pass: ${detailOf(bothSpellings, MINT_TO_HASH_CHECK)}`)
}
if (!/named by h and comment/.test(detailOf(bothSpellings, MINT_TO_HASH_CHECK))) {
  die(`the report does not name both spellings: ${detailOf(bothSpellings, MINT_TO_HASH_CHECK)}`)
}
console.log('ok   a mint offering both spellings is probed in both, each with its own hash')

// ---- the paid half -----------------------------------------------------
//
// Whether the note really landed at the hash the wallet named, and whether
// the preimage still opens it, can only be answered after a settlement.
// The mock invents its invoices, so the test hooks settle one.

const gradeBound = async (mockOptions = {}) => {
  const mint = await createMockMint({testHooks: true, mintToHash: true, ...mockOptions})
  try {
    const secret = bytesToHex(randomBytes(32))
    const h = bytesToHex(sha256(hexToBytes(secret)))
    const quote = await (
      await fetch(`${mint.url}/p/cb?amount=21000&comment=${h}&h=${h}`)
    ).json()
    if (quote.status === 'ERROR') die(`the mock refused a well-formed h: ${quote.reason}`)
    const paymentHash = mint.state.paymentHashOfVerify(quote.verify)
    await fetch(`${mint.url}/_test/settle?payment_hash=${paymentHash}`)
    const preimage = mint.state.invoices.get(paymentHash).preimage
    const report = createReport()
    await gradeBoundMint(`${mint.url}/w?k1=${secret}`, report, {
      preimage,
      payCallback: `${mint.url}/p/cb`
    })
    return report
  } finally {
    await mint.close()
  }
}

const bound = await gradeBound()
if (bound.failed > 0) {
  console.error('a mint crediting the note at the hash the wallet named FAILED:')
  for (const r of bound.results.filter(r => r.status === 'fail')) {
    console.error(`  FAIL ${r.name} - ${r.detail}`)
  }
  process.exit(1)
}
if (!/preimage opens nothing/.test(detailOf(bound, BOUND_CHECK))) {
  die(`the report does not say the preimage opens nothing: ${detailOf(bound, BOUND_CHECK)}`)
}
console.log('ok   a bound mint credits the wallet\'s own hash, and the preimage opens nothing')

// The optional sealed-signer receipt is additive: off on the baseline mock,
// and when enabled it commits before payment but signs only after settlement.
{
  const mint = await createMockMint({
    testHooks: true,
    mintToHash: true,
    mintReceipt: true
  })
  try {
    const payRequest = await (await fetch(`${mint.url}/.well-known/lnurlp/mint`)).json()
    if (payRequest.mintToHash !== true || payRequest.lnurlcash?.mintPubkey !== mint.state.pubkey) {
      die('the receipt mock did not publish its verification key before payment')
    }
    const secret = bytesToHex(randomBytes(32))
    const h = bytesToHex(sha256(hexToBytes(secret)))
    const quote = await (
      await fetch(`${mint.url}/p/cb?amount=21000&comment=${h}&h=${h}`)
    ).json()
    if (quote.mintToHash !== true || quote.mint?.h !== h || quote.mint?.amount !== quote.lnurlcash?.credit) {
      die('the receipt mock did not commit the bound quote before payment')
    }
    if (quote.mint.sig !== undefined) die('the receipt mock signed an unpaid quote')
    const pending = await (await fetch(quote.verify)).json()
    if (pending.settled !== false || pending.mint?.sig !== undefined) {
      die('the receipt mock signed before settlement')
    }
    const paymentHash = mint.state.paymentHashOfVerify(quote.verify)
    await fetch(`${mint.url}/_test/settle?payment_hash=${paymentHash}`)
    const settled = await (await fetch(quote.verify)).json()
    if (
      settled.settled !== true ||
      settled.pr !== quote.pr ||
      settled.mint?.h !== quote.mint.h ||
      settled.mint?.amount !== quote.mint.amount ||
      typeof settled.mint?.sig !== 'string'
    ) {
      die('the receipt mock did not bind and sign the settled response')
    }
  } finally {
    await mint.close()
  }
}
console.log('ok   optional bound receipt commits before payment and signs only after settlement')

// A claimed extension must not ignore a disagreement between h and the
// mandatory comment. Accepting it leaves two different output commitments
// on one paid quote.
const lying = await grade({mintToHash: true, mintToHashIgnoresH: true})
if (!caughtBy(lying, MINT_TO_HASH_CHECK)) {
  die('a mint accepting mismatched h and comment PASSED - the grader is blind')
}
console.log('ok   a mint accepting mismatched h and comment caught')

// And the id a settled note occupies must not be sellable as a fresh
// quote: the payer would be buying a note somebody else can already spend.
const resold = await gradeBound({mintToHashAcceptsUsedH: true})
if (!caughtBy(resold, BOUND_CHECK)) {
  die('a mint selling a quote against a live note id PASSED - the grader is blind')
}
console.log('ok   a quote sold against a live note id caught')

// Not a grade, a description. Hex is case-insensitive, so the two
// spellings of one hash are one output: a WALLET MUST send lowercase, and
// a SERVICE SHOULD normalise before comparing rather than key the string
// it was handed, which would file the note where the wallet never looks.
// Nothing probes a live mint for this - a mint that refuses upper case
// outright is strict rather than wrong - but the mock is one of this
// repo's three descriptions of the feature and has to agree with the
// vector.
{
  const mint = await createMockMint({mintToHash: true, testHooks: true})
  try {
    const secret = bytesToHex(randomBytes(32))
    const h = bytesToHex(sha256(hexToBytes(secret)))
    const quote = await (
      await fetch(
        `${mint.url}/p/cb?amount=21000&comment=${h.toUpperCase()}&h=${h.toUpperCase()}`
      )
    ).json()
    if (quote.status === 'ERROR') die(`the mock refused an upper-case h: ${quote.reason}`)
    if (quote.mintToHash !== true) die('an upper-case h was taken without the quote saying it was bound')
    const paymentHash = mint.state.paymentHashOfVerify(quote.verify)
    await fetch(`${mint.url}/_test/settle?payment_hash=${paymentHash}`)
    const note = await (await fetch(`${mint.url}/w?k1=${secret}`)).json()
    if (note.status === 'ERROR') {
      die(`an upper-case h filed the note somewhere the wallet cannot reach it: ${note.reason}`)
    }
    if (note.maxWithdrawable !== 21000) die(`the note is worth ${note.maxWithdrawable}`)
    // ...and the lowercase spelling is now the same taken id, not a free one
    const twin = await (
      await fetch(`${mint.url}/p/cb?amount=21000&comment=${h}&h=${h}`)
    ).json()
    if (twin.status !== 'ERROR') {
      die('the lowercase spelling of a bound hash was sold again - the two spellings are being read as two outputs')
    }
  } finally {
    await mint.close()
  }
}
console.log('ok   the two spellings of one output hash name one note')

// ---- Checking a note without exposing it ----
//
// LUD-25 has a SERVICE answer the informational GET by `?p=` - a cp1, or a
// bearer note's hex h - so a wallet can look a note up without putting its
// spend in a query string every proxy between it and the mint will log. A
// MUST since the draft renamed `h` to `p`, so a mint not offering it fails;
// and one that offers it wrongly must be caught, because a wallet asking by
// p is trusting the answer.
const LOOKUP_CHECK = 'answers a note lookup by p without the spend'
const SPENT_CHECK = 'reports a spent note distinguishably from an unknown one'

const silentOnLookup = await grade({hashLookup: false})
if (!caughtBy(silentOnLookup, LOOKUP_CHECK)) {
  die('a mint refusing every lookup by p PASSED - LUD-25 makes it a MUST')
}
conserved(silentOnLookup, 'a mint refusing lookups by p')

const byLookup = await grade({hashLookup: true})
if (byLookup.failed > 0) {
  for (const r of byLookup.results.filter(r => r.status === 'fail')) {
    console.error(`  FAIL ${r.name} - ${r.detail}`)
  }
  die('a mint answering by p correctly FAILED grading')
}
// Both spellings are asked for: the cp1 every note has, and the hex h of a
// bearer note.
if (!/by cp1 and by hex h/.test(detailOf(byLookup, LOOKUP_CHECK))) {
  die(`a compliant lookup was not graded in both spellings: ${detailOf(byLookup, LOOKUP_CHECK)}`)
}
console.log('ok   a mint answering a lookup by cp1 and by hex h passes, and one refusing it fails')

// The response carries no k1. A wallet querying by p already holds the
// spend - the field buys nothing, and a mint that fills it in is putting
// the note back on the wire the lookup existed to keep it off.
const leaks = await grade({hashLookup: 'echoesK1'})
if (!caughtBy(leaks, LOOKUP_CHECK)) {
  die('a mint echoing a k1 back on a lookup by p PASSED - the grader is blind')
}
console.log('ok   a lookup by p that echoes a k1 caught')

// A note it never registered must get the answer an unknown k1 gets. A mint
// answering anyway tells a wallet a note exists where none does.
const invents = await grade({hashLookup: 'answersUnknown'})
if (!caughtBy(invents, LOOKUP_CHECK)) {
  die('a mint answering for a note it never registered PASSED - the grader is blind')
}
console.log('ok   a lookup by p that answers for an unregistered note caught')

const hidesSpent = await grade({hashLookup: 'hidesSpent'})
if (!caughtBy(hidesSpent, SPENT_CHECK)) {
  die('a lookup hiding a spent note as unknown PASSED - the grader is blind')
}
console.log('ok   a lookup by p hiding a retained spent note caught')

// Before luds 92abbb3 a mint could word the answer for a burned note as it
// liked; a recovery scan now counts only "already in use" as a used index.
const oldWording = await grade({burnedReason: 'Note already spent.'})
if (!caughtBy(oldWording, SPENT_CHECK)) {
  die('a burned note answered "Note already spent." PASSED - LUD-25 fixes it as "already in use"')
}
console.log('ok   a burned note answered in the old wording caught')

const acceptsBoth = await grade({hashLookup: 'acceptsBoth'})
if (!caughtBy(acceptsBoth, LOOKUP_CHECK)) {
  die('a lookup accepting both k1 and p PASSED - the grader is blind')
}
console.log('ok   a lookup accepting both k1 and p caught')

// ---- the unified taproot model -----------------------------------------
//
// Every note is a taproot output key Q (luds 6e865b1). Each rule below is
// one a mint could plausibly skip, and each must be caught by its own
// check - with the grader still bringing every msat home, since a mint
// that gets a spending rule wrong is exactly the mint that would lose the
// note under grade.
const taproot = [
  [{leafVersionUnchecked: true}, ['refuses a leaf version other than 0xc0'], 'a leaf at version 0xc2 accepted'],
  [{opSuccessUnchecked: true}, ['refuses a leaf carrying an OP_SUCCESS opcode'], 'an OP_SUCCESS leaf accepted'],
  [{ignoresTimeClaims: 'blockHeight'}, ['refuses a block-height locktime'], 'a block-height locktime accepted'],
  [{ignoresTimeClaims: 'future'}, ['refuses a locktime still in the future'], 'a future locktime accepted'],
  [{ignoresTimeClaims: 'blockCount'}, ['refuses a block-count relative lock'], 'a block-count relative lock accepted'],
  [{ignoresTimeClaims: 'relative'}, ['refuses a relative lock that has not yet run'], 'an unelapsed relative lock accepted'],
  [{refusesLocktimes: true}, ['accepts a locktime already past'], 'every non-zero locktime refused, a past one included'],
  [
    {unverifiedCk1: true},
    ['refuses a ck1 bound to another domain', 'the informational GET refuses a spend that does not verify'],
    'a ck1 accepted without checking its signature'
  ],
  [
    {infoSkipsVerification: true},
    ['the informational GET refuses a spend that does not verify', 'refuses a leaf version other than 0xc0'],
    'an informational GET that looks up Q without verifying the spend'
  ],
  [{replayMatchesStrings: true}, ['replays a retried swap rather than refusing it'], 'a retry matched on strings, not notes'],
  [
    {alreadyInUseReason: 'Output already in use.'},
    ['refuses a p naming a burned note, as "already in use"', 'refuses a mint comment naming a used note, as "already in use"'],
    'a p collision refused with the wrong reason'
  ],
  [
    {refusesCp1Outputs: true},
    ['credits a key-path note named by its cp1', "a bearer note's full cw1 is the same spend as its preimage"],
    'a mint that takes no cp1'
  ],
  [
    {acceptsOffCurveCp1: true},
    ['requires comment-bound minting and honours the mintToHash extension'],
    'a cp1 off the curve accepted as a mint comment'
  ]
]
for (const [fixture, names, what] of taproot) {
  const report = await grade(fixture)
  for (const name of names) {
    if (!caughtBy(report, name)) {
      die(`${what} (${JSON.stringify(fixture)}) was not caught by "${name}": ${statusOf(report, name)} ${detailOf(report, name)}`)
    }
  }
  conserved(report, what)
  console.log(`ok   ${what} caught, and the note brought home`)
}

// ---- the merge cap ----
//
// LUD-25 bounds a merge by URL length, not by the protocol, and warns that
// past roughly 20-30 notes something upstream truncates the request -
// turning a large merge into a malformed one rather than a clean error. A
// SERVICE MAY refuse an oversized request outright with "too many k1". The
// grade is informational either way; what must never happen is an OK.
const CAP_CHECK = 'refuses an oversized swap cleanly (optional cap)'

const uncapped = await grade({})
if (statusOf(uncapped, CAP_CHECK) !== 'pass') {
  die(`a mint without an explicit cap was graded ${statusOf(uncapped, CAP_CHECK)} - the cap is a MAY`)
}
if (!detailOf(uncapped, CAP_CHECK).includes('no cap')) {
  die(`an uncapped mint was not reported as such: ${detailOf(uncapped, CAP_CHECK)}`)
}

const capped = await grade({mergeCap: 20})
if (statusOf(capped, CAP_CHECK) !== 'pass') {
  die(`a mint capping its merges FAILED: ${detailOf(capped, CAP_CHECK)}`)
}
if (!detailOf(capped, CAP_CHECK).includes('too many k1')) {
  die(`a mint naming the draft's refusal was not credited: ${detailOf(capped, CAP_CHECK)}`)
}
console.log('ok   an explicit merge cap is named, and its absence is not graded down')

// The one outcome that is never acceptable. A truncated merge that still
// answers OK has minted an output against inputs it never saw.
const mints_from_nothing = await grade({acceptsOversizedMerge: true})
if (!caughtBy(mints_from_nothing, CAP_CHECK)) {
  die('a mint answering OK to an oversized merge of notes it never held PASSED - the grader is blind')
}
console.log('ok   an oversized merge answered OK caught')

// ---- a mint that is not at a Lightning Address ----
//
// The mint address document is probed by swapping /.well-known/lnurlp/ for
// /.well-known/lnurlw/ in the payRequest URL. On a mint served from a plain
// path - an LNbits extension, say - that swap changes nothing, so the probe
// re-fetches the payRequest, sees tag "payRequest", and failed the mint for
// an optional document it was never asked to publish. Caught against
// bitkarrot/lnurlmint, which is served at /lnurlmint/lnurlp/<id>.
const ADDRESS_CHECK = 'publishes a mint address (experimental, optional)'
const plainPath = await grade({}, {payPath: '/lnurlp/mint'})
if (statusOf(plainPath, ADDRESS_CHECK) === 'fail') {
  die(
    `a mint not served from a Lightning Address FAILED the mint-address check: ${detailOf(plainPath, ADDRESS_CHECK)}`
  )
}
if (plainPath.failed > 0) {
  for (const r of plainPath.results.filter(r => r.status === 'fail')) {
    console.error(`  FAIL ${r.name} - ${r.detail}`)
  }
  die('a mint served from a plain path failed grading')
}
console.log('ok   a mint not at a Lightning Address is not failed for having no mint address')

// The absent case, separately from the malformed one. A mint may refuse a
// comment it cannot parse and still quietly mint a preimage-keyed note when
// none was sent at all - which is the commonest way to arrive unnamed, since
// it is what every ordinary LUD-06 wallet sends.
const absentOnly = await grade({commentAllowed: 64, commentFallsBackWhenAbsent: true})
if (!caughtBy(absentOnly, MINT_TO_HASH_CHECK)) {
  die('a mint falling back only when no comment was sent PASSED - the grader is blind')
}
console.log('ok   a mint falling back when no comment was sent at all caught')

// luds fd80cdd: one misbehaving mock per new rule, each caught by the check
// that names it. A rule no mock breaks is a check nobody has seen fail.
for (const [options, check, what, status = 'fail'] of [
  [{certificateTime: 'none'}, EVERY_CERTIFICATE, 'a 65-byte certificate without t'],
  [{certificateTime: 'future'}, EVERY_CERTIFICATE, 'a certificate signed ahead of the clock'],
  [{certificateTime: 'unsigned'}, EVERY_CERTIFICATE, 'a certificate whose t is not signed'],
  [{goneAtInfo: 'error'}, 'reports a spent note distinguishably from an unknown one', 'a burned note answered as an error at the informational GET'],
  [{unknownReason: 'Unknown note.'}, 'reports an unknown note as "unknown note"', 'an uncredited note answered "Unknown note."'],
  [{payRequestMintPubkey: false}, 'publishes lnurlcash.mintPubkey (LUD-25)', 'a mint payRequest without mintPubkey'],
  [{noteInfoPayLink: false}, 'informational GET echoes the k1 it was queried with', 'a withdrawRequest without payLink'],
  [{verifyByPaymentHash: true}, 'issues an invoice quoting what it will credit', 'a verify URL named by the payment hash'],
  [{noStore: false}, 'answers with Cache-Control: no-store where spends travel', 'responses without Cache-Control: no-store', 'warn'],
  // luds 3751008 to 67fbf61
  [{shape: 'flat'}, 'carries a lnurlcash object (LUD-25)', 'LUD-25 fields at the top level, not in lnurlcash'],
  [{feesAdvertised: false}, 'advertises lnurlcash.fees (LUD-25)', 'a mint advertising no fees'],
  [{feesAdvertised: false}, "the withdrawRequest carries the mint payRequest's fees", 'a withdrawRequest without fees'],
  [{quotesCredit: false}, 'issues an invoice quoting what it will credit', 'a mint invoice quoting no credit'],
  [{extraFeeMsat: 1}, 'issues an invoice quoting what it will credit', 'a quote below what the fees give'],
  [{swapsByGet: true}, 'refuses a swap sent by GET and a melt sent by POST', 'a swap taken by GET'],
  [{noSwapCors: true}, 'rotate mints a note the service never saw the secret of', 'a swap answered without CORS', 'warn'],
  [{underscoreMint: false}, 'serves the mint payRequest at mint@ and _@ (LUD-26)', 'no mint payRequest at _@', 'warn']
]) {
  const report = await grade(options)
  if (statusOf(report, check) !== status) {
    die(`${what} was not graded ${status} on "${check}": ${statusOf(report, check)} ${detailOf(report, check)}`)
  }
  console.log(`ok   ${what} caught (${status})`)
}
