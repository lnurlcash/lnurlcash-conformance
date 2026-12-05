# lnurlcash-conformance

Conformance vectors, an adversarial mock mint, and a grader for LNURLcash
([LUD-25 draft](https://github.com/lnurl/luds/pull/301)) implementations.

Three things, all usable independently:

| | |
| --- | --- |
| **`vectors/`** | language-neutral JSON. Load them directly from your test suite, in any language. |
| **`mock-mint/`** | a real HTTP mint that can be told to misbehave, on demand, in every way the spec warns about. |
| **`runner/`** | `lnurlcash-conform <mint>` — grades a live service and exits non-zero if it is non-compliant. |

If you are writing an LNURLcash implementation in any language, run these
before you run real sats through it.

## Why this exists

LNURLcash notes are bearer instruments: whoever holds the `k1` can spend it,
and a mistake is silent, immediate and irreversible. The wire protocol is
small enough that anyone can implement it in an afternoon, which is exactly
the problem — the protocol is easy and the *discipline* is not. Ambiguous
mutations, melt semantics, who generates a replacement secret, which end of
a signature carries the recovery id: get any of those wrong and it works
perfectly until it costs somebody their money.

These vectors are the shared statement of what the discipline is, so that
every implementation can be wrong in the same place at the same time, and
find out about it in CI rather than in production.

## Using the vectors

```bash
npm install --save-dev lnurlcash-conformance
```

They are plain JSON — load them from any language, no dependency required:

```js
const {lud25} = JSON.parse(readFileSync('vectors/spec-vectors.json', 'utf8'))
for (const c of lud25.certificates.cases) {
  assert.equal(recoverMintPubkey(c.cs1, lud25.certificates.domain, lud25.certificates.Q), lud25.certificates.mintPubkey)
}
```

| File | Covers |
| --- | --- |
| `cash-derivation.json` | LUD-25's seed-recoverable note secrets under `m/139'`, with BIP-32's own vector 1 |
| `spec-vectors.json` | lnurl/luds' own `25-vectors.json` and `26-vectors.json`, rebuilt from the primitives in their exact shape as `lud25` and `lud26`: key-path spends with every `SigMsg` field, timed domain-bound certificates and `cs1` amount parsing, a bearer note from `h` to `cw1` with the time claims SERVICE judges, a timelocked note, a four-leaf script tree, `domain` canonicalisation, fees and swaps, a transcript of every operation, LUD-26 derivation of wallet, change and share notes with their descriptors, tagged-hash register/update/unregister proofs and two refused ones, and a LUD-26 transcript |
| `spends.json` | the unified taproot model: bearer notes, `ck1`s across domains, a three-leaf script tree with its control blocks and verdicts, a `CHECKSIG` leaf's script-path sighash, time claims, leaf policy, malformed `cw1`s and the short forms |
| `part2.json` | LUD-26 key-path notes: plain BIP-32 wallet, change and share keys under `S = m/139'/d1..d4`, every note's domain-bound `ck1`, share notes from the 65-byte `cx1` alone, domain-bound `cs1` certificates, register/update/unregister proofs, and the superseded tweak schemes a wallet still sweeps |
| `bech32.json` | LUD-01 encoding, round trips, corrupted checksums |
| `url-admission.json` | which URLs may be fetched, and why `data:` must never be |
| `input-resolution.json` | bech32, LUD-17, Lightning Addresses, bare domains |
| `note-url.json` | parsing and building note URLs, secret casing, stale signatures |
| `fees.json` | reading `lnurlcash.fees`, the credit a mint quotes, gross-up minimality, overflow |
| `bolt11.json` | amount extraction, invoice equality, preimage shape |
| `callbacks.json` | a melt's GET query and a swap's POST body, exactly |
| `responses.json` | classifying every reply, including the ambiguous ones |
| `withdraw-info.json` | the informational GET, and what makes a response invalid |
| `pay-request.json` | the mint payRequest and its `lnurlcash` object, mint requests and their refusals, quoted `credit`, LUD-11 disposable, LUD-21 verify |
| `payment-request.json` | `lnurlcashreq1`: one holder asking another for value |
| `settle-for-value.json` | the decision table a server works through to take a note as payment |
| `retried-mutation.json` | what makes a repeated swap, melt or mint request a retry rather than a double-spend |
| `mint-to-hash.json` | additive `mintToHash` compatibility and optional bound LUD-21 receipts; not baseline LUD-25 |
| `nostr-seed.json` | a key-path address branch rooted in a Nostr identity key, for a holder with no BIP39 words (heartwood-esp32, lnurlcash-kit), with domain-bound `ck1`s; an extension, not LUD-25 |
| `lifecycle.json` | the note states and their transitions, and behavioural requirements as scenarios to drive |
| `threat-suite.json` | the transport/exposure scorecard — candidate spec options against fixed attacks (non-normative) |

Regenerate with `npm run generate`; check them with `npm test`, which
verifies every digest recomputes, every declared signature really does
verify, every fee expectation follows from the formula, and every value in
`spec-vectors.json` is the value lnurl/luds publishes (`tools/luds/`, a copy
of its `25-vectors.json` and `26-vectors.json`).

The upstreamable wire text and compatibility matrix for the optional receipt
are in [`docs/BOUND-MINT-RECEIPTS.md`](docs/BOUND-MINT-RECEIPTS.md).

## The mock mint

```bash
npx lnurlcash-mock-mint --port=8899
```

Prints a lightning address, a spendable 21 sat note, and its pubkey.
Nothing is payable — it invents its invoices, and a conformance run must
never be mistakable for a mainnet one.

Every misbehaviour is a flag, and each reproduces a real failure a holder
must survive:

| Flag | What it does |
| --- | --- |
| `--dropAfterMutation` | applies the mutation, then hangs up. The outcome is genuinely unknowable. |
| `--unconfirmedMutation` | replies 200 with a body confirming nothing |
| `--malformedJson` | replies with something that is not JSON |
| `--echoWrongK1` | answers the informational GET with a different `k1` |
| `--lieAboutValue=N` | reports a `maxWithdrawable` it never signed |
| `--exactMinWithdrawable` | offers `minWithdrawable` equal to the value rather than rounded down to whole sats (luds `b071263`) |
| `--signatureLayout=leading` | emits the recovery id at the other end |
| `--signatures=false` | certifies nothing. LUD-25 has a mint certify every note with a `cs1` over `hex(Q)` (a MUST since luds `fd80cdd`), so the grader fails it |
| `--certificateTime=none\|future\|unsigned` | certifies in the 65-byte form without `t`, an hour ahead of the clock, or with a `t` the signature does not cover |
| `--goneAtInfo=error` | answers a burned or mid-melt note at the informational GET with an error, as before luds `fd80cdd`, rather than a `withdrawRequest` worth `0` |
| `--unknownReason=<text>` | answers an uncredited note with some reason other than LUD-25's exact `unknown note` |
| `--payRequestMintPubkey=false` | leaves `lnurlcash.mintPubkey` off the mint payRequest |
| `--shape=flat` | spells LUD-25's fields at the top level with a `Mint fees:` metadata token, as before luds `3751008`, rather than in one `lnurlcash` object |
| `--feesAdvertised=false` | advertises no `lnurlcash.fees` |
| `--quotesCredit=false` | quotes no `lnurlcash.credit` with its mint invoices |
| `--creditRoundedToSat` | rounds the credit down to whole satoshis, as luds `fd80cdd` had it, below what its fees promise |
| `--extraFeeMsat=N` | quotes and credits N msat less than its fees give |
| `--creditBelowQuote=N` | credits N msat less than the invoice quoted |
| `--chargesSwapFees` | charges swaps the base-fee algebra from before luds `9f2f8b5`; swaps are free |
| `--refusesMsatAmounts` | refuses a swap amount that is not whole satoshis; amounts are whole msat since luds `67fbf61` |
| `--swapsByGet` | takes a swap sent by GET, as before luds `bea9255` |
| `--noSwapCors` | answers a swap's POST without `Access-Control-Allow-Origin: *` |
| `--pendingQuote=issued` | issues a second invoice for a `Q` an open one names, rather than refusing it `pending` |
| `--quoteRetry=fresh` | answers a retried mint request with a new invoice rather than the open one |
| `--underscoreMint=false` | serves the mint payRequest at `mint@` only, not at `_@` (LUD-26) |
| `--noteInfoPayLink=false` | leaves LUD-19 `payLink` off the `withdrawRequest` |
| `--noStore=false` | answers the withdraw endpoint and callback without `Cache-Control: no-store` (warns) |
| `--verifyByPaymentHash` | names `verify` URLs by the invoice's payment hash, which anyone holding the invoice knows |
| `--serverGeneratedSecrets` | hands back a secret it generated: the exposure `p` exists to close |
| `--meltNeverSettles` | holds every melt in flight, so notes stay `pending` |
| `--meltAlwaysFails` | fails every payment, restoring the note |
| `--slowMs=N` | delays every response |
| `--sunset` | refuses anything that grows its liabilities |
| `--baseFeeMsat=N --feePpm=N` | advertises and withholds a mint fee |
| `--verifyLeaksEarly` | serves a preimage before settlement, falsely claiming payment proof before payment happened |
| `--retriedMutation=refuse` | deliberately answers a retried swap or melt as already spent instead of returning its original success |
| `--replayMatchesStrings` | matches a retry on the raw `k1` and `p` strings, so the same spend spelt another way is refused as already spent |
| `--alreadyInUseReason=<text>` | refuses a `p` or mint comment naming an outstanding or burned note with some reason other than LUD-25's exact `already in use` |
| `--leafVersionUnchecked` | accepts a leaf version other than `0xc0`, as consensus alone would |
| `--opSuccessUnchecked` | accepts a leaf carrying an `OP_SUCCESSx` opcode |
| `--ignoresTimeClaims[=rule,...]` | ignores a script path's time claim: every rule, or `blockHeight`, `future`, `blockCount`, `relative` |
| `--refusesLocktimes` | over-strict: refuses every non-zero locktime, a past Unix time included |
| `--unverifiedCk1` | accepts any `ck1` whose `Q` is outstanding without checking its signature, so one bound to another domain opens the note |
| `--infoSkipsVerification` | answers the informational GET for a `k1` from its `Q` alone, never verifying the spend |
| `--refusesCp1Outputs` | refuses a `cp1` wherever one may go, as a mint without key-path notes does |
| `--acceptsOffCurveCp1` | accepts a `cp1` whose key is not a curve point |
| `--hashLookup=echoesK1` | answers a lookup by `p` but puts a `k1` back in the response |
| `--hashLookup=answersUnknown` | answers a lookup by `p` for a note it never registered |
| `--hashLookup=hidesSpent` | incorrectly reports a retained spent note as unknown |
| `--hashLookup=acceptsBoth` | accepts `k1` and `p` together |
| `--mintToHashAcceptsMalformedH` | claims `mintToHash` and invoices an `h` that is not 64 lowercase hex, so a wallet pays for a quote the mint will refuse |
| `--mintToHashAcceptsUsedH` | claims it and invoices an `h` that already names a note, an invoice or another quote's output |
| `--mintToHashIgnoresH` | claims it but accepts `h` and mandatory `comment` naming different outputs |

The three `mintToHash*` misbehaviours need `--mintToHash` alongside them;
on their own they do nothing, because a mint that never offered the
capability cannot misuse it.

The lookup by `p` (a `cp1`, or a bearer note's hex `h`; `?h=` is still read as
its older name) keeps the spend off the wire but reports spent state:
`--hashLookup=true` answers a burned note worth `0` and an unknown one
`unknown note`. The older
`--hashLookup=revealsSpent` spelling remains an alias for this compliant behaviour.

The mock keys every note by its taproot output key `Q` and verifies every
spend it is handed: a `ck1` against the key-path sighash for the hostname it
was reached at (or `--domains=a,b`), and a `cw1` by the leaf rules, the time
rules against its own clock, and then the script. It has no script
interpreter, so of the scripts themselves it judges only a bearer hashlock
(under any internal key, at any depth) and refuses any other as one it
cannot verify.

The remaining flags enable optional features, legal wire variants, or make a
conforming default explicit. Optional fields stay absent unless requested:

| Flag | What it does |
| --- | --- |
| `--verify=false` | provides no LUD-21 endpoint at all, rather than merely leaving it unadvertised. A melt MUST carry `verify` since luds `fd80cdd`, so this is a mint wallets cannot follow a melt on |
| `--withdrawLinkForm=lnurlw` | spells `lnurlcash.withdrawLink` as `lnurlw://host/w` instead of the plain `https://host/w`. Since luds `fd80cdd` it is the `https://` URL, so the grader warns, but a client still has to take both |
| `--name --description --contact --tosUrl --motd --version` | mint info on the experimental discovery endpoint: who runs this, how to reach them, the terms, and what the operator wants holders to know today |
| `--baseFeeMsat --feePpm` | also publishes `fees: {baseFeeMsat, feePpm}` on that endpoint, the twin of `lnurlcash.fees` |
| `--stats` | serves `GET /stats`: what the mint owes, what is in flight, what the node holds, and the coverage between them |
| `--localBalanceMsat=N` | what the node behind a stats-publishing mock claims to hold, so a mock can be told to look under-covered |
| `--previousPubkeys=a,b` | keys this mint has signed under before, so notes issued before a rotation still verify. Not a LUD-25 field: the spec carried it briefly and dropped it on 2026-09-04. Graded for shape where a mint offers it, never asked for |
| `--previousPrivateKey=<hex>` | an old signing key the mock still holds. Its public half joins `previousPubkeys` on its own |
| `--signWithPreviousKey` | issues every note under that old key while still advertising the new one: the mid-rotation state a mint passes through when the advertisement moves before the signer |
| `--retriedMutation=replay` | answers a retried swap or melt with the original success. This is the conforming default; use `refuse` only as an adversarial fixture |
| `--hashLookup=false` | models an older SERVICE with no lookup by `p`, which LUD-25 now makes a MUST |
| `--mintToHash` | accepts `h` alongside the mandatory identical comment and enables the additive quote/receipt fields. Off by default; baseline comment-bound minting remains on |
| `--mintReceipt` | with `--mintToHash`, adds the optional quote commitment and signed LUD-21 settlement receipt |
| `--mintToHashAdvertisedOn=quote` | narrows which of the three places claim it (`payRequest`, `mintAddress`, `quote`); all three by default. Changes only what is claimed, never what the mint does |

As a library, for your own test suite:

```js
import {createMockMint} from 'lnurlcash-conformance/mock-mint'

const mint = await createMockMint({dropAfterMutation: true})
mint.state.creditNote(k1, 21000)
// ... drive your client against mint.url, then
await mint.close()
```

`mint.state` exposes `creditNote`, `creditOutput`, `noteState`, `settleMelt`,
`failMelt` and the raw note and invoice maps (notes keyed by `hex(Q)`), so a
test can assert what the SERVICE actually did rather than what it said.
`creditNote` takes any spend of the note (a 64-hex preimage, a `ck1` or a
`cw1`); `creditOutput` takes what names it (a `cp1` or a bearer note's hex
`h`). `creditNote(k1, amount, {previousKey: true})` certifies that one note
under `previousPrivateKey`, which is how a case puts one note under the old
signing key and the rest under the new.

## The grader

```bash
npx lnurlcash-conform mint@example.com
```

Read-only by default: resolves the payRequest and checks its `lnurlcash`
object (luds `3751008`): `withdrawLink` (either legal spelling, and the report
says which one the mint uses, on the domain it is served at), `mintPubkey` and
`fees`; a mint invoice for the amount asked, quoting a `credit` at least what
the fees give; `insufficient value` for a mint that would credit under 1000
msat; mandatory `commentAllowed: 64` and pre-invoice rejection of missing or
malformed mint comments (a `cp1` whose key is not on the curve among them); a
retried mint request answered with its invoice, and a second invoice for the
same note refused `pending`; a `k1` at the pay callback refused; a LUD-21
`verify` URL that does not carry the invoice's payment hash; an unknown note
answered exactly `unknown note`, by `p` and by `k1`; the mint payRequest at
`mint@` and `_@` (LUD-26, warns); and the experimental mint address.

Current LUD-25 minting is always comment-bound. The wallet names the note it
is buying as `comment=cp1<Q>`, or as a bearer note's hex `h`, and the payment
preimage remains ordinary settlement proof. A mint that cannot accept either
spelling, or that silently creates a preimage-backed note, fails grading.

`mintToHash` is retained as an additive compatibility field. When advertised,
the runner sends `h` alongside the mandatory comment and requires both to name
the same output. A malformed `h` must be rejected before invoice creation.
The payRequest, experimental mint-address document and quote echo are checked
separately because each claim has a different lifetime. Disagreement between
those extension advertisements warns; failure to honour a claimed binding
fails when the paid `--preimage` check proves where the note actually landed.

Three other things a mint may publish are graded softly, because none of them
is in LUD-25: the mint info on the discovery endpoint, a `/stats` endpoint
stating what the mint owes against what its node holds, and the signing
keys it has used before. Publishing none of them costs nothing. Publishing
one in the wrong shape is a warning, not a failure, because a wallet will
try to render it and someone should say so. A mint whose node holds less
than it owes warns too: whether it is fully backed is the operator's to
disclose, and a mint that publishes an uncomfortable number is behaving
better than one that publishes nothing.

### Lightning Address (LUD-26)

```bash
npx lnurlcash-conform alice@example.com --address   # a registered address
npx lnurlcash-conform mint@example.com --register   # registration, update, unregister
```

`--address` grades a `cx1`-registered Lightning Address by LUD-26's rules
instead of the payLink's: no `commentAllowed`, a plain LUD-16 payment taken
with no comment and quoting its `credit`, `mint@`'s `lnurlcash` object, a
`+tag` paying the same share, and no `cx1` published where a payer can read it
(the retired `text/cpub` hint warns). It is declared, not detected: a mint that
falls back to a preimage-keyed note looks the same before settlement.

`--register` mutates. It checks the mint payRequest at `mint@` and `_@`, then
registers a throwaway username with a share only the runner holds and checks
`"unknown user"` while it is free (to GET, PUT and DELETE alike), the CORS
preflight for PUT and DELETE and `Access-Control-Allow-Origin: *` on every
mutation, the `cx1` check at `mint@?cx1=` (`unknown cx1`, then the username,
then `cx1 already used`), refusal of proofs that do not bind the `cx1`'s key,
the domain and the `cx1` under BIP-340's tagged hash (luds `139c239`), refusal
of `mint`, `_` and any username outside `a-z0-9-_.`, a repeated registration
answered as a retry, `"already registered"` for a taken username, and
`"cx1 already used"` for any `x(P)` accepted before, under another chain code
and parity too. It then refuses a mint comment naming the share's next keys,
updates the username to a second share (refusing a PUT missing either proof,
and replaying a repeated PUT) and unregisters it (refusing a proof by a key no
longer on file, and answering a repeat `"unknown user"`), and checks that the
first `cx1` is never accepted again. A registration answered with a `pr` is
held on an address fee: the address must stay unpublished and `"unknown
user"` to PUT and DELETE, and since the runner does not pay it, the update and
unregister half is skipped.

One check needs a real payment, which the runner cannot make on its own.
Given a freshly minted, never-swapped note and what its mint invoice was
paid at, it holds the note to the `credit` the invoice quoted (`--credit`),
which a SERVICE MUST credit exactly, or without one to at least what the
advertised fees give, in whole millisatoshis (luds `67fbf61`):

```bash
npx lnurlcash-conform mint@example.com --note='lnurlw://...?k1=...' --paid=500000 --credit=498500
# or --pr=<the mint invoice>, when it carries an amount
```

The bound-mint check needs a payment too. Mint against a hash you chose
yourself, then hand the runner your own secret and the preimage of the
invoice you paid: the note must really be at your secret, and the preimage
must open nothing.

```bash
npx lnurlcash-conform mint@example.com --note='lnurlw://...?k1=<your secret>' \
  --preimage=<the preimage of the invoice you paid>
```

Both are still read-only. The full run spends:

```bash
npx lnurlcash-conform mint@example.com --note='lnurlw://...?k1=...' --spend
```

It burns the note it is given and prints where the value ended up. The
note's `k1` may be any spend of it: a bearer note's 64-hex preimage, a `ck1`
or a `cw1`. It grades LUD-25 as of luds `b071263`: every note is a taproot
output key `Q`; a swap is one form-encoded POST to the callback carrying every
`k1` to burn, a `p` for every resulting note and one fewer `amount` than `p`,
and is free; its certificates come back in `c`, an array with one per `p`; a
withdrawRequest carries `lnurlcash.mintPubkey`, `lnurlcash.fees` and
`lnurlcash.c`; and each certificate is the 69-byte `cs1` over
`LNURLcash:<domain>:<amount>:<hex(Q)>:<t>` with `t` no later than the grader's
clock (the report gives its age).

On the note as given it checks that the informational GET is idempotent,
echoes the queried `k1`, carries a `lnurlcash` object with `mintPubkey`, LUD-19
`payLink` and the same `fees` as the mint payRequest, and ignores the URL's own
`amount`; that it and the callback answer `Cache-Control: no-store` (warns);
that a lookup by `p` answers by the note's `cp1` and by its hex `h`, with no
`k1` in the reply, and an unknown note `unknown note`; that a spent note
answers worth `0` with no certificate there and `already in use` at the
callback; that a swap with no `p`, or without exactly one fewer `amount` than
`p`, is refused; that a swap sent by GET and a melt sent by POST are refused;
that a rotate returns no secret and answers with CORS; that a mint comment
naming the note held, or the burned one, is refused `already in use`; that a
split into three at amounts no whole satoshi divides, and the merge back,
conserve value to the millisatoshi; that a swap whose last `p` would be worth
under 1000 msat is refused `insufficient value`; and that a retried swap is
answered with the original success, also when the retry spells the same spend
(preimage or full `cw1`) or the same output (`h` or `cp1`) another way, while
the same split with its `p` reordered is `already in use` and a burned note
cannot be spent again. It probes the shapes a mint must refuse atomically: one
note named twice in a merge, in the same or two spellings (a careless mint
counts it twice, minting money from nothing); a `p` naming the burned note it
was given, which must be refused as exactly `already in use`; a swap whose `p`
name one note twice; an oversized swap of notes the mint never held; and an
OPTIONS request, which must mutate nothing.

Then it moves the value through two notes of its own. The first is a
three-leaf script tree under an internal key it holds: a bearer hashlock at
leaf version `0xc0`, the same shape at `0xc2`, and a hashlock followed by
`OP_SUCCESS80`. It is funded by the full `cw1` of a bearer note, which must be
the same spend as its preimage. On it the grader shows that a leaf version
other than `0xc0` and an `OP_SUCCESS` leaf are refused, and that time claims
are judged by the mint's own clock: a block-height locktime, a locktime in the
future, a block-count relative lock and an unelapsed relative time lock are
refused, and a locktime already past is accepted. The second is a key-path
note, `cp1<Q>` with `Q` untweaked as a seeded wallet makes them: a `ck1`
signed for another domain is refused at the callback, the informational GET
refuses it and a `ck1` signed by another key, and the `ck1` bound to the note
URL's own hostname spends it.

Every refusal is confirmed to have left the value where it was, and every
path has a way home (the tree's hashlock leaf, then its key path), so a
compliant run ends holding a bearer note worth what it started with.
Certificates are a MUST: a missing `cs1` fails, and every `cs1` returned, on a
swap or on the informational GET, must verify over `hex(Q)` and the note's
value; one over a bearer note's `h` (the pre-taproot message) fails. Use a small note. Exit code is non-zero if anything failed.

**What the grader cannot reach.** It never melts. Melting spends real sats
against a real mint, which is not something a grading tool may decide to do,
so `pending` on a k1 mid-melt, restoring the note when the outgoing payment
fails, and the melt's own LUD-21 `verify` are all outside what a grade can
say anything about. They are not unspecified and not untested: the mock mint
implements every one of them (`meltNeverSettles`, `meltAlwaysFails`), so a
client suite driving the mock covers the whole melt path. A clean grade
means the read-only and non-melt mutating surface is compliant, no more.

The grader shares no code with any LNURLcash library — it is written against
`fetch` and `@noble` directly. A grader that shared an implementation with
the thing it grades would agree with that implementation's mistakes, which
is the one thing it must never do.

## Scope and neutrality

This repo takes no position on whose implementation is correct. Where the
vectors and an implementation disagree, either may be wrong, and the LUD-25
PR is where that gets settled.

Spec and reference implementations, all by dni, all MIT:

- [LUD-25 draft](https://github.com/lnurl/luds/pull/301)
- [lnurl-mint](https://github.com/dni/lnurl-mint) — the reference service
- [lnurl-wallet](https://github.com/dni/lnurl-wallet) — the reference wallet

Implementations to run these vectors against are indexed in
[awesome-lnurlcash](https://github.com/lnurlcash/awesome-lnurlcash).

Contributions of vectors are welcome, particularly from implementers who
found a case these missed. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT.
