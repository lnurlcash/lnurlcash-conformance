# Changelog

Semantic versioning. While the LUD-25 draft is unmerged, `0.x` minor bumps
may add or tighten checks that a previously-passing mint now fails; pin an
exact version if you gate CI on the grade.

## 0.19.0 - 2026-12-05

**LUD-25 and LUD-26 as of luds `b071263`.**

- **Melt bounds.** A note's `withdrawRequest` offers `maxWithdrawable` = its
  value and `minWithdrawable` = that value rounded down to whole sats, so a
  wallet that invoices only in whole sats can melt a note with a msat
  remainder; the mint keeps what the `pr` leaves. A mint that offers
  `minWithdrawable` equal to a value with a msat remainder now fails the new
  check 'offers a melt from the value rounded down to whole sats
  (minWithdrawable)'.
- Grader exports `minWithdrawableOf` and `meltPaidMsat`; the mock mint
  accepts a melt `pr` anywhere in those bounds and gains the
  `exactMinWithdrawable` fault.
- `spec-vectors.json` mirrors luds `b071263`, adding `fees.melt`;
  `withdraw-info.json` accepts a value with a msat remainder.

## 0.18.0 - 2026-12-04

**BREAKING: LUD-25 and LUD-26 as of luds `67fbf61`.** Every vector, the
grader and the mock mint follow the eighteen luds commits since `fd80cdd`.

What breaks for people's wallets and mints:

- **One `lnurlcash` object.** Every field LUD-25 and LUD-26 add to another
  LUD's response moves into `lnurlcash`: `withdrawLink`, `mintPubkey` and
  `fees` on the mint payRequest; `mintPubkey`, `fees` and `c` on the
  `withdrawRequest`; `credit` on a mint invoice. A payRequest with
  `lnurlcash` and a `commentAllowed` of at least 64 is a mint payRequest; a
  `withdrawRequest` without `lnurlcash` is a plain LUD-03 voucher.
- **A swap is one POST.** Rotate, split and merge are a single swap: a
  form-encoded POST to the callback carrying every `k1` to burn, a `p` for
  every resulting note and one fewer `amount` than `p`. Each `p` but the last
  is worth its `amount`, the last the rest. It answers `"c": [cs1, ...]`, one
  per `p`. `p1`, `p2` and `c2` are gone; a GET without `pr` and a POST with
  `pr` are refused. A melt stays LUD-03's GET.
- **Fees only when value enters.** `fees` is `{"base_msat", "ppm"}`, no
  longer a `Mint fees:` metadata token; every mint invoice quotes the
  `credit` the note will hold, at least what the fees give, in whole
  millisatoshis; under 1000 msat a mint or a swap's last `p` is refused
  `insufficient value`. Swaps are free, and amounts are whole msat.
- **Note states.** Every `Q` is unknown, outstanding, pending (mid-melt, or
  named by an open mint invoice) or burned, and is answered by that state at
  the informational GET, the callback and a mint `comment`: a `p` or comment
  naming an outstanding or burned note is `already in use`, a pending one
  `pending`. A retried mint request gets its open invoice back.
- **LUD-26 proofs are BIP-340 tagged hashes:** `tagged_hash("LNURLcash/register",
  "<domain>:<username>:<cx1>")`, and likewise `update` and `unregister`. The
  address fee is no longer advertised; the registration's `pr` is the quote.
  `mint@?cx1=` checks a share; a username is `a-z0-9-_.` only, `_` is
  reserved like `mint`, and the mint payRequest is served at `_@` too. A
  repeated POST or PUT is a retry, and PUT and DELETE for a free or held
  username answer `unknown user`. An internal transfer is a POST, and a mint
  `comment` naming a registered share's next keys is refused.

Vectors:

- `spec-vectors.json` mirrors luds `67fbf61`: `cs1` amount parsing, the
  bearer note's time claims, a four-leaf script tree, an IDNA domain case,
  `fees.mint` and `fees.swap`, both transcripts (LUD-25's now mints its bearer
  note and fails a melt before settling one; LUD-26's is new), tagged-hash
  proofs and two refused registers. The selfcheck replays both transcripts
  against a model of the note states and the registration rules.
- `fees.json` reads `lnurlcash.fees`, credits in whole msat and refuses under
  1000 msat; `callbacks.json` gives a melt's query and a swap's body;
  `responses.json` reads `c` as an array; `withdraw-info.json` and
  `pay-request.json` use the `lnurlcash` object, quote `credit` and refuse
  `already in use`, `pending` and `insufficient value` before invoicing;
  `retried-mutation.json` covers swaps, melts and mint requests;
  `lifecycle.json` lists the note states and transitions; `part2.json`'s
  address proofs are tagged hashes.

Grader:

- Reads and requires the `lnurlcash` object, `fees` (the same on the
  withdrawRequest as on the mint payRequest) and a quoted `credit`; probes
  `insufficient value`, a retried and a second mint request, a `k1` at the
  pay callback, and `unknown note` by `p` and `k1`. `mint@` and `_@` warn.
- `--spend` swaps by POST: refuses a swap with no `p` or the wrong number of
  amounts, a swap by GET and a melt by POST; splits in three at whole-msat
  amounts and merges back to the msat; wants `insufficient value` for a last
  `p` under 1000 msat, `already in use` for a mint comment naming a used
  note, a reordered retry refused, and CORS on a swap's answer.
- `--register` checks the cx1 lookup, `_` and non-`a-z0-9-_.` usernames,
  retries of POST, PUT and DELETE, `unknown user` for PUT and DELETE on a
  free or held name, and the refusal of a mint comment naming the share's
  next keys. Proofs are tagged hashes.
- The minted-value check takes `--credit` and holds the note to it, or
  without it to at least the fee formula.
- API: `readFees` replaces `readFeeAdvertisement` and
  `parseAdvertisedMintFee`; `applyMintFee` no longer rounds; `MintFee` loses
  `addressFeeMsat`; `signRegistration` and `verifyRegistration` take the
  action first; new `registrationDigest` and `shareNoteQ`.

Mock mint:

- Compliant with all of the above. New defects, each caught by the
  self-grade: `shape: 'flat'`, `feesAdvertised: false`, `quotesCredit:
  false`, `creditRoundedToSat`, `creditBelowQuote`, `chargesSwapFees`,
  `refusesMsatAmounts`, `swapsByGet`, `noSwapCors`, `pendingQuote:
  'issued'`, `quoteRetry: 'fresh'`, `underscoreMint: false`, `legacyProofs`,
  `refusesRegistrationRetry`, `noCx1Check`, `acceptsShareKeyComments`.
- Removed with the rules they broke: `acceptsSubSatSplit`,
  `msatExactCredit`, `roundFeeToSat`, `addressFeeChargedMsat`,
  `registrationWithoutCx1`, and the undeclared `acceptsMissingP2` and
  `splitIgnoresBaseFee`.

## 0.17.0 - 2026-11-16

**BREAKING: LUD-25 as of luds `fd80cdd`.** Every vector, the grader and the
mock mint follow luds `d62df25`, `4da9530` and `fd80cdd`.

What breaks for people's wallets and mints:

- **Certificates carry a time.** A `cs1` is `r || s || recovery-id || u32 t`
  (69 bytes) over `LNURLcash:<domain>:<amount_msat>:<hex(Q)>:<t>`. Every
  certificate issued before is refused, a clean break: wallets fetch a fresh
  one with the informational GET.
- **Certifying is a MUST**, bearer notes included, and `mintPubkey` is on the
  mint payRequest as well as the `withdrawRequest`. A wallet refuses a
  `withdrawRequest` without one.
- **A burned or mid-melt note answers the informational GET** as a
  `withdrawRequest` worth `0` with no `c`, not an error. The callback still
  answers `already in use` and `pending`.
- **`unknown note`**, exactly, for a note the mint never credited, at the
  informational GET and the callback.
- **A melt's `OK` carries LUD-21 `verify`**, the same on a retry, answering
  `settled: false`, `settled: true` with the preimage, or `Not found` once the
  payment failed and the note is restored. **Every `verify` URL is
  unguessable**, never derived from the invoice's payment hash.
- **LUD-19 `payLink`** is required on the `withdrawRequest`.
- **Fees round down.** The credit is rounded down to whole satoshis,
  `base_fee_msat` is a multiple of 1000 (a base that is not reads as an
  unknown fee), and a split amount is whole satoshis.
- **`domain`** is the `withdrawLink` host lowercased, A-label, without port,
  userinfo or trailing dot.

Vectors:

- `spec-vectors.json` mirrors luds `fd80cdd`: timed certificates, and the new
  `timelock_note`, `domains`, `fees` and `transcripts` (steps are
  `{request, response}` or `{event}`), and a BIP-386 `descriptor` per LUD-26
  chain and share. The selfcheck re-derives each: the CLTV verdicts, the
  canonical domain, the fee formula, a replay of the transcript's values and
  certificates, and the BIP-380 checksums.
- `part2.json` certificates carry `t`; one more certificate differs only in
  `t`; the invalid `cs1` cases pin 65, 68 and 70 bytes.
- `fees.json` rounds the credit down to whole satoshis; gross-up returns the
  smallest gross netting at least the amount.
- `withdraw-info.json` requires `payLink` and accepts a burned or mid-melt
  note worth `0`; `pay-request.json` requires `mintPubkey` on a minting
  payRequest and adds the melt `verify` outcomes (`in-flight`, `settled`,
  `failed` on `Not found`); `responses.json` reads the exact `already in use`
  and `unknown note`, a melt's `verify`, and an output without its
  certificate as unverifiable, whatever kind of note it is.

Grader:

- New checks: `mintPubkey` on the mint payRequest; a `verify` URL that does
  not carry the invoice's payment hash; `Cache-Control: no-store` on the
  informational GET and the callback (warns); a split amount that is not
  whole satoshis refused.
- Certificates: 69 bytes, signed over `t`, no later than the grader's clock
  (300 s of skew); the report gives their age; a 65-byte one is named. A
  missing certificate fails.
- The informational GET must carry `mintPubkey` and `payLink`; a spent note
  must answer worth `0` with no `c` there and `already in use` at the
  callback; an unknown note exactly `unknown note`.
- `withdrawLink` in the `lnurlw://` form, or plain `http://` off an onion
  service, warns.
- The minted-value check wants the rounded-down credit exactly. A fee
  ceilinged to a whole sat passes for a whole-satoshi payment; an msat-exact
  credit fails.
- Split probes use whole-satoshi amounts; the base-fee probe leaves change of
  exactly the base fee and wants `insufficient value`.

Mock mint:

- Compliant by default with all of the above. New defects, each caught by the
  self-grade: `certificateTime` (`none`, `future`, `unsigned`), `goneAtInfo:
  'error'`, `unknownReason`, `payRequestMintPubkey: false`,
  `noteInfoPayLink: false`, `noStore: false`, `verifyByPaymentHash`,
  `acceptsSubSatSplit`, `msatExactCredit`.
- `verify` URLs are random tokens; a retried melt gets its original answer;
  `settleMelt`/`failMelt` drive the melt's `verify`; `/_test/settle` takes a
  verify token as well as a payment hash, and `state.paymentHashOfVerify()`
  maps one to the other.
- Fake invoices decode, with the payment hash as BOLT-11's `p` field and an
  all-zero signature.
- A note funded through a test hook (`/_test/credit`, `state.creditNote`) is
  certified for the host the mock is reached at (or the first of `domains`),
  where before the first request it was certified without one.

Removed (deprecated):

- The old wire names: `sig`/`sig2` for `c`/`c2`, `h`/`h2` for `p1`/`p2`, and
  `?h=` for `?p=`. `callbacks.json` and `retried-mutation.json` now name
  `p1`/`p2`. The mock's `certificateNames` and `acceptsMissingH2`, and the
  `hashLookup: 'revealsSpent'` alias, are gone.
- The superseded certificates: `part2.json`'s `legacyCertificates`, the
  grader's diagnostics for a certificate without the domain or over a bearer
  note's `h`, and the mock's `certificateWithoutDomain` and
  `certificateOverH`.
- The grader's fixed-message `ck1` rescue.
- `signature.json` (certificates over `sha256(k1)`) and `derivation.json`
  (HMAC note secrets).

## 0.16.2 - 2026-11-04

**LUD-26 Lightning Address and address fee are graded.** 0.16.0 left them
out (see its "Not yet updated").

- `--address` follows LUD-26: an address MUST NOT set `commentAllowed`, takes
  a payment that names no note, carries `mint@`'s `withdrawLink` and `Mint
  fees`, and pays the same share at `<name>+<tag>`. The `text/cpub`
  internal-transfer hint is no longer required; publishing it, or any `cx1`,
  now warns, since anyone can then watch the share. An address is no longer
  graded against the payLink comment rules, the mint address document or
  `/stats`, which are `mint@`'s.
- New `--register` (`gradeRegistration`), mutating: registers a throwaway
  username with a grader-held share, then updates and unregisters it. Graded:
  `"unknown user"` while free; the PUT/DELETE preflight and
  `Access-Control-Allow-Origin: *` on every POST, PUT and DELETE; refusal of
  proofs not bound to the `cx1`'s key, the domain or the `cx1` (the 0.15
  message included); refusal of `mint` and `<name>+<tag>`;
  `"already registered"`; `"cx1 already used"` for any `x(P)` accepted
  before, under another chain code and parity, by PUT, and after
  unregistering; a PUT needing both `sig` and `newsig`, `"unknown user"` for
  one on a free name, and no fee for it; DELETE by the key on file only.
- The address fee: a registration against an advertised fee must answer with
  a `pr` stating an amount no larger than it, and the address must stay
  unpublished until it settles (the grader does not pay, so the update and
  unregister half is skipped). A `pr` with no fee advertised fails. The
  metadata check names the address fee, and warns on a third value that does
  not parse.
- `parseAdvertisedMintFee` now returns `addressFeeMsat` and reads exactly as
  `fees.json` does (`Mint fees: 0,0,21000` is an address fee, not fee-free);
  new `readFeeAdvertisement` also says when a token did not parse. The
  selfcheck runs it over every `fees.json` parse case.
- New exports `encodeCx1`, `decodeCx1`, `registrationMessage`,
  `signRegistration` and `verifyRegistration` (`runner/share.mjs`), held by
  the selfcheck to luds' 26-vectors cx1s and proofs byte for byte.
- Removed: `parseInternalTransferHint` and its `InternalTransferHint` type.

Mock mint:

- Serves LUD-26 registration (POST, PUT, DELETE and the preflight) at every
  `/.well-known/lnurlp/<username>`, and an unknown username answers
  `"unknown user"` with HTTP 200, not `Unknown user.` with a 404.
- `registeredAddress` now pre-registers `registeredUsername` (`alice`) against
  26-vectors' first share instead of turning the mint payRequest into an
  address. Address payments credit the share's next unused key by BIP-32
  `CKDpub`, picked at settlement and skipping one in use, so the notes are
  luds' own. `addressHintType` is gone.
- `addressFeeMsat` advertises and charges an address fee; `state.settle()`
  settles any invoice (quote, address payment or fee).
- New defects, each caught by the self-grade: `addressFeeChargedMsat`,
  `publishesUnpaidAddress`, `registrationUnverified`,
  `registrationWithoutCx1`, `overwritesRegistration`, `reusesCx1`,
  `acceptsReservedUsernames`, `updateChecksOnly`, `unregisterUnverified`,
  `registrationReasons`, `noMutationCors`, `noPreflight`,
  `addressCommentAllowed`, `plusTagUnknown`, `addressFeesDiffer`,
  `addressHint`.
- Fake invoices no longer hold a `1` in their data part, which made every
  invoice amount unreadable and silently skipped the grader's
  invoiced-amount checks against the mock.

Not yet graded: LUD-26 internal transfer (a note sent to an address's
callback), which needs a spendable note and a registered address together.

**The release version comes from the tag.** Pushing a `vX.Y.Z` tag on main
publishes X.Y.Z: `package.json` holds a `0.0.0-dev` placeholder and the
release workflow stamps the tag's version in before packing, so there is
no version bump to forget. The workflow is now the repo's own (as in
lnurl-wallet) instead of forgesworn/anvil, whose tag gate refused any tag
that did not already match `package.json`. It still publishes over OIDC
with provenance, runs `npm run check` (the frozen-vector gate included)
and creates the GitHub Release from this file's section for the version.

## 0.16.1 - 2026-11-03

**A burned note is "already in use".** LUD-25 fixes that answer, at the
informational GET and the callback alike (luds `92abbb3`), and a LUD-26
recovery scan counts it, and only it, as a used index. 0.16.0 still graded
"reports a spent note distinguishably from an unknown one" against the old
wording, a reason containing "spent", so it failed every mint that answers
as LUD-25 now says. The check now requires exactly `already in use`, and
the mock mint answers that way (`burnedReason` makes it use another, which
the self-grade checks is caught).

## 0.16.0 - 2026-11-03

Breaking. Follows LUD-26 as split out of LUD-25 (lnurl/luds `b62b8bf` and
`a6c4652`, both marked BREAKING, through `92e430f`).

**Derivation is plain BIP-32.** Below each SERVICE's root
`S = m/139'/d1/d2/d3/d4` a note key is the BIP-32 private key at its path:
wallet notes `S/a'/0/i`, change `S/a'/1/i`, share `n` at `S/a'/2/n'` and its
notes `S/a'/2/n'/i`. The `LNURLcash/derive` tweak and its purposes are gone.
`d1..d4` now hash the domain without its port, the string the canonical spend
transaction commits to, where the old scheme hashed the host as stored. Every
seed-derived note key changes, so a wallet that only scans the new tree finds
none of the notes it holds: `part2.json`'s `legacy` records both superseded
tweaks so it can find and sweep them.

**`cx1` is a share's xpub**, `bech32m("cx", chainCode || P compressed)`, 65
bytes and 113 characters, BIP-32's order. The 64-byte `x(P) || chainCode`
shape is invalid, so every Lightning Address registered under it has to be
registered again.

**Registration proofs** are signed by the share's own key, verified against
`x(P)` of the `cx1`, over `LNURLcash:register:<domain>:<username>:<cx1>`,
`LNURLcash:update:<domain>:<username>:<new cx1>` (a PUT, by the key on file,
alongside a register `newsig` by the new share) or
`LNURLcash:unregister:<domain>:<username>`, the username lowercased.

**Certificates bind the domain**: `LNURLcash:<domain>:<amount_msat>:<hex(Q)>`.
A certificate over the old message no longer verifies as current;
`part2.json`'s `legacyCertificates` keep it readable as legacy. A `cs1` whose
recovery-id is above 3 is invalid.

**Mint fees** are a token anywhere in the `text/plain` entry, values ending at
whitespace, and a third value is the LUD-26 address fee (`addressFeeMsat` in
every parse expectation). `Mint fees: 1000 , 2000` no longer parses, and
`Mint fees: 1000,2000,3000` now does.

Vectors:

- `spec-vectors.json` is now `lud25` and `lud26`: luds' own
  `25-vectors.json` and `26-vectors.json`, rebuilt from the primitives in
  their exact shape. The selfcheck compares them with a copy of the luds
  files in `tools/luds/` instead of hex transcribed from 25.md. `vector1`
  to `vector5` are gone.
- `part2.json` and `nostr-seed.json` follow the new tree, with accounts,
  shares and every note's `ck1`; `prePurpose` moved into `legacy`.
- `fees.json`: the parse cases above, and `unknown: true` where the token is
  present but does not parse.

Grader and mock mint:

- Certificates are graded over `LNURLcash:<domain>:<amount_msat>:<hex(Q)>`,
  the domain the note URL's own, and one over the old message is named as
  such. The mock mint certifies the same way; `certificateWithoutDomain`
  makes it sign the old message, and the self-grade checks that is caught.
- `Mint fees` is read as a token anywhere in the entry, a third value
  allowed.

Not yet updated: the registered-address grade (`--address`) still expects
the `text/cpub` internal-transfer hint, which LUD-26 replaced with sending
the note to the Lightning Address callback, and nothing grades
registration, update or the address fee yet. They move with the mints.

## 0.15.0 - 2026-09-29

**LUD-25's unified taproot model** (luds `6e865b1`, "unified taproot
verification"). Every note is now a BIP-341 output key `Q`, named `cp1<Q>`,
and every spend opens it by its key path (`ck1`) or a leaf of its script
tree (`cw1`), with every signature over the sighash of one canonical,
never-broadcast transaction whose prevout is bound to the mint's domain. A
bearer note is the one-leaf hashlock case: its 64-hex preimage and its hex
`h` are short forms, so the Part 1 wire keeps working unchanged, but the
note is keyed by `Q` and certified over `hex(Q)`. A mint graded clean by
0.13.x will fail several checks here; that is the spec moving, not the
grader.

**Derivation purposes and certificate names** (luds `50d740a`). A note key
is now `t = tagged_hash("LNURLcash/derive", P || chaincode || ser32(purpose)
|| ser32(i)) mod n`, with purpose 0 for the wallet's own notes (and a
split's `p1`), 1 for a split's change `p2` and 2 for Lightning Address
auto-mint and internal transfer, each with its own counter and recovery gap
limit. The register/unregister proof signs with the purpose-0 index-0 key.
Certificates travel as `c` and `c2` (JSON) and `&c=` (note URL) rather than
`sig`, `sig2` and `&sig=`, and the internal-transfer hint is `text/cpub`
rather than `text/xpub`, its index the purpose-2 counter.

Vectors:

- `spec-vectors.json` follows 25.md's published vectors exactly. Vector 2's
  address proofs sign `sha256("LNURLcash:<action>:<domain>:<username>")`;
  vector 3 is now the key-path `ck1`, with the prevout, every `SigMsg`
  field, the sighash and the serialised canonical spend transaction;
  vector 5 is new, a bearer note from preimage to `cw1` and its `cs1`, and
  its certified note URL carries `&c=`. Every note in vectors 1 and 2 gains
  `purpose`; vector 1 lists purpose 0 at i = 0, 1, 2 and 5 and index 0 on
  purposes 1 and 2, vector 2 purpose 0 at i = 0, 1 and 2, and vectors 3
  and 4 move to the purpose-0 key, so every derived value, proof, `ck1` and
  `cs1` changes. The selfcheck now holds every value to a literal
  transcribed from 25.md at `50d740a`, and recomputes each independently.
- New `spends.json`: bearer notes of both parities, one key's `ck1` across
  several domains (and the cross-domain spends that must not verify), a
  three-leaf script tree with each leaf's control block, `cw1` and verdict
  plus a key-path spend of the tweaked key, a `CHECKSIG` leaf's
  script-path sighash, time-claim cases, leaf-policy cases (an `OP_SUCCESS`
  byte inside pushed data is data), malformed `cw1`s, off-curve `cp1`s and
  the short-form equivalences.
- `part2.json` and `nostr-seed.json`: every `ck1` now signs the key-path
  sighash for its host's domain (lowercase, no port), so each branch or case
  gains `domain`, and each note gains `sighash` and `keyPathSignature` in
  place of `ownershipSignature`. The address proofs gain `domain` and sign
  the domain-bound message. `conventions` drops the fixed ownership message.
  Consumers reading `ownershipSignature` break loudly, which is intended:
  it no longer means what it did.
- `part2.json` and `nostr-seed.json` derive by purpose. Every note gains
  `purpose` beside `index`. Each `part2.json` branch lists purpose 0 at the
  same indices as before, then indices 0 and 1 on purposes 1 and 2, so
  `notes[0]` is still the purpose-0 index-0 key the address proofs sign
  with; each `nostr-seed.json` case lists purpose 0 at 0, 1 and 7, then
  index 0 on purposes 1 and 2. `conventions` gains `purposes` and
  `purposeUse`. A new `prePurpose` record keeps the superseded tweak
  (no `ser32(purpose)`) for one branch, marked `superseded`, only so a
  wallet can recognise and sweep notes it derived under luds `6e865b1`.
- `note-url.json`, `responses.json` and `withdraw-info.json` use `c`, `c2`
  and `&c=`. `note-url.json` keeps one parse case reading a certificate from
  an older note URL's `&sig=`, and drops a stale `sig` along with a stale
  `c` when the `k1` changes; `responses.json` adds a mint sending the
  certificate under both names. `withdraw-info.json`'s `requestMustNotSend`
  lists both.
- `spends.json`'s key-path cases sign with vector 1's purpose-0 `sk_0`, so
  the `mint.example` `ck1` is still test vector 3's.
- `part2.json`'s `noteTweak` says `t` is reduced mod n, as 25.md requires,
  where it said `t >= n` is unusable. No vector reaches n, so no value
  changes. The mock mint's auto-mint reduces rather than skipping the index.

Grader, `gradeNote`:

- The note given may be any spend of it: a 64-hex preimage, a `ck1` or a
  `cw1`. Mutations name their outputs as `p1`/`p2` rather than `h`/`h2`,
  and lookups use `?p=`.
- `answers a note lookup by p without the spend` replaces the optional
  hash lookup, and now fails a mint that refuses it: LUD-25 makes `?p=` a
  MUST. It asks by the note's `cp1` and, for a bearer note, its hex `h`.
- `certifies a bearer output over hex(Q)` replaces `a legacy hash mutation
  signature verifies when present`. A missing certificate warns (a SHOULD);
  one that does not verify over `hex(Q)` fails, and one over the bearer
  note's `h` is named as the pre-taproot message.
- `a certificate on the informational GET verifies over hex(Q)` replaces
  `keeps signatures off the informational endpoint`: a `sig` there must be
  a `cs1` for exactly the queried note.
- `refuses a p1 naming a burned note, as "already in use"` replaces
  `refuses an output hash that already names a note`, asks by `cp1` and by
  hex `h`, and fails any reason but exactly `already in use`.
- `refuses a duplicated k1` also sends one note as its preimage and its
  full `cw1`; `refuses a split whose p1 equals p2` also names one note as its
  `h` and its `cp1`; `refuses a replayed burn` also tries the full `cw1`.
- `replays a retried mutation rather than refusing it` also retries a
  completed rotate naming its note by the full `cw1` instead of the
  preimage, and its output by `cp1` instead of `h`. Both must replay with
  the same certificate: LUD-25 matches retries on decoded `Q`s.
- New, on a three-leaf script tree the grader funds by a bearer note's full
  `cw1` and holds itself (MUST, fail): `a bearer note's full cw1 is the
  same spend as its preimage`, `refuses a leaf version other than 0xc0`,
  `refuses a leaf carrying an OP_SUCCESS opcode`, `refuses a block-height
  locktime`, `refuses a locktime still in the future`, `refuses a
  block-count relative lock`, `refuses a relative lock that has not yet
  run` and `accepts a locktime already past`. Each refusal is tried at the
  informational GET as well as the callback.
- New, on a key-path note (MUST, fail): `credits a key-path note named by
  its cp1`, `the informational GET refuses a spend that does not verify`,
  `refuses a ck1 bound to another domain` and `spends a key-path note by a
  ck1 bound to its own domain`. They replace `certifies a cp1 note it
  issues (Part 2)`, which warned when a mint took no `cp1`; LUD-25 no
  longer has an optional part, so that now fails.
- New: `every certificate verifies over hex(Q) and the note value`, over
  every `cs1` the run collected. A wrong one fails; missing ones warn.
- Certificates are read from `c` and `c2` only, on the informational GET
  and every rotate, split and merge, and a retry must return the same `c`
  and `c2`. A mint sending only the pre-`50d740a` `sig`/`sig2` is graded
  uncertified, a warning that names the old spelling; a mint sending both
  names, as one mid-transition does, is graded on `c` and not faulted for
  the extra `sig`. The note URL a run ends with drops `c` and `sig` both.
- Value is conserved on every path. A refusal is confirmed to have left the
  value in place, a misbehaving mint's output is adopted rather than lost,
  and the script tree has two ways home (its hashlock leaf, then its key
  path). The grader's `ck1`s sign the domain-bound sighash for the note
  URL's own hostname; the deprecated fixed-message `ck1` is tried only as a
  last rescue of the value, and never graded.
- `gradeNote` resolves to `{finalSecret, noteUrl}`, as it always did in
  practice; the declarations now say so.

Grader, `gradeMint`: under `--address`, the internal-transfer hint is read
from `text/cpub`; one published only as `text/xpub` fails that check. The
comment check also requires a `cp1<Q>` comment to
be invoiced, and a `cp1` whose key is not a curve point to be refused before
any invoice exists. That rule is probed only here: as a `p1` it would
destroy the note under grade on a mint that got it wrong.

API: `ownershipProof(secretKey)` is gone. `keyPathSpend(secretKey, domain)`
replaces it, since a `ck1` without a domain no longer means anything.

Mock mint: keys notes by `hex(Q)` and verifies every spend in full (a `ck1`
against the hostname it was reached at, or `--domains`; a `cw1` by the leaf
and time rules, then the script, of which it evaluates only a bearer
hashlock). It certifies every note with a `cs1` over `hex(Q)`, answers
`?p=` (`?h=` still read), reads `p1`/`p2` (and `h`/`h2`), and refuses a
collision as `already in use`. `creditNote` takes any spend; `creditOutput`
takes a `cp1` or hex `h`. New misbehaviours, each caught by the self-grade
with the value brought home: `leafVersionUnchecked`, `opSuccessUnchecked`,
`ignoresTimeClaims` (all rules or named ones), `refusesLocktimes`,
`unverifiedCk1`, `infoSkipsVerification`, `replayMatchesStrings`,
`alreadyInUseReason`, `certificateOverH`, `refusesCp1Outputs`,
`acceptsOffCurveCp1`; `acceptsMissingP2` is the new name of
`acceptsMissingH2`. The optional bound-mint receipt keeps signing its `h`.
It sends certificates as `c` and `c2`, and its registered address auto-mints
on purpose 2 and publishes `text/cpub`; `certificateNames` (`'sig'` or
`'both'`) and `addressHintType` reproduce a mint still on the older names.
It has no register/unregister endpoint, so the purpose-0 proof key is held
to the vectors only.

Not yet brought over: `signature.json`, `callbacks.json`,
`retried-mutation.json` and the other Part 1 wire vectors still describe the
`h`/`h2` spelling and the certificate over `h`. The wire they describe still
works through the short forms, but their certificate cases are the
pre-taproot message.

## 0.13.1 - 2026-09-16

- The grader's own `ck1` (the one the Part 2 certification check spends
  with) now signs `sha256("LNURLcash")`, like the vectors. It still signed
  the raw 9-byte message, so a mint that dropped that older form would have
  failed the check, and a mint that only read the older form would have
  passed it. `ownershipProof` is exported, and the selfcheck holds it to the
  digest.

## 0.13.0 - 2026-09-16

**`ck1` and the LN-address register/unregister proof now sign a sha256
digest, not the raw message.** BIP-340's own reference implementation, and
most conforming Schnorr signers (`libsecp256k1`'s `schnorrsig` module
included), only accept a 32-byte message; the previous vectors signed the
raw UTF-8 bytes directly, which only worked because `@noble/curves`'
`schnorr.sign` is more permissive than that, and would not have
interoperated with an off-the-shelf signer (2026-09-16, `luds#6de59b2`).

- `ownershipSignature` is now a 64-byte BIP-340 Schnorr signature over
  `sha256("LNURLcash")`, a fixed 32-byte digest, instead of the raw 9-byte
  string. `part2.json`'s `conventions.ownershipMessageEncoding` documents
  this; `part2.conventions.ownershipMessage` itself is unchanged.
- Address proof signatures are now over `sha256("LNURLcash:<action>:<username>")`
  instead of the raw string - `username` is variable-length, so the raw
  message would otherwise only rarely land on the required 32 bytes.
  `addressProofs` entries gain a `digest` field alongside `message`.
- `spec-vectors.json`'s vectors 2 and 3 are regenerated to match 25.md's own
  published values, and gain `digest`/`register digest`/`unregister digest`
  fields transcribing the spec's own hex.
- Nostr-seed vectors are regenerated to match; their `ck1`s use the same new
  digest scheme.
- This is a read/verify-side compatibility break for any consumer still
  checking `Verify(pk, "LNURLcash", sig)` directly - a note signed under
  0.12.0's scheme no longer verifies under these vectors' convention text,
  though nothing stops an implementation from independently keeping a
  transitional fallback read path for notes minted before this change (see
  `lnurl-wallet`'s own `legacy`-flagged `recoverNoteOwnershipPubkey`).

## 0.12.0 - 2026-09-16

**`ck1` now carries a BIP-340 Schnorr ownership proof.** This follows the
current LUD-25 draft and is intentionally incompatible with the former
recoverable-ECDSA bearer encoding.

- `ck1` is bech32m over the note's 32-byte x-only public key followed by a
  64-byte Schnorr signature over the raw UTF-8 bytes of `LNURLcash`.
- Part 2 and Nostr-seed vectors have been regenerated. Their self-checks
  verify the embedded key and Schnorr proof independently; `cs1` remains an
  amount-bearing recoverable-ECDSA mint certificate.
- The live grader now spends its Part 2 probe with the new 96-byte `ck1`.
- Address proof vectors use Schnorr signatures over their raw UTF-8 messages,
  matching the draft while address-management design remains under review.
- Part 2's address branch is now the literal `m/139'/d1/d2/d3/d4` path the
  draft specifies, with no separate `m/139'/1'` purpose. The earlier hop only
  existed to dodge a collision with a reference-wallet extension that
  deterministically derived Part 1 secrets off the same root; that extension
  is gone, so there is nothing left to collide with. Adds `spec-vectors.json`,
  transcribing LUD-25's own published "Test Vectors" section.

## 0.11.1 - 2026-09-15

- Unsigned plain-hash Part 1 mutation outputs now pass the live grader cleanly
  instead of producing an interoperability warning. Any optional legacy
  signature that is returned must still verify; Part 2 `cp1` outputs still
  require an amount-bearing `cs1` certificate.

## 0.11.0 - 2026-09-15

**Amount-bearing certificates and internal-transfer discovery.** Part 2 now
follows the current `lnurl-wallet` and `lnurl-mint` reference implementations;
the draft LUD-25 prose may lag this release.

- `cs1` carries `amount_msat` in its human-readable part using BOLT-11's
  amount suffix rules. The vectors reject the legacy fixed `cs` HRP, and
  the live grader requires the encoded amount to equal the note's
  authoritative `maxWithdrawable` before verifying the certificate.
- `--address` now requires a valid `text/xpub` metadata entry carrying the
  registered `cx1` plus its next-index hint. The mock address publishes a
  real branch and advances outputs with the LUD-25 public derivation.
- Legacy hash mutation outputs are signed by the current references. The
  grader still accepts an omitted signature because the reference mint may
  run without an available signer, but verifies every signature it receives.
- The compliant mock enables secret-free hash lookup by default, matching
  the current reference wallet and mint. `hashLookup: false` remains an
  explicit older-SERVICE fixture.

## 0.10.0 - 2026-09-11

**Signatures belong to cp1 notes.** The Part 2 rewrite of LUD-25 signs a
`cp1` note only: a plain hash has nothing to attest to without disclosing
the secret, so a plain note is unsigned by design. The grader follows it.

- `signs the notes it issues` is gone. In its place, `a plain note carries
  no signature, or one that verifies`: a hash rotate answered with a bare
  `{"status":"OK"}` passes, and a mint still issuing the old Part 1
  signature over the hash passes as long as the signature is a true one.
  `mintPubkey` is no longer demanded of a mint that issues no signature.
- New, last in the note run: `certifies a cp1 note it issues (Part 2)`.
  The grader rotates the note into a fresh `cp1` key, requires a `cs1` in
  `sig` that recovers to `mintPubkey` (or a published previous key) over
  the key and amount, requires the same certificate again on the
  informational GET by `ck1`, then rotates home to a plain secret by that
  `ck1`. A mint that refuses the `cp1` output warns, never fails: Part 2 is
  optional. The mock mint has no Part 2 yet, so it warns here.
- `vectors/responses.json` follows: a bare `{"status":"OK"}` to a hash
  output is now `ok` (it was `unverifiable`), and so is a split that signs
  only its first hash output. Three cases are new, and carry `output` or
  `change: "cp1"` to say which kind of note the call mints: a `cp1` output
  confirmed without a certificate is `unverifiable`, one certified with a
  `cs1` is `ok`, and a `cp1` change left uncertified is `unverifiable`. A
  consumer driving these cases picks the output by that field; a hash
  where it is absent. Other vector prose that called the hash-note
  signature mandatory now says which output is owed one.
- CI runs on Node 24.

The withdraw-info vector still rejects a `withdrawRequest` with no
`mintPubkey`; relaxing that for Part 1-only mints is a wallet-side change
across every kit and is not in this release.

## 0.9.0 - 2026-09-11

**Part 2 vectors.** `vectors/part2.json` covers LUD-25 Part 2, notes keyed by
a public key and spent by a recoverable signature: the four bech32m strings
(`cp1`, `ck1`, `cs1`, `cx1`, strict per BIP-350), the per-note key tweak
(watch-only and held), ownership signatures and mint certificates, over 8
branches (two mnemonics, four hosts including one with a port, both branch
parities) and 7 indices up to `u32::MAX`. The generator builds them from the
primitives like every other file here, and they match, byte for byte,
vectors generated from lnurl-wallet's `src/lib` and confirmed by lnurl-mint.
The address branch is the reference wallet's `m/139'/1'/d1..d4`, not the
draft text's `m/139'/d1..d4`; `conventions` records both. The self-check
recomputes every value, including recovering each `ck1` to its key and each
`cs1` to the mint's.

`vectors/nostr-seed.json` is an extension, not LUD-25, marked as such: a Part
2 address branch rooted in a Nostr identity key (`HMAC-SHA256(key,
"LNURLcash/nostr-seed")`, then the same path), for a holder with no BIP39
words. heartwood-esp32 derives it on the device and lnurlcash-kit exports
it; the generated file is identical to the one both already grade against.

## 0.8.0 - 2026-09-09

**A spent note must say so.** LUD-25 [#307][307] settled the hash lookup's
status contract the other way round from 0.7.0: a retained burned hash returns
a spent error, an unregistered hash stays unknown, and the two must be
distinguishable. A holder who kept only the hash can then learn a note was
redeemed without putting its bearer secret on the wire, which is the whole
point of the lookup. Mints passing 0.7.0's privacy check fail this one, and the
change is deliberate.

[307]: https://github.com/lnurl/luds/pull/307

- Revise spent-hash grading to match the proposed LUD-25 status contract:
  a retained burned hash must return a spent error, while an unregistered
  hash remains unknown. Add the adversarial `hidesSpent` fixture; retain
  `revealsSpent` as a compliant compatibility alias. This reverses the
  0.7.0 privacy check and requires corresponding mint changes.

- Documentation only, no grade changes. `previousPubkeys` is no longer a
  LUD-25 field: the spec carried it briefly and dropped it on 2026-09-04,
  replacing it with "`SERVICE` SHOULD NOT rotate `mintPubkey`" plus a
  `WALLET`-side MUST to pin per origin and require explicit holder approval
  for any replacement. The runner already graded it for shape only and never
  for presence, which is the right posture for a convention; the comments and
  the flag table now say that is what it is, and that a wallet must not read
  it as permission to move a pin by itself.

## 0.7.0 - 2026-09-04

**`cash-derivation.json`: LUD-25's own seed-recoverable note secrets.** The
draft specifies a BIP-32 scheme under `m/139'` and the reference wallet
implements it; `derivation.json` remains, unchanged, as the pre-spec HMAC
scheme that notes are still outstanding under.

Every case carries `cashRoot`, the four `domainIndices`, a `hardened` flag per
index, the `domainNode` and the resulting `k1`. The flags are the point of the
file. `d1..d4` are raw uint32 and BIP-32 reads any index `>= 2^31` as hardened,
so which levels are hardened is decided by the mint's own host name - an
implementation that masks the top bit, or hardens all four, derives a
different tree and restores nothing, silently. Both hosts in the vector land
on a mix, so an implementation that gets it wrong cannot pass by luck.

`bip32Vector1` carries BIP-32's own published test vector 1, so a port can
prove its CKDpriv before blaming the LUD-25 path above it. The generator
implements BIP-32 from `@noble` primitives rather than importing a BIP-32
library, for the reason at the top of `tools/generate.mjs`: a vector produced
by the library under test proves nothing.

## 0.6.0 - 2026-09-03

**Offline verification and mutation replay now grade the current LUD-25
MUSTs.** A rotate, split or merge without a valid note signature fails rather
than warning, as does a byte-identical retry that is answered as already
spent. The conforming mock now replays mutations by default; `signatures=false`
and `retriedMutation=refuse` remain explicit adversarial fixtures.

The optional hash lookup is also checked end to end once a mint offers it.
The runner requires exactly one of `k1` and `h`, compares the unknown-h response
with an unknown-k1 response, then burns the original note and confirms its hash
still gets that same unknown-note answer. This catches the privacy leak where a
mint answers a burned `h` as already spent. The mock gains separate
`revealsSpent` and `acceptsBoth` fixtures proving those checks fail.

The signature vectors now describe `mintPubkey` as a stable SERVICE key. It may
be the funding node identity where compatible signing exists, or a dedicated,
persistent secp256k1 key where it does not.

**The client-facing vectors carry the same MUSTs.** They had been left behind
by the prose, still describing a signature as one accepted shape among
several, so a wallet library could pass every vector while ignoring the
requirement entirely.

`withdraw-info.json` now puts `mintPubkey` on every accepted withdrawRequest
and rejects a response that omits it or publishes something that is not a
33-byte compressed secp256k1 key. A wallet handed a note by a mint that
publishes no key has nothing to verify it against, which is the gap offline
verification exists to close.

`responses.json` gains an `unverifiable` outcome for a mutation the SERVICE
confirms but does not sign. It is deliberately not folded into the existing
`error` or `ambiguous` outcomes: the mutation definitely landed, so the
wallet-generated secret is the only key to a real note and must be kept, and
a consumer that treats this as an ordinary failure loses the money it is
trying to protect. Every case now also declares the `op` it is driven
through, because a melt mints nothing and so needs no signature, while a
rotate returning none is the new outcome.

**The mock mint starts when its path reaches it through a symlink.** The
standalone guard compared `import.meta.url` against `file://` plus
`process.argv[1]`, and node resolves a module's URL to its real path while
argv[1] stays exactly as it was typed. A checkout symlinked into a sibling
workspace - which is how the language ports pick this repo up locally - failed
that comparison, so the mint exited silently, printing nothing at all. Every
port's adversarial suite then hung to EOF and reported the mint as never having
announced itself, which says nothing about the cause. CI, checking the repo out
for real, was never affected, so this only ever broke the local run.

## 0.5.0 - 2026-08-31

**Breaking: the current LUD-25 draft's mandatory mint comment is now the
baseline.** Every minting payRequest must advertise `commentAllowed >= 64`,
and every quote must carry `comment=hex(sha256(secret))`; missing or malformed
comments are refused before invoice creation. The payment preimage is
settlement proof and never a bearer credential. `mintToHash`/`h` remains an
additive ForgeSworn compatibility and receipt extension: when used, `h` must
repeat the mandatory comment and cannot replace it. The mock, runner,
lifecycle and pay-request vectors all enforce the same rule, including a
mismatched `h`/`comment` refusal. `commentFallsBack` remains only as the
non-compliant historical fixture documented in
`docs/COMMENT-IS-MANDATORY.md`.

**A mint that is not a Lightning Address is no longer failed for having no
mint address document.** The document is probed by swapping
`/.well-known/lnurlp/` for `/.well-known/lnurlw/` in the payRequest URL. On a
mint served from a plain path that swap changes nothing, so the probe
re-fetched the payRequest, read `tag: "payRequest"`, and failed the mint for
an optional document it has nowhere to publish. Found by grading
`bitkarrot/lnurlmint`, which is served at `/lnurlmint/lnurlp/<id>`; it now
grades 6 passed, 0 failed on the checks that predate the mandate above.


**Two checks for the draft's 25 August additions, both optional-graded.**

`answers a note lookup by hash without the secret` covers "Checking a note
without exposing it". The capability is detected rather than announced: the
draft deliberately gives an unrecognized `h` the same answer an unknown
`k1` gets, so a live note's own hash is the only probe that separates a
mint which implements the lookup from one which never did. A mint that does
not offer it is not graded down; one that offers it must omit `k1` from the
reply - a wallet asking by hash already holds the secret, and filling the
field in puts the note back on the wire the lookup exists to keep it off -
must report the same value by hash as by `k1`, and must refuse a hash it
never registered.

`refuses an oversized merge cleanly` covers the merge cap. The cap itself
is a MAY, so a mint that does not name one is not graded down, only
reported, since a wallet must then batch by URL length rather than rely on
a refusal. The one answer that fails is `OK`: every input on that probe is
fabricated by the runner, so a mint accepting it has minted an output
against notes it never held, which is what a truncated `k1` list read as a
shorter merge looks like from outside.

## 0.4.0 - 2026-08-26

**The mint-output naming check now reads the spelling LUD-25 actually
specifies.** The draft names the output with a LUD-12 `comment = hex(h)`,
advertised as a `commentAllowed` of at least 64; `mintToHash` is the
parameter form one mint shipped before the comment form was written. The
suite knew only the latter, so a mint naming notes exactly as the draft
describes graded as "not offered - a minted note's k1 is the invoice
preimage". That is the worst kind of wrong answer a conformance suite can
give: it tells a wallet author the safe mint is the unsafe one.

Both spellings are now read from the payRequest and the mint address
document, probed with a fresh hash each (a mint that binds output ids
uniquely would rightly refuse the second spelling for naming an output the
first just took), and reported as `named by comment` / `named by h`.

The two are deliberately not probed identically, because the draft's rules
for them are opposites:

- `h` is a parameter invented for naming, so a malformed one MUST be
  refused before an invoice exists. Unchanged.
- `comment` is plain LUD-12 free text any wallet may send for unrelated
  reasons, so a comment that is not a bare hash MUST fall back to crediting
  `k1=P` rather than be refused, and the mint MUST NOT serve LUD-21 `verify`
  on that fallback - there the preimage is not proof of payment, it is the
  note. Both are now checked, the second as a failure.

Only `mintToHash` is expected in both documents. `commentAllowed` is a
payRequest field; the mint address document is a withdrawRequest, where a
LUD-12 comment has nowhere to go, so its absence there is no longer
reported as a disagreement.

**A rate-limited grade no longer accuses the mint.** Every mint quote
issues a real invoice on a real node, so a grader firing a dozen looks like
the abuse a limiter exists to stop - and probing two spellings nearly
doubled the count. HTTP 429 was indistinguishable from a spec refusal, so
the mint was reported as violating whatever check happened to be running
when the bucket ran dry. 429 is now waited out (honouring `Retry-After`)
and retried, and reported as an incomplete grade rather than a verdict if
it persists.

The mock mint gains `commentAllowed`, `commentRefusesMalformed` and
`verifyOnUnnamedMint` to cover all of this.

## 0.3.0 - 2026-08-24

- Add an optional bound-mint settlement receipt for sealed signers. A
  receipt-capable quote commits to `mint: {h, amount}` before payment; its
  settled LUD-21 response repeats the invoice, output and exact net value and
  adds the ordinary LUD-25 note signature. Absence remains compatible with
  the current preimage-and-rotate flow.
- `vectors/mint-to-hash.json` now carries the valid quote, unsettled and
  settled shapes plus wrong-output, wrong-amount, premature-signature and
  invalid-signature cases. `docs/BOUND-MINT-RECEIPTS.md` contains candidate
  normative LUD-25 text and the compatibility matrix.
- The mock mint gains `mintReceipt`; when enabled it publishes the
  verification key before payment, commits the quote and signs only after
  settlement. Self-check and self-grade verify the complete lifecycle.

## 0.2.3 - 2026-08-22

- **New check: `keeps signatures off the informational endpoint`.** LUD-25
  says signatures are only ever delivered in the `withdrawSuccessResponse`
  of a rotate, split or merge, and that the informational endpoint never
  returns one. Nothing graded it. A mint that hands one out there lets
  anyone holding a note's public URL mint an offline certificate for it,
  and invites a wallet to treat an online answer as offline proof. Both
  known mints pass; the check exists so a third cannot quietly not.

## 0.2.2 - 2026-08-22

- The mock mint publishes `payLink` on a note's informational GET, as the
  reference mint does. That is the way home for a holder who has nothing
  but a note: without it a wallet that only ever received notes cannot
  reach the document carrying the mint's retired signing keys, so a
  correctly announced key rotation is indistinguishable from a substituted
  key. `noteInfoPayLink: false` models a mint that does not publish it, and
  `payLinkOffOrigin: true` is the misbehaviour where a mint points its
  `payLink` at a different origin, nominating a third party to vouch for
  its own key history - a client must ignore that.

## 0.2.1 - 2026-08-22

- The grader ships its own TypeScript declarations. The mock mint had them
  and the runner did not, so a TypeScript consumer hand-wrote a
  `declare module` shim, and those drift: moneyer carried one, `gradeBoundMint`
  landed here, and the shim did not know about it. A consumer could not call
  the newest check without editing a copy of a declaration it does not own.
  Now `runner/index.d.ts` sits next to the code it describes and the exports
  map points at it. No runtime change of any kind.

## 0.2.0 - 2026-08-22

- Naming the note you are buying. In LUD-25 a minted note's `k1` is the
  payment preimage, so the preimage IS the money, and two sets of people
  learn it without being trusted with it: every routing node on the
  payment path, because that is how HTLC settlement works, and anyone who
  merely saw the invoice, because they can poll LUD-21 verify with its
  payment hash and take the preimage the moment it settles. A QR on a
  desktop screen is exactly that. "Rotate immediately" is the only defence
  and it is a race. A wallet may instead send `h` on the LUD-06 pay
  callback, the sha256 of a secret it chose, and be credited there.

  - New `vectors/mint-to-hash.json` fixes the parameter and both refusal
    reasons, so kits in other languages answer the same wallet the same
    way. `h` is 64 lowercase hex, exactly what it means on the withdraw
    callback. A malformed one is refused with `Invalid h.` before any
    invoice exists, so a wallet never pays for a quote the mint was always
    going to reject; one that already names a note, an invoice, or another
    quote's output is refused with `Invalid or already spent k1.`, the
    same reason the withdraw callback gives a colliding output hash, so no
    oracle appears. Ten cases, four of them refusals, plus a worked
    settlement both ways round: bound, the note is at the wallet's own
    secret and the preimage opens nothing; unbound, it is the preimage's,
    exactly as before.

  - Support is advertised in three places and they say different things.
    `mintToHash: true` on the payRequest means "I accept an `h` on my pay
    callback", and since every mint publishes a payRequest while the mint
    address document is experimental, that is the one a wallet decides
    from. The mint address document repeats it, as corroboration. The pay
    callback's own response echoes it when *that* quote was bound, which
    is the one that matters at the moment money moves, because the other
    two can be cached or stale. Anything that is not exactly the boolean
    `true` is no, everywhere, so a mint that omits the field is safely
    read as not bound. All fifteen spellings are in the vector.

  - Mock knob `mintToHash`, off by default, and with it off nothing about
    this reaches the wire: nothing is advertised anywhere and the pay
    callback does not read `h` at all. `mintToHashAdvertisedOn` narrows
    which of the three places claim it, changing only what is claimed and
    never what the mint does, so a mint that shipped the feature before
    the advertisement can be reproduced. Three misbehaviours, each needing
    `mintToHash` alongside: `mintToHashAcceptsMalformedH`,
    `mintToHashAcceptsUsedH` and `mintToHashIgnoresH`, the last of which
    claims the capability, echoes it on the quote, and mints at the
    payment hash anyway.

  - New grader check `accepts an output hash on the mint quote
    (mintToHash, optional)`. Soft where it should be: a mint that says
    nothing anywhere and ignores `h` is reported as not offering it and
    the run passes, which is every mint today and not a defect. A mint
    that claims it is asked to prove the refusals, and an invoice issued
    for a malformed `h` fails, because a wallet that pays for a quote the
    mint will reject has bought nothing while the mint keeps the sats.
    Disagreements between the three claims are named rather than failed:
    none of them loses anyone money on its own, since a wallet reading a
    missing field as false falls back to the preimage flow.

  - New grader check `a bound mint credits the hash the wallet named
    (optional)`, exported as `gradeBoundMint` and wired to a new
    `--preimage` flag. Like the minted-value check it needs a payment the
    runner cannot make itself: given the note URL carrying the wallet's
    own secret and the preimage of the invoice that funded it, it fails a
    mint that claimed the capability and did not bind. That is the one
    worth failing rather than warning, because a wallet that believed the
    claim stopped rotating on sight.

  - Also refused now, on the withdraw callback: an `h` or `h2` colliding
    with the output a bound quote is waiting to credit. Unreachable unless
    `mintToHash` is on, so nothing about a mint without it changes.

  - The case rule, stated as a rule rather than a verdict. Hex is
    case-insensitive, so `AAAA...` and `aaaa...` are the same 32 bytes and
    name one output, not two. A wallet MUST send `h` as 64 lowercase hex,
    which keeps the producer side strict and is what every client here
    does. A service SHOULD normalise case before comparing, and MUST NOT
    treat an otherwise well-formed upper-case `h` as a different output
    from its lowercase form: keying the string it was handed files the
    note under the upper-case spelling and never finds it again when the
    wallet asks the withdraw endpoint for its own lowercase secret, and
    nobody is told. The vector says so with a worked pair and with two
    upper-case cases, one binding where its lowercase twin binds and one
    colliding where its twin collides, which is also what pins case being
    normalised *before* the collision check. Every genuinely malformed
    case is unchanged: empty, not hex, and both off-by-one lengths. The
    mock normalises. The grader does not probe it in either direction: a
    mint that normalises loses nobody money, and one that refuses upper
    case outright is being strict rather than wrong, because the wallet
    learns before it pays.

- New `vectors/derivation.json`: deterministic note secrets from a BIP39
  seed, so that a wallet can be restored from words alone and two
  implementations of the same wallet derive the same notes.
  - `k1` is WALLET-generated in LUD-25 and the draft says nothing about how
    one is produced, so a wallet is free to derive it instead of drawing it
    at random. Nothing about this is observable on the wire: the mint still
    only ever sees `sha256(k1)`.
  - The scheme, in full, so this entry alone is enough to reimplement it.
    `root = HMAC-SHA256(key = utf8("lnurlcash-note-v1"), msg = seed bytes)`,
    then `k1 = HMAC-SHA256(key = root, msg = utf8(host + ":" + index))`.
    Output is 32 bytes, lowercase hex, the same size as a payment preimage.
    `host` is the mint host as the wallet stores it, lowercase, with the
    port when there is one; `index` is decimal ASCII counting from 0. The
    seed is the 64-byte BIP39 seed of a 12-word English mnemonic with no
    passphrase.
  - Cases cover the standard `abandon ... about` mnemonic at `mint.example`
    for indices 0, 1, 2, 19 and 20 (19 and 20 straddle a 20-index gap
    limit), a second mnemonic at the same host and index to show the seed
    separates them, and a host carrying a port.
  - Every case carries `seedHex` as well as the mnemonic, so an
    implementation with no BIP39 library can still test the derivation
    half on its own.
  - `@scure/bip39` is a devDependency, used only to generate the file. The
    published package gains no runtime dependency.

- Self-check covers the new file: every `k1` recomputes from its own
  `seedHex`, every mnemonic validates against the English wordlist and
  produces the stated seed, and no two cases collide.

- The retried mutation. Every mutation in LUD-25 is a GET, and HTTP stacks
  retry a GET when the connection they used is dropped: Go's `net/http`
  retries one that failed on a reused idle connection, the JDK's
  `HttpClient` retries idempotent methods with no switch to turn it off.
  The service therefore sees the byte-identical request twice, and by the
  time the second arrives its inputs are burned. Answering it as an
  already-spent input tells the holder the mutation never happened, and a
  holder that believes it discards the only copy of a secret the service
  really did mint a note against. Nobody is told; the money is gone.

  - New `vectors/retried-mutation.json` fixes what identical means, so two
    services do not give the same wallet two different answers to the same
    dropped connection: the same input `k1` set (a set, so a merge naming
    the same notes in a different order is the same merge), the same `h`,
    the same `h2` and the same `amount`, present or absent alike. Twelve
    cases, four of them replays and eight of them still double-spend
    attempts, each turning on one thing being different. Anything that is
    not a retry keeps today's refusal and today's reason string, so no
    oracle appears for whoever holds a burned secret. Provenance is
    recorded, never inferred: matching on "a note exists at `h`" alone
    would let anyone holding a burned `k1` and any outstanding note id
    pull a success out of a mint.

  - Mock knob `retriedMutation`, `'refuse'` by default, which is exactly
    what this mock has always done. `'replay'` answers a byte-identical
    repeat with the original success. The replay path is a read: it burns
    nothing, mints nothing and moves no balance, and the signature is
    recomputed from the output id and amount rather than stored.

  - New grader check `replays a retried mutation rather than refusing it
    (optional)`, covering a rotate and a split so `h2` and the change
    amount are covered too. Soft, because this is a SHOULD: a mint that
    refuses the retry is reported as not having implemented it, not
    failed. What is not soft is damage, so a retry that burns the output
    or changes its value fails outright whichever answer it gives.

  - The existing `refuses a replayed burn` check is untouched. It sends a
    burned input with a *fresh* output hash, which is a genuine
    double-spend attempt and a different request, and it still passes in
    both modes.

- Three optional extensions a mint may publish, none of them in LUD-25,
  all of them absent or off unless asked for. A mock started with no
  options answers byte for byte what it answered before, and a mint
  publishing none of them is not graded down.

  - **Mint info** on the experimental discovery endpoint. Mock knobs
    `name`, `description`, `contact` (`{nostr, email, url}`), `tosUrl`,
    `motd`, `version` and `previousPubkeys`, appended after the existing
    fields so nothing above them moves. `fees: {baseFeeMsat, feePpm}` is
    emitted whenever a fee is configured: the structured twin of the fee
    line in the payRequest metadata, which stays exactly as it was.
    `nodeCapacity` is emitted as before, under that name.

  - **Liabilities**. Mock knob `stats: true` (default `false`, and when
    off `/stats` falls through to the same 404 every unknown path gets)
    serving `GET /stats` as `{at, outstandingMsat, outstandingNotes,
    pendingMsat, pendingMelts, oldestPendingMeltAgeSecs, localBalanceMsat?,
    coverage?, reconciledAt}`. Notes here are not blinded, so a mint can
    state what it owes exactly. A note mid-melt counts under `pending`
    rather than `outstanding`: its value is committed, not free, and it
    comes back if the payment fails. `coverage` is
    `localBalanceMsat / outstandingMsat` to four decimal places, omitted
    when nothing is owed. Knob `localBalanceMsat` sets what the node
    claims to hold, so a mock can be told to look under-covered.

  - **Signing-key rotation**. Mock knobs `previousPrivateKey` (an old key
    the mock still holds; its public half joins `previousPubkeys` on its
    own) and `previousPubkeys`. `state.creditNote(k1, amount,
    {previousKey: true})` signs one note under the old key and leaves the
    rest under the new, and `/_test/credit?...&key=previous` does the
    same out of process. `signWithPreviousKey` issues every note under the
    old key while still advertising the new one: the mid-rotation state a
    mint passes through when the advertisement moves before the signer.

- Grader, all soft, all read-only:

  - `publishes a mint address (experimental, optional)` keeps its name and
    its existing assertions, and now checks the shape of the new fields
    when they are present: the string fields non-empty, `tosUrl` and
    `contact.url` fetchable, `contact.nostr` decoded as an npub rather
    than pattern-matched, `contact.email` address-shaped, `fees` numeric
    and not negative, `previousPubkeys` an array of 33-byte compressed
    pubkeys in hex that does not merely restate the current one. A
    malformed field is a warning, never a failure, and absence is neither.
    The pass line names which fields it saw. A mint publishing its node
    capacity as `nodeCapacityMsat` warns as well: the wire name carries no
    suffix, and anything mapping the documented name reads undefined.

  - New `publishes liabilities (optional)`. No `/stats`, or a `/stats`
    that answers with something other than a liabilities body, is a
    warning and nothing more. When it does answer, `outstandingMsat` must
    be a number at or above zero and `coverage` must be numeric when
    present. A node holding less than the mint owes warns rather than
    fails: whether a mint is fully backed is the operator's to disclose,
    and one that publishes an uncomfortable number is behaving better than
    one that publishes nothing.

  - `signs the notes it issues (optional)` accepts a signature recovering
    any key the mint publishes, the current `mintPubkey` first and then
    anything in `previousPubkeys`, and says which it was. Grading a note
    issued before a rotation as forged would punish a mint for rotating
    properly. `gradeNote` takes the list as `options.previousPubkeys`; the
    CLI carries it across from the discovery endpoint on its own, which
    `gradeMint` now hangs off the payRequest it returns as `mintAddress`.

- New `vectors/payment-request.json`: one holder asking another for value,
  as a string a payer's wallet can act on. Not to be confused with
  `pay-request.json`, which is the LUD-06 payRequest a mint publishes; no
  mint is involved in reading this one.
  - Encoding is the NUT-18 `creqA` idiom with our own prefix:
    `lnurlcashreq1` followed by the request canonicalised under RFC 8785
    (JCS) and carried as unpadded base64url. Canonical because two wallets
    building the same request must produce the same string, or the payee
    cannot match what came back to what they asked for. One encode case is
    the same request with its keys in a different order, encoding
    identically, and one carries a non-ASCII memo, which JCS leaves alone
    rather than escaping.
  - `amount` is whole sat as a decimal string, matching what the 402
    payment-method schemas carry; the payer sends `amount * 1000` msat
    exactly. Sub-sat requests are not a thing.
  - Decode cases cover the round trips, an expiry still in the future, an
    expired one, one expiring exactly now, a bad prefix, no prefix, a
    payload that is not base64url, a payload that is not a JSON object, an
    unknown version, a non-integer amount in four spellings, an empty
    mints array, no `methodDetails` at all, a `to` that is neither an npub
    nor address-shaped, a `to` that looks like an npub but does not
    decode, a currency that is not sat, and a malformed id. Every refusal
    names a reason from a declared list, and every declared reason has a
    case.
  - The file states `evaluatedAt`, a fixed unix time the decode cases are
    read at, so an expiry means the same thing on every run.

- New `vectors/settle-for-value.json`: the decision table a server works
  through when a bearer note arrives as payment, with the order it works
  through it in.
  - The order is the interesting part. Host, then what the mint says
    (which is where a spent or in-flight note surfaces), then the
    signature when one is required, then the value, then the rotate. A
    note wrong in two ways is refused for the first reason in order, or
    two servers explain the same note two different ways, and cases where
    two things are wrong at once pin that.
  - The rotate is deliberately last: it is both the ownership transfer and
    the double-spend check, and a server that rotates before comparing the
    amount has taken the money and refused the request.
  - Outcomes are `accept`, `wrong-host`, `insufficient`, `bad-signature`,
    `missing-signature`, `spent` and `pending`, all reachable. Also pinned:
    hosts compare lowercased with the port included, an empty accepted-mint
    list takes nothing rather than everything, a note worth exactly the
    price is paid, and a signature that does not verify is accepted when
    none was required, because the value came from asking the mint and the
    mint is authoritative.

- Self-check reimplements both decision tables rather than calling the
  generator's, because a check that calls the function it is checking
  proves only that the function is deterministic.

- `signature.json` gains a `rotation` block: a note signed under a
  previous key with both keys published (valid), the same signature byte
  for byte with only the current key published (invalid), a
  current-key signature alongside a published previous one (valid), and a
  signature under a key that was never published (invalid). The cases
  carry `mintPubkeys` as a list rather than the single `mintPubkey` the
  existing cases carry, and live in their own block for that reason: a
  verifier that knows nothing about rotation reads `cases` and is
  completely unaffected by this release.

## 0.1.2 - 2026-08-21

- The minted-value check took a band instead of a single number, because
  it was failing the reference implementation.
  - LUD-25 states the mint fee as `base_fee_msat` plus a ppm cut and says
    nothing about rounding. dni's lnurl-mint ceilings that fee to a whole
    sat on purpose, so the mint is "never short a sat"; moneyer is
    msat-exact. Every public mint on the awesome list except moneyer runs
    lnurl-mint, so the majority of live services round.
  - The check asserted equality against the msat-exact formula, and even
    named the rounding in its failure message as something "the formula
    does not allow". Measured on real sats: 40,000 msat at
    mint.forgesworn.dev with a 1000 + 1000 ppm fee credits 38,000, not
    38,960. A clean grade was unreachable for the reference.
  - Deciding which reading is right is not this repo's job - "either may
    be wrong, and the LUD-25 PR is where that gets settled". So the
    compliant answer is now the range between the two: the formula is the
    most a holder can be credited, the sat-ceilinged fee the least. The
    report names which one it saw.
  - Both edges are graded, and selfgrade proves it: a msat past the
    ceilinged fee fails, and so does crediting more than the formula. A
    band with no edges would grade nothing. The mock's `roundFeeToSat` is
    reclassified from a misbehaviour to the reference's behaviour, and
    gains `extraFeeMsat` for landing outside the band deliberately.

- Two refusals LUD-25 spells out were never graded. Both are reachable
  against a live mint, and both were being stepped around rather than
  tested.
  - `refuses a split with no h2`: a split names two outputs, so a mint
    given only `h` either refuses or invents the change note's secret
    itself. The second is the exact prior-holder exposure wallet-generated
    secrets exist to close, and it was ungraded.
  - `refuses a split whose change cannot cover the base fee`: the grader
    already knew the advertised base fee, and skipped (`note too small to
    split past the advertised base fee`) rather than deliberately leaving
    change one msat short of it. It now does that on purpose and expects
    `insufficient value`. Warns when no fee is advertised, since the rule
    cannot bite.
  - Both confirm the note survives the refusal, and both are self-verified:
    the mock gains `acceptsMissingH2` and `splitIgnoresBaseFee`, and
    selfgrade asserts each is caught by name rather than by failure count.
- The grader never melts, so `pending`, restore-on-failure and a melt's own
  LUD-21 `verify` cannot be graded against a live service - melting real
  sats is not something a grader may do on its own initiative. The mock
  covers all three for client-side suites. Said so in the README, which
  previously left the gap to be inferred.

- `withdrawLink` has two legal spellings in the wild. LUD-25 calls it "a
  raw, non bech32-encoded URL as described in LUD-17", and LUD-17 describes
  both the `lnurlw://` scheme and the plain `https://` URL it stands for.
  lnurl-mint (and the spec's own diagram) emit `https://mint.example/w`;
  moneyer emits `lnurlw://moneyer.dev/w`. The mock mint only ever served
  the second, so a client that broke on the reference mint's form would
  still have passed here.
  - The mock mint now serves the plain `https://` spelling by default,
    matching the reference mint, and takes `withdrawLinkForm: 'lnurlw'`
    for the other. A test asserting the old `lnurlw://` default needs
    updating (lnurlcash-kit's did).
  - `pay-request.json` gains accepted cases for the plain form and for an
    onion host; a parser must pass both through untouched.
  - The grader accepts either spelling, rejects a bech32 `lnurl1...` value,
    and names the form in its report. Its three ad-hoc `lnurlw://` rewrites
    are now one exported `fromLud17`.
  - Selfgrade runs the compliant mock in both forms.

## 0.1.1 - 2026-08-20

- The mock mint's mint-address response now carries the node stats
  lnurl-mint advertises: `nodeCapacity` (msat), `nodeNumChannels` and
  `nodeNumPeers`. `nodeCapacity` is the field an implementation is most
  likely to rename on its own side and then forget to map - lnurl-wallet
  and lnurlcash-kit both did, and neither test caught it, because nothing
  they tested against ever sent the wire name.

## 0.1.0 - 2026-08-20

First release. Three things, usable independently.

- **`vectors/`** - language-neutral JSON test vectors, generated and frozen.
  Load them from a suite in any language; the release gate regenerates them
  and refuses to publish if a single byte moved.
- **`mock-mint/`** - a real HTTP mint that misbehaves on demand, in every
  way the spec warns about: destroyed responses, never-settling melts,
  wrong-`k1` echoes, mutation on non-GET, secrets served before settlement.
  Typed for TypeScript consumers.
- **`runner/`** - `lnurlcash-conform <mint>` grades a live service and exits
  non-zero if it is non-compliant. Read-only by default; `--spend` opts into
  the mutating checks, `--note`/`--paid` adds the minted-value check without
  spending anything.

Checks in this release cover the six LUD-25 endpoints, the fee algebra on
mutations (base fee from split change, `(n-1)` refunds on merge, insufficient
value), the adversarial mutation shapes a mint must refuse, that a mint never
mutates on a non-GET request, and that LUD-21 verify serves no secret before
settlement.
