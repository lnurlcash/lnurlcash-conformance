// Types for the mock mint, so TypeScript consumers get the misbehaviour flags
// checked rather than reaching for `any`. Hand-written to match index.mjs;
// the flag list here is the same one DEFAULTS declares there.

export type SignatureLayout = 'trailing' | 'leading'

export type NoteState = 'outstanding' | 'pending' | 'burned'

export type WithdrawLinkForm = 'lnurlw' | 'plain'

export type RetriedMutation = 'refuse' | 'replay'

/** a time-claim rule a misbehaving mock can be told to skip */
export type TimeRule = 'blockHeight' | 'future' | 'blockCount' | 'relative'

export type HashLookup =
  | boolean
  | 'echoesK1'
  | 'answersUnknown'
  | 'hidesSpent'
  /** Legacy alias for true: spent hashes are now distinguishable. */
  | 'acceptsBoth'

/** where a mint claims it accepts an `h` on its pay callback */
export type MintToHashPlace = 'payRequest' | 'mintAddress' | 'quote'

export interface MockMintOptions {
  username?: string
  minSendableMsat?: number
  maxSendableMsat?: number
  /**
   * withheld on minting, advertised as lnurlcash.fees {base_msat, ppm} and
   * quoted as each mint invoice's lnurlcash.credit (luds 3751008)
   */
  baseFeeMsat?: number
  feePpm?: number
  /**
   * 'lnurlcash' (default) puts LUD-25's fields in one lnurlcash object;
   * 'flat' spells them at the top level with a "Mint fees:" metadata token,
   * as before luds 3751008. Non-compliant.
   */
  shape?: 'lnurlcash' | 'flat'
  /** advertise lnurlcash.fees (default), a MUST */
  feesAdvertised?: boolean
  /** quote lnurlcash.credit with every mint invoice (default), a MUST */
  quotesCredit?: boolean
  /** serve the mint payRequest at _@ as well as mint@ (default), as LUD-26 has it */
  underscoreMint?: boolean
  /**
   * 'trailing' is the LUD-25 wire format (r || s || recovery id). 'leading'
   * reproduces the layout lnurl-mint once emitted, forwarding its node's
   * signmessage output unreordered.
   */
  signatureLayout?: SignatureLayout
  /**
   * Certify every note issued with a cs1 over hex(Q), a bearer note
   * included (default). LUD-25 makes certifying a MUST (luds fd80cdd);
   * false withholds c everywhere, which the grader fails.
   */
  signatures?: boolean
  /**
   * The time a certificate carries (luds fd80cdd). 'now' (default) is
   * compliant; 'none' signs the 65-byte form without t; 'future' signs an
   * hour ahead of the clock; 'unsigned' carries t but signs without it.
   */
  certificateTime?: 'now' | 'none' | 'future' | 'unsigned'
  /** The reason a spend of a burned note gets at the callback. Default "already in use". */
  burnedReason?: string
  /**
   * How a burned or mid-melt note answers the informational GET: 'zero'
   * (default, luds fd80cdd) a withdrawRequest worth 0 with no certificate;
   * 'error' the earlier burnedReason or "pending" as errors. Non-compliant.
   */
  goneAtInfo?: 'zero' | 'error'
  /** The reason an uncredited note gets. Default "unknown note" (luds fd80cdd). */
  unknownReason?: string
  /** Publish lnurlcash.mintPubkey on the mint payRequest (default), a MUST since luds fd80cdd. */
  payRequestMintPubkey?: boolean
  /** Cache-Control: no-store on the withdraw endpoint and callback (default). */
  noStore?: boolean
  /** non-compliant: name verify URLs by the payment hash rather than an unguessable token */
  verifyByPaymentHash?: boolean
  /** non-compliant: refuse a swap amount that is not whole satoshis, as luds fd80cdd until 67fbf61 had it */
  refusesMsatAmounts?: boolean
  /** non-compliant: charge swaps the base-fee algebra from before luds 9f2f8b5 */
  chargesSwapFees?: boolean
  /** non-compliant: take a swap sent by GET, as before luds bea9255 */
  swapsByGet?: boolean
  /** non-compliant: answer a swap's POST without Access-Control-Allow-Origin: * */
  noSwapCors?: boolean
  /** what a second mint invoice for a pending Q gets: 'pending' (default), or non-compliant 'issued' */
  pendingQuote?: 'pending' | 'issued'
  /** what a retried mint request gets: 'replay' (default) the original invoice, or non-compliant 'fresh' */
  quoteRetry?: 'replay' | 'fresh'
  /**
   * The hosts a spend's signature may be bound to, as a list or a
   * comma-separated string. Unset, the hostname the mock was reached at.
   */
  domains?: string[] | string
  /**
   * How the payRequest spells its withdrawLink. 'plain' (default) is the
   * fetchable https:// URL the reference mint emits and the spec's diagram
   * shows; 'lnurlw' is the LUD-17 scheme form. Both are legal; test against both.
   */
  withdrawLinkForm?: WithdrawLinkForm
  /**
   * LUD-21 verify endpoint (default on). Off means 404, not merely
   * unadvertised; a melt MUST carry verify since luds fd80cdd.
   */
  verify?: boolean
  privateKey?: string

  /**
   * Publish LUD-19 `payLink` on a note's informational GET (default), a
   * MUST since luds fd80cdd: it tells a WALLET the link is a note.
   */
  noteInfoPayLink?: boolean

  // ---- misbehaviour ----
  /**
   * Point `payLink` at a different origin, nominating a third party to
   * vouch for this mint's key history. A client must ignore it.
   */
  payLinkOffOrigin?: boolean
  /** answer the informational GET with a k1 other than the one queried */
  echoWrongK1?: boolean
  /** report a maxWithdrawable that is not what the note is worth */
  lieAboutValue?: number
  /** minWithdrawable equal to the value, as before luds b071263 (fault) */
  exactMinWithdrawable?: boolean
  /** hang up mid-mutation, leaving the outcome unknown while it still lands */
  dropAfterMutation?: boolean
  /** reply 200 with a body that confirms nothing */
  unconfirmedMutation?: boolean
  /** reply with a body that is not JSON at all */
  malformedJson?: boolean
  /** hold every melt in flight forever, so the note stays locked as pending */
  meltNeverSettles?: boolean
  /** fail every melt's payment, restoring the note */
  meltAlwaysFails?: boolean
  /** non-compliant: generate the replacement secret SERVICE-side and hand it back */
  serverGeneratedSecrets?: boolean
  /** non-compliant: round the credit down to whole satoshis, below what the fees give */
  creditRoundedToSat?: boolean
  /** non-compliant: quote and credit this many msat less than the fees give */
  extraFeeMsat?: number
  /** non-compliant: credit this many msat less than the invoice quoted */
  creditBelowQuote?: number
  /** delay before responding, in milliseconds */
  slowMs?: number
  /** reject splits and mints, as a mint winding down does */
  sunset?: boolean
  /** non-compliant: serve the preimage from verify before settlement */
  verifyLeaksEarly?: boolean
  /** expose /_test/ endpoints. Never enable against anything real. */
  testHooks?: boolean

  // ---- misbehaviour: the unified taproot model (luds 6e865b1) ----

  /** non-compliant: accept a leaf version other than 0xc0, as consensus alone does */
  leafVersionUnchecked?: boolean
  /** non-compliant: accept a leaf carrying an OP_SUCCESSx opcode */
  opSuccessUnchecked?: boolean
  /**
   * non-compliant: ignore a script path's time claim. true skips every
   * rule; otherwise one or more of 'blockHeight', 'future', 'blockCount'
   * and 'relative', as a list or comma-separated.
   */
  ignoresTimeClaims?: boolean | TimeRule | TimeRule[] | string
  /** non-compliant, over-strict: refuse every non-zero locktime, a past one included */
  refusesLocktimes?: boolean
  /** non-compliant: accept any ck1 whose Q is outstanding without checking its signature */
  unverifiedCk1?: boolean
  /** non-compliant: answer the informational GET for a k1 by its Q, never verifying the spend */
  infoSkipsVerification?: boolean
  /** non-compliant: match a retried swap on raw strings rather than the notes they name */
  replayMatchesStrings?: boolean
  /** the reason a p or mint comment naming an outstanding or burned note gets; LUD-25 fixes "already in use" */
  alreadyInUseReason?: string
  /** non-compliant: refuse a cp1 wherever one may go, as a mint without key-path notes does */
  refusesCp1Outputs?: boolean
  /** non-compliant: accept a cp1 whose Q is not the x coordinate of a curve point */
  acceptsOffCurveCp1?: boolean

  // ---- optional, non-spec extensions ----
  //
  // None of these is in LUD-25 and none is on by default. Every one is
  // absent from the wire unless it is set.

  /** operator-facing name, on the experimental discovery endpoint */
  name?: string
  /** one line about the mint, on the discovery endpoint */
  description?: string
  /** how to reach the operator, on the discovery endpoint */
  contact?: MintContact | string
  /** link to the mint's terms, on the discovery endpoint */
  tosUrl?: string
  /** message of the day: how an operator talks to holders */
  motd?: string
  /** the mint software's version string */
  version?: string
  /**
   * Compressed hex pubkeys this SERVICE has signed under before, so notes
   * it already issued still verify after a signing-key rotation. Emitted
   * only when the list is not empty. A comma-separated string is accepted
   * so the CLI can pass one.
   */
  previousPubkeys?: string[] | string
  /**
   * An old signing key the mock still holds, so a case can issue one note
   * under it and the rest under the current key. Its public half joins
   * previousPubkeys automatically. A real mint that has rotated keeps only
   * the public half.
   */
  previousPrivateKey?: string
  /**
   * Sign every note this mock issues under previousPrivateKey while still
   * advertising the current key as mintPubkey: the mid-rotation state a
   * mint passes through when the advertisement moves before the signer.
   */
  signWithPreviousKey?: boolean
  /**
   * What a retried swap or melt gets. A WALLET that never heard an
   * outcome sends the same request again. 'replay' (default) returns the
   * original success as LUD-25 requires; 'refuse' is the non-compliant
   * fixture. The same swap means the same set of notes burned and the
   * same p and amounts in the same order, compared as the Qs they decode
   * to; anything else naming a burned input is refused as before.
   */
  retriedMutation?: RetriedMutation
  /**
   * The informational lookup by `?p=` (a cp1, or a bearer note's hex h;
   * which LUD-25 makes a MUST. `true` is
   * conforming; string values reproduce distinct non-compliant responses,
   * and false an older SERVICE the grader fails.
   */
  hashLookup?: HashLookup
  /** serve GET /stats, the liabilities endpoint. Off means 404, as before. */
  stats?: boolean
  /** what the node behind a stats-publishing mock claims to hold */
  localBalanceMsat?: number
  /**
   * Additive compatibility spelling for the mandatory mint comment. Off,
   * `h` is not advertised or read, while comment-bound minting remains the
   * baseline. On, WALLET may repeat the same 64-hex output commitment as
   * `h`, enabling the ForgeSworn/Moneyer quote and receipt vocabulary.
   *
   * The capability is advertised in three places: `mintToHash: true` on
   * the payRequest (every mint has one, so it is what a wallet decides
   * from), the same on the mint address document (corroboration, for
   * consistency with the other capability fields there), and the same
   * echoed on the pay callback's own response when THAT quote was bound.
   *
   * Case is normalised before `h` is compared or keyed: hex is
   * case-insensitive, so the two spellings are one output rather than
   * two. A wallet still sends lowercase.
   */
  mintToHash?: boolean
  /**
   * Emit the optional mint:{h,amount} quote commitment and add the normal
   * note signature on settled LUD-21 verification. Requires mintToHash,
   * verify and signatures. Off by default for baseline compatibility.
   */
  mintReceipt?: boolean
  /**
   * non-compliant, and only reachable with mintToHash on: issue an
   * invoice for an `h` that is not 64 lowercase hex, so a wallet pays for
   * a quote this mint was always going to refuse.
   */
  mintToHashAcceptsMalformedH?: boolean
  /**
   * non-compliant, mintToHash on: issue an invoice for an `h` that
   * already names a note, an invoice or another quote's output, so two
   * payers' money points at one id.
   */
  mintToHashAcceptsUsedH?: boolean
  /**
   * non-compliant, mintToHash on: accept `h` and mandatory `comment` even
   * when they name different outputs. The normative comment still binds
   * the note, but the extension claim and any h-watching signer disagree.
   */
  mintToHashIgnoresH?: boolean
  /**
   * Which of the three places this mock claims the capability in.
   * Undefined means all three, which is what an honest mint publishes.
   * Narrowing it changes only what is CLAIMED, never what the mint does:
   * `['quote']` is the mint that shipped the feature before the
   * advertisement, and `['payRequest', 'mintAddress']` is the one that
   * binds without confirming at the moment money moves. Read only when
   * mintToHash is on. A comma-separated string is accepted so the CLI can
   * pass one.
   */
  mintToHashAdvertisedOn?: MintToHashPlace[] | string

  // ---- LUD-26 Lightning Address ----
  //
  // Registration (POST, PUT and DELETE on /.well-known/lnurlp/<username>)
  // is always served.

  /**
   * Pre-register `registeredUsername` against 26-vectors.json's first share
   * (derivation[1], account 0, share 0), already paid, so its notes are
   * luds' own.
   */
  registeredAddress?: boolean
  /** default 'alice' */
  registeredUsername?: string
  /** the address fee per registration, charged with the registration's own pr; 0 is free */
  addressFeeMsat?: number
  /** non-compliant: serve an address before its fee settles */
  publishesUnpaidAddress?: boolean
  /** non-compliant: accept any registration, update or unregister proof */
  registrationUnverified?: boolean
  /** non-compliant: verify proofs over sha256 of the messages before luds 139c239, not their tagged hash */
  legacyProofs?: boolean
  /** non-compliant: answer a repeated registration "already registered", not as a retry */
  refusesRegistrationRetry?: boolean
  /** non-compliant: serve no cx1 check at mint@?cx1= */
  noCx1Check?: boolean
  /** non-compliant: issue a mint invoice for a comment naming a registered share's next keys */
  acceptsShareKeyComments?: boolean
  /** non-compliant: let a POST replace a registration */
  overwritesRegistration?: boolean
  /**
   * non-compliant: true accepts any cx1 again; 'afterUnregister' forgets a
   * cx1 once off file; 'byCx1' compares the string rather than x(P)
   */
  reusesCx1?: boolean | 'afterUnregister' | 'byCx1'
  /** non-compliant: register `mint`, `_` or a username outside a-z0-9-_. */
  acceptsReservedUsernames?: boolean
  /** non-compliant: verify only one of an update's two proofs */
  updateChecksOnly?: 'sig' | 'newsig'
  /** non-compliant: unregister on any proof */
  unregisterUnverified?: boolean
  /** 'lud26' (default) refuses with LUD-26's exact reasons; 'other' does not */
  registrationReasons?: 'lud26' | 'other'
  /** non-compliant: no Access-Control-Allow-Origin on POST, PUT and DELETE */
  noMutationCors?: boolean
  /** non-compliant: refuse the OPTIONS preflight */
  noPreflight?: boolean
  /** non-compliant: an address payRequest that sets commentAllowed */
  addressCommentAllowed?: boolean
  /** non-compliant: answer <name>+<tag> as an unknown user */
  plusTagUnknown?: boolean
  /** non-compliant: an address advertising other fees than mint@ */
  addressFeesDiffer?: boolean
  /** non-compliant: publish the share's cx1 as the retired text/cpub hint */
  addressHint?: boolean
}

export interface MockRegistration {
  cx1: string
  chainCode: Uint8Array
  /** the share's compressed P */
  pubkey: Uint8Array
  /** hex x(P) */
  xOnly: string
  /** false while held on an unpaid address fee */
  paid: boolean
  paymentHash?: string
}

export interface MintContact {
  /** an npub */
  nostr?: string
  email?: string
  url?: string
}

export interface MintLiabilities {
  at: string
  outstandingMsat: number
  outstandingNotes: number
  pendingMsat: number
  pendingMelts: number
  oldestPendingMeltAgeSecs: number | null
  localBalanceMsat?: number
  /** localBalanceMsat / outstandingMsat, 4 dp; omitted when nothing is owed */
  coverage?: number
  reconciledAt: string
}

export interface MockMintState {
  /**
   * Keyed by hex(Q), the note's taproot output key. `lockedAt` is when the
   * mock credited it (Unix seconds), where a relative lock starts; `h` is
   * a bearer note's hash, kept only when it was named by one.
   */
  notes: Map<
    string,
    {amountMsat: number; state: NoteState; lockedAt: number; h?: string; pendingSince?: number}
  >
  invoices: Map<
    string,
    {
      amountMsat: number
      preimage: string
      settled: boolean
      /** hex(Q) of the note this quote was bound to, when the wallet named one */
      boundTo?: string
      /** the hex h that named it, when it was named by one */
      boundH?: string | null
      /** the exact invoice returned on the quote, for LUD-21 binding */
      pr?: string
      /** the username an address payment credits */
      share?: string
      /** what the mint request asked to pay, so a retry is recognised */
      requestAmount?: number
      /** the username an address fee holds */
      registrationFor?: string
      /** hex(Q) an address payment was credited at, once settled */
      creditedTo?: string
    }
  >
  pubkey: string
  /** the keys this mint has signed under before, as the discovery endpoint publishes them */
  previousPubkeys: string[]
  opts: Required<MockMintOptions>
  /**
   * Fund a note directly, bypassing the minting flow. `k1` is any spend of
   * it: a 64-hex preimage (the bearer note it names), a ck1 or a cw1.
   * Returns the note's cs1 certificate, or undefined for the
   * `signatures: false` fixture.
   *
   * Pass `{previousKey: true}` to certify it under `previousPrivateKey`
   * instead, which is how a case puts one note under the old signing key
   * and the rest under the new one.
   */
  creditNote(
    k1: string,
    amountMsat: number,
    options?: {previousKey?: boolean}
  ): string | undefined
  /** Fund a note by what names it rather than a spend: a cp1 or a bearer note's hex h. */
  creditOutput(
    ref: string,
    amountMsat: number,
    options?: {previousKey?: boolean}
  ): string | undefined
  noteState(k1: string): NoteState | null
  /** Resolve the melt in flight on a note: settled burns it and its verify reports settled. */
  settleMelt(k1: string): void
  /** Fail the melt in flight on a note: the note is restored and its verify answers Not found. */
  failMelt(k1: string): void
  /** The payment hash behind a verify URL this mock handed out, or null. */
  paymentHashOfVerify(verifyUrl: string): string | null
  /**
   * Settle an invoice this mock issued, as its node would: a mint quote's
   * note, an address payment's share note (at `creditedTo`) or an address
   * fee's registration. Null for an unknown payment hash.
   */
  settle(paymentHash: string): MockMintState['invoices'] extends Map<string, infer I> ? I | null : never
  /** LUD-26 registrations, by username */
  registrations: Map<string, MockRegistration>
}

export interface MockMint {
  url: string
  port: number
  state: MockMintState
  close(): Promise<void>
}

export function createMockMint(options?: MockMintOptions): Promise<MockMint>
