# Bitcoin Quantum Defense Plan (Draft Proposal)

Dec 6, 2026 · Author: gepittman

> **Status:** draft for peer review, not a BIP. Written by gepittman with AI assistance (Claude) and reviewed and revised by the author. It builds on BIP-360, BIP-361 and existing mailing-list designs, which are credited in Section 9. Draft specs: [SPECS.md](SPECS.md). Prototype: [qdefense_proto.py](qdefense_proto.py). Criticism welcome.

## 1. Summary

This plan proposes a **modular, opt-in-first path** to make Bitcoin resilient to a cryptographically relevant quantum computer (CRQC). It deliberately splits the problem into pieces that can ship independently, so the uncontroversial parts aren't held hostage by the hardest debate (what to do with coins that never move).

The core idea is **"commit now, use later"**: users move into outputs that already contain a dormant post-quantum (PQ) spending path, while continuing to spend with cheap Schnorr signatures day to day. If a quantum threat materializes, the network only has to flip off the classical path — the PQ path is already sitting in everyone's coins.

The plan builds on work already in the BIP repository rather than competing with it:

- **BIP-360 (P2MR, Pay-to-Merkle-Root)** — merged as a Draft in February 2026. A Taproot-like SegWit v2 output (`bc1z…`) with the quantum-vulnerable key-path spend removed.
- **BIP-361 (Post Quantum Migration and Legacy Signature Sunset)** — Draft from April 2026 (Lopp et al.). A phased plan that first stops new sends to vulnerable outputs, then requires legacy spends to also pass a quantum-safe rescue protocol. Coins with no workable rescue path, such as P2PK, would in effect be locked.

This proposal adopts BIP-360 as the foundation, adds a pre-staged contingency mechanism, and keeps the legacy-coin decision in a separate, optional track.

## 2. The threat, in scope

- Shor's algorithm on a CRQC can derive a private key from an exposed secp256k1 public key. Both ECDSA and Schnorr are affected.
- **Exposed keys are the attack surface.** Coins are exposed when: the output type reveals the pubkey (P2PK, P2TR key path), an address has been reused after spending, or a pubkey has leaked off-chain (xpubs shared with services, multisig coordinators, etc.). Estimates in the current proposals put roughly a quarter to a third of all BTC behind already-exposed keys.
- **Long-exposure vs short-exposure attacks.** Long-exposure: attacker works on keys sitting on-chain for years (the main near-term risk). Short-exposure: attacker races a transaction in the mempool after its pubkey is revealed (requires a much faster machine; later risk).
- **SHA-256 mining is not the urgent problem.** Grover's algorithm gives only a quadratic speedup, and is not considered a practical threat to proof-of-work on any foreseeable timeline. Out of scope here.
- **Timeline reality.** Bitcoin's soft forks have historically taken years from proposal to activation, and a BIP-360 co-author has estimated a full migration could take ~7 years even if started immediately. The lead time is the threat.

## 3. Design principles

1. **Soft forks only.** Every consensus change is a soft fork. Non-upgraded nodes keep working.
2. **Modular.** Each phase is its own BIP and can be adopted, delayed, or rejected independently. Anyone can fork the reference code for one module without taking the others.
3. **Opt-in first, mandatory last (if ever).** Nothing restricts existing coins until a clear, pre-agreed trigger.
4. **Conservative cryptography.** Prefer hash-based signatures (security rests only on hash functions Bitcoin already trusts) over newer lattice schemes, with an upgrade path to add others.
5. **No added cost until needed.** Day-to-day spends stay Schnorr-sized. Users only pay for large PQ signatures if/when the classical path is disabled.
6. **Pre-staged, not improvised.** Emergency code is written, reviewed and tested *before* any emergency, so activation can be fast without being reckless.

## 4. The plan in phases

### Phase 0 — No-fork hygiene (start immediately)

No consensus changes; just wallet and ecosystem behavior.

- Wallets: never reuse addresses; stop defaulting to output types that expose pubkeys at rest (P2PK, P2TR key path) for long-term storage.
- Services/custodians: minimize xpub sharing; rotate cold storage into fresh, unexposed addresses.
- Publish a **public "exposure dashboard"** tracking BTC behind exposed keys by output type, updated per block. What gets measured gets migrated.
- Education kit: one-page explainers for holders, exchanges and miners.

**No-fork stopgaps for high-value holders.** Several schemes protect spends under today's rules using hash-based puzzles or one-time signatures that bind the payment to its destination:

- **Espresso's PQSB** (Dec 2026; Ben Fisch of Yale, Benedikt Bünz of NYU) is the most practical so far. Its strong variant (124-bit forgery security) signs in under 20 seconds on an M3 laptop but must go directly to a miner. Its SegWit variant relays like a normal transaction and has been mined on mainnet by several large pools, at a lower in-flight security level (about 80–91 bits).
- **Fireblocks' PQB** costs about $3 of computing per spend.
- **StarkWare's QSB** costs about $60.

Limits: all three are unaudited research, each setup covers one payment, coins must first be moved into the special outputs, and the transactions are larger than normal ones. They protect holders who act early, but they do nothing for coins whose public keys are already exposed and never move. They buy time for the soft fork; they don't replace it.

### Phase 1 — Quantum-ready outputs (soft fork #1)

**1a. Adopt BIP-360 (P2MR).** Gives a Taproot-style script tree with no key-path spend, so no pubkey is exposed until a coin is spent.

**Open choice: P2MR or P2TRv2 first.** Delving's [PQC output type discussion](https://delvingbitcoin.org/t/pqc-output-type-discussion/2749), started by Pieter Wuille in July 2026, compares output types. Wuille favors two stages:

1. P2TRv2 first, for broad emergency adoption. It keeps Taproot's semantics, fee profile and workflows, adds a hash-based PQ opcode and a tripwire, and exposes an EC point on-chain.
2. P2MR later, for long-term migration.

The hybrid wallet below works in either output type; reviewers should weigh which ships first.

**1b. Add PQ signature verification (companion BIP).** A new tapscript-style opcode (working name `OP_CHECKSIG_PQ`) for P2MR leaves, initially supporting:

- **SLH-DSA (SPHINCS+, NIST FIPS 205)** — hash-based, most conservative, large signatures (~8–50 KB depending on parameters).
- Reserved versioning for a smaller scheme later (e.g., ML-DSA / FIPS 204, or a compact hash-based scheme such as the SHRINCS draft, with 548–5,777-byte signatures) without another output type.

**1c. The "hybrid wallet" standard (the easy-adoption piece).** A default P2MR template with two leaves:

- Leaf A: normal Schnorr `OP_CHECKSIG` — used for everyday spends, cheap.
- Leaf B: `OP_CHECKSIG_PQ` with a PQ public key derived from the same seed — dormant backup.

Because the leaves are hidden in the Merkle root, holding coins here exposes nothing. Users get quantum readiness at roughly today's cost. Publish this as a **wallet descriptor + BIP-32/BIP-39 derivation standard** so every wallet produces compatible outputs and seed-phrase backups keep working.

### Phase 2 — Pre-staged contingency ("break glass" soft fork #2)

Written and reviewed during Phase 1, merged into Bitcoin Core *disabled*, with activation parameters left unset.

- **What it does when activated:** disables Schnorr/ECDSA spends from P2MR leaves (forcing Leaf B), and leaves legacy output types, including P2TR, to Phase 3 (disabling their key paths here would freeze them, which this plan keeps separate). Coins already in hybrid P2MR outputs are instantly protected — no rush to move.
- **Short-exposure protection:** optionally requires a **commit–delay–reveal** pattern for remaining classical spends (commit to the transaction first, reveal the pubkey only after the commitment is buried), so a quantum attacker can't front-run in the mempool.
- **Activation:** automatically by the canary tripwire (2a), or by a normal soft fork if the community decides the threat is close before any canary is claimed. The code is ready in advance, so the debate is only about *when*.

**2a. Quantum Tripwire (automatic, network-wide trigger).** The emergency rules switch on when someone proves keys can be broken, not when people vote. This is existing work: Tadge Dryja suggested the NUMS tripwire, Pieter Wuille specified it as "P2XX-T" (bitcoindev, June 2026), and BitMEX Research proposed a donor-funded canary bounty (April 2026). This plan adopts their design rather than inventing a new one.

- **Canary:** a NUMS public key fixed in the soft fork, e.g., the BIP-341 point H, which is derived by hashing the generator G, so nobody can know its private key. A valid signature from it proves secp256k1 is broken, whether by a quantum or a classical attack.
- **Effect:** once a block includes a successful `<NUMS> OP_CHECKSIG` spend, all elliptic-curve paths inside the new P2MR output type are disabled from the next block. There is no countdown, because a countdown would hand a proven attacker a theft window. Because every P2MR coin already carries a post-quantum leaf, the switch confiscates nothing.
- **Scope:** the tripwire only governs the new output type. Legacy coins are handled by Phase 3.
- **Bounty:** large holders and donors fund the canary, so the first party able to break secp256k1 earns more by claiming openly than by stealing quietly. Under the BitMEX design, donors can withdraw their contributions at any time.
- **Backup triggers:** a normal EC-disabling soft fork remains the expected path. A "Miner Lockdown" option (Sjors Provoost / Wuille), where a hashrate supermajority can trigger disabling, is on the table, but see Section 8 for its risks.

**2b. Optional high-security mode ("two-lock" spends).** Wallets may offer a mode in which the normal spend path needs both the Schnorr signature and a hash-based one-time signature (Winternitz/Lamport, roughly 1–4 KB) from a key derived from the seed on a separate path. Someone who cracks the public key with Shor's algorithm still can't spend, because they don't have the seed-derived key. This is opt-in for high-value holders who accept larger transactions today. The default hybrid wallet from Phase 1 stays Schnorr-sized.

### Phase 3 — Legacy coin policy (separate, optional track)

The hardest question — what happens to coins in exposed legacy outputs that never migrate (including early-era P2PK coins) — is **decoupled** from everything above. Options to be debated on their own merits:

- **Do nothing:** coins remain spendable by whoever controls the key, including a quantum attacker.
- **Sunset (BIP-361 style):** after a long, pre-announced window, legacy spends must also pass a quantum-safe rescue protocol (the current BIP-361 Phase B). Coins with no rescue path, such as P2PK, are in effect frozen; BIP-361's authors support a separate "Hourglass" BIP for P2PK coins.
- **Recovery path:** frozen coins can be reclaimed via a zero-knowledge proof of knowledge of the BIP-39 seed (works for HD wallets, not for raw-key early coins), or via commit–delay–reveal.

**Option: pre-registered rescue tickets (a variant of DropKick and PACTs).** This lets owners of legacy coins pre-commit a quantum-safe escape route without moving their coins today. Full format in [SPECS.md](SPECS.md), Spec B.

- The owner signs their post-quantum public key with their current legacy key, keeps that signature private, and publishes only its hash.
- A coordinator batches many users' hashes into one Merkle root per transaction, so the cost per user is close to zero and nothing links users to each other.
- If the tripwire fires, exposed legacy coins can only move to the post-quantum key registered for them. To spend, the owner reveals the commitment, the legacy signature and a post-quantum signature.
- Registrations made after the tripwire fires are ignored. If two registrations conflict, the earliest one wins, which beats an attacker who registers late.
- What it doesn't solve: coins with lost keys can't register, so the freeze-or-not debate still applies to them. But it shrinks that group to coins nobody is looking after.

*Prior art (the core idea is not new):* hidden, timestamped rescue commitments already exist in several forms:

- Tadge Dryja's Lifeboat/Lifejacket (2025): commitments posted in the clear and ordered by validators.
- conduition's DropKick (Aug 2026): hidden commitments that aggregators batch into Merkle roots. This is nearly identical to Spec B.
- Dan Robinson's PACTs (May 2026): a BIP-322 control proof timestamped with OpenTimestamps.
- Antoine Riard's certificate-based rescue (Aug 2026).
- Olaoluwa Osuntokun's rescue prototype (Apr 2026).
- Cory Fields' "quantum landmines" (Nov 2026), which add matching collateral from anyone spending a vulnerable coin.

The pieces Spec B may add are small:

- the tripwire height as the cutoff;
- a challenge window so an earlier hidden commitment can still win (DropKick notes that validators can't order hidden commitments);
- tickets that can be rebuilt from the seed.

These should be offered as suggestions to DropKick, not as a competing proposal.

**Compatibility requirement.** No-fork schemes such as QSB, PQB and PQSB appear to work through today's legacy script features, including ECDSA signature checks used as puzzles. Any Phase 3 sunset of legacy signatures must exempt them or give them a rescue path, or it would freeze exactly the users who protected themselves early. This needs confirming against each scheme's script.

This plan takes **no default position** on Phase 3. Its job is to make sure Phases 0–2 don't wait for this debate to finish.

## 5. Why this is easy to adopt and fork

- **Small, separable BIPs:** P2MR (exists), PQ opcode, hybrid-wallet descriptor standard, break-glass soft fork, legacy policy. Each can be reviewed by different specialists.
- **Reference implementation path:** develop on a public fork of Bitcoin Core; deploy first on **Bitcoin Inquisition / signet** for real-world testing before mainnet discussion.
- **Drop-in libraries:** a PQ signing library with bindings (C, Rust, Python, JS) and full test vectors, so wallets integrate with an afternoon's work, not a quarter's.
- **Backwards compatible:** soft fork only; old nodes still validate; old wallets still receive and spend until Phase 2 is triggered.
- **Incentive-aligned:** holders protect themselves at near-zero cost; miners gain fee revenue from migration traffic and larger PQ witnesses; exchanges and custodians get a clear, standard target.

## 6. Proposed timeline (illustrative)

| Phase | Work | Target |
| --- | --- | --- |
| 0 | Hygiene, dashboard, education | Now – ongoing |
| 1 | BIP-360 + PQ opcode + hybrid wallet spec, signet testing | Spec 2027; activation discussion 2028+ |
| 2 | Break-glass code reviewed and merged disabled | Ready by activation of Phase 1 |
| 3 | Legacy coin policy debate | Parallel track, no deadline imposed by this plan |

## 7. Migration capacity: the block-space math

Moving every coin into quantum-ready outputs takes months of block space, not years. The real squeeze comes *after* the tripwire fires, when spends need large post-quantum signatures.

**Moving coins in (before any trigger).** Migration spends use today's small signatures; post-quantum signatures are only needed later. Assumptions: about 164 million UTXOs (txoutset.info, Nov 4, 2026); 70–120 vB per migrated UTXO, with batching; 1,000,000 vB per block; 144 blocks per day.

| UTXOs migrated | Share of block space | Time at ~100 vB per UTXO |
| --- | --- | --- |
| All ~164M | 100% | ~114 days |
| All ~164M | 50% | ~228 days |
| All ~164M | 25% | ~456 days (~15 months) |
| ~82M, excluding dust under 1,000 sats | 25% | ~228 days |

This matches a 2024 academic estimate of roughly 152 days at 50% of block space. Since mempool.space's research found almost half of UTXOs hold less than 1,000 sats, the value-bearing set is much smaller than the headline count.

**Spending after the trigger.** Inputs that can fit in one 4M-weight block, assuming a P2MR leaf at Merkle depth 2:

| Signature | Weight per input | Inputs per block | Inputs per day |
| --- | --- | --- | --- |
| Schnorr (today) | ~229 WU | ~17,000 | ~2.5M |
| ML-DSA-44 | ~4,000 WU | ~1,000 | ~144,000 |
| SLH-DSA-128s | ~8,150 WU | ~490 | ~71,000 |
| SLH-DSA-128f | ~17,400 WU | ~230 | ~33,000 |

**What this means:** after the trigger, Bitcoin's capacity drops roughly 17–75×, depending on the scheme. That is the strongest argument for (a) choosing a smaller scheme for everyday use (a compact hash-based scheme like SHRINCS, or ML-DSA), (b) signature aggregation research, and (c) keeping the tripwire from firing until it's needed. These are back-of-the-envelope figures for discussion, not a benchmark.

## 8. Adversarial review of the tripwire

The canary signature itself can't be faked. The weak points are who gets to put it on-chain, and the backup triggers.

| Attack or failure | Risk | Mitigation | Status |
| --- | --- | --- | --- |
| Miner withholding: a hashrate majority allied with a quantum attacker refuses to mine the canary spend (Riard) | High | Riard's idea of a large chainwork bonus for a block carrying the proof; broadcasting the proof off-chain so the withholding is publicly visible | Open: the biggest unsolved issue |
| Reorg removes the trigger block | Medium | After it is reorged out, the proof can be re-mined in any later block. Reversing the effect would need a hard fork that tripwire nodes reject (Wuille) | Mostly addressed |
| Stealth attacker never touches the canary | Medium | Large bounty; a normal EC-disabling soft fork remains the expected path; earlier-warning 192-bit canaries debated (Wuille opposes the complexity) | Partly addressed |
| False trigger from classical theft (e.g., Milk Sad, bad-RNG wallets) | Low for the canary, high for theft-count or Miner Lockdown triggers | Use only the NUMS signature as the automatic trigger, since a weak-RNG theft can't produce one | Addressed by design |
| Miners trigger Lockdown early to raise fee income (conduition) | Medium | Very long signalling window and a delay of days before enforcement; or leave Lockdown out | Open |
| A theft window opens between proof and effect | Low | No countdown: the effect starts in the next block, and P2MR coins already have a post-quantum leaf | Addressed |
| NUMS point secretly has a known key | Very low | Derive it from a hash of G, as in BIP-341; breaking any random point implies breaking secp256k1 | Addressed |

**Recommendation:** ship the canary tripwire, treat Miner Lockdown as optional and contested, and make miner withholding the headline open question for reviewers.

## 9. Prior art and current status (as of Dec 6, 2026)

None of the core building blocks in this plan is new. What this plan contributes is how it packages them: a modular split, a hybrid wallet as the default, and keeping the legacy-coin decision on its own track.

| Proposal | Author(s), date | Status | Used in this plan |
| --- | --- | --- | --- |
| [BIP-360 (P2MR)](https://bip360.org) | Hunter Beast, Heilman, Foxen Duke; merged Feb 2026 | Draft, no activation timeline, no PQ scheme chosen | Phase 1 foundation |
| [BIP-361 (Legacy Signature Sunset)](https://raw.githubusercontent.com/bitcoin/bips/master/bip-0361.mediawiki) | Lopp et al.; Apr 2026 | Draft; Lopp says it isn't ready for adoption | Phase 3 option |
| [Algorithm agility (Schnorr + SLH-DSA leaves)](https://groups.google.com/g/bitcoindev/c/7jkVS1K9WLo) | Heilman; Feb 2026 | Mailing-list design | Phase 1 hybrid wallet |
| [Canary fund](https://www.bitmex.com/blog/Avoiding-An-Unnecessary-Quantum-Freeze) | BitMEX Research; Apr 2026 | Proposal | Phase 2a bounty |
| [P2XX-T / Miner Lockdown](https://groups.google.com/g/bitcoindev/c/aWYtPLVPZ3U) | Wuille (tripwire from Dryja, Lockdown from Provoost); Jun 2026 | Mailing-list design, prototype by Provoost | Phase 2a trigger |
| [Tripwire game theory + certificate rescue](https://groups.google.com/g/bitcoindev/c/rMri6STNvtQ) | Riard; Aug 2026 | Mailing-list ideas | Section 8 and Phase 3 |
| [Quantum landmines](https://www.coindesk.com/tech/2026/11/05/bitcoin-developer-proposes-landmines-to-make-quantum-thieves-lose-their-own-btc) | Cory Fields; Nov 2026 | Thought experiment | Phase 3 rescue tickets |
| [Q-Lock](https://groups.google.com/g/bitcoindev/c/B1NR150Ioqg) | Mailing-list draft | Draft | Phase 2b two-lock mode |
| [PQC output type discussion](https://delvingbitcoin.org/t/pqc-output-type-discussion/2749) | Wuille (Delving); started Jul 2026 | Active; leans P2TRv2 first, then P2MR | Phase 1 output-type choice |
| Lifeboat / Lifejacket | Tadge Dryja; 2025 | Proposal; commitments in the clear, ordered by validators | Phase 3 rescue tickets |
| [DropKick](https://groups.google.com/g/bitcoindev/c/6SqWPfBf-p0) | conduition; Aug 2026 | Mailing-list proposal; hidden commitments batched by aggregators | Spec B is a close variant |
| [PACTs](https://bitcoinist.com/bitcoin-quantum-proposal-satoshi-silent-ownership/amp/) | Dan Robinson (Paradigm); May 2026 | Research post; OpenTimestamps commitments | Spec B certificate idea |
| [Wallet rescue prototype](https://www.coindesk.com/tech/2026/04/09/bitcoin-gets-first-working-prototype-of-quantum-resistant-wallet-rescue-tool) | Olaoluwa Osuntokun (Lightning Labs); Apr 2026 | Working prototype | Phase 3 recovery path |
| [PQSB (introspection signatures)](https://www.theblock.co/news/ecosystems/2026-12-04-espresso-reveals-quantum-safe-bitcoin-method-behind-unusual-mainnet-transaction-450625) | Espresso Systems (Fisch, Bünz); Dec 2026 | Paper; mined on mainnet; unaudited | Phase 0 stopgap; Phase 3 compatibility |

**Context:** IOSCO's report of Nov 19, 2026 places a cryptographically relevant quantum computer at 2030–2035. Glassnode counts more than 6 million BTC (about 31%) behind exposed keys, while one 2026 analysis estimates only about 2.3 million BTC are irreducibly at risk if owners migrate.

**Since Nov 22, 2026:**

- **SHRINCS** (conduition, draft Aug 2026): a compact hash-based signature scheme with a 48-byte public key, 548–4,619-byte stateful signatures and a 5,777-byte stateless fallback. It still lacks a security proof and full test vectors. It is the leading candidate for the "smaller scheme" slot in Phase 1b.
- **Fireblocks PQB** (Dec 2, 2026): a no-fork stopgap; see Phase 0.
- **Anthropic lattice paper** (late Nov 2026): quantum algorithms against the lattices behind ML-DSA. It is not a practical break, but it lowers long-term confidence in lattice schemes.
- **NSA** (Dec 2026): told operators of national security systems to immediately accelerate post-quantum adoption. On Dec 2, U.S. agencies said recent AI-driven findings are not an immediate, widespread threat to current cryptography.

## 10. Open questions (for community input)

1. **Signature scheme:** SLH-DSA only at launch, or SLH-DSA + ML-DSA? Anthropic's Nov 2026 quantum algorithms against structured lattices don't break ML-DSA, but they lower long-term confidence in lattice schemes, which favors starting with hash-based signatures.
2. **Block space:** PQ signatures are 100×+ larger than Schnorr. Is a new witness discount justified, or does that invite spam/abuse? What is migration throughput at current block weight?
3. **Activation method** for each soft fork (Speedy Trial, BIP9, BIP8 variants).
4. **Trigger definition** for Phase 2 — how to stop miners withholding the canary claim, and whether to add Miner Lockdown (Section 8).
5. **Derivation standard:** how to derive PQ keys from existing BIP-39 seeds safely so current backups remain sufficient.
6. **Phase 3 ethics:** property rights vs. preventing a massive supply shock from quantum theft.

## 11. Next steps

1. Gather review on Delving Bitcoin and the bitcoindev mailing list.
2. Identify reviewers/co-authors with cryptography and Core consensus experience.
3. Offer the rescue-ticket additions (tripwire cutoff, challenge window, seed-recoverable tickets) to DropKick rather than as a separate proposal.
4. Split into individual BIP drafts and open PRs against the bips repo only once discussion supports it.
5. Stand up a reference implementation and signet deployment.

## Appendix: Ideas considered

**Quarantine leaf ("reverse Trojan").** Each coin would carry a standard bait path that accepts a cracked Schnorr key alone, with a covenant that forces the coins into a time-locked quarantine only the owner's post-quantum key can release. Since owners never use the bait path, any spend through it would show publicly that a key was derived without the seed, i.e., a mathematical or quantum break.

Not adopted for the core plan, because:

- A rational attacker can see the standard template and skip it, so it mostly catches careless or automated attackers.
- The real protection comes from the two-lock spend (2b) and the post-quantum leaf (Phase 1). Without the bait path, the attacker still can't spend.
- The canary tripwire (2a) is a cleaner, unfakeable, network-wide alarm.
- It depends on a covenant opcode such as OP_CHECKTEMPLATEVERIFY, which is still a pending proposal.
- It opens a griefing vector: an attacker can push coins into quarantine and force the owner to wait out the time lock.

It could be worth revisiting if covenants are activated and an early per-coin warning signal turns out to be needed.

## References

- BIP-360 (P2MR) — bitcoin/bips repository, Draft, merged Feb 2026
- BIP-361 (Post Quantum Migration and Legacy Signature Sunset) — https://raw.githubusercontent.com/bitcoin/bips/master/bip-0361.mediawiki
- J. Lopp, "A Post Quantum Migration Proposal," bitcoindev mailing list, July 2025 — https://groups.google.com/g/bitcoindev/c/uEaf4bj07rE
- P. Wuille, "Giving teeth to expected EC disabling: P2XX(-T)(-ML)," bitcoindev mailing list, June 2026 — https://groups.google.com/g/bitcoindev/c/aWYtPLVPZ3U
- NIST FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA), 2024
