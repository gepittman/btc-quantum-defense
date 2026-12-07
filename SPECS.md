# Draft Specs: Canary Claim and Rescue Tickets

These are discussion drafts, not consensus-reviewed specifications. The Python prototype (`qdefense_proto.py`) implements both and produces `test_vectors.json`. All 13 self-tests pass, including the official BIP-340 vector 0 and a check that the canary constant matches BIP-341's H.

Notation: `‖` is byte concatenation; `len(x)` is a 1-byte length prefix; `tagged_hash` is as defined in BIP-340.

## Spec A: Canary Claim (tripwire trigger)

**Layer:** consensus (soft fork, bundled with the P2MR activation). **Requires:** BIP-340, BIP-341, BIP-360. **Aligns with:** Wuille's P2XX-T design.

**A.1 Canary set.** `C = {H}`, optionally extended with derived canaries.

- `H = lift_x(SHA256(0x04 ‖ G.x ‖ G.y))` = `50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0`. Because it is derived from G, nobody can know its discrete log.
- Derived canary `i ≥ 1`: the first `x = tagged_hash("QDefense/canary", le32(i) ‖ le32(ctr))`, for `ctr = 0, 1, …`, such that `lift_x(x)` exists. Whether extra canaries add value is an open question (A.6).

**A.2 Claim rule.** A transaction input is a *canary claim* if, during normal script validation, any BIP-340 signature check succeeds with a public key in `C`. That covers the P2TR key path, tapscript `OP_CHECKSIG` / `OP_CHECKSIGVERIFY` / `OP_CHECKSIGADD`, and P2MR leaves. The signature commits to the input's normal sighash, so a claim is bound to its transaction and can't be copied. Publishing the discrete log instead would let anyone front-run the bounty.

**A.3 Trigger height.** `T` = height of the first block in the active chain that contains a canary claim. `T` is a property of the active chain: if that block is reorged out, the state reverts until a claim is mined again.

**A.4 Effect.** For every block at height `> T`, any secp256k1 signature check inside a witness v2 (P2MR) spend fails. P2MR spends must use post-quantum opcodes. Legacy output types are untouched by this spec; Phase 3 of the plan governs them.

**A.5 Bounty outputs (non-consensus standard).** A P2MR output with two leaves: Leaf 1 `<H> OP_CHECKSIG` (the claim) and Leaf 2 the donor's post-quantum key (withdraw at any time, as in the BitMEX canary fund). Nodes should relay canary-claim transactions regardless of fee rate.

**A.6 Open issues.**

- Miner withholding of the claim (Riard), the main unsolved risk.
- Whether to add derived canaries or a 192-bit early-warning ladder.
- Whether claims made through legacy P2TR key paths should count, or only claims made in P2MR.

## Spec B: Anchored Rescue Tickets

**Layer:** the commitment format is non-consensus. The rescue rule only takes effect if a separate Phase 3 legacy-restriction soft fork adopts it.

**Relation to existing work.** This is a close variant of conduition's [DropKick](https://groups.google.com/g/bitcoindev/c/6SqWPfBf-p0): hidden commitments, aggregator Merkle roots and a post-quantum signature on reveal. It also borrows PACTs' idea of a legacy-key control proof. It adds three things meant as suggestions to DropKick, not a rival protocol: the tripwire height `T` as the cutoff, a challenge window (B.4), and tickets that can be rebuilt from the seed (B.2a). Earlier drafts called this "Lifeboat"; it was renamed to avoid confusion with Tadge Dryja's Lifeboat proposal.

**B.1 Objects.**

| Object | Definition |
|---|---|
| PQ key commitment | `pqkc = tagged_hash("RescueTicket/pqkey", scheme_id ‖ pq_pubkey)` |
| Certificate message | `cm = tagged_hash("RescueTicket/cert", len(spk) ‖ spk ‖ pqkc)`, where `spk` is the legacy scriptPubKey |
| Certificate | `cert_sig` = legacy key's signature over `cm` (BIP-340 for P2TR, ECDSA for P2PKH / P2WPKH / P2PK). Kept private |
| Leaf | `tagged_hash("RescueTicket/leaf", len(spk) ‖ spk ‖ pqkc ‖ len(cert_sig) ‖ cert_sig ‖ salt32)` |
| Branch | `tagged_hash("RescueTicket/branch", min(a,b) ‖ max(a,b))`, sorted pairs as in BIP-341; an odd node carries up |
| Anchor | `OP_RETURN` pushing 36 bytes: `"RSCT" ‖ merkle_root` (38-byte scriptPubKey) |

**B.2 Registration.**

1. The wallet computes the leaf locally and sends only the 32-byte leaf to a coordinator. Because the leaf is salted and hashed, the coordinator learns nothing about the coin.
2. The coordinator batches leaves into a Merkle tree and mines one anchor. Anyone can be a coordinator, or users can self-anchor.
3. The user stores a *rescue ticket* (salt, cert_sig, Merkle path, anchor txid and height) alongside their seed backup.

**B.2a Recoverable tickets.** A lost ticket shouldn't mean lost coins. Wallets derive the salt as `tagged_hash("RescueTicket/salt", k)`, where `k` comes from a dedicated BIP-32 path, and use deterministic signatures (BIP-340 with zero aux, or RFC 6979 ECDSA), so the leaf can be rebuilt from the seed alone. Coordinators must publish every batch's full leaf list, so any wallet can rebuild its Merkle path. A seed backup is then enough to recover the ticket.

**B.3 Rescue validation.** After `T`, a legacy UTXO may be spent only with a rescue witness that passes all of these checks:

1. `cert_sig` verifies against the legacy key for `cm(spk, pqkc)`. This is meaningful only because it was timestamped before the break.
2. The Merkle path leads from the recomputed leaf to an anchored root whose anchor height is `< T`.
3. `pq_sig` from `pq_pubkey` verifies over the rescue transaction's sighash.
4. Every output pays to a *pending-rescue* output for a challenge window `W = 4,320` blocks (~30 days).

**B.4 Challenge window.** During `W`, a valid rescue for the same original outpoint with an earlier anchor (height, then position in block) can re-spend the pending output. After `W`, it is spendable by the winning post-quantum key. This handles an attacker who registered late; it can't help an owner who never registered.

**B.5 Sizes.** With 1 million users per tree (depth 20), a ticket is about 64–72 bytes of certificate + 32 bytes of salt + 640 bytes of Merkle path, plus the post-quantum public key and signature.

**B.6 Open issues.**

- Consensus has to remember the original outpoint and anchor height for each pending-rescue output; the encoding is not yet designed.
- An attacker who has a quantum computer *before* the tripwire fires could register first for coins whose owners never registered.
- How this fits with DropKick, Dryja's Lifeboat/Lifejacket, PACTs, Fields' collateral "landmines" and Riard's certificate rescue. It is closest to DropKick and should be folded into it.
- The prototype covers P2TR legacy coins only; ECDSA certificate variants are still to be specified.
- A certificate binds to a scriptPubKey, not to a single coin, so one registration covers every coin at that address, including coins received after registering. That is simpler for reused addresses, but reviewers may prefer per-outpoint binding.

## Prototype test results

| Test | Result |
|---|---|
| BIP-340 vector 0 (pubkey and signature) | Pass |
| Canary constant equals BIP-341 H; derived canaries valid | Pass |
| Valid canary signature triggers; corrupted or non-canary signature does not | Pass |
| Anchor script round-trip | Pass |
| Valid rescue accepted | Pass |
| Rescue rejected if anchored at or after the tripwire, signed for a different transaction, or with a swapped PQ key | Pass |
| Earliest anchor wins the challenge window | Pass |

The prototype uses Lamport one-time signatures as a stand-in post-quantum scheme (16 KB public key, 8 KB signature) and a test canary with a known key, as in Provoost's prototype. It is pure Python, not constant-time, and must never be used with real keys.
