#!/usr/bin/env python3
"""
qdefense_proto.py -- reference prototype for two draft specs in the
"Bitcoin Quantum Defense Plan":

  Spec A: Canary Claim (tripwire trigger)
  Spec B: Anchored Rescue Tickets (a DropKick variant)

See SPECS.md for the specifications and PLAN.md for the full plan.

THIS IS A PROTOTYPE FOR DISCUSSION. Pure Python, not constant-time,
not consensus code. Do not use with real keys or funds.

Run:   python3 qdefense_proto.py            -> self-tests + writes test_vectors.json
"""
import hashlib, json, os, sys

# ---------------------------------------------------------------- secp256k1
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)

def point_add(p1, p2):
    if p1 is None: return p2
    if p2 is None: return p1
    if p1[0] == p2[0] and p1[1] != p2[1]: return None
    if p1 == p2:
        lam = (3 * p1[0] * p1[0] * pow(2 * p1[1], P - 2, P)) % P
    else:
        lam = ((p2[1] - p1[1]) * pow(p2[0] - p1[0], P - 2, P)) % P
    x3 = (lam * lam - p1[0] - p2[0]) % P
    return (x3, (lam * (p1[0] - x3) - p1[1]) % P)

def point_mul(p, n):
    r = None
    for i in range(256):
        if (n >> i) & 1: r = point_add(r, p)
        p = point_add(p, p)
    return r

def bytes_from_int(x): return x.to_bytes(32, "big")
def int_from_bytes(b): return int.from_bytes(b, "big")
def has_even_y(p): return p[1] % 2 == 0

def lift_x(x):
    if x >= P: return None
    y_sq = (pow(x, 3, P) + 7) % P
    y = pow(y_sq, (P + 1) // 4, P)
    if pow(y, 2, P) != y_sq: return None
    return (x, y if y & 1 == 0 else P - y)

def tagged_hash(tag, msg):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + msg).digest()

def sha256(b): return hashlib.sha256(b).digest()

# ---------------------------------------------------------------- BIP-340
def pubkey_gen(seckey: bytes) -> bytes:
    d = int_from_bytes(seckey)
    assert 1 <= d < N
    return bytes_from_int(point_mul(G, d)[0])

def schnorr_sign(msg: bytes, seckey: bytes, aux: bytes) -> bytes:
    d0 = int_from_bytes(seckey); assert 1 <= d0 < N
    Pt = point_mul(G, d0)
    d = d0 if has_even_y(Pt) else N - d0
    t = bytes_from_int(d ^ int_from_bytes(tagged_hash("BIP0340/aux", aux)))
    k0 = int_from_bytes(tagged_hash("BIP0340/nonce", t + bytes_from_int(Pt[0]) + msg)) % N
    assert k0 != 0
    R = point_mul(G, k0)
    k = k0 if has_even_y(R) else N - k0
    e = int_from_bytes(tagged_hash("BIP0340/challenge",
                       bytes_from_int(R[0]) + bytes_from_int(Pt[0]) + msg)) % N
    return bytes_from_int(R[0]) + bytes_from_int((k + e * d) % N)

def schnorr_verify(msg: bytes, pubkey: bytes, sig: bytes) -> bool:
    if len(pubkey) != 32 or len(sig) != 64: return False
    Pt = lift_x(int_from_bytes(pubkey))
    r, s = int_from_bytes(sig[:32]), int_from_bytes(sig[32:])
    if Pt is None or r >= P or s >= N: return False
    e = int_from_bytes(tagged_hash("BIP0340/challenge", sig[:32] + pubkey + msg)) % N
    R = point_add(point_mul(G, s), point_mul(Pt, N - e))
    return R is not None and has_even_y(R) and R[0] == r

# ================================================================ SPEC A
# Canary Claim. The canonical canary is BIP-341's NUMS point H:
#   H = lift_x(SHA256(uncompressed encoding of G))
G_UNCOMPRESSED = b"\x04" + bytes_from_int(G[0]) + bytes_from_int(G[1])
H_X = sha256(G_UNCOMPRESSED)
H_POINT = lift_x(int_from_bytes(H_X))
BIP341_H_HEX = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0"

def derive_canary(index: int) -> bytes:
    """Additional canaries: try-and-increment hash-to-curve. Index 0 is H itself."""
    if index == 0: return H_X
    ctr = 0
    while True:
        x = tagged_hash("QDefense/canary", index.to_bytes(4, "little") + ctr.to_bytes(4, "little"))
        if lift_x(int_from_bytes(x)) is not None:
            return x
        ctr += 1

def is_canary_claim(sighash: bytes, pubkey: bytes, sig: bytes, canary_set) -> bool:
    """Spec A rule: an input triggers the tripwire iff it contains a BIP-340
    signature that VERIFIES against a canary key, under the input's normal sighash."""
    return pubkey in canary_set and schnorr_verify(sighash, pubkey, sig)

def block_triggers(block_inputs, canary_set) -> bool:
    """block_inputs: iterable of (sighash, pubkey, sig). Tripwire state flips
    for blocks AFTER the first block for which this returns True."""
    return any(is_canary_claim(m, pk, s, canary_set) for (m, pk, s) in block_inputs)

# ================================================================ SPEC B
# Anchored Rescue Tickets (close variant of conduition's DropKick).
# PQ scheme for the PROTOTYPE ONLY: Lamport one-time signatures over SHA-256
# (genuinely hash-based; production would use SLH-DSA or similar).
PQ_SCHEME_LAMPORT_PROTO = 0xF0  # experimental scheme id

def lamport_keygen(seed: bytes):
    sk = [[tagged_hash("QDefense/lamport", seed + bytes([b]) + i.to_bytes(2, "little"))
           for b in (0, 1)] for i in range(256)]
    pk = b"".join(sha256(sk[i][0]) + sha256(sk[i][1]) for i in range(256))
    return sk, pk  # pk = 16,384 bytes

def lamport_sign(sk, msg32: bytes) -> bytes:
    bits = int_from_bytes(msg32)
    return b"".join(sk[i][(bits >> (255 - i)) & 1] for i in range(256))  # 8,192 bytes

def lamport_verify(pk: bytes, msg32: bytes, sig: bytes) -> bool:
    if len(pk) != 16384 or len(sig) != 8192: return False
    bits = int_from_bytes(msg32)
    for i in range(256):
        b = (bits >> (255 - i)) & 1
        if sha256(sig[32*i:32*i+32]) != pk[64*i + 32*b: 64*i + 32*b + 32]:
            return False
    return True

def pq_key_commitment(scheme: int, pq_pubkey: bytes) -> bytes:
    return tagged_hash("RescueTicket/pqkey", bytes([scheme]) + pq_pubkey)

def cert_message(legacy_spk: bytes, pqkc: bytes) -> bytes:
    return tagged_hash("RescueTicket/cert", bytes([len(legacy_spk)]) + legacy_spk + pqkc)

def ticket_leaf(legacy_spk: bytes, pqkc: bytes, cert_sig: bytes, salt: bytes) -> bytes:
    assert len(salt) == 32
    return tagged_hash("RescueTicket/leaf",
                       bytes([len(legacy_spk)]) + legacy_spk + pqkc +
                       bytes([len(cert_sig)]) + cert_sig + salt)

def branch(a: bytes, b: bytes) -> bytes:
    lo, hi = (a, b) if a < b else (b, a)
    return tagged_hash("RescueTicket/branch", lo + hi)

def merkle_root_and_paths(leaves):
    """Sorted-pair Merkle tree (like BIP-341 tapbranches). Odd node carried up."""
    paths = [[] for _ in leaves]
    level = [(h, [i]) for i, h in enumerate(leaves)]
    while len(level) > 1:
        nxt = []
        for j in range(0, len(level), 2):
            if j + 1 == len(level):
                nxt.append(level[j]); continue
            (ha, ia), (hb, ib) = level[j], level[j + 1]
            for i in ia: paths[i].append(hb)
            for i in ib: paths[i].append(ha)
            nxt.append((branch(ha, hb), ia + ib))
        level = nxt
    return level[0][0], paths

def root_from_path(leaf: bytes, path) -> bytes:
    h = leaf
    for sib in path: h = branch(h, sib)
    return h

ANCHOR_MAGIC = b"RSCT"
def anchor_script(root: bytes) -> bytes:
    """OP_RETURN <36-byte push: 'RSCT' || root>"""
    payload = ANCHOR_MAGIC + root
    return b"\x6a" + bytes([len(payload)]) + payload

def parse_anchor(spk: bytes):
    if len(spk) == 38 and spk[0] == 0x6a and spk[1] == 36 and spk[2:6] == ANCHOR_MAGIC:
        return spk[6:]
    return None

def p2tr_spk(xonly: bytes) -> bytes:
    return b"\x51\x20" + xonly

def verify_rescue(r: dict, anchors: dict, tripwire_height: int, rescue_sighash: bytes):
    """
    Spec B consensus check for a rescue spend of a legacy (here: P2TR key-path) UTXO.
    anchors: {root_hex: anchor_height} built from RSCT OP_RETURNs seen on-chain.
    Returns (ok, reason, anchor_height).
    """
    legacy_spk = bytes.fromhex(r["legacy_spk"])
    pq_pub = bytes.fromhex(r["pq_pubkey"])
    cert_sig = bytes.fromhex(r["cert_sig"])
    salt = bytes.fromhex(r["salt"])
    path = [bytes.fromhex(x) for x in r["merkle_path"]]
    pqkc = pq_key_commitment(r["pq_scheme"], pq_pub)
    # 1. legacy key certified this PQ key (meaningful because it is timestamped pre-break)
    if legacy_spk[:2] != b"\x51\x20": return (False, "unsupported legacy type in prototype", None)
    if not schnorr_verify(cert_message(legacy_spk, pqkc), legacy_spk[2:], cert_sig):
        return (False, "bad certificate signature", None)
    # 2. commitment is anchored strictly before the tripwire
    root = root_from_path(ticket_leaf(legacy_spk, pqkc, cert_sig, salt), path)
    h = anchors.get(root.hex())
    if h is None: return (False, "commitment not anchored", None)
    if h >= tripwire_height: return (False, "anchored at/after tripwire", h)
    # 3. PQ key signs the actual rescue transaction
    if r["pq_scheme"] != PQ_SCHEME_LAMPORT_PROTO: return (False, "unknown pq scheme", h)
    if not lamport_verify(pq_pub, rescue_sighash, bytes.fromhex(r["pq_sig"])):
        return (False, "bad pq signature", h)
    return (True, "ok", h)

def resolve_challenge(claims):
    """Challenge-window rule: among valid rescue claims for the same outpoint seen
    within the window, the earliest anchor (height, then anchor tx position) wins."""
    return min(claims, key=lambda c: (c["anchor_height"], c["anchor_pos"]))

# ================================================================ tests
def det(label: str) -> bytes:
    """Deterministic test-only secret from a label."""
    return sha256(b"qdefense-test-vector/" + label.encode())

def run():
    out = {"_note": "Draft test vectors for discussion. Not consensus-reviewed.",
           "canary": {}, "rescue_ticket": {}}
    ok = True
    def check(name, cond):
        nonlocal ok
        print(("PASS " if cond else "FAIL ") + name); ok &= bool(cond)

    # BIP-340 sanity: official test vector 0
    check("BIP-340 vector 0 pubkey", pubkey_gen(bytes_from_int(3)).hex().upper() ==
          "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9")
    check("BIP-340 vector 0 signature", schnorr_sign(bytes(32), bytes_from_int(3), bytes(32)).hex().upper() ==
          "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA8215"
          "25F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0")
    # --- Spec A
    check("H matches BIP-341 constant", H_X.hex() == BIP341_H_HEX and H_POINT is not None)
    canaries = [derive_canary(i) for i in range(3)]
    check("derived canaries are valid x-only keys", all(lift_x(int_from_bytes(c)) for c in canaries))
    out["canary"]["H"] = H_X.hex()
    out["canary"]["derived"] = [c.hex() for c in canaries]

    # Test-mode canary with a KNOWN key (like Provoost's fake-NUMS prototype)
    t_sk = det("test-canary"); t_pk = pubkey_gen(t_sk)
    test_set = {t_pk}
    m = det("canary-claim-sighash")
    sig = schnorr_sign(m, t_sk, bytes(32))
    bad = sig[:63] + bytes([sig[63] ^ 1])
    other_sk = det("someone-else"); other_pk = pubkey_gen(other_sk)
    other_sig = schnorr_sign(m, other_sk, bytes(32))
    check("valid canary sig triggers", block_triggers([(m, t_pk, sig)], test_set))
    check("invalid canary sig does not trigger", not block_triggers([(m, t_pk, bad)], test_set))
    check("valid non-canary sig does not trigger", not block_triggers([(m, other_pk, other_sig)], test_set))
    out["canary"]["test_mode"] = {
        "test_canary_pubkey": t_pk.hex(), "sighash": m.hex(),
        "vectors": [
            {"pubkey": t_pk.hex(), "sig": sig.hex(), "triggers": True},
            {"pubkey": t_pk.hex(), "sig": bad.hex(), "triggers": False},
            {"pubkey": other_pk.hex(), "sig": other_sig.hex(), "triggers": False}]}

    # --- Spec B: three users register in one batch anchored at height 900000
    users = []
    for name in ("alice", "bob", "carol"):
        lsk = det(name + "/legacy"); spk = p2tr_spk(pubkey_gen(lsk))
        pq_sk, pq_pk = lamport_keygen(det(name + "/pq"))
        pqkc = pq_key_commitment(PQ_SCHEME_LAMPORT_PROTO, pq_pk)
        csig = schnorr_sign(cert_message(spk, pqkc), lsk, bytes(32))
        salt = det(name + "/salt")
        users.append(dict(name=name, lsk=lsk, spk=spk, pq_sk=pq_sk, pq_pk=pq_pk,
                          pqkc=pqkc, csig=csig, salt=salt,
                          leaf=ticket_leaf(spk, pqkc, csig, salt)))
    root, paths = merkle_root_and_paths([u["leaf"] for u in users])
    anchors = {root.hex(): 900000}
    check("anchor script round-trips", parse_anchor(anchor_script(root)) == root)

    tripwire = 950000
    a = users[0]
    rescue_sighash = det("alice-rescue-tx-sighash")
    rescue = dict(legacy_spk=a["spk"].hex(), pq_scheme=PQ_SCHEME_LAMPORT_PROTO,
                  pq_pubkey=a["pq_pk"].hex(), cert_sig=a["csig"].hex(), salt=a["salt"].hex(),
                  merkle_path=[p.hex() for p in paths[0]],
                  pq_sig=lamport_sign(a["pq_sk"], rescue_sighash).hex())
    res = verify_rescue(rescue, anchors, tripwire, rescue_sighash)
    check("valid rescue accepted", res[0])
    check("rescue rejected if anchored after tripwire", not verify_rescue(rescue, anchors, 900000, rescue_sighash)[0])
    check("rescue rejected for different tx", not verify_rescue(rescue, anchors, tripwire, det("other"))[0])
    stolen = dict(rescue, pq_pubkey=users[1]["pq_pk"].hex())
    check("swapped PQ key rejected", not verify_rescue(stolen, anchors, tripwire, rescue_sighash)[0])
    # attacker who registers late for alice's coin loses the challenge window
    claims = [dict(who="attacker", anchor_height=949000, anchor_pos=0),
              dict(who="alice", anchor_height=900000, anchor_pos=5)]
    check("earliest anchor wins challenge", resolve_challenge(claims)["who"] == "alice")

    out["rescue_ticket"] = {
        "anchor_height": 900000, "tripwire_height": tripwire,
        "merkle_root": root.hex(), "anchor_script": anchor_script(root).hex(),
        "leaves": [{"name": u["name"], "legacy_spk": u["spk"].hex(),
                    "pq_key_commitment": u["pqkc"].hex(), "cert_sig": u["csig"].hex(),
                    "salt": u["salt"].hex(), "leaf": u["leaf"].hex(),
                    "merkle_path": [p.hex() for p in paths[i]]} for i, u in enumerate(users)],
        "rescue_example": {"sighash": rescue_sighash.hex(),
                           "pq_sig_sha256": sha256(bytes.fromhex(rescue["pq_sig"])).hex(),
                           "expected": "valid"}}
    with open("test_vectors.json", "w") as f: json.dump(out, f, indent=2)
    print("ALL PASS" if ok else "FAILURES"); print("wrote test_vectors.json")
    return ok

if __name__ == "__main__":
    sys.exit(0 if run() else 1)
