#!/usr/bin/env python3
"""Writes vectors.json, the shared verifier test vectors, from evm/sphincs.py. Takes several minutes.

    python3 evm/test/vectors/generate.py [output]
"""
from itertools import count
import json
from multiprocessing import Pool
from pathlib import Path
import re
import sys
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
import sphincs as S

SEED = "leanSPHINCS shared test vectors v1"
FOUNDRY = HERE.parent / "LeanSphincs.t.sol"


def derive(label, length):
    return S.shake256((SEED + label).encode(), length)


def vector(name, pk, msg, sig, valid, category, reason, **extra):
    return dict(id=name, publicKey=pk.hex(), message=msg.hex(), signature=sig.hex(),
                valid=valid, category=category, reason=reason, **extra)


def layer_offsets():
    """(counter start, path start, end) of each hypertree layer in a signature."""
    at = S.N + S.K * (S.A + 1) * S.N
    for height in S.LAYERS:
        path = at + 4 + S.V * S.N
        yield at, path, path + height * S.N
        at = path + height * S.N


def flip(data, at, mask):
    return data[:at] + bytes([data[at] ^ mask]) + data[at + 1:]


def wots(P, seed, layer, tree, leaf, M, start, target):
    """As sphincs.wots_sign, but from counter `start` on and for digit sum `target`."""
    for c in count(start):
        x = S.digits(P, layer, tree, leaf, M, S.be32(c))
        if sum(x) == target:
            break
    starts = S.wots_secrets(P, seed, layer, tree, leaf)
    return S.be32(c) + b"".join(S.chain(P, layer, tree, leaf, i, starts[i], 0, x[i]) for i in range(S.V))


def messages():
    yield from ((f"m{j}", derive(f"/message/{j}", S.MSG_LEN)) for j in range(4))
    yield from (("zero", bytes(S.MSG_LEN)), ("ff", b"\xff" * S.MSG_LEN), ("count", bytes(range(S.MSG_LEN))))


def signed(i):
    """The vectors that need the secret key i."""
    seed = derive(f"/key/{i}", S.SEED_LEN)
    pk, sk = S.keygen(seed, S.STANDARD)
    rows = []
    with patch.object(S, "wots_sign", wraps=S.wots_sign) as signer:
        for name, msg in messages():
            rows.append(vector(f"k{i}-{name}", pk, msg, S.sign(sk, msg), True, "standard",
                               "Standard-profile reference signature.", seed=seed.hex()))
        layers = [call.args for call in signer.call_args_list[:len(S.LAYERS)]]     # of the first message, m0
    return rows + (resigned(pk, sk, rows[0], layers) if i == 0 else [])


def resigned(pk, sk, base, layers):
    msg, sig = bytes.fromhex(base["message"]), bytes.fromhex(base["signature"])
    offsets = list(layer_offsets())
    rows = []

    def add(name, key, signature, valid, category, reason):
        rows.append(vector(name, key, msg, signature, valid, category, reason, basedOn=base["id"]))

    at, path, _ = offsets[0]
    first = int.from_bytes(sig[at:at + 4], "big")
    later = wots(*layers[0], first + 1, S.T)
    add("later-counter", pk, sig[:at] + later + sig[path:], True, "nonminimal",
        f"Layer 0 counters {first} and {int.from_bytes(later[:4], 'big')} both give digit sum {S.T}.")

    search, after = S.randomizer, int.from_bytes(sig[:S.N], "big") + 1
    with patch.object(S, "randomizer", lambda P, root, b, m, _: search(P, root, b, m, after)):
        add("later-randomizer", pk, S.sign(sk, msg), True, "nonminimal",
            "A later randomizer also lands on a kept top leaf.")

    for layer, (at, path, _) in enumerate(offsets):
        for target in (S.T - 1, S.T + 1):
            add(f"layer-{layer}-sum-{target}", pk, sig[:at] + wots(*layers[layer], 0, target) + sig[path:], False,
                "digit-sum", f"The layer {layer} WOTS+C block is correctly signed for digit sum {target}. "
                             f"The sum, which must be {S.T}, is the only fault.")

    for side, at, mask in (("first", S.N, 128), ("last", 2 * S.N - 1, 1)):
        changed = flip(pk, at, mask)
        add(f"recovered-root-{side}-bit", changed, S.sign(sk[:3] + (changed[S.N:],) + sk[4:], msg), False,
            "root-compare", f"Signed for the public root with its {side} bit flipped; the recovered root differs "
                            "from it in that bit only.")
    return rows


def foundry():
    """Edge cases that would take long to search for again, read from the Foundry tests."""
    source = FOUNDRY.read_text()
    for name, test, valid, reason, extra in (
        ("high-leaf", "test_python_top_leaf_fffff", True, "Top leaf 2^20 - 1 is allowed.", {}),
        ("large-counter", "test_python_counter_fedcc9c1", True, "Layer 0 accepts the unsigned counter fedcc9c1.", {}),
        ("foundry-layer-1-sum-376", "test_python_sum_above_layer1", False,
         "The layer 1 WOTS+C digits sum to 376, not 375.", dict(basedOn="large-counter")),
        ("foundry-root-first-bit", "test_python_root_bit159", False,
         "The recovered root differs from the public root in the first bit only.", dict(basedOn="large-counter")),
    ):
        body = re.search(rf"function {test}\(\).*?\n    }}", source, re.S).group()
        call = "check(" if valid else "refused("
        pk, msg, sig = map(bytes.fromhex, re.findall(r'hex"([0-9a-f]*)"', body))
        assert call in body, f"{test}: unexpected result"
        yield vector(name, pk, msg, sig, valid, "foundry", reason, origin=test, **extra)


def mutations(rows):
    source = {v["id"]: v for v in rows}
    base = "k0-m0"
    inputs = [bytes.fromhex(source[base][f]) for f in ("publicKey", "message", "signature")]
    pk, msg, sig = inputs

    def bad(name, category, reason, key=pk, message=msg, signature=sig):
        return vector(name, key, message, signature, False, category, reason, basedOn=base)

    n, opening = S.N, (S.A + 1) * S.N
    offsets = list(layer_offsets())
    fields = [("P", 0, 0, n), ("root", 0, n, 2 * n), ("message", 1, 0, len(msg)), ("R", 2, 0, n)]
    for tree in (0, S.K - 1):
        at = n + tree * opening
        fields += [(f"FORS-{tree}-secret", 2, at, at + n), (f"FORS-{tree}-path", 2, at + n, at + opening)]
    for layer, (at, path, end) in enumerate(offsets):
        fields += [(f"layer-{layer}-counter", 2, at, at + 4), (f"layer-{layer}-chain", 2, at + 4, path),
                   (f"layer-{layer}-path", 2, path, end)]
    for field, part, start, stop in fields:
        for side, at, mask in (("first", start, 128), ("last", stop - 1, 1)):
            changed = list(inputs)
            changed[part] = flip(changed[part], at, mask)
            yield bad(f"bit-{field}-{side}", "bit-flip", f"The {side} bit of {field} was flipped.", *changed)

    for name, other in (("key", "k1-m0"), ("message", "k0-m1")):
        yield bad(f"other-{name}", "substitution", f"Signature from {other} is for another {name}.",
                  signature=bytes.fromhex(source[other]["signature"]))
    yield bad("message-32-zero-padded", "substitution",
              "The first 32 message bytes padded with eight zeros are not the signed message.",
              message=msg[:32] + bytes(8))
    yield bad("swap-P-root", "swap", "P and root are reversed.", key=pk[n:] + pk[:n])
    a, b, c = (start for start, _, _ in offsets)
    yield bad("swap-layers", "swap", "Layers 0 and 1 are reversed.", signature=sig[:a] + sig[b:c] + sig[a:b] + sig[c:])
    yield bad("swap-FORS", "swap", "FORS openings 0 and 1 are reversed.",
              signature=sig[:n] + sig[n + opening:n + 2 * opening] + sig[n:n + opening] + sig[n + 2 * opening:])
    for byte in (0, 255):
        yield bad(f"signature-{byte:02x}", "constant", f"Every signature byte is {byte:02x}.",
                  signature=bytes([byte]) * S.SIG)

    for field, part, sizes in (("key", 0, (0, 32, 36, 39, 41)), ("message", 1, (0, 32, 36, 39, 41)),
                               ("signature", 2, (0, S.SIG - 1, S.SIG + 1))):
        for size in sizes:
            changed = list(inputs)
            changed[part] = changed[part][:size].ljust(size, b"\0")
            yield bad(f"length-{field}-{size}", "length",
                      f"The {field} has {size} bytes instead of {len(inputs[part])}.", *changed)
    yield bad("empty-everything", "length", "All three inputs are empty.", b"", b"", b"")


def main():
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE / "vectors.json"
    with Pool(4) as pool:
        rows = [row for group in pool.map(signed, range(5), chunksize=1) for row in group]
    rows += foundry()
    rows += mutations(rows)
    rows.sort(key=lambda v: not v["valid"])
    valid = sum(v["valid"] for v in rows)
    header = dict(
        formatVersion=1, scheme=S.CONTEXT.decode(),
        sizes=dict(publicKey=2 * S.N, message=S.MSG_LEN, signature=S.SIG, seed=S.SEED_LEN),
        warning="These keys are public test keys and must never be used outside tests.",
        masterSeed=SEED,
        derivation="SHAKE256(ASCII(masterSeed + label)): /key/i gives the 32-byte seed of ki, /message/j the 40 bytes of mj.",
        counts=dict(total=len(rows), valid=valid, invalid=len(rows) - valid))
    out.write_text(json.dumps(dict(header=header, vectors=rows), indent=2) + "\n")
    print(out, header["counts"])


if __name__ == "__main__":
    main()
