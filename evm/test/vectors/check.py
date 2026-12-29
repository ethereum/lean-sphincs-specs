#!/usr/bin/env python3
"""Checks vectors.json with the verifier of evm/sphincs.py. Exits 1 and lists what differs.

    python3 evm/test/vectors/check.py [file]

Also checks that the digit sum is the only fault of each digit-sum vector, and the last comparison
the only fault of each root vector: with that one check off, the signature must be accepted.
"""
import json
from pathlib import Path
import sys
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
import sphincs as S

SUMS = {f"layer-{layer}-sum-{t}": layer for layer in range(3) for t in (S.T - 1, S.T + 1)}
SUMS["foundry-layer-1-sum-376"] = 1
ROOTS = ("recovered-root-first-bit", "recovered-root-last-bit", "foundry-root-first-bit")


def without_sum_check(layer, pk, msg, sig):
    original = S.wots_pk_from_sig

    def lenient(P, level, tree, leaf, M, block):
        if level != layer:
            return original(P, level, tree, leaf, M, block)
        with patch.object(S, "T", sum(S.digits(P, level, tree, leaf, M, block[:4]))):
            return original(P, level, tree, leaf, M, block)

    with patch.object(S, "wots_pk_from_sig", lenient):
        return S.verify(pk, msg, sig)


def with_digest_root(root, pk, msg, sig):
    original = S.digest
    with patch.object(S, "digest", lambda R, P, _, m: original(R, P, root, m)):
        return S.verify(pk, msg, sig)


def main():
    document = json.loads(Path(sys.argv[1] if len(sys.argv) > 1 else HERE / "vectors.json").read_text())
    rows = document["vectors"]
    data = {v["id"]: [bytes.fromhex(v[f]) for f in ("publicKey", "message", "signature")] for v in rows}
    errors = []

    if len(data) != len(rows) or len(set(map(tuple, data.values()))) != len(rows):
        errors.append("two vectors have the same id or the same inputs")
    valid = sum(v["valid"] for v in rows)
    if document["header"]["counts"] != dict(total=len(rows), valid=valid, invalid=len(rows) - valid):
        errors.append("the counts of the header are wrong")
    for v in rows:
        if S.verify(*data[v["id"]]) is not v["valid"]:
            errors.append(f"{v['id']}: expected valid = {v['valid']}")
    for name, layer in SUMS.items():
        if [without_sum_check(i, *data[name]) for i in range(3)] != [i == layer for i in range(3)]:
            errors.append(f"{name}: the digit sum of layer {layer} is not the only fault")
    based_on = {v["id"]: v.get("basedOn") for v in rows}
    for name in ROOTS:
        pk, msg, sig = data[name]
        if not with_digest_root(pk[S.N:], data[based_on[name]][0], msg, sig):
            errors.append(f"{name}: the root is not the only fault")

    print("\n".join(errors) or f"ok: {len(rows)} vectors, {valid} valid and {len(rows) - valid} invalid")
    return bool(errors)


if __name__ == "__main__":
    sys.exit(main())
