# Shared test vectors

[vectors.json](vectors.json) holds 105 inputs for a leanSPHINCS verifier, 39 valid and 66 invalid, so that
implementations can be checked against the same cases.

For each entry of `vectors`, decode `publicKey`, `message` and `signature` from hex, pass them to the verifier
unchanged, and compare the result with `valid`. Some invalid inputs are empty or have a wrong length: a length
error counts as a rejection. `reason` says what each vector tests, and `basedOn` names a related valid vector.

The keys are public test keys. Never use them outside tests.

## Valid vectors

- `k0` to `k4`: five keys of the standard profile, seven messages each.
- `later-counter` and `later-randomizer`: the signer takes the first counter and the first randomizer that fit,
  but the verifier must accept later ones too.
- `high-leaf` and `large-counter`: edge cases copied from [LeanSphincs.t.sol](../LeanSphincs.t.sol).

## Invalid vectors

- Flipped bits, wrong lengths, swapped parts, another key or message.
- `digit-sum`: the WOTS+C block is signed correctly for a digit sum of 374 or 376, so the sum is the only fault.
- `root-compare`: the recovered root differs from the public root in one bit.
- `foundry-*`: one more case of each of the last two, copied from the Foundry tests.

## Regenerate and check

```sh
python3 evm/test/vectors/generate.py    # writes vectors.json from evm/sphincs.py, several minutes
python3 evm/test/vectors/check.py       # verifies every vector with evm/sphincs.py
```

Run both after a change of the scheme. The four Foundry cases are read from `LeanSphincs.t.sol`, so update
that file first.
