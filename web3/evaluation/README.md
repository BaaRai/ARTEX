# Solidity/EVM toolchain evaluation

Run this synthetic fixture benchmark from the repository root:

```sh
python3 scripts/web3-eval.py
```

It executes Foundry tests, checks Slither's reentrancy detector against one intentionally vulnerable fixture and one checks-effects-interactions fixture, and verifies Echidna falsifies a bounded property for the vulnerable counter while the safe counter passes. Outputs JSON with each check, tool versions, and a weighted pilot score. The fixture suite validates integration behavior only; the score is **not** a measure of audit quality or vulnerability recall on arbitrary contracts and cannot establish a 95/100 general Web3 capability.

The benchmark is local-only, uses no RPC, credentials, key material, network transactions, or deployment commands. A missing tool, failed compile, timeout, unexpected finding, or inconclusive result lowers the score and is shown as a failed check.

## Score rubric (100 points)

| Check | Weight | Pass condition |
|---|---:|---|
| Toolchain inventory | 15 | Foundry, Slither, Echidna, and Solidity compiler report versions |
| Foundry regression | 20 | Safe fixture tests pass |
| Static analysis | 25 | Slither reports the expected reentrancy detector on vulnerable source and not on safe source |
| Property fuzzing | 30 | Echidna falsifies the vulnerable invariant and passes the safe invariant under bounded seed/limit |
| Safety boundary | 10 | Fixture tree contains no RPC URL, private-key pattern, or broadcast command |

The denominator is the five named checks and their 100 weighted points; the Slither and Echidna checks each include one positive and one negative fixture. The score is the sum of passed check weights, not a vulnerability-recall percentage. This intentionally small benchmark cannot validate protocol economics, proxy storage layouts, oracle manipulation, bridge assumptions, compiler edge cases, or source/bytecode correspondence.
