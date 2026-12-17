# Slither Static-Analysis Triage (`v2.0.0`)

Second-tool verification for Reviewer 1 (`R1-2`). Run on the revised `src/` with:

```
slither src/ --foundry-compile-all --filter-paths "lib/|test/"
```

Slither `0.11.6`, Foundry `v1.5.1`, solc `0.8.28`. **12 contracts, 102 detectors, 37 findings:
0 High, 9 Medium, 17 Low, 11 Informational.** Every finding is classified below as
**Intentional Design**, **False Positive**, or **True Positive Fixed**. There are **no High-severity
findings and no unaddressed genuine vulnerability**.

## Medium (9)

| # | Detector | Location | Classification | Rationale |
|---|----------|----------|----------------|-----------|
| 1 | divide-before-multiply | `BridgedEnforcedToken._current` (`src/BridgedEnforcedToken.sol:149`) | Intentional Design | `elapsed * (max / DURATION)` is the ERC-7281 reference linear-refill rule (per-second rate rounded down). Documented deviation; matches the reference implementation, not a precision bug. |
| 2 | incorrect-equality | `TieredAuthority.cancel` (`src/TieredAuthority.sol:350`) | False Positive | `eta[id] == 0` tests the "no queued action" sentinel. A valid `eta = now + delay` is always `> 0`, so `0` is unambiguous; strict equality is correct and intended. |
| 3 | uninitialized-local | `SMTToken.computeRoot.j` (`src/SMTToken.sol:72`) | Intentional Design | Loop index, zero-initialized by Solidity and assigned in the loop before use. |
| 4 | uninitialized-local | `SMTToken.computeRoot.sib` (`src/SMTToken.sol:81`) | Intentional Design | Assigned from the proof array each iteration before use. |
| 5 | uninitialized-local | `SMTToken.computeRoot.start` (`src/SMTToken.sol:73`) | Intentional Design | Assigned before the loop body reads it. |
| 6 | uninitialized-local | `TieredAuthority._guardianQuorum.last` (`src/TieredAuthority.sol:473`) | Intentional Design | Previous recovered address for the strictly-increasing order check; default `address(0)` is the correct initial sentinel. |
| 7 | uninitialized-local | `TieredAuthority._quorum.roleMask` (`src/TieredAuthority.sol:454`) | Intentional Design | Bit accumulator, zero-initialized then OR-ed per approver. |
| 8 | uninitialized-local | `TieredAuthority._quorum.last` (`src/TieredAuthority.sol:455`) | Intentional Design | Same ordered-signer sentinel as #6. |
| 9 | uninitialized-local | `NaiveHoldsToken._transfer.held` (`src/NaiveHoldsToken.sol:39`) | Intentional Design | Idiomatic zero-init; assigned from storage before use (baseline comparator). |

## Low (17)

| # | Detector | Location(s) | Classification | Rationale |
|---|----------|-------------|----------------|-----------|
| 10–14 | missing-zero-check (5) | `AggregateHoldsToken:24`, `BlacklistToken:19`, `NaiveHoldsToken:22`, `SMTToken:36` (constructor `authority_`); `XChainAdapter:27` (`relayer_`) | Intentional Design | Deployer-supplied addresses in deliberately minimal baseline comparators and the test adapter. A zero authority/relayer fails safe (bricks compliance/delivery, cannot compromise funds). The reference `EnforcedToken`/`BridgedEnforcedToken`/`TieredAuthority` are deployed with non-zero addresses by `script/Deploy.s.sol`; production deployment must validate them. Baselines left unmodified to preserve comparison fairness (`R1-5`). |
| 15 | reentrancy-benign | `XChainAdapter.send` (`src/XChainAdapter.sol:33`) | Intentional Design | `sent++` is a monotonic sequence counter written after `token.burn`; the callee is the trusted issuer token (no untrusted callback). Benign, not exploitable. |
| 16–17 | reentrancy-events (2) | `XChainAdapter.deliver:41`, `send:34` | Intentional Design | `Delivered`/`Sent` emitted after the call to the trusted issuer token; event ordering is benign. Message-layer authentication belongs to the real bridge, not this minimal stand-in. |
| 18–26 | timestamp (9) | `BridgedEnforcedToken._current/_use/_change`; `ComplianceAuthority.execute:65`; `TieredAuthority.execute:250`, `queue:302`, `executeQueued:321-322`, `cancel:350`, `_spend:430,437` | Intentional Design | `block.timestamp` drives coarse controls: signing deadlines (1 h), the slow-tier delay (2 d) + grace (14 d), epoch budgets (1 d) and ERC-7281 refill. Miner manipulation of a few seconds cannot affect these properties. |

## Informational (11)

| # | Detector | Location(s) | Classification | Rationale |
|---|----------|-------------|----------------|-----------|
| 27–29 | assembly (3) | `ComplianceAuthority.execute:78-83`, `SMTToken._h:112-116`, `TieredAuthority._recover:487-492` | Intentional Design | Gas-optimized `ecrecover` calldata slicing and keccak hashing. Covered by unit tests and the real-ECDSA handler fuzzing (`test/TieredInvariants.t.sol`, T06). |
| 30–32 | costly-loop (3) | `TieredAuthority._addSigner:398-399`, `_addGuardian:406` (constructor loop) | Intentional Design | One-time deployment initialization; bounded by the small signer/guardian sets. No runtime hot path. |
| 33–34 | low-level-calls (2) | `ComplianceAuthority.execute:92`, `TieredAuthority._call:499` | Intentional Design | The authority must forward arbitrary compliance calldata to the bound token; success is checked and reverts bubbled (`CallFailed`). Zero-target calls fail closed (`ZeroTarget`, T03). |
| 35 | missing-inheritance | `BridgedEnforcedToken` vs `IXERC20` (`src/XChainAdapter.sol:4-7`) | False Positive | `IXERC20` is a minimal `mint`/`burn` test interface; the bridged token implements the bridge-facing subset with matching signatures but deliberately does not inherit the test helper. Cosmetic. |
| 36–37 | naming-convention (2) | `ComplianceAuthority.DOMAIN_SEPARATOR:17`, `TieredAuthority.DOMAIN_SEPARATOR():194` | Intentional Design | `DOMAIN_SEPARATOR` is the EIP-712 standard identifier (uppercase by convention). |

## Why static analysis missed `R2-1` / `R2-2` / `R2-4`

All three Reviewer 2 bugs are **cross-transaction logic** flaws, not local code patterns:

- `R2-1` hold-id reuse: a retired hold's id rebound on another account, then hit by a stale queued
  seizure permissionlessly executed within `delay + GRACE`.
- `R2-2` stale permissive overwrite: a delayed unfreeze/delist/limit-raise queued before a newer
  fast-tier restriction wiping it on execution; overlapping cases/sanctions collapsing to one scalar.
- `R2-4` shared-nonce front-running: compromised `M_r` keys consuming the shared nonce to invalidate
  signed `M_i` recovery ceremonies.

Slither's detectors reason about single-function/local patterns (rounding, equality, reentrancy,
timestamp use) and cannot model multi-transaction state sequences, queued-action lifecycles, or
adversarial scheduling. These are exactly the properties covered by the Halmos symbolic proofs
(T05) and the handler-driven real-ECDSA stateful fuzzing (T06), reinforcing the multi-layer
assurance stance. An independent third-party audit remains a mandatory prerequisite before any
production deployment.