# Deployment & Empirical Fee Measurement Guide (`script/Deploy.s.sol`)

This guide documents the staged deployment workflow for `TieredAuthority`, `BridgedEnforcedToken`, and `XChainAdapter`. All production-facing broadcast paths avoid `vm.warp()` and persist only public state to `./deployments/`.

---

## 1. Deployment Modes (`DEPLOY_MODE`)

`DEPLOY_MODE` controls environment validation and default key handling and defaults to **`external`** (fail-closed):

- **`DEPLOY_MODE=external`** (default; required for Ethereum Sepolia, OP/Base/Arbitrum Sepolia, or any shared RPC):
  - Rejects any missing required environment variable (`vm.envUint` / `vm.envAddress` fail closed).
  - Rejects all known public Anvil/Hardhat default private keys (`0..9` from `"test ... junk"` plus legacy offset keys `ANVIL0 + 0 .. ANVIL0 + 19`) and their derived addresses.
- **`DEPLOY_MODE=local`** (explicit local development only):
  - Enforces `block.chainid == 31337` or `1337` (reverts on any other chain ID).
  - Falls back to standard Anvil test accounts only when variables are omitted; explicit overrides remain supported.

Notice that Foundry's `foundry.toml` grants `read-write` filesystem access only to `./results` and `./deployments`, so custom `STATE_FILE` paths must reside inside `./deployments/`.

---

## 2. Configuration Reference

Deprecated plural variable names (`SIGNER_KEYS`, `GUARDIAN_KEYS`, `CUSTODIANS`) are **explicitly rejected** so misconfigured names can never fall through to default keys.

| Variable | Required in `external` | Local-only default (`DEPLOY_MODE=local`) | Validation rules |
|---|---|---|---|
| `DEPLOY_MODE` | Optional (`external`) | Must be set to `local` | Must be `"local"` or `"external"` (`local` requires chainId 31337 or 1337) |
| `RPC_URL` | Required via `--rpc-url` | Local node URL (e.g. `http://127.0.0.1:8545`) | Reachable EVM JSON-RPC endpoint |
| `STATE_FILE` | Optional | `./deployments/chain-<chainId>.json` | Path inside `./deployments/`; stores public state only (never keys). For fresh Sepolia/Base Sepolia runs, set a distinct untracked path (e.g. `./deployments/my-run-<chainId>.json`) to avoid colliding with the archived `chain-{11155111,84532}.json` snapshots |
| `DEPLOYER_KEY` | **Required** | `ANVIL0` (`#0`) | Non-zero private key; no dev key in `external` mode |
| `EXECUTOR_KEY` | Optional (Phase 2 fallback: `DEPLOYER_KEY`) | `DEPLOYER_KEY` | Any funded EOA key for `executeQueued`; no dev key in `external` mode |
| `SIGNER_KEY_0` .. `SIGNER_KEY_4` | **All 5 required** | `ANVIL0 + 1` .. `ANVIL0 + 5` | Pairwise distinct, non-zero, roles `(0,0,0,1,2)`, no dev key in `external` mode |
| `GUARDIAN_KEY_0` .. `GUARDIAN_KEY_2` | **All 3 required** | `ANVIL0 + 6` .. `ANVIL0 + 8` | Pairwise distinct, strictly disjoint from all 5 signers, no dev key in `external` mode |
| `RELAYER` | **Required** | `vm.addr(ANVIL0 + 9)` | Non-zero address; no dev address in `external` mode |
| `CUSTODIAN` | **Required** | `deployer` address | Non-zero address; no dev address in `external` mode |
| `DEMO_USER` | **Required** | `vm.addr(ANVIL0 + 10)` | Non-zero address, `DEMO_USER != deployer`; no dev address in `external` mode |
| `DELAY_SECONDS` | **Required** | `3600` (1 hour) | Validated as `uint256` in `[3600, 4294967295]` before `uint32` narrowing cast |

A safe template with placeholders only is provided in [`.env.example`](../.env.example).

---

## 3. Staged Execution Workflow

Because slow-tier actions require real wall-clock waiting on live networks (`block.timestamp >= eta` and `<= eta + 14 days` `GRACE`), deployment runs in three separate script invocations:

### Phase 1 — Deploy, Seed, Fast-Tier Actions & Queue Slow-Tier Actions (`DeployInit`)

Dry-run simulation (broadcasts nothing and persists no state file):

```bash
forge script script/Deploy.s.sol:DeployInit --rpc-url "$RPC_URL"
```

Broadcast Phase 1 (creates contracts, `bindToken`, `mint`, `queue(setLimits)`, `transfer`, `execute(setStatus)`, `execute(placeHold)`, `queue(releaseHold)` and writes public state to `STATE_FILE`; pass `--slow` on public testnets for sequential confirmation, `--gas-estimate-multiplier 800` on Ethereum Sepolia due to elevated state-creation gas pricing, and a fresh untracked `STATE_FILE=./deployments/my-run-<chainId>.json` when running against Sepolia or Base Sepolia):

```bash
export STATE_FILE=./deployments/my-run-84532.json  # untracked path inside ./deployments/
forge script script/Deploy.s.sol:DeployInit --rpc-url "$RPC_URL" --broadcast --slow
# On Ethereum Sepolia (Glamsterdam / EIP-8037 state-creation gas repricing):
export STATE_FILE=./deployments/my-run-11155111.json
forge script script/Deploy.s.sol:DeployInit --rpc-url "$SEPOLIA_RPC_URL" --broadcast --slow --gas-estimate-multiplier 800
```

### Wait Window (`DELAY_SECONDS` .. `DELAY_SECONDS + 14 days`)

- Wait until `block.timestamp >= eta` for both queued actions (`setLimits ETA` and `releaseHold ETA` printed by Phase 1 and recorded in `STATE_FILE`).
- Queued actions expire after `eta + GRACE` (`GRACE = 14 days = 1,209,600 s`).
- Local Anvil test harnesses advance node time via `evm_increaseTime` + `evm_mine` outside Solidity broadcast scripts.

### Phase 2 — Execute Eligible Slow-Tier Actions (`DeployExecute`)

After `DELAY_SECONDS` has elapsed (using `EXECUTOR_KEY` or `DEPLOYER_KEY`; pass `--slow`, plus `--gas-estimate-multiplier 800` on Ethereum Sepolia):

```bash
forge script script/Deploy.s.sol:DeployExecute --rpc-url "$RPC_URL" --broadcast --slow
```

`DeployExecute` recomputes each queued `id`, queries `a.eta(id)` on-chain, aborts before sending any transaction if `ActionTooEarly` or `ActionExpired`, executes each ready `executeQueued(...)` call, and updates `STATE_FILE` (`"phase": "executed"`).

### Phase 3 — Read-Only Verification (`DeployVerify`)

```bash
forge script script/Deploy.s.sol:DeployVerify --rpc-url "$RPC_URL"
```

Checks policy/membership counters, token balances, frozen/blocked demo status, retired zeroed hold tombstone, active bridge limits, `fastNonce == 2`, `slowNonce == 2`, `logCount == 4`, and non-zero `logHead`.

---

## 4. Safe Resumption & Failure Handling

- **Interrupted Phase 1:** Re-run `DeployInit --rpc-url "$RPC_URL" --broadcast` with the same `STATE_FILE` and config. It validates `chainId`, bytecode, `token.authority()`, `authority.token()`, and `minter`, then submits only missing Phase 1 steps.
- **Premature Phase 2:** Fails closed with `ActionTooEarly(name, nowTs, eta, waitSeconds)` before sending transactions; wait the reported seconds and re-run `DeployExecute`.
- **Repeated Phase 2:** Already-executed actions are detected via `a.eta(id) == 0` paired with on-chain postconditions and skipped idempotently.
- **Cancelled Action:** If guardians cancelled a queued action (`eta == 0` without postcondition), `DeployExecute` aborts with `QueuedActionNotFoundOrCancelled`.
- **Expired Action:** If `block.timestamp > eta + 14 days`, `DeployExecute` aborts with `ActionExpired`.
- **Wrong Network / Tampered State:** `StateChainMismatch`, `StateContractMissing`, `StateInconsistent`, `StateActionIdMismatch` abort before broadcasting.

---

## 5. Completed Public Testnet Deployments (`v2.0.0`) & Empirical Fee Measurement

End-to-end 3-stage `DEPLOY_MODE=external` deployments (`DELAY_SECONDS=3600`, `DeployInit` -> 1-hour timelock wait -> `DeployExecute` -> `DeployVerify PASS`) and sanitized 13-transaction receipt reports have been executed on **Ethereum Sepolia (`11155111`)**, **Base Sepolia (`84532`)**, and local Anvil (`31340`):

| Network | Chain ID | Txs (`status=1`) | Calldata (B) | Total Gas | Execution Fee (wei) | L1 DA Fee (wei) | Total Fee (ETH) | State & Fee Report |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| Ethereum Sepolia | 11155111 | 13/13 | 32,107 | 41,756,387 | 55,435,055,724,991 | 0 | 0.000055435 | [`chain-11155111.json`](../deployments/chain-11155111.json), [`sepolia_fee_measurement.md`](../results/testnet/sepolia_fee_measurement.md) |
| Base Sepolia (OP-Stack) | 84532 | 13/13 | 32,107 | 6,685,819 | 39,939,319,137,053 | 1,980,155,168 | 0.000039941 | [`chain-84532.json`](../deployments/chain-84532.json), [`base_sepolia_fee_measurement.md`](../results/testnet/base_sepolia_fee_measurement.md) |
| Local Anvil (`external`) | 31340 | 13/13 | 32,107 | 6,685,807 | 5,418,366,612,508,390 | 0 | 0.005418367 | [`anvil_fee_measurement.md`](../results/testnet/anvil_fee_measurement.md) |

- **Deployed Ethereum Sepolia (`11155111`) contracts:** `TieredAuthority` `0x30Bcfd3BeaE646e4aAfF50D3E02ff4F3AeEaB726`, `BridgedEnforcedToken` `0x36795ebB73AaE6D7Ce8236DB4873A13A96925DA8`, `XChainAdapter` `0x0E2ED1116657384491AA1F661637F3C59b230f6c`.
- **Deployed Base Sepolia (`84532`) contracts:** `TieredAuthority` `0xBD9d34d4A0e29Aa09904dB7c2f729fFBF4521321`, `BridgedEnforcedToken` `0x30Bcfd3BeaE646e4aAfF50D3E02ff4F3AeEaB726`, `XChainAdapter` `0x419ACb47D4676F3bEafd4FaE68Bca5fe7FF95F91`.
- **Sepolia vs. Base Sepolia gas schedule:** Live Ethereum Sepolia applies post-Prague/Glamsterdam (EIP-8037) state-creation gas pricing (`eth_estimateGas` = `20,376,642` for `TieredAuthority` and `17,863,022` for `BridgedEnforcedToken` under a `~199.8M` block gas limit; actual on-chain receipt `gasUsed` = `20,215,038` and `17,721,210` in [`sepolia_fee_measurement.json`](../results/testnet/sepolia_fee_measurement.json)), which causes Foundry's default `1.3x` Prague simulation estimate (`3,996,044`) to run out of gas unless `--gas-estimate-multiplier 800` is passed. Base Sepolia uses the standard Prague execution schedule (`6,685,819` L2 gas, matching Anvil's `6,685,807`) and reports additive OP-Stack `l1Fee` across all 13 transactions (`1,980,155,168` wei total L1-DA fee).

### Read-Only Inspection vs. Fresh Deployment Runs

- **Read-only inspection (no funded keys or `broadcast/` needed):** Inspect the committed state files ([`deployments/chain-11155111.json`](../deployments/chain-11155111.json), [`deployments/chain-84532.json`](../deployments/chain-84532.json)) and transaction-hash-indexed receipt summaries under [`results/testnet/`](../results/testnet/) directly, or query the published transaction hashes against any public archive RPC.
- **Fresh deployment & empirical fee measurement:** Because `deployments/chain-{11155111,84532}.json` are tracked archived records (`"phase": "executed"`), running `DeployInit` with a different deployer without overriding `STATE_FILE` triggers `StateDeployerMismatch`. Export a distinct untracked `STATE_FILE=./deployments/my-run-<chainId>.json` before Phase 1–3, and write fee reports to untracked output paths (for example `/tmp/fee_report.{json,md}`); `measure_deployment_fees.py` reads the local git-ignored `broadcast/Deploy.s.sol/<chainId>/` receipts generated by your run and never stores RPC URLs or keys:

```bash
python3 scripts/measure_deployment_fees.py \
  --rpc "$RPC_URL" \
  --state "$STATE_FILE" \
  --network base-sepolia \
  --out-json /tmp/base_sepolia_fee_measurement.json \
  --out-md /tmp/base_sepolia_fee_measurement.md
```

`classify_tx_label()` resolves contract deployments deterministically from `receipt["contractAddress"]` matched against the deployed state file and resolves contract calls from `tx["input"][:10]` 4-byte selectors merged with Foundry `out/` ABIs (ignoring misaligned broadcast entry metadata). The measurement script distinguishes:
- **L1 Ethereum / Sepolia:** `execution_fee_wei = gasUsed * effectiveGasPrice`, `l1_da_fee_wei = 0`.
- **OP-Stack L2s (OP Sepolia, Base Sepolia):** additive `l1Fee` reported separately in receipt (`total_fee_wei = execution_fee_wei + l1_da_fee_wei`).
- **Arbitrum L2s (Arbitrum Sepolia):** `gasUsedForL1 * effectiveGasPrice` reported as an included subset of `total_fee_wei = gasUsed * effectiveGasPrice` without double-counting.
