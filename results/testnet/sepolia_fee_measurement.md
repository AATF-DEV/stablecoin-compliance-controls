# Deployment & Compliance Fee Measurement (sepolia)

- **Measured UTC:** 2026-12-16T16:35:54+00:00
- **Chain ID:** 11155111
- **Fee source:** `measured_on_chain_receipt` (all fees computed directly from on-chain RPC receipts; zero L1-DA double-counting)
- **Transactions measured:** 13
- **Total gas used:** 41,756,387
- **Total calldata bytes:** 32,107
- **Total execution fee (wei):** 55,435,055,724,991
- **Total L1 DA fee (wei):** 0
- **Total fee paid (wei):** 55,435,055,724,991 (0.000055435 native ETH)

## Contracts

- **authority:** `0x30Bcfd3BeaE646e4aAfF50D3E02ff4F3AeEaB726`
- **token:** `0x36795ebB73AaE6D7Ce8236DB4873A13A96925DA8`
- **bridge:** `0x0E2ED1116657384491AA1F661637F3C59b230f6c`

## Per-Transaction Breakdown

| # | Label | Tx Hash | Block | Calldata (B) | Gas Used | Eff. Gas Price (wei) | L1 DA Model | L1 DA Fee (wei) | Total Fee (wei) |
|---:|---|---|---:|---:|---:|---:|---|---:|---:|
| 1 | `deploy:TieredAuthority` | `0x145f5f1febe0366105192f22ff3b4f1f166093290ac39f7b320729797a59f7fd` | 12350253 | 15542 | 20,215,038 | 1,343,870 | `none_l1_or_local` | 0 | 27,166,383,117,060 |
| 2 | `deploy:BridgedEnforcedToken` | `0x43ae72fc782b0a84cfd8445376c8331572bdef3928938a8684093e1aacdf057b` | 12350254 | 12135 | 17,721,210 | 1,327,648 | `none_l1_or_local` | 0 | 23,527,529,014,080 |
| 3 | `TieredAuthority.bindToken` | `0x06937da9f23f2b33764047c41dc47f0df8a65cc37b34b2ffdd86938b4315c460` | 12350256 | 36 | 131,059 | 1,302,565 | `none_l1_or_local` | 0 | 170,712,866,335 |
| 4 | `deploy:XChainAdapter` | `0x643db06484bafba85e5f2ff8ce2c49ebb1a9192a0fda089693f242680828789d` | 12350257 | 1222 | 1,691,256 | 1,288,637 | `none_l1_or_local` | 0 | 2,179,415,058,072 |
| 5 | `BridgedEnforcedToken.mint` | `0x55511b460f2611be2471b0d3055386797fc1971860e270b74115988f9da58f23` | 12350258 | 68 | 238,835 | 1,267,615 | `none_l1_or_local` | 0 | 302,750,828,525 |
| 6 | `BridgedEnforcedToken.mint` | `0x4a505f06279a7636c7cdb49da0a64e4b9d04695bc5d076e0d37093abfb84d44e` | 12350259 | 68 | 140,915 | 1,280,268 | `none_l1_or_local` | 0 | 180,408,965,220 |
| 7 | `TieredAuthority.queue` | `0xb8520e3ecfeaf12dc73ff05ee07eb4d1d629ace88568ef3ec0c097f49a770a43` | 12350260 | 644 | 276,086 | 1,342,412 | `none_l1_or_local` | 0 | 370,621,159,432 |
| 8 | `BridgedEnforcedToken.transfer` | `0xd0d19104cf313b9b264b80015cf58bc1c09604c7599b8ab1736b80b64d682db3` | 12350261 | 68 | 43,711 | 1,328,353 | `none_l1_or_local` | 0 | 58,063,637,983 |
| 9 | `TieredAuthority.execute` | `0x82ac2415c2936714953eebd95b3eb73f20d3df2104f9596ac0adcae497fc0a81` | 12350263 | 548 | 413,514 | 1,261,552 | `none_l1_or_local` | 0 | 521,669,413,728 |
| 10 | `TieredAuthority.execute` | `0xad757af860d3891eb5b2a863b59fd04d7c96b548d84c48dde36b0860ebb9d92e` | 12350264 | 548 | 228,706 | 1,245,263 | `none_l1_or_local` | 0 | 284,799,119,678 |
| 11 | `TieredAuthority.queue` | `0xe4fc89efcbd07ccb8aec239fd711457c93aa62af9f6f3912bfa7b1dd8ee1a6bc` | 12350265 | 548 | 177,803 | 1,238,100 | `none_l1_or_local` | 0 | 220,137,894,300 |
| 12 | `TieredAuthority.executeQueued` | `0x022da22ecf81946caa9df3692ca72a22ccbd7a4e8e0f01fa851316850415f6d3` | 12350575 | 388 | 393,765 | 931,235 | `none_l1_or_local` | 0 | 366,687,749,775 |
| 13 | `TieredAuthority.executeQueued` | `0xd658454412c1a6a7d31c9dabc16e8dbbdda6bb37d40e3be0888f8ef9c0653c64` | 12350578 | 292 | 84,489 | 1,016,427 | `none_l1_or_local` | 0 | 85,876,900,803 |

### Experimental Assumptions
- All execution and L1 data-availability fees are computed from RPC transaction receipts.
- OP-Stack `l1Fee` is added to L2 execution fee (`l1_fee_included_in_execution_fee = false`).
- Arbitrum `gasUsedForL1 * effectiveGasPrice` is treated as a subset of `total_fee_wei = gasUsed * effectiveGasPrice` (never double-counted).
- L1 / local Anvil networks report `l1_da_fee_wei = 0`.
