# Deployment & Compliance Fee Measurement (base-sepolia)

- **Measured UTC:** 2026-12-16T16:36:22+00:00
- **Chain ID:** 84532
- **Fee source:** `measured_on_chain_receipt` (all fees computed directly from on-chain RPC receipts; zero L1-DA double-counting)
- **Transactions measured:** 13
- **Total gas used:** 6,685,819
- **Total calldata bytes:** 32,107
- **Total execution fee (wei):** 39,939,319,137,053
- **Total L1 DA fee (wei):** 1,980,155,168
- **Total fee paid (wei):** 39,941,299,292,221 (0.000039941 native ETH)

## Contracts

- **authority:** `0xBD9d34d4A0e29Aa09904dB7c2f729fFBF4521321`
- **token:** `0x30Bcfd3BeaE646e4aAfF50D3E02ff4F3AeEaB726`
- **bridge:** `0x419ACb47D4676F3bEafd4FaE68Bca5fe7FF95F91`

## Per-Transaction Breakdown

| # | Label | Tx Hash | Block | Calldata (B) | Gas Used | Eff. Gas Price (wei) | L1 DA Model | L1 DA Fee (wei) | Total Fee (wei) |
|---:|---|---|---:|---:|---:|---:|---|---:|---:|
| 1 | `deploy:TieredAuthority` | `0x3dc71159a5ee9bba49a9f53e3d470b276fbe9dcbae7a4dd7df6e48a657e979c8` | 72562073 | 15542 | 3,073,880 | 6,000,000 | `op_stack_additive_l1Fee` | 959,201,853 | 18,444,239,201,853 |
| 2 | `deploy:BridgedEnforcedToken` | `0x19a92925117163484fcd0af76a3ee6b822d68415c57ab218f637ee1f651006d5` | 72562087 | 12135 | 2,517,968 | 6,000,000 | `op_stack_additive_l1Fee` | 687,861,725 | 15,108,495,861,725 |
| 3 | `TieredAuthority.bindToken` | `0xe3eba35e37b25a8def8e90562fca4811206f0d5fcce7308cfa6785c8624b7682` | 72562095 | 36 | 48,639 | 6,000,000 | `op_stack_additive_l1Fee` | 11,894,958 | 291,845,894,958 |
| 4 | `deploy:XChainAdapter` | `0x4ef3eedb398c99f753563c7a8ead48e051da306f86b0c2232dc9831b35b94b24` | 72562102 | 1222 | 262,336 | 6,000,000 | `op_stack_additive_l1Fee` | 94,336,289 | 1,574,110,336,289 |
| 5 | `BridgedEnforcedToken.mint` | `0xe17e7081de49fa5f91533227e05809f682a4fd6378cc3d31c74d2fb1029a83c9` | 72562113 | 68 | 68,795 | 6,000,000 | `op_stack_additive_l1Fee` | 11,894,958 | 412,781,894,958 |
| 6 | `BridgedEnforcedToken.mint` | `0xcd24caaddc9012df97e8d8d5a3a34c8f9545dad6eb2399bfdaa4d65d89687db3` | 72562122 | 68 | 51,695 | 6,000,000 | `op_stack_additive_l1Fee` | 11,894,958 | 310,181,894,958 |
| 7 | `TieredAuthority.queue` | `0x66a8ee895bef16d0430c3ce2d511e921f179a34775cc0ad42c31f1013fdf527f` | 72562130 | 644 | 106,158 | 6,000,000 | `op_stack_additive_l1Fee` | 40,716,250 | 636,988,716,250 |
| 8 | `BridgedEnforcedToken.transfer` | `0xf16cf7e0b57828017d5705c92281ccee9eb08f69731ae9468132cc81141c7573` | 72562143 | 68 | 35,311 | 6,000,000 | `op_stack_additive_l1Fee` | 11,423,514 | 211,877,423,514 |
| 9 | `TieredAuthority.execute` | `0x9ff63f489781c528706b45a109d442cf8fe4a2276fd0893b97067fdb1b0d4f13` | 72562159 | 548 | 140,654 | 6,000,000 | `op_stack_additive_l1Fee` | 33,549,422 | 843,957,549,422 |
| 10 | `TieredAuthority.execute` | `0xef7a63497816886e227a5a0f3de86611d64ff388f67815fb760a053df223b5ae` | 72562178 | 548 | 110,286 | 6,000,000 | `op_stack_additive_l1Fee` | 36,225,038 | 661,752,225,038 |
| 11 | `TieredAuthority.queue` | `0x9eb54c29daad5b75be292562be8c9a72cce9c72564c5399742384d52888edb39` | 72562191 | 548 | 88,671 | 6,002,151 | `op_stack_additive_l1Fee` | 39,382,296 | 532,256,113,617 |
| 12 | `TieredAuthority.executeQueued` | `0x8aef8c388b34efb2a7fddc17f2e90677005ed0f7fa4c06bca430fa6ffd2e9b4d` | 72584913 | 388 | 120,521 | 5,036,907 | `op_stack_additive_l1Fee` | 20,988,796 | 607,074,057,343 |
| 13 | `TieredAuthority.executeQueued` | `0x3f3f1bea6925b28f1d731bf54fd7c550db025c073cdd6f1ca587aa1545f0ffe7` | 72584920 | 292 | 60,905 | 5,019,577 | `op_stack_additive_l1Fee` | 20,785,111 | 305,738,122,296 |

### Experimental Assumptions
- All execution and L1 data-availability fees are computed from RPC transaction receipts.
- OP-Stack `l1Fee` is added to L2 execution fee (`l1_fee_included_in_execution_fee = false`).
- Arbitrum `gasUsedForL1 * effectiveGasPrice` is treated as a subset of `total_fee_wei = gasUsed * effectiveGasPrice` (never double-counted).
- L1 / local Anvil networks report `l1_da_fee_wei = 0`.
