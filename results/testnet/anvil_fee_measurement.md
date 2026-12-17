# Deployment & Compliance Fee Measurement (local-anvil-external-mode)

- **Measured UTC:** 2026-12-16T15:02:05+00:00
- **Chain ID:** 31340
- **Fee source:** `measured_on_chain_receipt` (all fees computed directly from on-chain RPC receipts; zero L1-DA double-counting)
- **Transactions measured:** 13
- **Total gas used:** 6,685,807
- **Total calldata bytes:** 32,107
- **Total execution fee (wei):** 5,418,366,612,508,390
- **Total L1 DA fee (wei):** 0
- **Total fee paid (wei):** 5,418,366,612,508,390 (0.005418367 native ETH)

## Contracts

- **authority:** `0x8F051ffAe06C91845d5B4B7bE78ff1fD5B191a47`
- **token:** `0xd38D149CD1fEcf082908C5531b39fDf45354E699`
- **bridge:** `0xad24b74a6aF4A53131a9045C87Db716c9a6F94DE`

## Per-Transaction Breakdown

| # | Label | Tx Hash | Block | Calldata (B) | Gas Used | Eff. Gas Price (wei) | L1 DA Model | L1 DA Fee (wei) | Total Fee (wei) |
|---:|---|---|---:|---:|---:|---:|---|---:|---:|
| 1 | `deploy:TieredAuthority` | `0xba9b3219155f3776a9c55414ace42f922565bdb5d3f6a3ff1c650ffcd6770ff3` | 2 | 15542 | 3,073,868 | 875,175,001 | `none_l1_or_local` | 0 | 2,690,172,429,973,868 |
| 2 | `TieredAuthority.bindToken` | `0x3218a98b45da05ad7d92c61369b2782cf4038692b8661ffface81b9f03bfa70b` | 3 | 36 | 48,639 | 788,196,230 | `none_l1_or_local` | 0 | 38,337,076,430,970 |
| 3 | `TieredAuthority.execute` | `0x9b8054f9d1a5c377ee32792ff91631ec8ff854ed134b56310bc993c3a444ecc7` | 4 | 548 | 110,286 | 706,529,952 | `none_l1_or_local` | 0 | 77,920,362,286,272 |
| 4 | `BridgedEnforcedToken.mint` | `0x71155e38954d9497780ac6013d045a6a23982dd0ae035c52f947fcdb3472ff73` | 4 | 68 | 68,795 | 706,529,952 | `none_l1_or_local` | 0 | 48,605,728,047,840 |
| 5 | `deploy:BridgedEnforcedToken` | `0x0bec172374a2a372c26261ff45e43439fe418ff37cabae68d9159e008cd11370` | 3 | 12135 | 2,517,968 | 788,196,230 | `none_l1_or_local` | 0 | 1,984,652,884,860,640 |
| 6 | `TieredAuthority.execute` | `0x0dc0b9c0bf876a5249e12ec40f64c2eb15385530ba6f1f1c7104909eff094618` | 4 | 548 | 140,654 | 706,529,952 | `none_l1_or_local` | 0 | 99,376,263,868,608 |
| 7 | `BridgedEnforcedToken.mint` | `0xd0ff63d6474aeb8a9b39a070655d092c413530c0f03e6470ecce9b4c0eff5a36` | 4 | 68 | 51,695 | 706,529,952 | `none_l1_or_local` | 0 | 36,524,065,868,640 |
| 8 | `TieredAuthority.queue` | `0xabb44056f7896c843cf04c82f500da92ed4e961a0a079310a782f83f7e6fc1d0` | 4 | 644 | 106,158 | 706,529,952 | `none_l1_or_local` | 0 | 75,003,806,644,416 |
| 9 | `TieredAuthority.queue` | `0x0fef1cf81e13730771e76f73f031240984344279f0cd79584c3390baf271e10c` | 4 | 548 | 88,683 | 706,529,952 | `none_l1_or_local` | 0 | 62,657,195,733,216 |
| 10 | `BridgedEnforcedToken.transfer` | `0x7538c7847c26f0d1ad3f042414a61e508ee3d636ae8e1d4061e63836e1eb6d9e` | 4 | 68 | 35,311 | 706,529,952 | `none_l1_or_local` | 0 | 24,948,279,135,072 |
| 11 | `deploy:XChainAdapter` | `0x916caf269d10e2e3c00cdbfd35ffcd24ffe9f5cbf761d2b3e5df3fa1b3b855f8` | 4 | 1222 | 262,324 | 706,529,952 | `none_l1_or_local` | 0 | 185,339,763,128,448 |
| 12 | `TieredAuthority.executeQueued` | `0x34d3fce60928502dc6412414958f9276376b9ecfbc03f26bb3080d1ab37c307f` | 6 | 388 | 120,521 | 545,387,650 | `none_l1_or_local` | 0 | 65,730,664,965,650 |
| 13 | `TieredAuthority.executeQueued` | `0x1921ccb6474a3c03f5617861416f54f21888a351da0f045411ec1909a99b5479` | 7 | 292 | 60,905 | 477,761,950 | `none_l1_or_local` | 0 | 29,098,091,564,750 |

### Experimental Assumptions
- All execution and L1 data-availability fees are computed from RPC transaction receipts.
- OP-Stack `l1Fee` is added to L2 execution fee (`l1_fee_included_in_execution_fee = false`).
- Arbitrum `gasUsedForL1 * effectiveGasPrice` is treated as a subset of `total_fee_wei = gasUsed * effectiveGasPrice` (never double-counted).
- L1 / local Anvil networks report `l1_da_fee_wei = 0`.
