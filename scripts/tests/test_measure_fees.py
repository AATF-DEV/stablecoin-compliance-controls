"""Unit tests for scripts/measure_deployment_fees.py."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import measure_deployment_fees as mf  # noqa: E402


class TestMeasureDeploymentFees(unittest.TestCase):
    def test_calldata_stats(self):
        total, z, nz = mf.calldata_stats("0x00112200ff")
        self.assertEqual((total, z, nz), (5, 2, 3))

    def test_l1_or_local_receipt_breakdown(self):
        entry = {"hash": "0xabc", "function": "queue(address,bytes,bytes32,uint256,bytes)"}
        tx_obj = {
            "hash": "0xabc",
            "to": "0x2222222222222222222222222222222222222222",
            "input": "0x1164dbb00000",
        }
        receipt = {
            "status": "0x1",
            "blockNumber": "0xa",
            "from": "0x1111111111111111111111111111111111111111",
            "to": "0x2222222222222222222222222222222222222222",
            "gasUsed": hex(100_000),
            "effectiveGasPrice": hex(2_000_000_000),
        }
        out = mf.compute_fee_breakdown(entry, tx_obj, receipt)
        self.assertEqual(out["label"], "queue")
        self.assertEqual(out["execution_fee_wei"], 200_000_000_000_000)
        self.assertEqual(out["l1_da_fee_wei"], 0)
        self.assertEqual(out["total_fee_wei"], 200_000_000_000_000)
        self.assertFalse(out["l1_fee_included_in_execution_fee"])
        self.assertEqual(out["l1_da_model"], "none_l1_or_local")
        self.assertEqual((out["calldata_bytes"], out["calldata_zero_bytes"], out["calldata_nonzero_bytes"]), (6, 2, 4))

    def test_op_stack_additive_l1_fee(self):
        entry = {"hash": "0xdef", "transactionType": "CREATE", "contractName": "TieredAuthority"}
        tx_obj = {"hash": "0xdef", "to": None, "input": "0x60806040"}
        receipt = {
            "status": "0x1",
            "blockNumber": "0x2a",
            "from": "0x1111111111111111111111111111111111111111",
            "contractAddress": "0x3333333333333333333333333333333333333333",
            "gasUsed": hex(500_000),
            "effectiveGasPrice": hex(1_000_000),
            "l1Fee": hex(9_000_000_000),
            "l1GasUsed": hex(3_000),
            "l1GasPrice": hex(3_000_000),
            "l1BaseFeeScalar": hex(1368),
            "l1BlobBaseFeeScalar": hex(810949),
        }
        address_names = mf.build_address_names({"authority": "0x3333333333333333333333333333333333333333"})
        out = mf.compute_fee_breakdown(entry, tx_obj, receipt, address_names=address_names)
        self.assertEqual(out["label"], "deploy:TieredAuthority")
        self.assertEqual(out["l1_da_model"], "op_stack_additive_l1Fee")
        self.assertFalse(out["l1_fee_included_in_execution_fee"])
        self.assertEqual(out["execution_fee_wei"], 500_000_000_000)
        self.assertEqual(out["l1_da_fee_wei"], 9_000_000_000)
        self.assertEqual(out["total_fee_wei"], 509_000_000_000)

    def test_arbitrum_included_l1_gas_no_double_count(self):
        entry = {"hash": "0x999", "function": "executeQueued(address,bytes,bytes32,uint256,uint256)"}
        tx_obj = {
            "hash": "0x999",
            "to": "0x2222222222222222222222222222222222222222",
            "input": "0xdd799f9f0000",
        }
        receipt = {
            "status": "0x1",
            "blockNumber": "0x64",
            "from": "0x1111111111111111111111111111111111111111",
            "to": "0x2222222222222222222222222222222222222222",
            "gasUsed": hex(200_000),
            "gasUsedForL1": hex(50_000),
            "effectiveGasPrice": hex(100_000_000),
        }
        address_names = mf.build_address_names({"authority": "0x2222222222222222222222222222222222222222"})
        out = mf.compute_fee_breakdown(entry, tx_obj, receipt, address_names=address_names)
        self.assertEqual(out["label"], "TieredAuthority.executeQueued")
        self.assertEqual(out["l1_da_model"], "arbitrum_included_gasUsedForL1")
        self.assertTrue(out["l1_fee_included_in_execution_fee"])
        self.assertEqual(out["execution_fee_wei"], 20_000_000_000_000)
        self.assertEqual(out["l1_da_fee_wei"], 5_000_000_000_000)
        self.assertEqual(out["l2_execution_only_fee_wei"], 15_000_000_000_000)
        self.assertEqual(out["total_fee_wei"], 20_000_000_000_000)

    def test_misaligned_broadcast_metadata_ignored_multi_tx(self):
        auth = "0x181Ad689c840d39d075Ef5361bE5C4f22535feD4"
        tok = "0x45AFec85A8Fd387AB44340273C5E6C6F88748C51"
        br = "0x4976A6837E4EdaEa4963C9Bd8F485C08906Fe67a"
        address_names = mf.build_address_names({"authority": auth, "token": tok, "bridge": br})
        selectors = mf.load_selector_map()

        # Deliberately scramble broadcast tx_entry fields (reproducing the multi-tx misalignment bug)
        cases = [
            (
                {"hash": "0x01", "transactionType": "CALL", "function": "transfer(address,uint256)"},
                {"hash": "0x01", "to": None, "input": "0x60806040"},
                {"contractAddress": auth.lower(), "gasUsed": "0x1", "effectiveGasPrice": "0x1"},
                "deploy:TieredAuthority",
            ),
            (
                {"hash": "0x02", "transactionType": "CREATE", "contractName": "BridgedEnforcedToken"},
                {"hash": "0x02", "to": auth, "input": "0x3ff5aa02" + "00" * 32},
                {"to": auth, "gasUsed": "0x1", "effectiveGasPrice": "0x1"},
                "TieredAuthority.bindToken",
            ),
            (
                {"hash": "0x03", "transactionType": "CREATE", "contractName": "XChainAdapter"},
                {"hash": "0x03", "to": None, "input": "0x60806040"},
                {"contractAddress": tok.lower(), "gasUsed": "0x1", "effectiveGasPrice": "0x1"},
                "deploy:BridgedEnforcedToken",
            ),
            (
                {"hash": "0x04", "transactionType": "CREATE", "contractName": "BridgedEnforcedToken"},
                {"hash": "0x04", "to": None, "input": "0x60806040"},
                {"contractAddress": br.lower(), "gasUsed": "0x1", "effectiveGasPrice": "0x1"},
                "deploy:XChainAdapter",
            ),
            (
                {"hash": "0x05", "transactionType": "CREATE", "contractName": "TieredAuthority"},
                {"hash": "0x05", "to": tok, "input": "0x40c10f19" + "00" * 64},
                {"to": tok, "gasUsed": "0x1", "effectiveGasPrice": "0x1"},
                "BridgedEnforcedToken.mint",
            ),
            (
                {"hash": "0x06", "transactionType": "CALL", "function": "mint(address,uint256)"},
                {"hash": "0x06", "to": auth, "input": "0x1164dbb0" + "00" * 64},
                {"to": auth, "gasUsed": "0x1", "effectiveGasPrice": "0x1"},
                "TieredAuthority.queue",
            ),
            (
                {"hash": "0x07", "transactionType": "CALL", "function": "execute(address,bytes,bytes32,uint256,bytes)"},
                {"hash": "0x07", "to": tok, "input": "0xa9059cbb" + "00" * 64},
                {"to": tok, "gasUsed": "0x1", "effectiveGasPrice": "0x1"},
                "BridgedEnforcedToken.transfer",
            ),
            (
                {"hash": "0x08", "transactionType": "CALL", "function": "transfer(address,uint256)"},
                {"hash": "0x08", "to": auth, "input": "0x3bdb1059" + "00" * 64},
                {"to": auth, "gasUsed": "0x1", "effectiveGasPrice": "0x1"},
                "TieredAuthority.execute",
            ),
            (
                {"hash": "0x09", "transactionType": "CALL", "function": "queue(address,bytes,bytes32,uint256,bytes)"},
                {"hash": "0x09", "to": auth, "input": "0xdd799f9f" + "00" * 64},
                {"to": auth, "gasUsed": "0x1", "effectiveGasPrice": "0x1"},
                "TieredAuthority.executeQueued",
            ),
        ]
        for entry, tx_obj, receipt, expected in cases:
            out = mf.compute_fee_breakdown(entry, tx_obj, receipt, address_names=address_names, selector_map=selectors)
            self.assertEqual(out["label"], expected)

    def test_edge_case_labels(self):
        auth = "0x1111111111111111111111111111111111111111"
        other = "0x2222222222222222222222222222222222222222"
        unmatched = "0x4444444444444444444444444444444444444444"
        address_names = mf.build_address_names({"authority": auth})
        selectors = mf.load_selector_map()

        self.assertEqual(
            mf.classify_tx_label(
                {"transactionType": "CREATE", "contractName": "Wrong"},
                {"to": other, "input": "0x"},
                {"to": other},
                address_names=address_names,
                selector_map=selectors,
            ),
            "eth_transfer",
        )
        self.assertEqual(
            mf.classify_tx_label(
                {"function": "transfer(address,uint256)"},
                {"to": auth, "input": "0xdeadbeef00112233"},
                {"to": auth},
                address_names=address_names,
                selector_map=selectors,
            ),
            "TieredAuthority.unknown(0xdeadbeef)",
        )
        self.assertEqual(
            mf.classify_tx_label(
                {},
                {"to": other, "input": "0xdeadbeef00112233"},
                {"to": other},
                address_names=address_names,
                selector_map=selectors,
            ),
            "0x22222222.unknown(0xdeadbeef)",
        )
        self.assertEqual(
            mf.classify_tx_label(
                {},
                {"to": None, "input": "0x6080"},
                {"contractAddress": unmatched},
                address_names=address_names,
                selector_map=selectors,
            ),
            "deploy:0x44444444",
        )

    def test_collect_deduplicates_hashes(self):
        with tempfile.TemporaryDirectory() as td:
            p1 = Path(td) / "run-1.json"
            p2 = Path(td) / "run-2.json"
            p1.write_text(json.dumps({"transactions": [{"hash": "0xAAA"}, {"hash": "0xBBB"}]}))
            p2.write_text(json.dumps({"transactions": [{"hash": "0xaaa"}, {"hash": "0xCCC"}]}))
            txs = mf.collect_broadcast_txs([p1, p2])
            self.assertEqual([t["hash"] for t in txs], ["0xAAA", "0xBBB", "0xCCC"])
