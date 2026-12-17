#!/usr/bin/env python3
"""Measure actual on-chain deployment and compliance-action fees from RPC receipts.

Reads transaction hashes from Foundry broadcast JSON artifacts (`broadcast/.../*.json`),
queries an RPC endpoint (`eth_chainId`, `eth_getTransactionReceipt`, `eth_getTransactionByHash`),
and computes exact measured execution fees, calldata byte statistics, and L2 L1-data-availability
fees without double-counting:

- OP-Stack receipts report `l1Fee` separately from L2 `gasUsed * effectiveGasPrice`:
  `total_fee_wei = execution_fee_wei + l1_da_fee_wei`, `l1_fee_included_in_execution_fee = False`.
- Arbitrum receipts report `gasUsedForL1` as a component included inside `gasUsed`:
  `l1_da_fee_wei = gasUsedForL1 * effectiveGasPrice`, `l1_fee_included_in_execution_fee = True`,
  and `total_fee_wei = execution_fee_wei` (NO double-counting).
- L1 / local Anvil receipts have no L1-DA component (`l1_da_fee_wei = 0`).

Never stores or emits private keys.
"""
import argparse
import json
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def rpc_call(rpc_url: str, method: str, params: list[Any], timeout: float = 30.0) -> Any:
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(
        rpc_url,
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "curl/8.5.0"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = json.loads(resp.read().decode())
    except urllib.error.URLError as exc:
        raise RuntimeError(f"RPC request {method} failed: {exc}") from exc
    if "error" in body and body["error"] is not None:
        raise RuntimeError(f"RPC error in {method}: {body['error']}")
    return body.get("result")


def parse_hex_int(val: Any) -> int | None:
    if val is None:
        return None
    if isinstance(val, int):
        return val
    if isinstance(val, str):
        return int(val, 16) if val.startswith("0x") else int(val)
    raise ValueError(f"Unexpected numeric value: {val!r}")


def calldata_stats(input_hex: str) -> tuple[int, int, int]:
    raw = bytes.fromhex(input_hex[2:] if input_hex.startswith("0x") else input_hex)
    zero_bytes = raw.count(0)
    total_bytes = len(raw)
    return total_bytes, zero_bytes, total_bytes - zero_bytes


ROLE_TO_CONTRACT_NAME = {
    "authority": "TieredAuthority",
    "token": "BridgedEnforcedToken",
    "bridge": "XChainAdapter",
}

DEFAULT_SELECTOR_MAP: dict[str, str] = {
    # TieredAuthority / ComplianceAuthority
    "0x3ff5aa02": "bindToken",
    "0x3bdb1059": "execute",
    "0x1164dbb0": "queue",
    "0xdd799f9f": "executeQueued",
    "0x302bacf3": "cancel",
    "0x0b020635": "addSigner",
    "0x0e316ab7": "removeSigner",
    "0xa526d83b": "addGuardian",
    "0x71404156": "removeGuardian",
    "0xb7b361a4": "setPolicy",
    # BridgedEnforcedToken / EnforcedToken
    "0x40c10f19": "mint",
    "0x9dc29fac": "burn",
    "0xa9059cbb": "transfer",
    "0x23b872dd": "transferFrom",
    "0x095ea7b3": "approve",
    "0x70676227": "setStatus",
    "0x14953616": "blockBatch",
    "0x3ab2270e": "placeHold",
    "0xc8e3da5d": "releaseHold",
    "0xf9de5094": "seize",
    "0xb8f305a8": "burnFromHold",
    "0xc81fabe9": "setCustody",
    "0x4fe4ab9c": "placeRestriction",
    "0x7a7b9b45": "liftRestriction",
    "0x667d944c": "unblockSanctions",
    "0x1a78f4d5": "setLimits",
    # XChainAdapter
    "0x67df93f2": "send",
    "0x3a537b0c": "deliver",
}

CONTRACT_ARTIFACT_NAMES = (
    "TieredAuthority",
    "BridgedEnforcedToken",
    "EnforcedToken",
    "XChainAdapter",
    "ComplianceAuthority",
)


def build_address_names(contracts: dict[str, str] | None) -> dict[str, str]:
    """Map lowercased deployed contract addresses to canonical contract names."""
    if not contracts:
        return {}
    names: dict[str, str] = {}
    for role, addr in contracts.items():
        if addr:
            names[addr.lower()] = ROLE_TO_CONTRACT_NAME.get(role, role)
    return names


def load_selector_map(out_dir: Path | None = None) -> dict[str, str]:
    """Return deterministic 4-byte selector -> function name map merged with Foundry ABI JSONs."""
    selectors = dict(DEFAULT_SELECTOR_MAP)
    if out_dir is None:
        out_dir = Path(__file__).resolve().parent.parent / "out"
    if not out_dir.is_dir():
        return selectors
    for cname in CONTRACT_ARTIFACT_NAMES:
        artifact = out_dir / f"{cname}.sol" / f"{cname}.json"
        if not artifact.is_file():
            continue
        try:
            data = json.loads(artifact.read_text())
        except Exception:
            continue
        mids = data.get("methodIdentifiers") or {}
        for sig, raw_sel in mids.items():
            sel = raw_sel.lower()
            if not sel.startswith("0x"):
                sel = f"0x{sel}"
            fn_name = sig.split("(", 1)[0]
            if sel and fn_name:
                selectors[sel] = fn_name
    return selectors


def classify_tx_label(
    tx_entry: dict[str, Any],
    tx_obj: dict[str, Any],
    receipt: dict[str, Any],
    address_names: dict[str, str] | None = None,
    selector_map: dict[str, str] | None = None,
) -> str:
    """Classify a transaction deterministically from on-chain tx and receipt data."""
    del tx_entry  # Foundry broadcast entry metadata can misalign across multi-tx scripts.
    names = {k.lower(): v for k, v in (address_names or {}).items()}
    selectors = selector_map if selector_map is not None else DEFAULT_SELECTOR_MAP

    to_addr = tx_obj.get("to") or receipt.get("to")
    created_addr = receipt.get("contractAddress")
    if created_addr or not to_addr:
        if created_addr:
            cname = names.get(created_addr.lower())
            return f"deploy:{cname}" if cname else f"deploy:{created_addr[:10].lower()}"
        return "deploy:contract"

    inp = (tx_obj.get("input") or "0x").lower()
    if inp in ("", "0x"):
        return "eth_transfer"

    target_name = names.get(to_addr.lower())
    target_prefix = target_name or to_addr[:10].lower()
    if len(inp) >= 10:
        sel = inp[:10]
        fn = selectors.get(sel)
        if fn:
            return f"{target_name}.{fn}" if target_name else fn
        return f"{target_prefix}.unknown({sel})"
    return f"{target_prefix}.unknown({inp})"


def compute_fee_breakdown(
    tx_entry: dict[str, Any],
    tx_obj: dict[str, Any],
    receipt: dict[str, Any],
    address_names: dict[str, str] | None = None,
    selector_map: dict[str, str] | None = None,
) -> dict[str, Any]:
    gas_used = parse_hex_int(receipt.get("gasUsed"))
    eff_price = parse_hex_int(receipt.get("effectiveGasPrice") or tx_obj.get("gasPrice"))
    if gas_used is None or eff_price is None:
        raise RuntimeError(f"Missing gasUsed or effectiveGasPrice for tx {tx_obj.get('hash')}")

    execution_fee_wei = gas_used * eff_price
    inp = tx_obj.get("input") or "0x"
    total_bytes, zero_bytes, nonzero_bytes = calldata_stats(inp)

    l1_fee_raw = parse_hex_int(receipt.get("l1Fee"))
    arb_l1_gas = parse_hex_int(receipt.get("gasUsedForL1"))
    l1_gas_used = parse_hex_int(receipt.get("l1GasUsed"))
    l1_gas_price = parse_hex_int(receipt.get("l1GasPrice"))

    if l1_fee_raw is not None:
        da_model = "op_stack_additive_l1Fee"
        l1_da_fee_wei = l1_fee_raw
        l1_included = False
        l2_exec_only_wei = execution_fee_wei
        total_fee_wei = execution_fee_wei + l1_da_fee_wei
    elif arb_l1_gas is not None:
        da_model = "arbitrum_included_gasUsedForL1"
        l1_da_fee_wei = arb_l1_gas * eff_price
        l1_included = True
        l2_exec_only_wei = max(0, gas_used - arb_l1_gas) * eff_price
        total_fee_wei = execution_fee_wei
    else:
        da_model = "none_l1_or_local"
        l1_da_fee_wei = 0
        l1_included = False
        l2_exec_only_wei = execution_fee_wei
        total_fee_wei = execution_fee_wei

    return {
        "label": classify_tx_label(tx_entry, tx_obj, receipt, address_names=address_names, selector_map=selector_map),
        "tx_hash": tx_obj.get("hash"),
        "block_number": parse_hex_int(receipt.get("blockNumber")),
        "status": parse_hex_int(receipt.get("status")),
        "from": receipt.get("from"),
        "to": receipt.get("to"),
        "contract_address": receipt.get("contractAddress"),
        "calldata_bytes": total_bytes,
        "calldata_zero_bytes": zero_bytes,
        "calldata_nonzero_bytes": nonzero_bytes,
        "gas_used": gas_used,
        "effective_gas_price_wei": eff_price,
        "execution_fee_wei": execution_fee_wei,
        "l2_execution_only_fee_wei": l2_exec_only_wei,
        "l1_da_model": da_model,
        "l1_fee_included_in_execution_fee": l1_included,
        "l1_da_fee_wei": l1_da_fee_wei,
        "l1_gas_used": l1_gas_used if l1_gas_used is not None else arb_l1_gas,
        "l1_gas_price_wei": l1_gas_price,
        "l1_fee_scalar": receipt.get("l1FeeScalar"),
        "l1_base_fee_scalar": parse_hex_int(receipt.get("l1BaseFeeScalar")),
        "l1_blob_base_fee_scalar": parse_hex_int(receipt.get("l1BlobBaseFeeScalar")),
        "total_fee_wei": total_fee_wei,
        "fee_source": "measured_on_chain_receipt",
    }


def collect_broadcast_txs(broadcast_files: list[Path]) -> list[dict[str, Any]]:
    seen: set[str] = set()
    entries: list[dict[str, Any]] = []
    for path in broadcast_files:
        data = json.loads(path.read_text())
        for tx in data.get("transactions", []):
            tx_hash = tx.get("hash")
            if not tx_hash:
                continue
            norm = tx_hash.lower()
            if norm in seen:
                continue
            seen.add(norm)
            entries.append(tx)
    return entries


def discover_broadcast_files(broadcast_dir: Path, chain_id: int) -> list[Path]:
    target = broadcast_dir / "Deploy.s.sol" / str(chain_id)
    if not target.is_dir():
        return []
    files = sorted(
        (p for p in target.glob("run-*.json") if p.name != "run-latest.json" and "-dry" not in p.name),
        key=lambda p: p.stat().st_mtime,
    )
    if not files and (target / "run-latest.json").is_file():
        files = [target / "run-latest.json"]
    return files


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# Deployment & Compliance Fee Measurement ({report['network']})",
        "",
        f"- **Measured UTC:** {report['measured_utc']}",
        f"- **Chain ID:** {report['chain_id']}",
        f"- **Fee source:** `{report['fee_source']}` (all fees computed directly from on-chain RPC receipts; zero L1-DA double-counting)",
        f"- **Transactions measured:** {report['summary']['transaction_count']}",
        f"- **Total gas used:** {report['summary']['total_gas_used']:,}",
        f"- **Total calldata bytes:** {report['summary']['total_calldata_bytes']:,}",
        f"- **Total execution fee (wei):** {report['summary']['total_execution_fee_wei']:,}",
        f"- **Total L1 DA fee (wei):** {report['summary']['total_l1_da_fee_wei']:,}",
        f"- **Total fee paid (wei):** {report['summary']['total_fee_wei']:,} ({report['summary']['total_fee_eth']:.9f} native ETH)",
        "",
    ]
    if report["contracts"]:
        lines += ["## Contracts", ""]
        for k, v in report["contracts"].items():
            lines.append(f"- **{k}:** `{v}`")
        lines.append("")
    lines += [
        "## Per-Transaction Breakdown",
        "",
        "| # | Label | Tx Hash | Block | Calldata (B) | Gas Used | Eff. Gas Price (wei) | L1 DA Model | L1 DA Fee (wei) | Total Fee (wei) |",
        "|---:|---|---|---:|---:|---:|---:|---|---:|---:|",
    ]
    for idx, t in enumerate(report["transactions"], 1):
        lines.append(
            f"| {idx} | `{t['label']}` | `{t['tx_hash']}` | {t['block_number']} | {t['calldata_bytes']} | "
            f"{t['gas_used']:,} | {t['effective_gas_price_wei']:,} | `{t['l1_da_model']}` | "
            f"{t['l1_da_fee_wei']:,} | {t['total_fee_wei']:,} |"
        )
    lines.append("")
    lines.append("### Experimental Assumptions")
    for a in report["assumptions"]:
        lines.append(f"- {a}")
    lines.append("")
    return "\n".join(lines)


def measure(
    rpc_url: str,
    broadcast_files: list[Path],
    state_file: Path | None = None,
    network: str | None = None,
) -> dict[str, Any]:
    chain_id = parse_hex_int(rpc_call(rpc_url, "eth_chainId", []))
    if chain_id is None:
        raise RuntimeError("Could not determine chain ID from RPC")

    contracts: dict[str, str] = {}
    if state_file is not None and state_file.is_file():
        st = json.loads(state_file.read_text())
        if int(st.get("chainId", -1)) != chain_id:
            raise RuntimeError(f"State chainId {st.get('chainId')} != RPC chainId {chain_id}")
        for key in ("authority", "token", "bridge"):
            if st.get(key):
                contracts[key] = st[key]

    tx_entries = collect_broadcast_txs(broadcast_files)
    if not tx_entries:
        raise RuntimeError("No broadcasted transactions with hashes found in supplied artifacts")

    address_names = build_address_names(contracts)
    selector_map = load_selector_map()

    measured_txs: list[dict[str, Any]] = []
    for entry in tx_entries:
        tx_hash = entry["hash"]
        receipt = rpc_call(rpc_url, "eth_getTransactionReceipt", [tx_hash])
        tx_obj = rpc_call(rpc_url, "eth_getTransactionByHash", [tx_hash])
        if receipt is None or tx_obj is None:
            raise RuntimeError(f"Missing on-chain receipt/tx for {tx_hash}")
        measured_txs.append(
            compute_fee_breakdown(
                entry,
                tx_obj,
                receipt,
                address_names=address_names,
                selector_map=selector_map,
            )
        )

    total_gas = sum(t["gas_used"] for t in measured_txs)
    total_calldata = sum(t["calldata_bytes"] for t in measured_txs)
    total_exec_wei = sum(t["execution_fee_wei"] for t in measured_txs)
    total_l1_wei = sum(t["l1_da_fee_wei"] for t in measured_txs)
    total_fee_wei = sum(t["total_fee_wei"] for t in measured_txs)

    return {
        "network": network or f"chain-{chain_id}",
        "chain_id": chain_id,
        "measured_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "fee_source": "measured_on_chain_receipt",
        "contracts": contracts,
        "broadcast_files": [str(p) for p in broadcast_files],
        "assumptions": [
            "All execution and L1 data-availability fees are computed from RPC transaction receipts.",
            "OP-Stack `l1Fee` is added to L2 execution fee (`l1_fee_included_in_execution_fee = false`).",
            "Arbitrum `gasUsedForL1 * effectiveGasPrice` is treated as a subset of `total_fee_wei = gasUsed * effectiveGasPrice` (never double-counted).",
            "L1 / local Anvil networks report `l1_da_fee_wei = 0`.",
        ],
        "summary": {
            "transaction_count": len(measured_txs),
            "total_gas_used": total_gas,
            "total_calldata_bytes": total_calldata,
            "total_execution_fee_wei": total_exec_wei,
            "total_l1_da_fee_wei": total_l1_wei,
            "total_fee_wei": total_fee_wei,
            "total_fee_eth": total_fee_wei / 1e18,
        },
        "transactions": measured_txs,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--rpc", required=True, help="JSON-RPC endpoint URL")
    ap.add_argument("--state", type=Path, help="Optional deployment state JSON file")
    ap.add_argument("--broadcast-dir", type=Path, default=Path("broadcast"), help="Foundry broadcast directory")
    ap.add_argument("--broadcast-files", nargs="*", type=Path, help="Explicit broadcast run-*.json files")
    ap.add_argument("--network", help="Human-readable network label (e.g. sepolia, base-sepolia, anvil)")
    ap.add_argument("--out-json", type=Path, required=True, help="Output JSON report path")
    ap.add_argument("--out-md", type=Path, help="Optional Markdown summary output path")
    args = ap.parse_args()

    chain_id = parse_hex_int(rpc_call(args.rpc, "eth_chainId", []))
    assert chain_id is not None
    bfiles = list(args.broadcast_files) if args.broadcast_files else discover_broadcast_files(args.broadcast_dir, chain_id)
    if not bfiles:
        print(f"No broadcast files found for chain {chain_id}", file=sys.stderr)
        return 1

    report = measure(args.rpc, bfiles, args.state, args.network)
    args.out_json.parent.mkdir(parents=True, exist_ok=True)
    args.out_json.write_text(json.dumps(report, indent=2) + "\n")
    if args.out_md is not None:
        args.out_md.parent.mkdir(parents=True, exist_ok=True)
        args.out_md.write_text(render_markdown(report))
    print(f"Measured {report['summary']['transaction_count']} transactions on {report['network']} (chainId {chain_id})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
