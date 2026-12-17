#!/usr/bin/env python3
"""Non-vacuity check for the Halmos proofs.

Injects bugs one at a time (thirty-two into src/EnforcedToken.sol, fourteen into
src/BridgedEnforcedToken.sol, thirty-two into src/TieredAuthority.sol — 78 mutation-property
pairs across 77 distinct source-level edits), runs the relevant Halmos check, and requires a
counterexample. The original sources are always restored, even on error.

Usage (from the repository root):
  python3 scripts/mutation_check.py                 all mutants
  python3 scripts/mutation_check.py budget          only mutants whose name contains "budget"
  python3 scripts/mutation_check.py --shard 2/6     every 6th mutant starting at index 2 (CI runs 6 shards)
  python3 scripts/mutation_check.py --solver-threads 4
                                                    passed to Halmos (default: the cores this process
                                                    may use, as `scripts/timed.py --cores` reports)
Every mutant's pattern is checked before anything runs, whatever the filter or shard.
Each KILLED/SURVIVED line ends with the time of that mutant's rebuild and Halmos run.
Exit code 0 iff every selected mutant is killed.
"""
import argparse
import re
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from timed import cores_available  # noqa: E402

# (source file, Halmos contract, extra Halmos flags)
TOKEN = (Path("src/EnforcedToken.sol"), "HalmosProofs", ())
BRIDGED = (Path("src/BridgedEnforcedToken.sol"), "BridgedProofs", ())
AUTH = (Path("src/TieredAuthority.sol"), "TieredProofs", ("--loop", "3"))

MUTANTS = [
    (TOKEN, "frozen sender may transfer", "check_transfer",
     "if (f.flags != 0) revert Restricted(from); // any restriction source stops outbound",
     "if (f.flags & BLOCK_MASK != 0) revert Restricted(from); // any restriction source stops outbound"),
    (TOKEN, "seize does not reduce held", "check_seize",
     "x.held -= uint112(amt);", ""),
    (TOKEN, "burn does not reduce supply", "check_burnFromHold",
     "totalSupply -= amt;", ""),
    (TOKEN, "hold not bounded by spendable balance", "check_placeHold",
     "if (uint256(x.held) + amt > x.balance) revert HoldExceedsSpendable();", ""),
    (TOKEN, "full debit clears the hold tombstone", "check_seize",
     "h.amount -= amt; // at 0 the record stays as a tombstone (account non-zero, amount 0)",
     "h.amount -= amt; if (h.amount == 0) delete holds[id];"),
    (TOKEN, "blockBatch wipes the account's balance", "check_blockBatch",
     "x.flags |= SANCTIONED;", "x.balance = 0; x.held = 0; x.flags |= SANCTIONED;"),
    (TOKEN, "ordinary transfer advances the compliance log", "check_transfer",
     "        emit Transfer(from, to, amt);\n    }\n\n    // ================================================================ compliance actions",
     "        logCount += 1;\n        emit Transfer(from, to, amt);\n    }\n\n    // ================================================================ compliance actions"),
    (TOKEN, "blockBatch callable without the authority", "check_onlyAuthority",
     "function blockBatch(address[] calldata accounts, bytes32 evidenceHash) external onlyAuthority {",
     "function blockBatch(address[] calldata accounts, bytes32 evidenceHash) external {"),
    (TOKEN, "seizure logged without its evidence hash", "check_seize",
     "_log(A_SEIZE, keccak256(abi.encode(id, amt, dest)), evidenceHash);",
     "_log(A_SEIZE, keccak256(abi.encode(id, amt, dest)), bytes32(0));"),
    (TOKEN, "release logged under the wrong action tag", "check_releaseHold",
     "_log(A_RELEASE, keccak256(abi.encode(id)), evidenceHash);",
     "_log(A_HOLD, keccak256(abi.encode(id)), evidenceHash);"),
    (TOKEN, "transferFrom does not spend the allowance", "check_transferFrom",
     "if (a != type(uint256).max) allowance[from][msg.sender] = a - amt;", ""),
    (TOKEN, "transferFrom spends an infinite allowance", "check_transferFrom",
     "if (a != type(uint256).max) allowance[from][msg.sender] = a - amt;",
     "allowance[from][msg.sender] = a - amt;"),
    (TOKEN, "approve writes the wrong allowance entry", "check_approve",
     "allowance[msg.sender][spender] = amt;", "allowance[spender][msg.sender] = amt;"),
    (TOKEN, "seize ignores the custody list", "check_seize",
     "        if (!isCustody[dest]) revert NotCustody(dest);\n", ""),
    (TOKEN, "setCustody callable without the authority", "check_onlyAuthority",
     "function setCustody(address a, bool allowed, bytes32 evidenceHash) external onlyAuthority {",
     "function setCustody(address a, bool allowed, bytes32 evidenceHash) external {"),
    (TOKEN, "address 0 can become a custody account", "check_setCustody",
     "        if (a == address(0)) revert NotCustody(address(0));\n        isCustody[a] = allowed;",
     "        isCustody[a] = allowed;"),
    (TOKEN, "hold on address 0", "check_placeHold",
     "        if (a == address(0)) revert ZeroAccount();\n        if (amt == 0) revert ZeroAmount();",
     "        if (amt == 0) revert ZeroAmount();"),
    (TOKEN, "custody change not logged", "check_setCustody",
     "        _log(A_CUSTODY, keccak256(abi.encode(a, allowed)), evidenceHash);\n", ""),
    # ---- v2.0.0 guards: hold tombstones, zero amounts, overlapping restrictions, anti-stale versions
    (TOKEN, "placeHold accepts a zero amount", "check_placeHold",
     "        if (amt == 0) revert ZeroAmount();\n", ""),
    (TOKEN, "placeHold reuses a retired hold id", "check_placeHold",
     "if (holds[id].account != address(0)) revert HoldExists();",
     "if (holds[id].amount != 0) revert HoldExists();"),
    (TOKEN, "releaseHold clears the hold tombstone", "check_releaseHold",
     "holds[id].amount = 0; // keep h.account as a permanent tombstone: the id can never be reused",
     "delete holds[id];"),
    (TOKEN, "setStatus permissive ignores the reviewed version", "check_setStatus",
     "if (s <= cur && expectedVersion != x.statusVersion) revert StaleVersion();", ""),
    (TOKEN, "setStatus does not bump statusVersion", "check_setStatus",
     "            x.flags = nf;\n            x.statusVersion += 1;", "            x.flags = nf;"),
    (TOKEN, "blockBatch does not bump statusVersion", "check_blockBatch",
     "x.flags |= SANCTIONED;\n            x.statusVersion += 1; // re-affirming a listing also invalidates stale delistings",
     "x.flags |= SANCTIONED;"),
    (TOKEN, "placeRestriction reuses a retired restriction id", "check_placeRestriction",
     "if (restrictions[id].account != address(0)) revert RestrictionExists(); // tombstones are permanent",
     "if (restrictions[id].active) revert RestrictionExists();"),
    (TOKEN, "placeRestriction does not bump statusVersion", "check_placeRestriction",
     "        x.statusVersion += 1;\n        _log(A_RESTRICT, keccak256(abi.encode(id, a, level)), evidenceHash);",
     "        _log(A_RESTRICT, keccak256(abi.encode(id, a, level)), evidenceHash);"),
    (TOKEN, "liftRestriction ignores the reviewed version", "check_liftRestriction",
     "        if (a == address(0) || !r.active) revert UnknownRestriction();\n        Account storage x = _acct[a];\n        if (expectedVersion != x.statusVersion) revert StaleVersion();",
     "        if (a == address(0) || !r.active) revert UnknownRestriction();\n        Account storage x = _acct[a];"),
    (TOKEN, "liftRestriction does not tombstone the record", "check_liftRestriction",
     "r.active = false; // tombstone: the id can never be reused", "delete restrictions[id];"),
    (TOKEN, "liftRestriction clears the flag despite overlapping cases", "check_liftRestriction",
     "if (c == 0) x.flags &= ~CASE_FROZEN;", "x.flags &= ~CASE_FROZEN;"),
    (TOKEN, "unblockSanctions ignores the reviewed version", "check_unblockSanctions",
     "        if (expectedVersion != x.statusVersion) revert StaleVersion();\n        if (x.flags & SANCTIONED == 0) revert NotSanctioned();",
     "        if (x.flags & SANCTIONED == 0) revert NotSanctioned();"),
    (TOKEN, "unblockSanctions clears every restriction source", "check_unblockSanctions",
     "x.flags &= ~SANCTIONED;", "x.flags = 0;"),
    (TOKEN, "placeRestriction statusVersion wraps on uint24 overflow", "check_placeRestriction",
     "        x.statusVersion += 1;\n        _log(A_RESTRICT, keccak256(abi.encode(id, a, level)), evidenceHash);",
     "        unchecked { x.statusVersion += 1; }\n        _log(A_RESTRICT, keccak256(abi.encode(id, a, level)), evidenceHash);"),
    # ---- BridgedEnforcedToken (ERC-7281 bridge interface, Sections 4.1 and 5.6)
    (BRIDGED, "frozen holder can bridge out", "check_bridgeBurn",
     "if (u.flags != 0) revert Restricted(user); // any restriction stops bridging out",
     "if (u.flags & BLOCK_MASK != 0) revert Restricted(user); // any restriction stops bridging out"),
    (BRIDGED, "held value can bridge out", "check_bridgeBurn",
     "if (uint256(u.balance) - u.held < amt) revert InsufficientSpendable(); // held value cannot leave",
     "if (u.balance < amt) revert InsufficientSpendable(); // held value cannot leave"),
    (BRIDGED, "bridge-out ignores the burning limit", "check_bridgeBurn",
     "        _use(l, amt);\n        unchecked {", "        unchecked {"),
    (BRIDGED, "a blocked bridge can burn", "check_bridgeBurn",
     "if (_acct[msg.sender].flags & BLOCK_MASK != 0) revert Restricted(msg.sender); // a blocked bridge is shut", ""),
    (BRIDGED, "bridge-in ignores the minting limit", "check_bridgeMint",
     "            _use(l, amt);\n        }\n        Account storage t", "        }\n        Account storage t"),
    (BRIDGED, "bridge-in to a blocked account", "check_bridgeMint",
     "        if (t.flags & BLOCK_MASK != 0) revert Restricted(to);\n        uint256 nb", "        uint256 nb"),
    (BRIDGED, "limits settable by anyone", "check_setLimits",
     "    ) external onlyAuthority {", "    ) external {"),
    (BRIDGED, "limit change not logged", "check_setLimits",
     "        _log(A_LIMITS, keccak256(abi.encode(bridge, mintingLimit, burningLimit)), evidenceHash);\n", ""),
    (BRIDGED, "lowering a limit keeps the old available value", "check_setLimits",
     "nc = c > d ? c - d : 0;", "nc = c;"),
    (BRIDGED, "bridge-out does not spend the holder's allowance", "check_bridgeBurn",
     "if (a != type(uint256).max) allowance[user][msg.sender] = a - amt;", ""),
    (BRIDGED, "bridge-out spends the wrong allowance entry", "check_bridgeBurn",
     "if (a != type(uint256).max) allowance[user][msg.sender] = a - amt;",
     "if (a != type(uint256).max) allowance[msg.sender][user] = a - amt;"),
    (BRIDGED, "a blocked bridge can mint", "check_bridgeMint",
     "            if (_acct[msg.sender].flags & BLOCK_MASK != 0) revert Restricted(msg.sender);\n            _use(l, amt);",
     "            _use(l, amt);"),
    # ---- v2.0.0 guards: bridge-limit version monotonicity and anti-stale raises
    (BRIDGED, "a stale limit raise reopens a shut bridge", "check_setLimits",
     "        if ((mintingLimit > b.minting.max || burningLimit > b.burning.max) && expectedVersion != b.version) {\n            revert StaleVersion();\n        }\n",
     ""),
    (BRIDGED, "setLimits does not bump the bridge version", "check_setLimits",
     "        b.version += 1;\n", ""),
    # ---- TieredAuthority (Section 5.5)
    (AUTH, "fast tier accepts raising a bridge limit", "check_fastBridgeLimits",
     "return (m <= tk.mintingMaxLimitOf(b) && u <= tk.burningMaxLimitOf(b)) ? 1 : 0;", "return 1;"),
    (AUTH, "fast tier checks only the minting limit", "check_fastBridgeLimits",
     "return (m <= tk.mintingMaxLimitOf(b) && u <= tk.burningMaxLimitOf(b)) ? 1 : 0;",
     "return m <= tk.mintingMaxLimitOf(b) ? 1 : 0;"),
    (AUTH, "fast tier accepts a loosening status change", "check_fastOnlyRestricts",
     "return (s <= BLOCKED && s > IEnforcedToken(target).statusOf(a)) ? 1 : 0;",
     "return s <= BLOCKED ? 1 : 0;"),
    (AUTH, "fast tier accepts releaseHold", "check_fastOnlyRestricts",
     "if (sel == IEnforcedToken.placeHold.selector) return 1;",
     "if (sel == IEnforcedToken.placeHold.selector || sel == bytes4(keccak256(\"releaseHold(bytes32,bytes32)\"))) return 1;"),
    (AUTH, "fast tier accepts any target", "check_fastRejectsOthers",
     "if (target != token || target == address(0) || data.length < 4) return 0;",
     "if (data.length < 4) return 0;"),
    (AUTH, "fast-tier budget not enforced", "check_fastOnlyRestricts",
     "if (r > p.restrictBudget || v > p.valueBudget) revert BudgetExceeded();",
     "if (v > p.valueBudget) revert BudgetExceeded();"),
    (AUTH, "value budget not enforced", "check_valueBudget",
     "if (r > p.restrictBudget || v > p.valueBudget) revert BudgetExceeded();",
     "if (r > p.restrictBudget) revert BudgetExceeded();"),
    (AUTH, "queue accepts the fast-tier quorum", "check_queue",
     "address[] memory who = _quorum(id, sigs, p.mI, p.rolesI);",
     "address[] memory who = _quorum(id, sigs, p.mR, p.rolesR);"),
    (AUTH, "queued action executes before its delay", "check_executeQueued",
     "if (block.timestamp < when) revert TooEarly();", ""),
    (AUTH, "queued action can execute twice", "check_executeQueued",
     "        delete eta[id];\n        _spend(policy, 0, irreversibleValue(target, data));",
     "        _spend(policy, 0, irreversibleValue(target, data));"),
    (AUTH, "cancel does not clear the queue slot", "check_cancel",
     "        delete eta[id];\n        emit Cancelled(id, who);",
     "        emit Cancelled(id, who);"),
    (AUTH, "cancel ignores the guardian threshold", "check_cancel",
     "_guardianQuorum(cancelDigest(id), gsigs, policy.gThreshold);",
     "_guardianQuorum(cancelDigest(id), gsigs, 0);"),
    (AUTH, "configuration callable by anyone", "check_configOnlySelf",
     "if (msg.sender != address(this)) revert OnlySelf();", ""),
    (AUTH, "policy allows M_i = M_r", "check_configKeepsPolicy",
     "p.mR == 0 || p.mI <= p.mR ||", "p.mR == 0 || p.mI < p.mR ||"),
    (AUTH, "a guardian can become a signer", "check_configKeepsPolicy",
     "signers[s].active || isGuardian[s] || role >= MAX_ROLES",
     "signers[s].active || role >= MAX_ROLES"),
    (AUTH, "blockBatch charged as one account", "check_fastOnlyRestricts",
     "            return uint256(bytes32(data[4 + off:36 + off]));",
     "            return 1;"),
    (AUTH, "value budget counts only the bound token", "check_valueBudget",
     "function irreversibleValue(address, bytes calldata data) public pure returns (uint256) {\n        if (data.length < 4) return 0;",
     "function irreversibleValue(address target, bytes calldata data) public view returns (uint256) {\n        if (target != token || data.length < 4) return 0;"),
    (AUTH, "removeSigner does not decrement signerCount", "check_configBookkeeping",
     "        signerCount -= 1;\n        if (--_roleCount", "        if (--_roleCount"),
    (AUTH, "removeSigner does not update role counts", "check_configBookkeeping",
     "        if (--_roleCount[x.role] == 0) distinctRoles -= 1;\n", ""),
    (AUTH, "removeSigner does not deactivate the signer", "check_configBookkeeping",
     "        delete signers[s];\n", ""),
    (AUTH, "fast tier accepts adding a custody account", "check_fastOnlyRestricts",
     "return allowed ? 0 : 1;", "return 1;"),
    (AUTH, "fast-tier quorum ignores role coverage", "check_fastOnlyRestricts",
     "if (_popcount(roleMask) < minRoles) revert RolesNotCovered();", ""),
    (AUTH, "slow-tier quorum ignores role coverage", "check_queue",
     "if (_popcount(roleMask) < minRoles) revert RolesNotCovered();", ""),
    (AUTH, "role count credits a role no approver holds", "check_queue",
     "x &= 0xff;", "x = (x & 0xff) | 1;"),
    (AUTH, "removeGuardian does not decrement guardianCount", "check_configBookkeeping",
     "        guardianCount -= 1;\n        emit GuardianRemoved", "        emit GuardianRemoved"),
    # ---- v2.0.0 guards: split nonces and permissive-selector classification
    (AUTH, "fast execute consumes the slow nonce", "check_nonceIsolation",
     "fastNonce = n + 1; // checked: reverts on uint128 exhaustion instead of wrapping",
     "fastNonce = n + 1; slowNonce += 1;"),
    (AUTH, "queue consumes the fast nonce", "check_queue",
     "slowNonce = n + 1; // checked: reverts on uint128 exhaustion instead of wrapping",
     "slowNonce = n + 1; fastNonce += 1;"),
    (AUTH, "fast tier accepts liftRestriction", "check_fastRejectsOthers",
     "if (sel == IEnforcedToken.placeRestriction.selector) return 1;",
     "if (sel == IEnforcedToken.placeRestriction.selector\n            || sel == bytes4(keccak256(\"liftRestriction(bytes32,uint24,bytes32)\"))) return 1;"),
    (AUTH, "fast tier accepts unblockSanctions", "check_fastRejectsOthers",
     "if (sel == IEnforcedToken.placeRestriction.selector) return 1;",
     "if (sel == IEnforcedToken.placeRestriction.selector\n            || sel == bytes4(keccak256(\"unblockSanctions(address,uint24,bytes32)\"))) return 1;"),
    # ---- M10: legitimate-operation weight direction & checked nonce/version exhaustion guards
    (AUTH, "fast tier rejects legitimate placeRestriction", "check_fastPlaceRestrictionAccepts",
     "if (sel == IEnforcedToken.placeRestriction.selector) return 1;",
     "if (sel == IEnforcedToken.placeRestriction.selector) return 0;"),
    (AUTH, "fastNonce wraps on uint128 overflow", "check_nonceIsolation",
     "fastNonce = n + 1; // checked: reverts on uint128 exhaustion instead of wrapping",
     "unchecked { fastNonce = n + 1; }"),
    (AUTH, "slowNonce wraps on uint128 overflow", "check_queue",
     "slowNonce = n + 1; // checked: reverts on uint128 exhaustion instead of wrapping",
     "unchecked { slowNonce = n + 1; }"),
]


def halmos(contract: str, function: str, flags, threads: int) -> str:
    subprocess.run(["forge", "clean"], check=True, capture_output=True)
    r = subprocess.run(["halmos", "--contract", contract, "--function", function,
                        "--solver-threads", str(threads), *flags],
                       capture_output=True, text=True)
    out = re.sub(r"\x1b\[[0-9;]*m", "", r.stdout + r.stderr)
    bad_markers = ("Build failed", "0 passed; 0 failed", "[ERROR]", "[TIMEOUT]", "[UNKNOWN]")
    if any(marker in out for marker in bad_markers):
        raise RuntimeError(f"halmos errored or timed out on {function}:\n{out[-2000:]}")
    if "[FAIL]" not in out and "[PASS]" not in out and "Counterexample" not in out:
        raise RuntimeError(f"halmos produced unclassifiable output for {function} (rc={r.returncode}):\n{out[-2000:]}")
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("only", nargs="?", help="run only mutants whose name contains this text")
    ap.add_argument("--shard", default="0/1", help="I/N: run mutants with index = I (mod N)")
    ap.add_argument("--solver-threads", type=int, default=cores_available(),
                    help="passed to halmos --solver-threads (default: cores available)")
    args = ap.parse_args()
    i, n = (int(x) for x in args.shard.split("/"))
    if not 0 <= i < n:
        print(f"bad shard {args.shard!r}")
        return 2

    originals = {path: path.read_text() for path, _, _ in (TOKEN, BRIDGED, AUTH)}
    # every pattern must match exactly once, so a stale mutant fails in every shard
    bad = [name for (path, _, _), name, _, old, _ in MUTANTS if originals[path].count(old) != 1]
    if bad:
        for name in bad:
            print(f"[ERROR] pattern for '{name}' not found exactly once")
        return 2
    selected = [m for m in MUTANTS[i::n] if args.only is None or args.only in m[1]]
    if not selected:
        print("no mutant selected")
        return 2
    distinct_total = len({(path, old, new) for (path, _, _), _, _, old, new in MUTANTS})
    distinct_selected = len({(path, old, new) for (path, _, _), _, _, old, new in selected})
    print(f"{len(selected)} of {len(MUTANTS)} mutation-property pairs selected "
          f"({distinct_selected} of {distinct_total} distinct source edits), "
          f"halmos --solver-threads {args.solver_threads}",
          flush=True)
    killed = 0
    try:
        for (path, contract, flags), name, fn, old, new in selected:
            original = originals[path]
            path.write_text(original.replace(old, new, 1))
            t0 = time.monotonic()
            out = halmos(contract, fn, flags, args.solver_threads)
            secs = time.monotonic() - t0
            path.write_text(original)
            ok = "Counterexample" in out or "[FAIL]" in out
            killed += ok
            print(f"[{'KILLED' if ok else 'SURVIVED'}] {name}  ({fn}, {secs:.1f} s)", flush=True)
    finally:
        for path, text in originals.items():
            path.write_text(text)
        subprocess.run(["forge", "clean"], capture_output=True)
    print(f"{killed}/{len(selected)} mutants killed ({distinct_selected} distinct source edits)")
    return 0 if killed == len(selected) else 1


if __name__ == "__main__":
    sys.exit(main())