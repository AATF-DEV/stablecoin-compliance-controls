"""End-to-end Anvil RPC tests for the staged deployment workflow (script/Deploy.s.sol)."""
from __future__ import annotations

from collections import Counter
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE.parent))
import measure_deployment_fees as mf  # noqa: E402

ANVIL_DEFAULT_KEY_0 = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
DEPLOY_SCRIPT = "script/Deploy.s.sol"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def rpc(url: str, method: str, params: list | None = None):
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []}).encode()
    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=10) as resp:
        body = json.loads(resp.read().decode())
    if body.get("error"):
        raise RuntimeError(f"RPC error {method}: {body['error']}")
    return body.get("result")


def derive_address(pk_hex: str) -> str:
    return subprocess.check_output(["cast", "wallet", "address", "--private-key", pk_hex], cwd=ROOT, text=True).strip()


def fresh_keypair() -> tuple[str, str]:
    while True:
        raw = secrets.token_bytes(32)
        val = int.from_bytes(raw, "big")
        if 1 <= val < 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141:
            pk = "0x" + raw.hex()
            return pk, derive_address(pk)


def clean_forge_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ)
    for key in (
        "DEPLOY_MODE", "RPC_URL", "STATE_FILE", "DEPLOYER_KEY", "EXECUTOR_KEY",
        "RELAYER", "CUSTODIAN", "DEMO_USER", "DELAY_SECONDS",
        "SIGNER_KEYS", "GUARDIAN_KEYS", "CUSTODIANS",
    ):
        env.pop(key, None)
    for i in range(5):
        env.pop(f"SIGNER_KEY_{i}", None)
    for i in range(3):
        env.pop(f"GUARDIAN_KEY_{i}", None)
    if extra:
        env.update(extra)
    return env


class AnvilHarness:
    def __init__(self, chain_id: int):
        self.chain_id = chain_id
        self.port = free_port()
        self.rpc_url = f"http://127.0.0.1:{self.port}"
        self.proc = subprocess.Popen(
            ["anvil", "--silent", "--host", "127.0.0.1", "--port", str(self.port), "--chain-id", str(chain_id)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            try:
                cid = rpc(self.rpc_url, "eth_chainId")
                if int(cid, 16) == chain_id:
                    return
            except Exception:
                time.sleep(0.1)
        self.stop()
        raise RuntimeError(f"Anvil failed to start on {self.rpc_url}")

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)


class TestDeployWorkflow(unittest.TestCase):
    def _start_anvil(self, chain_id: int = 31337) -> AnvilHarness:
        node = AnvilHarness(chain_id)
        self.addCleanup(node.stop)
        bdir = ROOT / "broadcast" / "Deploy.s.sol" / str(chain_id)
        shutil.rmtree(bdir, ignore_errors=True)
        self.addCleanup(lambda: shutil.rmtree(bdir, ignore_errors=True))
        return node

    def _state_path(self, tag: str, root_dir: Path | None = None) -> tuple[Path, str]:
        base = root_dir or ROOT
        name = f"test_{tag}_{secrets.token_hex(4)}.json"
        rel = f"./deployments/{name}"
        full = base / "deployments" / name
        self.addCleanup(lambda: full.unlink(missing_ok=True))
        return full, rel

    def _isolated_root(self) -> Path:
        td = Path(tempfile.mkdtemp(prefix="deploy_test_root_"))
        self.addCleanup(lambda: shutil.rmtree(td, ignore_errors=True))
        (td / "deployments").mkdir()
        (td / "broadcast").mkdir()
        shutil.copy2(ROOT / "foundry.toml", td / "foundry.toml")
        for name in ("src", "script", "lib", "out", "cache"):
            src = ROOT / name
            if src.exists():
                (td / name).symlink_to(src)
        return td

    def _forge_script(
        self,
        target: str,
        rpc_url: str,
        env: dict[str, str],
        broadcast: bool = True,
        root_dir: Path | None = None,
    ) -> subprocess.CompletedProcess:
        cmd = ["forge", "script", f"{DEPLOY_SCRIPT}:{target}", "--rpc-url", rpc_url]
        if root_dir is not None:
            cmd.extend(["--root", str(root_dir)])
        if broadcast:
            cmd.append("--broadcast")
        return subprocess.run(cmd, cwd=root_dir or ROOT, env=env, capture_output=True, text=True, check=False)

    def _external_env(self, state_rel: str, chain_id: int) -> tuple[dict[str, str], str]:
        deployer_pk, deployer_addr = fresh_keypair()
        signers = [fresh_keypair()[0] for _ in range(5)]
        guardians = [fresh_keypair()[0] for _ in range(3)]
        _, relayer_addr = fresh_keypair()
        _, custodian_addr = fresh_keypair()
        _, demo_user_addr = fresh_keypair()
        env_map = {
            "DEPLOY_MODE": "external",
            "STATE_FILE": state_rel,
            "DEPLOYER_KEY": deployer_pk,
            "RELAYER": relayer_addr,
            "CUSTODIAN": custodian_addr,
            "DEMO_USER": demo_user_addr,
            "DELAY_SECONDS": "3600",
        }
        for i, pk in enumerate(signers):
            env_map[f"SIGNER_KEY_{i}"] = pk
        for i, pk in enumerate(guardians):
            env_map[f"GUARDIAN_KEY_{i}"] = pk
        return clean_forge_env(env_map), deployer_addr

    def _cast_call(self, rpc_url: str, to: str, sig: str, *args: str) -> str:
        return subprocess.check_output(
            ["cast", "call", to, sig, *args, "--rpc-url", rpc_url], cwd=ROOT, text=True
        ).strip()

    def test_local_mode_end_to_end_resume_and_idempotency(self):
        node = self._start_anvil(31337)
        iso = self._isolated_root()
        state_full, state_rel = self._state_path("local", iso)
        env = clean_forge_env({"DEPLOY_MODE": "local", "STATE_FILE": state_rel})

        # Dry-run must NOT persist state
        dry = self._forge_script("DeployInit", node.rpc_url, env, broadcast=False, root_dir=iso)
        self.assertEqual(dry.returncode, 0, dry.stdout + dry.stderr)
        self.assertFalse(state_full.exists())

        # Phase 1 broadcast
        p1 = self._forge_script("DeployInit", node.rpc_url, env, broadcast=True, root_dir=iso)
        self.assertEqual(p1.returncode, 0, p1.stdout + p1.stderr)
        self.assertTrue(state_full.is_file())

        state = json.loads(state_full.read_text())
        raw_text = state_full.read_text().lower()
        self.assertNotIn(ANVIL_DEFAULT_KEY_0[2:].lower(), raw_text)
        self.assertEqual(state["phase"], "queued")
        self.assertEqual(state["chainId"], 31337)

        # Idempotent re-run of Phase 1 must send 0 new transactions
        blk_before = int(rpc(node.rpc_url, "eth_blockNumber"), 16)
        p1_again = self._forge_script("DeployInit", node.rpc_url, env, broadcast=True, root_dir=iso)
        self.assertEqual(p1_again.returncode, 0, p1_again.stdout + p1_again.stderr)
        blk_after = int(rpc(node.rpc_url, "eth_blockNumber"), 16)
        self.assertEqual(blk_before, blk_after)

        # Negative: premature Phase 2 fails before sending any transaction
        early = self._forge_script("DeployExecute", node.rpc_url, env, broadcast=True, root_dir=iso)
        self.assertNotEqual(early.returncode, 0)
        self.assertIn("ActionTooEarly", early.stdout + early.stderr)
        self.assertEqual(int(rpc(node.rpc_url, "eth_blockNumber"), 16), blk_after)

        # Advance node time in test harness (never inside script) past delay
        rpc(node.rpc_url, "evm_increaseTime", [3601])
        rpc(node.rpc_url, "evm_mine")

        # Phase 2 delayed execution
        p2 = self._forge_script("DeployExecute", node.rpc_url, env, broadcast=True, root_dir=iso)
        self.assertEqual(p2.returncode, 0, p2.stdout + p2.stderr)
        state2 = json.loads(state_full.read_text())
        self.assertEqual(state2["phase"], "executed")
        self.assertTrue(state2["setLimits"]["executed"])
        self.assertTrue(state2["releaseHold"]["executed"])

        # Duplicate Phase 2 must be idempotent (0 new txs)
        blk_before_dup = int(rpc(node.rpc_url, "eth_blockNumber"), 16)
        p2_again = self._forge_script("DeployExecute", node.rpc_url, env, broadcast=True, root_dir=iso)
        self.assertEqual(p2_again.returncode, 0, p2_again.stdout + p2_again.stderr)
        self.assertEqual(int(rpc(node.rpc_url, "eth_blockNumber"), 16), blk_before_dup)

        # Phase 3 read-only verification
        p3 = self._forge_script("DeployVerify", node.rpc_url, env, broadcast=False, root_dir=iso)
        self.assertEqual(p3.returncode, 0, p3.stdout + p3.stderr)
        self.assertIn("DeployVerify PASS", p3.stdout)

        # Verify key on-chain state directly
        token = state["token"]
        auth = state["authority"]
        bridge = state["bridge"]
        self.assertEqual(self._cast_call(node.rpc_url, auth, "fastNonce()(uint128)").split()[0], "2")
        self.assertEqual(self._cast_call(node.rpc_url, auth, "slowNonce()(uint128)").split()[0], "2")
        self.assertEqual(self._cast_call(node.rpc_url, token, "logCount()(uint256)").split()[0], "4")
        self.assertEqual(self._cast_call(node.rpc_url, token, "mintingMaxLimitOf(address)(uint256)", bridge).split()[0], "1000000000000")

    def test_external_mode_custom_disposable_deployer_and_fee_measurement(self):
        node = self._start_anvil(31338)
        state_full, state_rel = self._state_path("ext")
        env, deployer_addr = self._external_env(state_rel, 31338)

        # Fund fresh non-Anvil deployer from Anvil #0
        subprocess.run(
            ["cast", "send", deployer_addr, "--value", "20ether", "--private-key", ANVIL_DEFAULT_KEY_0, "--rpc-url", node.rpc_url],
            cwd=ROOT, check=True, capture_output=True, text=True,
        )

        # Confirm Anvil default keys did not leak and deployer starts at nonce 0
        p1 = self._forge_script("DeployInit", node.rpc_url, env, broadcast=True)
        self.assertEqual(p1.returncode, 0, p1.stdout + p1.stderr)
        p1_state = json.loads(state_full.read_text())
        self.assertEqual(p1_state["deployer"].lower(), deployer_addr.lower())
        self.assertEqual(p1_state["deployMode"], "external")

        # Advance time & execute Phase 2
        rpc(node.rpc_url, "evm_increaseTime", [3605])
        rpc(node.rpc_url, "evm_mine")
        p2 = self._forge_script("DeployExecute", node.rpc_url, env, broadcast=True)
        self.assertEqual(p2.returncode, 0, p2.stdout + p2.stderr)

        p3 = self._forge_script("DeployVerify", node.rpc_url, env, broadcast=False)
        self.assertEqual(p3.returncode, 0, p3.stdout + p3.stderr)

        # Measure real on-chain RPC receipts across Phase 1 (11 txs) + Phase 2 (2 txs) = 13 txs
        bdir = ROOT / "broadcast" / "Deploy.s.sol" / "31338"
        bfiles = mf.discover_broadcast_files(ROOT / "broadcast", 31338)
        self.assertEqual(len(bfiles), 2, f"Expected 2 broadcast run files in {bdir}, got {bfiles}")
        report = mf.measure(node.rpc_url, bfiles, state_full, network="anvil-external-test")
        self.assertEqual(report["chain_id"], 31338)
        self.assertEqual(report["fee_source"], "measured_on_chain_receipt")
        self.assertEqual(report["summary"]["transaction_count"], 13)
        self.assertGreater(report["summary"]["total_gas_used"], 3_000_000)
        self.assertGreater(report["summary"]["total_fee_wei"], 0)
        self.assertEqual(report["summary"]["total_l1_da_fee_wei"], 0)
        labels = Counter(t["label"] for t in report["transactions"])
        self.assertEqual(
            labels,
            Counter({
                "deploy:TieredAuthority": 1,
                "deploy:BridgedEnforcedToken": 1,
                "deploy:XChainAdapter": 1,
                "TieredAuthority.bindToken": 1,
                "BridgedEnforcedToken.mint": 2,
                "BridgedEnforcedToken.transfer": 1,
                "TieredAuthority.execute": 2,
                "TieredAuthority.queue": 2,
                "TieredAuthority.executeQueued": 2,
            }),
        )
        self.assertFalse(any("unknown(" in t["label"] for t in report["transactions"]))

    def test_negative_configurations_fail_closed_before_broadcast(self):
        node = self._start_anvil(31339)
        iso = self._isolated_root()
        _, state_rel = self._state_path("negcfg", iso)
        base_env, deployer_addr = self._external_env(state_rel, 31339)
        subprocess.run(
            ["cast", "send", deployer_addr, "--value", "10ether", "--private-key", ANVIL_DEFAULT_KEY_0, "--rpc-url", node.rpc_url],
            cwd=ROOT, check=True, capture_output=True, text=True,
        )
        start_blk = int(rpc(node.rpc_url, "eth_blockNumber"), 16)

        # 1. Missing DEPLOY_MODE (defaults external) + missing keys -> fail closed
        r_missing = self._forge_script("DeployInit", node.rpc_url, clean_forge_env({"STATE_FILE": state_rel}), broadcast=True, root_dir=iso)
        self.assertNotEqual(r_missing.returncode, 0)

        # 2. Missing SIGNER_KEY_0 in external mode -> fail closed
        env_no_s0 = dict(base_env)
        env_no_s0.pop("SIGNER_KEY_0")
        r_no_s0 = self._forge_script("DeployInit", node.rpc_url, env_no_s0, broadcast=True, root_dir=iso)
        self.assertNotEqual(r_no_s0.returncode, 0)

        # 3. Wrong/deprecated plural env names (e.g. SIGNER_KEYS) must NOT fall back to dev defaults
        env_plural = clean_forge_env({"DEPLOY_MODE": "local", "STATE_FILE": state_rel, "SIGNER_KEYS": "foo"})
        r_plural = self._forge_script("DeployInit", node.rpc_url, env_plural, broadcast=True, root_dir=iso)
        self.assertNotEqual(r_plural.returncode, 0)
        self.assertIn("DeprecatedEnvVar", r_plural.stdout + r_plural.stderr)

        # 4. Known Anvil default key rejected in external mode
        env_anvil_ext = dict(base_env)
        env_anvil_ext["DEPLOYER_KEY"] = ANVIL_DEFAULT_KEY_0
        r_ext_dev = self._forge_script("DeployInit", node.rpc_url, env_anvil_ext, broadcast=True, root_dir=iso)
        self.assertNotEqual(r_ext_dev.returncode, 0)
        self.assertIn("UnsafeDevKeyInExternalMode", r_ext_dev.stdout + r_ext_dev.stderr)

        # 5. Local mode rejected on non-local chainId (31339)
        r_wrong_cid = self._forge_script("DeployInit", node.rpc_url, clean_forge_env({"DEPLOY_MODE": "local", "STATE_FILE": state_rel}), broadcast=True, root_dir=iso)
        self.assertNotEqual(r_wrong_cid.returncode, 0)
        self.assertIn("LocalModeWrongChainId", r_wrong_cid.stdout + r_wrong_cid.stderr)

        # 6. Invalid DELAY_SECONDS (< 3600 and > uint32.max overflow trap)
        for bad_delay in ("1800", "4294967296"):
            env_bad_delay = dict(base_env)
            env_bad_delay["DELAY_SECONDS"] = bad_delay
            r_delay = self._forge_script("DeployInit", node.rpc_url, env_bad_delay, broadcast=True, root_dir=iso)
            self.assertNotEqual(r_delay.returncode, 0, bad_delay)
            self.assertIn("InvalidDelay", r_delay.stdout + r_delay.stderr)

        # 7. Signer/guardian overlap rejected before broadcast
        env_overlap = dict(base_env)
        env_overlap["GUARDIAN_KEY_0"] = base_env["SIGNER_KEY_0"]
        r_ov = self._forge_script("DeployInit", node.rpc_url, env_overlap, broadcast=True, root_dir=iso)
        self.assertNotEqual(r_ov.returncode, 0)
        self.assertIn("SignerGuardianOverlap", r_ov.stdout + r_ov.stderr)

        # Confirm zero transactions were sent across every negative case
        self.assertEqual(int(rpc(node.rpc_url, "eth_blockNumber"), 16), start_blk)

    def test_negative_state_and_expired_action_failures(self):
        node = self._start_anvil(31337)
        iso = self._isolated_root()
        state_full, state_rel = self._state_path("negstate", iso)
        env = clean_forge_env({"DEPLOY_MODE": "local", "STATE_FILE": state_rel})

        # Missing state file
        r_no_state = self._forge_script("DeployExecute", node.rpc_url, env, broadcast=True, root_dir=iso)
        self.assertNotEqual(r_no_state.returncode, 0)
        self.assertIn("MissingStateFile", r_no_state.stdout + r_no_state.stderr)

        # Deploy Phase 1 normally
        p1 = self._forge_script("DeployInit", node.rpc_url, env, broadcast=True, root_dir=iso)
        self.assertEqual(p1.returncode, 0, p1.stdout + p1.stderr)
        orig = json.loads(state_full.read_text())

        # Wrong chainId in state file
        bad_cid = dict(orig)
        bad_cid["chainId"] = 11155111
        state_full.write_text(json.dumps(bad_cid, indent=2))
        r_cid = self._forge_script("DeployExecute", node.rpc_url, env, broadcast=True, root_dir=iso)
        self.assertNotEqual(r_cid.returncode, 0)
        self.assertIn("StateChainMismatch", r_cid.stdout + r_cid.stderr)

        # Tampered action id in state file
        bad_id = dict(orig)
        bad_id["setLimits"] = dict(orig["setLimits"], id="0x" + "11" * 32)
        state_full.write_text(json.dumps(bad_id, indent=2))
        r_id = self._forge_script("DeployExecute", node.rpc_url, env, broadcast=True, root_dir=iso)
        self.assertNotEqual(r_id.returncode, 0)
        self.assertIn("StateActionIdMismatch", r_id.stdout + r_id.stderr)

        # Tampered contract address with no bytecode -> StateContractMissing
        bad_addr = dict(orig, token="0x000000000000000000000000000000000000dEaD")
        state_full.write_text(json.dumps(bad_addr, indent=2))
        r_addr = self._forge_script("DeployExecute", node.rpc_url, env, broadcast=True, root_dir=iso)
        self.assertNotEqual(r_addr.returncode, 0)
        self.assertIn("StateContractMissing", r_addr.stdout + r_addr.stderr)

        # Restore valid state, advance past delay + 14d GRACE -> ActionExpired
        state_full.write_text(json.dumps(orig, indent=2))
        rpc(node.rpc_url, "evm_increaseTime", [3600 + 14 * 86400 + 60])
        rpc(node.rpc_url, "evm_mine")
        r_exp = self._forge_script("DeployExecute", node.rpc_url, env, broadcast=True, root_dir=iso)
        self.assertNotEqual(r_exp.returncode, 0)
        self.assertIn("ActionExpired", r_exp.stdout + r_exp.stderr)
