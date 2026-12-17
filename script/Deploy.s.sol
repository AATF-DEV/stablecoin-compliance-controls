// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Script, console2, VmSafe} from "forge-std/Script.sol";
import {TieredAuthority} from "../src/TieredAuthority.sol";
import {BridgedEnforcedToken} from "../src/BridgedEnforcedToken.sol";
import {EnforcedToken} from "../src/EnforcedToken.sol";
import {XChainAdapter, IXERC20} from "../src/XChainAdapter.sol";

/// @notice Shared configuration, dev-key guards, EIP-712/ECDSA signing, and JSON state validation
///         for staged deployment of TieredAuthority + BridgedEnforcedToken + XChainAdapter.
///
///         No production-facing broadcast path uses `vm.warp`; slow-tier operations are queued in
///         Phase 1 (`DeployInit` / `Deploy`), executed after `DELAY_SECONDS` (and within `GRACE`)
///         in Phase 2 (`DeployExecute`), and checked read-only in Phase 3 (`DeployVerify`).
abstract contract DeployBase is Script {
    uint256 internal constant STATE_SCHEMA_VERSION = 2;
    bytes32 internal constant EV = keccak256("deployment-demo");
    bytes32 internal constant DEMO_HOLD_ID = keccak256("demo-hold");

    string internal constant MODE_LOCAL = "local";
    string internal constant MODE_EXTERNAL = "external";

    // Public Anvil / Hardhat default mnemonic private key #0 ("test ... junk").
    // Used ONLY when DEPLOY_MODE=local is explicitly set on a local development chain.
    uint256 internal constant ANVIL0 = 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80;

    error InvalidDeployMode(string mode);
    error DeprecatedEnvVar(string name, string replacement);
    error LocalModeWrongChainId(uint256 chainId);
    error ZeroPrivateKey(string name);
    error UnsafeDevKeyInExternalMode(string name);
    error UnsafeDevAddressInExternalMode(string name, address who);
    error ZeroAddressConfig(string name);
    error DuplicateSigner(address signer);
    error DuplicateGuardian(address guardian);
    error SignerGuardianOverlap(address who);
    error DemoUserEqualsDeployer(address who);
    error InvalidDelay(uint256 delaySeconds);
    error MissingStateFile(string path);
    error StateConfigMismatch(string field);
    error StateChainMismatch(uint256 persisted, uint256 actual);
    error StateDeployerMismatch(address persisted, address actual);
    error StateContractMissing(string role, address addr);
    error StateInconsistent(string reason);
    error StateActionIdMismatch(string name, bytes32 persisted, bytes32 recomputed);
    error QueuedActionNotFoundOrCancelled(string name, bytes32 id);
    error ActionTooEarly(string name, uint256 nowTs, uint256 eta, uint256 waitSeconds);
    error ActionExpired(string name, uint256 nowTs, uint256 expiresAt);

    struct Cfg {
        string mode;
        bool isLocal;
        uint256 deployerKey;
        uint256[] signerKeys;
        uint256[] guardianKeys;
        address[] custodians;
        address relayer;
        address demoUser;
        uint32 delay;
    }

    struct QueuedRecord {
        bytes32 id;
        address target;
        bytes data;
        bytes32 evidenceHash;
        uint256 nonce;
        uint256 deadline;
        uint256 estimatedEta;
        uint256 estimatedExpiresAt;
        bool executed;
    }

    struct State {
        string deployMode;
        uint256 chainId;
        string phase;
        uint32 delay;
        address authority;
        address token;
        address bridge;
        address deployer;
        address custodian;
        address relayer;
        address demoUser;
        bytes32 holdId;
        bytes32 evidenceHash;
        QueuedRecord setLimits;
        QueuedRecord releaseHold;
    }

    // ------------------------------------------------------------ configuration & safety guards
    function _knownDevKeys() internal pure returns (uint256[10] memory keys) {
        keys[0] = 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80;
        keys[1] = 0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d;
        keys[2] = 0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a;
        keys[3] = 0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6;
        keys[4] = 0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a;
        keys[5] = 0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba;
        keys[6] = 0x92db14e403b83dfe3df233f83dfa3a0d7096f21ca9b0d6d6b8d88b2b4ec1564e;
        keys[7] = 0x4bbbf85ce3377467afe5d46f804f221813b2bb87f24d81f60f1fcdbf7cbf4356;
        keys[8] = 0xdbda1821b80551c9d65939329250298aa3472ba22feea921c0cf5d620ea67b97;
        keys[9] = 0x2a871d0798f97d79848a013d4936a73bf4cc922c825d33c1cf7073dff6d409c6;
    }

    function _isKnownDevKey(uint256 pk) internal pure returns (bool) {
        uint256[10] memory mnemonicKeys = _knownDevKeys();
        for (uint256 i; i < mnemonicKeys.length; ++i) {
            if (pk == mnemonicKeys[i]) return true;
        }
        // Reject legacy offset keys from earlier script drafts too.
        if (pk >= ANVIL0 && pk < ANVIL0 + 20) return true;
        return false;
    }

    function _isKnownDevAddress(address who) internal pure returns (bool) {
        uint256[10] memory mnemonicKeys = _knownDevKeys();
        for (uint256 i; i < mnemonicKeys.length; ++i) {
            if (who == vm.addr(mnemonicKeys[i])) return true;
        }
        for (uint256 i; i < 20; ++i) {
            if (who == vm.addr(ANVIL0 + i)) return true;
        }
        return false;
    }

    function _isLocalChainId(uint256 cid) internal pure returns (bool) {
        return cid == 31337 || cid == 1337;
    }

    function _strEq(string memory a, string memory b) internal pure returns (bool) {
        return keccak256(bytes(a)) == keccak256(bytes(b));
    }

    function _rejectDeprecatedEnvVars() internal view {
        if (bytes(vm.envOr("SIGNER_KEYS", string(""))).length != 0) {
            revert DeprecatedEnvVar("SIGNER_KEYS", "SIGNER_KEY_0..SIGNER_KEY_4");
        }
        if (bytes(vm.envOr("GUARDIAN_KEYS", string(""))).length != 0) {
            revert DeprecatedEnvVar("GUARDIAN_KEYS", "GUARDIAN_KEY_0..GUARDIAN_KEY_2");
        }
        if (bytes(vm.envOr("CUSTODIANS", string(""))).length != 0) {
            revert DeprecatedEnvVar("CUSTODIANS", "CUSTODIAN");
        }
    }

    function _readDeployMode() internal view returns (string memory mode, bool isLocal) {
        _rejectDeprecatedEnvVars();
        mode = vm.envOr("DEPLOY_MODE", MODE_EXTERNAL);
        if (_strEq(mode, MODE_LOCAL)) {
            if (!_isLocalChainId(block.chainid)) revert LocalModeWrongChainId(block.chainid);
            return (mode, true);
        }
        if (_strEq(mode, MODE_EXTERNAL)) {
            return (mode, false);
        }
        revert InvalidDeployMode(mode);
    }

    function _validateDelay(uint256 rawDelay) internal pure returns (uint32) {
        if (rawDelay < 1 hours || rawDelay > type(uint32).max) {
            revert InvalidDelay(rawDelay);
        }
        // forge-lint: disable-next-line(unsafe-typecast) -- bounded above by type(uint32).max
        return uint32(rawDelay);
    }

    function _stateFile() internal view returns (string memory) {
        return vm.envOr("STATE_FILE", string.concat("./deployments/chain-", vm.toString(block.chainid), ".json"));
    }

    function _isBroadcast() internal view returns (bool) {
        return vm.isContext(VmSafe.ForgeContext.ScriptBroadcast) || vm.isContext(VmSafe.ForgeContext.ScriptResume);
    }

    function _cfg() internal view returns (Cfg memory c) {
        (c.mode, c.isLocal) = _readDeployMode();
        c.signerKeys = new uint256[](5);
        c.guardianKeys = new uint256[](3);
        c.custodians = new address[](1);

        if (c.isLocal) {
            c.deployerKey = vm.envOr("DEPLOYER_KEY", ANVIL0);
            for (uint256 i; i < 5; ++i) {
                c.signerKeys[i] = vm.envOr(string.concat("SIGNER_KEY_", vm.toString(i)), ANVIL0 + 1 + i);
            }
            for (uint256 i; i < 3; ++i) {
                c.guardianKeys[i] = vm.envOr(string.concat("GUARDIAN_KEY_", vm.toString(i)), ANVIL0 + 6 + i);
            }
            c.relayer = vm.envOr("RELAYER", vm.addr(ANVIL0 + 9));
            c.custodians[0] = vm.envOr("CUSTODIAN", vm.addr(c.deployerKey));
            c.demoUser = vm.envOr("DEMO_USER", vm.addr(ANVIL0 + 10));
            c.delay = _validateDelay(vm.envOr("DELAY_SECONDS", uint256(1 hours)));
        } else {
            // External mode: fail closed on any missing env var and reject known public Anvil keys/addresses.
            c.deployerKey = vm.envUint("DEPLOYER_KEY");
            for (uint256 i; i < 5; ++i) {
                c.signerKeys[i] = vm.envUint(string.concat("SIGNER_KEY_", vm.toString(i)));
            }
            for (uint256 i; i < 3; ++i) {
                c.guardianKeys[i] = vm.envUint(string.concat("GUARDIAN_KEY_", vm.toString(i)));
            }
            c.relayer = vm.envAddress("RELAYER");
            c.custodians[0] = vm.envAddress("CUSTODIAN");
            c.demoUser = vm.envAddress("DEMO_USER");
            c.delay = _validateDelay(vm.envUint("DELAY_SECONDS"));
        }

        _validateKey(c.deployerKey, "DEPLOYER_KEY", c.isLocal);
        address deployer = vm.addr(c.deployerKey);
        if (deployer == address(0)) revert ZeroAddressConfig("DEPLOYER_KEY");
        if (c.relayer == address(0)) revert ZeroAddressConfig("RELAYER");
        if (c.custodians[0] == address(0)) revert ZeroAddressConfig("CUSTODIAN");
        if (c.demoUser == address(0)) revert ZeroAddressConfig("DEMO_USER");
        if (c.demoUser == deployer) revert DemoUserEqualsDeployer(c.demoUser);

        if (!c.isLocal) {
            if (_isKnownDevAddress(c.relayer)) revert UnsafeDevAddressInExternalMode("RELAYER", c.relayer);
            if (_isKnownDevAddress(c.custodians[0])) revert UnsafeDevAddressInExternalMode("CUSTODIAN", c.custodians[0]);
            if (_isKnownDevAddress(c.demoUser)) revert UnsafeDevAddressInExternalMode("DEMO_USER", c.demoUser);
        }

        address[] memory signers = new address[](5);
        for (uint256 i; i < 5; ++i) {
            string memory label = string.concat("SIGNER_KEY_", vm.toString(i));
            _validateKey(c.signerKeys[i], label, c.isLocal);
            signers[i] = vm.addr(c.signerKeys[i]);
            if (signers[i] == address(0)) revert ZeroAddressConfig(label);
            for (uint256 j; j < i; ++j) {
                if (signers[i] == signers[j]) revert DuplicateSigner(signers[i]);
            }
        }
        address[] memory guardians = new address[](3);
        for (uint256 i; i < 3; ++i) {
            string memory label = string.concat("GUARDIAN_KEY_", vm.toString(i));
            _validateKey(c.guardianKeys[i], label, c.isLocal);
            guardians[i] = vm.addr(c.guardianKeys[i]);
            if (guardians[i] == address(0)) revert ZeroAddressConfig(label);
            for (uint256 j; j < i; ++j) {
                if (guardians[i] == guardians[j]) revert DuplicateGuardian(guardians[i]);
            }
            for (uint256 j; j < 5; ++j) {
                if (guardians[i] == signers[j]) revert SignerGuardianOverlap(guardians[i]);
            }
        }
    }

    function _validateKey(uint256 pk, string memory name, bool isLocal) internal pure {
        if (pk == 0) revert ZeroPrivateKey(name);
        if (!isLocal && _isKnownDevKey(pk)) revert UnsafeDevKeyInExternalMode(name);
    }

    function _executorKey(bool isLocal) internal view returns (uint256 pk) {
        if (isLocal) {
            uint256 fallbackKey = vm.envOr("DEPLOYER_KEY", ANVIL0);
            pk = vm.envOr("EXECUTOR_KEY", fallbackKey);
            _validateKey(pk, "EXECUTOR_KEY", true);
        } else {
            uint256 envExec = vm.envOr("EXECUTOR_KEY", uint256(0));
            if (envExec != 0) {
                pk = envExec;
                _validateKey(pk, "EXECUTOR_KEY", false);
            } else {
                pk = vm.envUint("DEPLOYER_KEY");
                _validateKey(pk, "DEPLOYER_KEY", false);
            }
        }
    }

    // ------------------------------------------------------------ JSON state persistence & verification
    function _loadState(string memory stateFile) internal view returns (State memory st) {
        if (!vm.exists(stateFile)) revert MissingStateFile(stateFile);
        string memory json = vm.readFile(stateFile);
        uint256 schema = vm.parseJsonUint(json, ".schemaVersion");
        if (schema != STATE_SCHEMA_VERSION) revert StateInconsistent("unexpected schemaVersion");
        st.deployMode = vm.parseJsonString(json, ".deployMode");
        st.chainId = vm.parseJsonUint(json, ".chainId");
        st.phase = vm.parseJsonString(json, ".phase");
        st.delay = _validateDelay(vm.parseJsonUint(json, ".delay"));
        st.authority = vm.parseJsonAddress(json, ".authority");
        st.token = vm.parseJsonAddress(json, ".token");
        st.bridge = vm.parseJsonAddress(json, ".bridge");
        st.deployer = vm.parseJsonAddress(json, ".deployer");
        st.custodian = vm.parseJsonAddress(json, ".custodian");
        st.relayer = vm.parseJsonAddress(json, ".relayer");
        st.demoUser = vm.parseJsonAddress(json, ".demoUser");
        st.holdId = vm.parseJsonBytes32(json, ".holdId");
        st.evidenceHash = vm.parseJsonBytes32(json, ".evidenceHash");
        st.setLimits = _parseQueuedRecord(json, ".setLimits");
        st.releaseHold = _parseQueuedRecord(json, ".releaseHold");
    }

    function _parseQueuedRecord(string memory json, string memory prefix) internal pure returns (QueuedRecord memory q) {
        q.id = vm.parseJsonBytes32(json, string.concat(prefix, ".id"));
        q.target = vm.parseJsonAddress(json, string.concat(prefix, ".target"));
        q.data = vm.parseJsonBytes(json, string.concat(prefix, ".data"));
        q.evidenceHash = vm.parseJsonBytes32(json, string.concat(prefix, ".evidenceHash"));
        q.nonce = vm.parseJsonUint(json, string.concat(prefix, ".nonce"));
        q.deadline = vm.parseJsonUint(json, string.concat(prefix, ".deadline"));
        q.estimatedEta = vm.parseJsonUint(json, string.concat(prefix, ".estimatedEta"));
        q.estimatedExpiresAt = vm.parseJsonUint(json, string.concat(prefix, ".estimatedExpiresAt"));
        q.executed = vm.parseJsonBool(json, string.concat(prefix, ".executed"));
    }

    function _validateStateOnChain(State memory st)
        internal
        view
        returns (TieredAuthority a, BridgedEnforcedToken t, XChainAdapter bridge)
    {
        if (st.chainId != block.chainid) revert StateChainMismatch(st.chainId, block.chainid);
        if (st.authority == address(0) || st.authority.code.length == 0) {
            revert StateContractMissing("authority", st.authority);
        }
        if (st.token == address(0) || st.token.code.length == 0) {
            revert StateContractMissing("token", st.token);
        }
        if (st.bridge == address(0) || st.bridge.code.length == 0) {
            revert StateContractMissing("bridge", st.bridge);
        }
        a = TieredAuthority(st.authority);
        t = BridgedEnforcedToken(st.token);
        bridge = XChainAdapter(st.bridge);
        if (t.authority() != address(a)) revert StateInconsistent("token.authority mismatch");
        if (a.token() != address(t)) revert StateInconsistent("authority.token mismatch");
        if (address(bridge.token()) != address(t)) revert StateInconsistent("bridge.token mismatch");
        if (t.minter() != st.deployer) revert StateInconsistent("token.minter mismatch");
        if (!t.isCustody(st.custodian)) revert StateInconsistent("custodian not configured on token");

        _validateQueuedId("setLimits", a, st.setLimits);
        _validateQueuedId("releaseHold", a, st.releaseHold);
    }

    function _validateQueuedId(string memory name, TieredAuthority a, QueuedRecord memory q) internal view {
        if (q.target == address(0)) return;
        bytes32 expectedId = a.digest(q.target, q.data, q.evidenceHash, q.nonce, q.deadline);
        if (expectedId != q.id) revert StateActionIdMismatch(name, q.id, expectedId);
    }

    function _writeState(string memory stateFile, State memory st) internal {
        vm.createDir("./deployments", true);
        string memory part1 = string.concat(
            "{\n",
            '  "schemaVersion": ', vm.toString(STATE_SCHEMA_VERSION), ",\n",
            '  "deployMode": "', st.deployMode, '",\n',
            '  "chainId": ', vm.toString(st.chainId), ",\n",
            '  "phase": "', st.phase, '",\n',
            '  "delay": ', vm.toString(st.delay), ",\n",
            '  "grace": ', vm.toString(TieredAuthority(st.authority).GRACE()), ",\n"
        );
        string memory part2 = string.concat(
            '  "authority": "', vm.toString(st.authority), '",\n',
            '  "token": "', vm.toString(st.token), '",\n',
            '  "bridge": "', vm.toString(st.bridge), '",\n',
            '  "deployer": "', vm.toString(st.deployer), '",\n',
            '  "custodian": "', vm.toString(st.custodian), '",\n',
            '  "relayer": "', vm.toString(st.relayer), '",\n',
            '  "demoUser": "', vm.toString(st.demoUser), '",\n',
            '  "holdId": "', vm.toString(st.holdId), '",\n',
            '  "evidenceHash": "', vm.toString(st.evidenceHash), '",\n'
        );
        string memory part3 = string.concat(
            '  "setLimits": ', _queuedJson(st.setLimits), ",\n",
            '  "releaseHold": ', _queuedJson(st.releaseHold), "\n",
            "}\n"
        );
        vm.writeFile(stateFile, string.concat(part1, part2, part3));
    }

    function _queuedJson(QueuedRecord memory q) internal pure returns (string memory) {
        return string.concat(
            "{\n",
            '    "id": "', vm.toString(q.id), '",\n',
            '    "target": "', vm.toString(q.target), '",\n',
            '    "data": "', vm.toString(q.data), '",\n',
            '    "evidenceHash": "', vm.toString(q.evidenceHash), '",\n',
            '    "nonce": ', vm.toString(q.nonce), ",\n",
            '    "deadline": ', vm.toString(q.deadline), ",\n",
            '    "estimatedEta": ', vm.toString(q.estimatedEta), ",\n",
            '    "estimatedExpiresAt": ', vm.toString(q.estimatedExpiresAt), ",\n",
            '    "executed": ', q.executed ? "true" : "false", "\n",
            "  }"
        );
    }

    // ------------------------------------------------------------ EIP-712 signing helpers (real ECDSA)
    function _sign(bytes32 d, uint256[] memory pks) internal pure returns (bytes memory sigs) {
        address[] memory ad = new address[](pks.length);
        for (uint256 i; i < pks.length; ++i) ad[i] = vm.addr(pks[i]);
        for (uint256 i = 1; i < pks.length; ++i) {
            for (uint256 j = i; j > 0 && ad[j] < ad[j - 1]; --j) {
                (ad[j], ad[j - 1]) = (ad[j - 1], ad[j]);
                (pks[j], pks[j - 1]) = (pks[j - 1], pks[j]);
            }
        }
        for (uint256 i; i < pks.length; ++i) {
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(pks[i], d);
            sigs = bytes.concat(sigs, abi.encodePacked(r, s, v));
        }
    }

    function _fastKeys(Cfg memory c) internal pure returns (uint256[] memory k) {
        k = new uint256[](2);
        (k[0], k[1]) = (c.signerKeys[0], c.signerKeys[3]); // roles 0 and 1
    }

    function _slowKeys(Cfg memory c) internal pure returns (uint256[] memory k) {
        k = new uint256[](3);
        (k[0], k[1], k[2]) = (c.signerKeys[0], c.signerKeys[1], c.signerKeys[3]); // roles 0, 0, 1 -> two roles
    }

    function _fast(Cfg memory c, TieredAuthority a, address target, bytes memory data) internal {
        uint256 dl = block.timestamp + 1 hours;
        bytes32 d = a.fastDigest(target, data, EV, a.fastNonce(), dl);
        vm.startBroadcast(c.deployerKey);
        a.execute(target, data, EV, dl, _sign(d, _fastKeys(c)));
        vm.stopBroadcast();
    }

    function _queueSlow(Cfg memory c, TieredAuthority a, address target, bytes memory data)
        internal
        returns (QueuedRecord memory rec)
    {
        uint256 n = a.slowNonce();
        uint256 dl = block.timestamp + 1 hours;
        bytes memory sigs;
        {
            bytes32 d = a.digest(target, data, EV, n, dl);
            sigs = _sign(d, _slowKeys(c));
        }
        vm.startBroadcast(c.deployerKey);
        bytes32 id = a.queue(target, data, EV, dl, sigs);
        vm.stopBroadcast();
        uint256 estEta = a.eta(id);
        rec.id = id;
        rec.target = target;
        rec.data = data;
        rec.evidenceHash = EV;
        rec.nonce = n;
        rec.deadline = dl;
        rec.estimatedEta = estEta;
        rec.estimatedExpiresAt = estEta + a.GRACE();
        rec.executed = false;
    }
}

/// @notice Phase 1: validate config, deploy contracts, bind token, seed demo state, execute fast-tier
///         demonstrations, and queue delayed slow-tier actions (`setLimits` and `releaseHold`).
///         Safe to re-run against an existing state file: validates on-chain state and completes
///         only missing Phase 1 steps without duplicating already-completed operations.
contract DeployInit is DeployBase {
    function run() public {
        Cfg memory c = _cfg();
        address deployer = vm.addr(c.deployerKey);
        string memory stateFile = _stateFile();

        State memory st;
        TieredAuthority a;
        BridgedEnforcedToken t;
        XChainAdapter bridge;

        if (vm.exists(stateFile)) {
            st = _loadState(stateFile);
            if (st.deployer != deployer) revert StateDeployerMismatch(st.deployer, deployer);
            if (st.custodian != c.custodians[0]) revert StateConfigMismatch("custodian");
            if (st.relayer != c.relayer) revert StateConfigMismatch("relayer");
            if (st.demoUser != c.demoUser) revert StateConfigMismatch("demoUser");
            if (st.delay != c.delay) revert StateConfigMismatch("delay");
            (a, t, bridge) = _validateStateOnChain(st);
            console2.log("Resuming Phase 1 from state file:", stateFile);
        } else {
            address[] memory signers = new address[](5);
            uint8[] memory roles = new uint8[](5);
            bytes32[] memory att = new bytes32[](5);
            for (uint256 i; i < 5; ++i) {
                signers[i] = vm.addr(c.signerKeys[i]);
                roles[i] = i < 3 ? 0 : uint8(i - 2);
                att[i] = keccak256(abi.encode("hsm-attestation", signers[i]));
            }
            address[] memory guardians = new address[](3);
            for (uint256 i; i < 3; ++i) guardians[i] = vm.addr(c.guardianKeys[i]);

            TieredAuthority.Policy memory p = TieredAuthority.Policy({
                mR: 2, mI: 3, rolesR: 1, rolesI: 2, gThreshold: 2, delay: c.delay, epoch: 1 days,
                restrictBudget: 50, valueBudget: 1_000_000e6
            });

            vm.startBroadcast(c.deployerKey);
            a = new TieredAuthority(signers, roles, att, guardians, p);
            t = new BridgedEnforcedToken(address(a), c.custodians);
            a.bindToken(address(t));
            bridge = new XChainAdapter(IXERC20(address(t)), c.relayer);
            vm.stopBroadcast();

            st.deployMode = c.mode;
            st.chainId = block.chainid;
            st.phase = "queued";
            st.delay = c.delay;
            st.authority = address(a);
            st.token = address(t);
            st.bridge = address(bridge);
            st.deployer = deployer;
            st.custodian = c.custodians[0];
            st.relayer = c.relayer;
            st.demoUser = c.demoUser;
            st.holdId = DEMO_HOLD_ID;
            st.evidenceHash = EV;
            if (_isBroadcast()) _writeState(stateFile, st);
        }

        // Initial mint (idempotent on resume if already minted)
        if (t.totalSupply() == 0) {
            vm.startBroadcast(c.deployerKey);
            t.mint(c.demoUser, 1_000_000e6);
            t.mint(deployer, 1_000_000e6);
            vm.stopBroadcast();
        }

        // Slow-tier action #0: bridge allow-listing (setLimits reviewed at version 0)
        bool limitsReady = t.mintingMaxLimitOf(address(bridge)) == 1_000_000e6
            && t.burningMaxLimitOf(address(bridge)) == 1_000_000e6;
        if (st.setLimits.target == address(0) || (a.eta(st.setLimits.id) == 0 && !limitsReady)) {
            bytes memory lim =
                abi.encodeCall(BridgedEnforcedToken.setLimits, (address(bridge), 1_000_000e6, 1_000_000e6, 0, EV));
            st.setLimits = _queueSlow(c, a, address(t), lim);
        } else if (limitsReady) {
            st.setLimits.executed = true;
        }

        // Plain transfer (deployer -> demoUser, idempotent check before user is blocked)
        if (t.balanceOf(c.demoUser) == 1_000_000e6 && t.statusOf(c.demoUser) == 0) {
            vm.startBroadcast(c.deployerKey);
            require(t.transfer(c.demoUser, 1e6), "demo transfer failed");
            vm.stopBroadcast();
        }

        // Fast-tier freeze of demoUser
        if (t.statusOf(c.demoUser) != 2) {
            _fast(c, a, address(t), abi.encodeCall(EnforcedToken.setStatus, (c.demoUser, 2, 0, EV)));
        }

        // Fast-tier hold on deployer
        (address hAcct, uint96 hAmt) = t.holds(DEMO_HOLD_ID);
        if (hAcct == address(0)) {
            _fast(c, a, address(t), abi.encodeCall(EnforcedToken.placeHold, (DEMO_HOLD_ID, deployer, 1e6, EV)));
        }

        // Slow-tier action #1: release of that hold
        (hAcct, hAmt) = t.holds(DEMO_HOLD_ID);
        bool holdReleased = (hAcct == deployer && hAmt == 0);
        if (st.releaseHold.target == address(0) || (a.eta(st.releaseHold.id) == 0 && !holdReleased)) {
            st.releaseHold = _queueSlow(c, a, address(t), abi.encodeCall(EnforcedToken.releaseHold, (DEMO_HOLD_ID, EV)));
        } else if (holdReleased) {
            st.releaseHold.executed = true;
        }

        if (st.setLimits.executed && st.releaseHold.executed) {
            st.phase = "executed";
        } else {
            st.phase = "queued";
        }

        console2.log("TieredAuthority:", address(a));
        console2.log("BridgedEnforcedToken:", address(t));
        console2.log("XChainAdapter:", address(bridge));
        console2.log("deployer:", deployer);
        console2.log("chainId:", block.chainid);
        console2.log("fastNonce / slowNonce:", a.fastNonce(), a.slowNonce());
        console2.log("setLimits ETA:", a.eta(st.setLimits.id));
        console2.log("releaseHold ETA:", a.eta(st.releaseHold.id));

        if (_isBroadcast()) {
            _writeState(stateFile, st);
            console2.log("Persisted deployment state:", stateFile);
        } else {
            console2.log("DRY-RUN ONLY: no transactions broadcast and no deployment state persisted.");
        }
    }
}

/// @notice Backwards-compatible alias for Phase 1 (`DeployInit`).
contract Deploy is DeployInit {}

/// @notice Phase 2: validate persisted state against on-chain state and execute eligible queued
///         slow-tier actions (`setLimits` and `releaseHold`) once `block.timestamp >= eta`.
///         Prevents premature broadcast (`ActionTooEarly`) and expired submission (`ActionExpired`),
///         and skips already-executed actions idempotently.
contract DeployExecute is DeployBase {
    function run() public {
        (, bool isLocal) = _readDeployMode();
        uint256 execKey = _executorKey(isLocal);
        string memory stateFile = _stateFile();
        State memory st = _loadState(stateFile);
        (TieredAuthority a, BridgedEnforcedToken t, XChainAdapter bridge) = _validateStateOnChain(st);

        bool limitsDone = t.mintingMaxLimitOf(address(bridge)) == 1_000_000e6
            && t.burningMaxLimitOf(address(bridge)) == 1_000_000e6;
        (address hAcct, uint96 hAmt) = t.holds(st.holdId);
        bool releaseDone = (hAcct == st.deployer && hAmt == 0);

        st.setLimits.executed = _executeIfReady("setLimits", execKey, a, st.setLimits, limitsDone);
        st.releaseHold.executed = _executeIfReady("releaseHold", execKey, a, st.releaseHold, releaseDone);

        if (st.setLimits.executed && st.releaseHold.executed) {
            st.phase = "executed";
        }

        console2.log("Phase 2 complete. phase:", st.phase);
        console2.log("bridge mint/burn max:", t.mintingMaxLimitOf(address(bridge)), t.burningMaxLimitOf(address(bridge)));
        console2.log("deployer held after release:", t.heldOf(st.deployer));
        console2.log("logCount:", t.logCount());
        console2.log("fastNonce / slowNonce:", a.fastNonce(), a.slowNonce());

        if (_isBroadcast()) {
            _writeState(stateFile, st);
            console2.log("Updated deployment state:", stateFile);
        } else {
            console2.log("DRY-RUN ONLY: deployment state file not modified.");
        }
    }

    function _executeIfReady(
        string memory name,
        uint256 execKey,
        TieredAuthority a,
        QueuedRecord memory q,
        bool postconditionSatisfied
    ) internal returns (bool) {
        uint256 when = a.eta(q.id);
        if (when == 0) {
            if (postconditionSatisfied) {
                console2.log(string.concat(name, " already executed on-chain; skipping."));
                return true;
            }
            revert QueuedActionNotFoundOrCancelled(name, q.id);
        }
        if (block.timestamp < when) {
            revert ActionTooEarly(name, block.timestamp, when, when - block.timestamp);
        }
        uint256 exp = when + a.GRACE();
        if (block.timestamp > exp) {
            revert ActionExpired(name, block.timestamp, exp);
        }
        vm.startBroadcast(execKey);
        a.executeQueued(q.target, q.data, q.evidenceHash, q.nonce, q.deadline);
        vm.stopBroadcast();
        return true;
    }
}

/// @notice Phase 3: read-only verification of the completed deployment and demonstration state.
contract DeployVerify is DeployBase {
    function run() public view {
        string memory stateFile = _stateFile();
        State memory st = _loadState(stateFile);
        (TieredAuthority a, BridgedEnforcedToken t, XChainAdapter bridge) = _validateStateOnChain(st);

        require(a.signerCount() == 5, "signerCount != 5");
        require(a.distinctRoles() == 3, "distinctRoles != 3");
        require(a.guardianCount() == 3, "guardianCount != 3");
        (,,,,, uint32 delay,,,) = a.policy();
        require(delay == st.delay, "policy delay mismatch");

        require(t.totalSupply() == 2_000_000e6, "totalSupply mismatch");
        require(t.balanceOf(st.demoUser) == 1_000_001e6, "demoUser balance mismatch");
        require(t.balanceOf(st.deployer) == 999_999e6, "deployer balance mismatch");
        require(t.statusOf(st.demoUser) == 2, "demoUser not BLOCKED");
        require(t.heldOf(st.deployer) == 0, "deployer held != 0");
        (address hAcct, uint96 hAmt) = t.holds(st.holdId);
        require(hAcct == st.deployer && hAmt == 0, "hold tombstone mismatch");
        require(t.isCustody(st.custodian), "custodian not set");

        require(t.mintingMaxLimitOf(address(bridge)) == 1_000_000e6, "minting limit not executed");
        require(t.burningMaxLimitOf(address(bridge)) == 1_000_000e6, "burning limit not executed");
        require(a.eta(st.setLimits.id) == 0, "setLimits still queued");
        require(a.eta(st.releaseHold.id) == 0, "releaseHold still queued");
        require(a.fastNonce() == 2, "fastNonce != 2");
        require(a.slowNonce() == 2, "slowNonce != 2");
        require(t.logCount() == 4, "logCount != 4");
        require(t.logHead() != bytes32(0), "logHead zero");

        console2.log("DeployVerify PASS on chainId:", block.chainid);
        console2.log("authority:", address(a));
        console2.log("token:", address(t));
        console2.log("bridge:", address(bridge));
        console2.log("logCount / fastNonce / slowNonce:", t.logCount(), a.fastNonce(), a.slowNonce());
    }
}
