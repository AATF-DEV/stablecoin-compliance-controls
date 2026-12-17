// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {EnforcedToken} from "../src/EnforcedToken.sol";
import {BridgedEnforcedToken} from "../src/BridgedEnforcedToken.sol";
import {TieredAuthority} from "../src/TieredAuthority.sol";
import {XChainAdapter, IXERC20} from "../src/XChainAdapter.sol";

/// Handler-driven end-to-end stateful fuzzing of the UNMODIFIED tiered authority + bridged token +
/// bridge adapter, over REAL EIP-712/ECDSA signatures (vm.sign — no _recover/fakeRec abstraction).
/// The handler is not the authority: it holds the signer/guardian keys and signs every fast-tier
/// execute, slow-tier queue and guardian cancel, interleaving them with user transfers, bridge
/// mint/burn, hold-id reuse attempts, overlapping restrictions/sanctions and vm.warp epochs.
/// Ghost state mirrors the compliance bookkeeping so the invariants catch any cross-transaction
/// drift (hold precedence, spendable safety, freeze/restriction safety, supply conservation, log
/// completeness, nonce isolation, and zero stale-permissive / cross-account hold overwrites).
contract TieredHandler is Test {
    TieredAuthority public a;
    BridgedEnforcedToken public t;
    XChainAdapter public bridge;

    bytes32 constant EV = keccak256("case-2026-017");
    uint32 constant DELAY = 2 days;
    uint32 constant EPOCH = 1 days;
    uint32 constant RESTRICT_BUDGET = 50;
    uint256 constant GRACE = 14 days;
    uint256 constant CHAIN = 10;
    address relayer = address(0xBEEF);

    uint256[5] spk; // signers: roles 0,0,0,1,2
    uint256[3] gpk; // guardians
    address[] public actors;

    // restriction-source bits (mirror EnforcedToken)
    uint8 internal constant SANCTIONED = 1;
    uint8 internal constant CASE_BLOCKED = 2;
    uint8 internal constant CASE_FROZEN = 4;
    uint8 internal constant STATUS_FROZEN = 8;
    uint8 internal constant STATUS_BLOCKED = 16;

    struct Queued {
        bytes data;
        uint256 n; // slowNonce at queue time
        uint256 dl; // signing deadline
        uint256 eta; // earliest execution time
        bytes32 id; // queued action id
        uint8 kind; // log action tag applied on execution
        bytes32 params; // log paramsHash
        address acct; // affected account
        uint96 amt; // fixed calldata amount (seize/burn)
        uint24 ver; // statusVersion bound at queue time (permissive actions)
        bool done; // executed or permanently rejected
    }
    Queued[] public queue;
    mapping(uint256 => address) public queuedDest;
    mapping(uint256 => bytes32) public queuedTargetId;
    mapping(uint256 => bool) public queuedCancelled;

    // ghosts
    mapping(address => uint256) public ghostHeld;
    mapping(address => uint8) public ghostFlags;
    mapping(address => uint24) public ghostVer;
    mapping(address => uint32) public ghostFC;
    mapping(address => uint32) public ghostBC;
    mapping(bytes32 => address) public holdOwner;
    mapping(bytes32 => uint96) public ghostHoldAmt;
    mapping(bytes32 => bool) public holdEver;
    mapping(bytes32 => address) public restrictOwner;
    mapping(bytes32 => uint8) public restrictLevel;
    mapping(bytes32 => bool) public restrictEver;
    mapping(bytes32 => bool) public restrictActive;
    uint256 public ghostMinted;
    uint256 public ghostBurned;
    uint256 public ghostActions;
    bytes32 public ghostHead;
    uint256 public ghostFastNonce;
    uint256 public ghostSlowNonce;
    uint64 public ghostEpochIndex;
    uint32 public ghostEpochRestricted;
    bool public frozenOutflowViolation;
    bool public unbackedDebitViolation;
    bool public holdReuseViolation;
    bool public stalePermissiveViolation;
    bool public holdOwnerViolation;
    bool public unexpectedRejectionViolation;
    uint256 public unexpectedRejectionCount;
    uint256 public expectedRejectionCount;
    uint256 public fastStatusSucceeded;
    uint256 public fastBlockSucceeded;
    uint256 public fastHoldSucceeded;
    uint256 public fastRestrictSucceeded;
    uint256 public slowQueueSucceeded;
    uint256 public slowExecuteSucceeded;
    uint256 public cancelSucceeded;

    bytes32[] public holdIds;
    bytes32[] public restrictIds;

    constructor() {
        for (uint256 i; i < 5; ++i) {
            spk[i] = 0x5000 + i;
            actors.push(address(uint160(0x1000 + i)));
        }
        for (uint256 i; i < 3; ++i) gpk[i] = 0x6000 + i;
        address[] memory s = new address[](5);
        uint8[] memory roles = new uint8[](5);
        bytes32[] memory att = new bytes32[](5);
        for (uint256 i; i < 5; ++i) {
            s[i] = vm.addr(spk[i]);
            roles[i] = i < 3 ? 0 : uint8(i - 2);
            att[i] = keccak256(abi.encode("hsm-attestation", i));
        }
        address[] memory g = new address[](3);
        for (uint256 i; i < 3; ++i) g[i] = vm.addr(gpk[i]);
        a = new TieredAuthority(
            s, roles, att, g,
            TieredAuthority.Policy({
                mR: 2, mI: 3, rolesR: 1, rolesI: 2, gThreshold: 2, delay: DELAY, epoch: EPOCH,
                restrictBudget: RESTRICT_BUDGET, valueBudget: type(uint96).max
            })
        );
        t = new BridgedEnforcedToken(address(a), actors); // every actor may receive a seizure
        a.bindToken(address(t));
        bridge = new XChainAdapter(IXERC20(address(t)), relayer);
        for (uint256 i; i < 5; ++i) {
            t.mint(actors[i], 1_000_000e6);
            ghostMinted += 1_000_000e6;
            vm.prank(actors[i]);
            t.approve(address(bridge), type(uint256).max);
        }
        // allow-list the bridge through a real slow-tier ceremony (raise reviewed at version 0)
        bytes memory lim = abi.encodeCall(BridgedEnforcedToken.setLimits, (address(bridge), 1_000_000e6, 1_000_000e6, 0, EV));
        uint256 idx = _queueSlow(
            lim, 7, keccak256(abi.encode(address(bridge), uint256(1_000_000e6), uint256(1_000_000e6))),
            address(0), 0, 0
        );
        vm.warp(block.timestamp + DELAY);
        _execute(idx);
    }

    // ------------------------------------------------------------ signing (real ECDSA)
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

    function _fastKeys() internal view returns (uint256[] memory k) {
        k = new uint256[](2);
        (k[0], k[1]) = (spk[0], spk[3]); // roles 0 and 1
    }

    function _slowKeys() internal view returns (uint256[] memory k) {
        k = new uint256[](3);
        (k[0], k[1], k[2]) = (spk[0], spk[1], spk[3]); // roles 0,0,1 -> two roles
    }

    function _actor(uint256 s) internal view returns (address) {
        return actors[s % actors.length];
    }

    function _logged(uint8 action, bytes32 paramsHash) internal {
        ghostHead = keccak256(abi.encode(ghostHead, ghostActions, action, paramsHash, EV));
        ghostActions++;
    }

    function _ghostStatus(address ac) internal view returns (uint8) {
        uint8 fl = ghostFlags[ac];
        if ((fl & (SANCTIONED | CASE_BLOCKED | STATUS_BLOCKED)) != 0) return 2;
        return fl != 0 ? 1 : 0;
    }

    function _ghostRestrictHeadroom(uint256 w) internal view returns (bool) {
        uint64 e = uint64(block.timestamp / EPOCH);
        uint256 used = (ghostEpochIndex == e) ? ghostEpochRestricted : 0;
        return used + w <= RESTRICT_BUDGET;
    }

    function _ghostSpendEpoch(uint32 w) internal {
        uint64 e = uint64(block.timestamp / EPOCH);
        if (ghostEpochIndex != e) {
            ghostEpochIndex = e;
            ghostEpochRestricted = 0;
        }
        ghostEpochRestricted += w;
    }

    /// Sign and execute a fast-tier action; on success consume one fast nonce (never the slow one).
    function _fastExec(bytes memory data) internal returns (bool ok) {
        uint256 dl = block.timestamp + 1 hours;
        bytes32 d = a.fastDigest(address(t), data, EV, a.fastNonce(), dl);
        try a.execute(address(t), data, EV, dl, _sign(d, _fastKeys())) {
            ghostFastNonce++;
            return true;
        } catch {}
        return false;
    }

    /// Sign and queue a slow-tier action; on success consume one slow nonce (never the fast one).
    function _queueSlow(bytes memory data, uint8 kind, bytes32 params, address acct, uint96 amt, uint24 ver)
        internal
        returns (uint256 idx)
    {
        uint256 n = a.slowNonce();
        uint256 dl = block.timestamp + 1 hours;
        bytes memory sigs;
        {
            bytes32 d = a.digest(address(t), data, EV, n, dl);
            sigs = _sign(d, _slowKeys());
        }
        bool eligible = ghostSlowNonce < type(uint128).max;
        try a.queue(address(t), data, EV, dl, sigs) returns (bytes32 id) {
            ghostSlowNonce++;
            slowQueueSucceeded++;
            queue.push(Queued(data, n, dl, block.timestamp + DELAY, id, kind, params, acct, amt, ver, false));
            return queue.length - 1;
        } catch {
            if (eligible) {
                unexpectedRejectionViolation = true;
                unexpectedRejectionCount++;
            } else {
                expectedRejectionCount++;
            }
        }
        return type(uint256).max;
    }

    function _isQueuedEligible(uint256 idx, Queued storage q) internal view returns (bool) {
        if (queuedCancelled[idx] || block.timestamp > q.eta + GRACE) return false;
        bytes32 targetId = queuedTargetId[idx];
        if (q.kind == 3) return ghostHoldAmt[targetId] != 0;
        if (q.kind == 4) return ghostHoldAmt[targetId] >= q.amt && _ghostStatus(queuedDest[idx]) != 2;
        if (q.kind == 5) return ghostHoldAmt[targetId] >= q.amt;
        if (q.kind == 10) return restrictActive[targetId] && ghostVer[q.acct] == q.ver;
        if (q.kind == 11) return ghostVer[q.acct] == q.ver && (ghostFlags[q.acct] & SANCTIONED) != 0;
        if (q.kind == 1) return ghostVer[q.acct] == q.ver;
        return q.kind == 7;
    }

    /// Execute a queued action once its delay has passed; apply ghost effects only on success.
    function _execute(uint256 idx) internal {
        if (idx >= queue.length) return;
        Queued storage q = queue[idx];
        if (q.done) return;
        if (block.timestamp < q.eta) vm.warp(q.eta);
        bool eligible = _isQueuedEligible(idx, q);
        uint24 preVer = q.acct == address(0) ? 0 : t.statusVersionOf(q.acct);
        uint256 heldBefore = q.acct == address(0) ? 0 : t.heldOf(q.acct);
        try a.executeQueued(address(t), q.data, EV, q.n, q.dl) {
            q.done = true;
            slowExecuteSucceeded++;
            _ghostSpendEpoch(0);
            _applyExecuted(idx, q, preVer, heldBefore);
        } catch {
            q.done = true; // stale / unknown / exceeded / cancelled: permanently rejected, no ghost effect
            if (eligible) {
                unexpectedRejectionViolation = true;
                unexpectedRejectionCount++;
            } else {
                expectedRejectionCount++;
            }
        }
    }

    function _applyExecuted(uint256 idx, Queued storage q, uint24 preVer, uint256 heldBefore) internal {
        address ac = q.acct;
        if (q.kind == 3) {
            // releaseHold releases the hold's full current amount (the record is zeroed afterwards,
            // so measure the effect as the change in the account's held balance)
            ghostHeld[ac] -= heldBefore - t.heldOf(ac);
            ghostHoldAmt[queuedTargetId[idx]] = 0;
        } else if (q.kind == 4 || q.kind == 5) {
            // seize / burnFromHold: fixed calldata amount
            ghostHeld[ac] -= q.amt;
            ghostHoldAmt[queuedTargetId[idx]] -= q.amt;
            if (heldBefore - t.heldOf(ac) != q.amt) unbackedDebitViolation = true;
            if (q.kind == 5) ghostBurned += q.amt;
        } else if (q.kind == 10) {
            // liftRestriction: decrement its own counter, clear the flag only at zero
            bytes32 rid = _idFromData(q.data);
            restrictActive[rid] = false;
            uint8 lvl = restrictLevel[rid];
            if (lvl == 1) {
                ghostFC[ac]--;
                if (ghostFC[ac] == 0) ghostFlags[ac] &= ~CASE_FROZEN;
            } else {
                ghostBC[ac]--;
                if (ghostBC[ac] == 0) ghostFlags[ac] &= ~CASE_BLOCKED;
            }
            ghostVer[ac]++;
        } else if (q.kind == 11) {
            // unblockSanctions: clear only the SANCTIONED bit
            ghostFlags[ac] &= ~SANCTIONED;
            ghostVer[ac]++;
        } else if (q.kind == 1) {
            // permissive scalar setStatus (loosening): clear scalar bits
            uint8 nf = ghostFlags[ac] & ~(STATUS_FROZEN | STATUS_BLOCKED);
            if (nf != ghostFlags[ac]) {
                ghostFlags[ac] = nf;
                ghostVer[ac]++;
            }
        }
        // a permissive action that succeeded must have carried the then-current version
        if ((q.kind == 10 || q.kind == 11 || q.kind == 1) && ac != address(0) && preVer != q.ver) {
            stalePermissiveViolation = true;
        }
        _logged(q.kind, q.params);
    }

    function _idFromData(bytes memory data) internal pure returns (bytes32 id) {
        // first argument of releaseHold/liftRestriction/seize/burnFromHold is the bytes32 id
        assembly {
            id := mload(add(data, 36))
        }
    }

    // ------------------------------------------------------------ user actions
    function transfer(uint256 fs, uint256 ts, uint256 amt) external {
        address from = _actor(fs);
        address to = _actor(ts);
        amt = bound(amt, 0, 2_000_000e6);
        uint8 st = t.statusOf(from);
        uint256 before = t.balanceOf(from);
        vm.prank(from);
        try t.transfer(to, amt) {
            if (st != 0 && t.balanceOf(from) < before) frozenOutflowViolation = true;
        } catch {}
    }

    function bridgeSend(uint256 as_, uint256 amt) external {
        address from = _actor(as_);
        amt = bound(amt, 0, 2_000_000e6);
        uint8 st = t.statusOf(from);
        uint256 before = t.balanceOf(from);
        vm.prank(from);
        try bridge.send(from, amt, CHAIN) {
            ghostBurned += amt;
            if (st != 0 && t.balanceOf(from) < before) frozenOutflowViolation = true;
        } catch {}
    }

    function bridgeDeliver(uint256 as_, uint256 amt) external {
        address to = _actor(as_);
        amt = bound(amt, 0, 2_000_000e6);
        vm.prank(relayer);
        try bridge.deliver(to, amt) {
            ghostMinted += amt;
        } catch {}
    }

    // ------------------------------------------------------------ fast-tier compliance
    function _recordFastOutcome(bool eligible, bool ok) internal {
        if (ok) {
            _ghostSpendEpoch(1);
        } else if (eligible) {
            unexpectedRejectionViolation = true;
            unexpectedRejectionCount++;
        } else {
            expectedRejectionCount++;
        }
    }

    function fastStatus(uint256 as_, uint8 s) external {
        address ac = _actor(as_);
        s = uint8(bound(s, 1, 2));
        bool eligible = (s > _ghostStatus(ac)) && _ghostRestrictHeadroom(1) && ghostFastNonce < type(uint128).max
            && uint256(ghostVer[ac]) < type(uint24).max;
        bool ok = _fastExec(abi.encodeCall(EnforcedToken.setStatus, (ac, s, 0, EV)));
        _recordFastOutcome(eligible, ok);
        if (ok) {
            fastStatusSucceeded++;
            uint8 nf = (ghostFlags[ac] & ~(STATUS_FROZEN | STATUS_BLOCKED))
                | (s == 1 ? STATUS_FROZEN : STATUS_BLOCKED);
            if (nf != ghostFlags[ac]) {
                ghostFlags[ac] = nf;
                ghostVer[ac]++;
            }
            _logged(1, keccak256(abi.encode(ac, s)));
        }
    }

    function fastBlock(uint256 as_) external {
        address ac = _actor(as_);
        address[] memory xs = new address[](1);
        xs[0] = ac;
        bool eligible = _ghostRestrictHeadroom(1) && ghostFastNonce < type(uint128).max
            && uint256(ghostVer[ac]) < type(uint24).max;
        bool ok = _fastExec(abi.encodeCall(EnforcedToken.blockBatch, (xs, EV)));
        _recordFastOutcome(eligible, ok);
        if (ok) {
            fastBlockSucceeded++;
            ghostFlags[ac] |= SANCTIONED;
            ghostVer[ac]++;
            _logged(6, keccak256(abi.encodePacked(xs)));
        }
    }

    function fastHold(uint256 as_, uint96 amt, uint256 salt) external {
        address ac = _actor(as_);
        salt = bound(salt, 0, 29); // small id space: actively re-attempt used ids (R2-1)
        bytes32 id = keccak256(abi.encode(salt));
        uint256 spendable = t.spendableOf(ac);
        if (spendable == 0) return;
        amt = uint96(bound(amt, 1, spendable));
        bool eligible = !holdEver[id] && _ghostRestrictHeadroom(1) && ghostFastNonce < type(uint128).max;
        bool ok = _fastExec(abi.encodeCall(EnforcedToken.placeHold, (id, ac, amt, EV)));
        _recordFastOutcome(eligible, ok);
        if (ok) {
            fastHoldSucceeded++;
            if (holdEver[id]) holdReuseViolation = true;
            if (holdOwner[id] != address(0) && holdOwner[id] != ac) holdOwnerViolation = true;
            holdEver[id] = true;
            holdOwner[id] = ac;
            ghostHoldAmt[id] = amt;
            holdIds.push(id);
            ghostHeld[ac] += amt;
            _logged(2, keccak256(abi.encode(id, ac, amt)));
        }
    }

    function fastRestrict(uint256 as_, uint8 level, uint256 salt) external {
        address ac = _actor(as_);
        level = uint8(bound(level, 1, 2));
        salt = bound(salt, 0, 29);
        bytes32 id = keccak256(abi.encode("r", salt));
        bool eligible = !restrictEver[id] && _ghostRestrictHeadroom(1) && ghostFastNonce < type(uint128).max
            && uint256(ghostVer[ac]) < type(uint24).max;
        bool ok = _fastExec(abi.encodeCall(EnforcedToken.placeRestriction, (id, ac, level, EV)));
        _recordFastOutcome(eligible, ok);
        if (ok) {
            fastRestrictSucceeded++;
            restrictEver[id] = true;
            restrictActive[id] = true;
            restrictOwner[id] = ac;
            restrictLevel[id] = level;
            restrictIds.push(id);
            if (level == 1) {
                ghostFC[ac]++;
                ghostFlags[ac] |= CASE_FROZEN;
            } else {
                ghostBC[ac]++;
                ghostFlags[ac] |= CASE_BLOCKED;
            }
            ghostVer[ac]++;
            _logged(9, keccak256(abi.encode(id, ac, level)));
        }
    }

    // ------------------------------------------------------------ slow-tier compliance (queue)
    function slowRelease(uint256 i) external {
        if (holdIds.length == 0) return;
        bytes32 id = holdIds[i % holdIds.length];
        (address ac, uint96 amt) = t.holds(id);
        if (ac == address(0) || amt == 0) return;
        uint256 idx = _queueSlow(abi.encodeCall(EnforcedToken.releaseHold, (id, EV)), 3, keccak256(abi.encode(id)), ac, 0, 0);
        if (idx < queue.length) queuedTargetId[idx] = id;
    }

    function slowSeize(uint256 i, uint96 amt, uint256 ds) external {
        if (holdIds.length == 0) return;
        bytes32 id = holdIds[i % holdIds.length];
        (address ac, uint96 h) = t.holds(id);
        if (ac == address(0) || h == 0) return;
        amt = uint96(bound(amt, 1, h));
        address dest = _actor(ds);
        if (t.statusOf(dest) == 2) return;
        uint256 idx = _queueSlow(
            abi.encodeCall(EnforcedToken.seize, (id, amt, dest, EV)), 4, keccak256(abi.encode(id, amt, dest)), ac, amt, 0
        );
        if (idx < queue.length) {
            queuedDest[idx] = dest;
            queuedTargetId[idx] = id;
        }
    }

    function slowBurn(uint256 i, uint96 amt) external {
        if (holdIds.length == 0) return;
        bytes32 id = holdIds[i % holdIds.length];
        (address ac, uint96 h) = t.holds(id);
        if (ac == address(0) || h == 0) return;
        amt = uint96(bound(amt, 1, h));
        uint256 idx = _queueSlow(abi.encodeCall(EnforcedToken.burnFromHold, (id, amt, EV)), 5, keccak256(abi.encode(id, amt)), ac, amt, 0);
        if (idx < queue.length) queuedTargetId[idx] = id;
    }

    function slowLift(uint256 i) external {
        if (restrictIds.length == 0) return;
        bytes32 id = restrictIds[i % restrictIds.length];
        address ac = restrictOwner[id];
        (,, bool active) = t.restrictions(id);
        if (!active) return;
        uint24 v = t.statusVersionOf(ac);
        uint256 idx = _queueSlow(abi.encodeCall(EnforcedToken.liftRestriction, (id, v, EV)), 10, keccak256(abi.encode(id)), ac, 0, v);
        if (idx < queue.length) queuedTargetId[idx] = id;
    }

    function slowDelist(uint256 as_) external {
        address ac = _actor(as_);
        if (t.flagsOf(ac) & SANCTIONED == 0) return;
        uint24 v = t.statusVersionOf(ac);
        _queueSlow(abi.encodeCall(EnforcedToken.unblockSanctions, (ac, v, EV)), 11, keccak256(abi.encode(ac)), ac, 0, v);
    }

    function slowUnfreeze(uint256 as_) external {
        address ac = _actor(as_);
        if (t.statusOf(ac) == 0) return;
        uint24 v = t.statusVersionOf(ac);
        _queueSlow(abi.encodeCall(EnforcedToken.setStatus, (ac, 0, v, EV)), 1, keccak256(abi.encode(ac, uint8(0))), ac, 0, v);
    }

    // ------------------------------------------------------------ queue lifecycle
    function executeQueued(uint256 i) external {
        if (queue.length == 0) return;
        _execute(i % queue.length);
    }

    function cancelQueued(uint256 i) external {
        if (queue.length == 0) return;
        uint256 idx = i % queue.length;
        Queued storage q = queue[idx];
        if (q.done) return;
        bytes32 d = a.cancelDigest(q.id);
        uint256[] memory g = new uint256[](2);
        (g[0], g[1]) = (gpk[0], gpk[1]);
        try a.cancel(q.id, _sign(d, g)) {
            queuedCancelled[idx] = true;
            q.done = true;
            cancelSucceeded++;
        } catch {}
    }

    function warpEpoch(uint256 ts) external {
        vm.warp(block.timestamp + bound(ts, 0, 3 days));
    }

    // ------------------------------------------------------------ views for invariants
    function actorsLength() external view returns (uint256) {
        return actors.length;
    }

    function holdIdsLength() external view returns (uint256) {
        return holdIds.length;
    }

    function holdIdAt(uint256 i) external view returns (bytes32) {
        return holdIds[i];
    }
}

contract TieredInvariants is Test {
    TieredHandler h;
    BridgedEnforcedToken t;
    TieredAuthority a;

    function setUp() public {
        vm.warp(1_800_000_000);
        h = new TieredHandler();
        t = h.t();
        a = h.a();
        targetContract(address(h));
    }

    /// Inv. 1 (hold precedence): seize/burn only ever debit value that was held.
    function invariant_holdPrecedence() public view {
        assertFalse(h.unbackedDebitViolation());
    }

    /// Inv. 2 (spendable safety): held(a) <= balance(a) and equals the ghost-tracked active holds.
    function invariant_heldWithinBalance() public view {
        for (uint256 i; i < h.actorsLength(); ++i) {
            address ac = h.actors(i);
            assertLe(t.heldOf(ac), t.balanceOf(ac));
            assertEq(t.heldOf(ac), h.ghostHeld(ac));
        }
    }

    /// Inv. 3 (freeze safety): no user transfer or bridge-out reduced a non-ACTIVE balance.
    function invariant_freezeSafety() public view {
        assertFalse(h.frozenOutflowViolation());
    }

    /// Restriction safety (R2-2): the on-chain flags, counters and statusVersion equal the ghost
    /// mirror built only from validly executed actions — a stale permissive or wrong-source lift
    /// would desynchronise them.
    function invariant_restrictionState() public view {
        for (uint256 i; i < h.actorsLength(); ++i) {
            address ac = h.actors(i);
            assertEq(t.flagsOf(ac), h.ghostFlags(ac));
            assertEq(t.statusVersionOf(ac), h.ghostVer(ac));
            assertEq(t.freezeCount(ac), h.ghostFC(ac));
            assertEq(t.blockCount(ac), h.ghostBC(ac));
        }
    }

    /// Inv. 4 (supply conservation): supply = minted - burned = sum of balances.
    function invariant_supplyConservation() public view {
        uint256 sum;
        for (uint256 i; i < h.actorsLength(); ++i) sum += t.balanceOf(h.actors(i));
        assertEq(t.totalSupply(), h.ghostMinted() - h.ghostBurned());
        assertEq(t.totalSupply(), sum);
    }

    /// Inv. 6 (log completeness): one chained entry per executed compliance mutation.
    function invariant_logCompleteness() public view {
        assertEq(t.logCount(), h.ghostActions());
        assertEq(t.logHead(), h.ghostHead());
    }

    /// R2-4 (nonce isolation): fastNonce advances only on fast execute, slowNonce only on queue;
    /// neither tier ever consumes the other's nonce.
    function invariant_nonceIsolation() public view {
        assertEq(a.fastNonce(), h.ghostFastNonce());
        assertEq(a.slowNonce(), h.ghostSlowNonce());
    }

    /// R2-1: a hold id is lifetime-unique and never rebound to another account.
    function invariant_holdOwnership() public view {
        assertFalse(h.holdReuseViolation());
        assertFalse(h.holdOwnerViolation());
        for (uint256 i; i < h.holdIdsLength(); ++i) {
            bytes32 id = h.holdIdAt(i);
            (address ac,) = t.holds(id);
            assertEq(ac, h.holdOwner(id)); // permanent tombstone owner, never overwritten
        }
    }

    /// R2-2: no stale permissive action (unfreeze / lift / delist) ever cleared a newer restriction.
    function invariant_noStalePermissive() public view {
        assertFalse(h.stalePermissiveViolation());
    }

    /// M12 availability: no legitimate operation whose independent preconditions hold is unexpectedly
    /// rejected (distinguished from expected rejections such as id reuse, budget cap, or staleness).
    function invariant_noUnexpectedRejection() public view {
        assertFalse(h.unexpectedRejectionViolation());
        assertEq(h.unexpectedRejectionCount(), 0);
    }
}