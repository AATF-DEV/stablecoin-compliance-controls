// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title EnforcedToken
/// @notice Reference enforcement module from the paper (Sections 2.3 and 5).
///   * Account state is packed into ONE storage slot: balance (uint112),
///     aggregate held amount (uint112), restriction flags (uint8) and a
///     statusVersion (uint24). A transfer therefore reads the compliance state
///     of sender and recipient "for free" with the balance slots it must touch
///     anyway (CO-1, CO-2).
///   * Restrictions are identified, overlapping records (CO-4): the sanctions list
///     (SANCTIONED), case freezes/blocks (Restriction records counted per account)
///     and scalar setStatus each own their flag bits, so lifting one never clears
///     another. Every restriction-state change bumps statusVersion (checked);
///     permissive transitions must carry the version they were reviewed against,
///     so a stale queued call can never remove a newer restriction.
///   * Holds are individually identified, lifetime-unique records (CO-4). A retired hold leaves a
///     permanent tombstone (its `account` is never cleared), so its id can never be rebound to a
///     replacement hold and a stale queued action can never hit a different account's value.
///     SEIZE and BURN can only debit an existing active hold (CO-3, two-phase irreversibility).
///   * Every compliance mutation extends a hash-chained log head (CO-6).
///   * SEIZE can only credit a designated custody account. The custody list is fixed at deployment
///     and changed only by `authority` (each change logged), so an irreversible seizure cannot
///     send value to a mistyped or look-alike address (A5).
///   * Only `authority` (a ComplianceAuthority quorum, CO-8) can mutate compliance state.
contract EnforcedToken {
    // ---------------------------------------------------------------- types
    uint8 public constant ACTIVE = 0;
    uint8 public constant FROZEN = 1; // outbound blocked, inbound allowed (receive-only)
    uint8 public constant BLOCKED = 2; // inbound and outbound blocked

    // restriction sources, one bit each: lifting one source never clears another
    uint8 public constant SANCTIONED = 1; // bit 0: sanctions list (blockBatch); full block
    uint8 public constant CASE_BLOCKED = 2; // bit 1: blockCount > 0; full block
    uint8 public constant CASE_FROZEN = 4; // bit 2: freezeCount > 0; receive-only
    uint8 public constant STATUS_FROZEN = 8; // bit 3: scalar setStatus == FROZEN
    uint8 public constant STATUS_BLOCKED = 16; // bit 4: scalar setStatus == BLOCKED
    uint8 internal constant BLOCK_MASK = SANCTIONED | CASE_BLOCKED | STATUS_BLOCKED;

    struct Account {
        uint112 balance;
        uint112 held;
        uint8 flags;
        uint24 statusVersion; // bumped on every restriction-state change; checked increment
    }

    struct Hold {
        address account;
        uint96 amount;
    }

    /// Identified case restriction. `account` is a permanent tombstone once set: like hold ids,
    /// restriction ids are lifetime-unique and can never be rebound to another account.
    struct Restriction {
        address account;
        uint8 level; // FROZEN or BLOCKED
        bool active;
    }

    // ---------------------------------------------------------------- storage
    mapping(address => Account) internal _acct;
    mapping(address => mapping(address => uint256)) public allowance;
    mapping(bytes32 => Hold) public holds;
    mapping(bytes32 => Restriction) public restrictions;
    mapping(address => uint32) public freezeCount; // active FROZEN case restrictions per account
    mapping(address => uint32) public blockCount; // active BLOCKED case restrictions per account
    uint256 public totalSupply;
    bytes32 public logHead;
    uint256 public logCount;
    mapping(address => bool) public isCustody; // designated seizure destinations

    address public immutable authority;
    address public immutable minter;

    // ---------------------------------------------------------------- events
    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);
    event CustodySet(address indexed account, bool allowed);
    event ComplianceAction(
        uint256 indexed seq, uint8 indexed action, bytes32 paramsHash, bytes32 evidenceHash, bytes32 newHead
    );

    // action tags for the log
    uint8 internal constant A_STATUS = 1;
    uint8 internal constant A_HOLD = 2;
    uint8 internal constant A_RELEASE = 3;
    uint8 internal constant A_SEIZE = 4;
    uint8 internal constant A_BURN = 5;
    uint8 internal constant A_BATCH_BLOCK = 6;
    uint8 internal constant A_CUSTODY = 8; // 7 is A_LIMITS in BridgedEnforcedToken
    uint8 internal constant A_RESTRICT = 9;
    uint8 internal constant A_LIFT = 10;
    uint8 internal constant A_DELIST = 11;

    // ---------------------------------------------------------------- errors
    error Restricted(address account);
    error InsufficientSpendable();
    error NotAuthority();
    error NotMinter();
    error HoldExists();
    error ZeroAmount();
    error UnknownHold();
    error HoldExceedsSpendable();
    error ExceedsHold();
    error BadStatus();
    error Overflow();
    error NotCustody(address account);
    error ZeroAccount();
    error RestrictionExists();
    error UnknownRestriction();
    error StaleVersion();
    error NotSanctioned();

    modifier onlyAuthority() {
        if (msg.sender != authority) revert NotAuthority();
        _;
    }

    /// @param custodians initial custody accounts: the only addresses `seize` can credit.
    constructor(address authority_, address[] memory custodians) {
        authority = authority_;
        minter = msg.sender;
        for (uint256 i; i < custodians.length; ++i) {
            if (custodians[i] == address(0)) revert NotCustody(address(0));
            isCustody[custodians[i]] = true;
            emit CustodySet(custodians[i], true);
        }
    }

    // ================================================================ ERC-20
    function balanceOf(address a) external view returns (uint256) {
        return _acct[a].balance;
    }

    function heldOf(address a) external view returns (uint256) {
        return _acct[a].held;
    }

    /// Effective status derived from the flags: any full-block source gives BLOCKED,
    /// a freeze-only source gives FROZEN (receive-only), no flags gives ACTIVE.
    function statusOf(address a) external view returns (uint8) {
        uint8 fl = _acct[a].flags;
        if (fl & BLOCK_MASK != 0) return BLOCKED;
        return fl != 0 ? FROZEN : ACTIVE;
    }

    function flagsOf(address a) external view returns (uint8) {
        return _acct[a].flags;
    }

    function statusVersionOf(address a) external view returns (uint24) {
        return _acct[a].statusVersion;
    }

    function spendableOf(address a) external view returns (uint256) {
        Account memory x = _acct[a];
        return uint256(x.balance) - x.held;
    }

    function approve(address spender, uint256 amt) external returns (bool) {
        allowance[msg.sender][spender] = amt;
        emit Approval(msg.sender, spender, amt);
        return true;
    }

    function transfer(address to, uint256 amt) external returns (bool) {
        _transfer(msg.sender, to, amt);
        return true;
    }

    function transferFrom(address from, address to, uint256 amt) external returns (bool) {
        // CO-1: a blocked spender (e.g. a sanctioned router) cannot move third-party funds.
        if (_acct[msg.sender].flags & BLOCK_MASK != 0) revert Restricted(msg.sender);
        uint256 a = allowance[from][msg.sender];
        if (a != type(uint256).max) allowance[from][msg.sender] = a - amt;
        _transfer(from, to, amt);
        return true;
    }

    function mint(address to, uint256 amt) external virtual {
        if (msg.sender != minter) revert NotMinter();
        Account storage t = _acct[to];
        if (t.flags & BLOCK_MASK != 0) revert Restricted(to);
        uint256 nb = uint256(t.balance) + amt;
        if (nb > type(uint112).max) revert Overflow();
        // forge-lint: disable-next-line(unsafe-typecast) -- bounded: nb <= type(uint112).max checked above
        t.balance = uint112(nb);
        totalSupply += amt;
        emit Transfer(address(0), to, amt);
    }

    function _transfer(address from, address to, uint256 amt) internal {
        Account memory f = _acct[from]; // one SLOAD: balance + held + flags + statusVersion
        if (f.flags != 0) revert Restricted(from); // any restriction source stops outbound
        if (uint256(f.balance) - f.held < amt) revert InsufficientSpendable(); // held <= balance (Inv. 2)

        Account storage t = _acct[to]; // the recipient slot is read anyway to credit it
        if (t.flags & BLOCK_MASK != 0) revert Restricted(to);

        unchecked {
            // forge-lint: disable-next-line(unsafe-typecast) -- bounded: amt <= balance - held < 2^112
            _acct[from].balance = f.balance - uint112(amt); // amt <= balance < 2^112
        }
        uint256 nb = uint256(t.balance) + amt;
        if (nb > type(uint112).max) revert Overflow();
        // forge-lint: disable-next-line(unsafe-typecast) -- bounded: nb <= type(uint112).max checked above
        t.balance = uint112(nb);
        emit Transfer(from, to, amt);
    }

    // ================================================================ compliance actions
    /// @notice Scalar status control. Raising the effective restriction is restrictive (no version
    ///         guard needed). Loosening or re-affirming it is permissive: it must carry the
    ///         statusVersion the caller reviewed, so a stale queued call cannot clear a newer
    ///         restriction. Only the scalar status bits are written; sanctions-list and case
    ///         restrictions are orthogonal and are lifted through their own identified actions.
    function setStatus(address a, uint8 s, uint24 expectedVersion, bytes32 evidenceHash) external onlyAuthority {
        if (s > BLOCKED) revert BadStatus();
        Account storage x = _acct[a];
        uint8 fl = x.flags;
        uint8 cur = (fl & BLOCK_MASK != 0) ? BLOCKED : (fl != 0 ? FROZEN : ACTIVE);
        if (s <= cur && expectedVersion != x.statusVersion) revert StaleVersion();
        uint8 nf = (fl & ~(STATUS_FROZEN | STATUS_BLOCKED))
            | (s == FROZEN ? STATUS_FROZEN : s == BLOCKED ? STATUS_BLOCKED : 0);
        if (nf != fl) {
            x.flags = nf;
            x.statusVersion += 1;
        }
        _log(A_STATUS, keccak256(abi.encode(a, s)), evidenceHash);
    }

    /// @notice Block many addresses in one call (sanctions-list ingestion). Sets the SANCTIONED
    ///         bit without touching case restrictions or the scalar status; one SSTORE per account.
    function blockBatch(address[] calldata accounts, bytes32 evidenceHash) external onlyAuthority {
        for (uint256 i; i < accounts.length; ++i) {
            Account storage x = _acct[accounts[i]];
            x.flags |= SANCTIONED;
            x.statusVersion += 1; // re-affirming a listing also invalidates stale delistings
        }
        _log(A_BATCH_BLOCK, keccak256(abi.encodePacked(accounts)), evidenceHash);
    }

    /// @notice Place an identified case restriction (FROZEN or BLOCKED) on `a`. Restrictive:
    ///         no version guard. Overlapping restrictions accumulate in per-account counters.
    function placeRestriction(bytes32 id, address a, uint8 level, bytes32 evidenceHash) external onlyAuthority {
        if (a == address(0)) revert ZeroAccount();
        if (level != FROZEN && level != BLOCKED) revert BadStatus();
        if (restrictions[id].account != address(0)) revert RestrictionExists(); // tombstones are permanent
        restrictions[id] = Restriction(a, level, true);
        Account storage x = _acct[a];
        if (level == FROZEN) {
            freezeCount[a] += 1;
            x.flags |= CASE_FROZEN;
        } else {
            blockCount[a] += 1;
            x.flags |= CASE_BLOCKED;
        }
        x.statusVersion += 1;
        _log(A_RESTRICT, keccak256(abi.encode(id, a, level)), evidenceHash);
    }

    /// @notice Lift one identified case restriction. Permissive: must carry the statusVersion the
    ///         caller reviewed. Any remaining restrictions (other cases, sanctions, scalar status)
    ///         stay active; the flag bit clears only when the account's counter reaches zero.
    function liftRestriction(bytes32 id, uint24 expectedVersion, bytes32 evidenceHash) external onlyAuthority {
        Restriction storage r = restrictions[id];
        address a = r.account;
        if (a == address(0) || !r.active) revert UnknownRestriction();
        Account storage x = _acct[a];
        if (expectedVersion != x.statusVersion) revert StaleVersion();
        r.active = false; // tombstone: the id can never be reused
        if (r.level == FROZEN) {
            uint32 c = freezeCount[a] - 1;
            freezeCount[a] = c;
            if (c == 0) x.flags &= ~CASE_FROZEN;
        } else {
            uint32 c = blockCount[a] - 1;
            blockCount[a] = c;
            if (c == 0) x.flags &= ~CASE_BLOCKED;
        }
        x.statusVersion += 1;
        _log(A_LIFT, keccak256(abi.encode(id)), evidenceHash);
    }

    /// @notice Delist `a` from the sanctions list (clears only the SANCTIONED bit). Permissive:
    ///         must carry the statusVersion the caller reviewed, so a stale queued delisting can
    ///         never undo a newer listing or case restriction.
    function unblockSanctions(address a, uint24 expectedVersion, bytes32 evidenceHash) external onlyAuthority {
        Account storage x = _acct[a];
        if (expectedVersion != x.statusVersion) revert StaleVersion();
        if (x.flags & SANCTIONED == 0) revert NotSanctioned();
        x.flags &= ~SANCTIONED;
        x.statusVersion += 1;
        _log(A_DELIST, keccak256(abi.encode(a)), evidenceHash);
    }

    /// @notice PREVENT TRANSFER: reserve `amt` of `a`'s spendable balance under hold `id`.
    function placeHold(bytes32 id, address a, uint96 amt, bytes32 evidenceHash) external onlyAuthority {
        // address 0 marks an absent hold record, so a hold on it could never be released or seized
        if (a == address(0)) revert ZeroAccount();
        if (amt == 0) revert ZeroAmount();
        // a non-zero account is permanent (tombstone), so an id is never reused, even after retirement
        if (holds[id].account != address(0)) revert HoldExists();
        Account storage x = _acct[a];
        if (uint256(x.held) + amt > x.balance) revert HoldExceedsSpendable();
        x.held += uint112(amt);
        holds[id] = Hold(a, amt);
        _log(A_HOLD, keccak256(abi.encode(id, a, amt)), evidenceHash);
    }

    /// @notice RELEASE: reverse a hold (remediation path, CO-4).
    function releaseHold(bytes32 id, bytes32 evidenceHash) external onlyAuthority {
        Hold memory h = holds[id];
        if (h.account == address(0)) revert UnknownHold();
        if (h.amount == 0) revert UnknownHold(); // retired tombstone: nothing left to release
        _acct[h.account].held -= uint112(h.amount);
        holds[id].amount = 0; // keep h.account as a permanent tombstone: the id can never be reused
        _log(A_RELEASE, keccak256(abi.encode(id)), evidenceHash);
    }

    /// @notice SEIZE: move `amt` out of an existing hold to the custody account `dest`. Irreversible.
    function seize(bytes32 id, uint96 amt, address dest, bytes32 evidenceHash) external onlyAuthority {
        if (!isCustody[dest]) revert NotCustody(dest);
        address a = _debitHold(id, amt);
        Account storage d = _acct[dest];
        if (d.flags & BLOCK_MASK != 0) revert Restricted(dest);
        uint256 nb = uint256(d.balance) + amt;
        if (nb > type(uint112).max) revert Overflow();
        // forge-lint: disable-next-line(unsafe-typecast) -- bounded: nb <= type(uint112).max checked above
        d.balance = uint112(nb);
        emit Transfer(a, dest, amt);
        _log(A_SEIZE, keccak256(abi.encode(id, amt, dest)), evidenceHash);
    }

    /// @notice BURN: destroy `amt` out of an existing hold. Irreversible.
    function burnFromHold(bytes32 id, uint96 amt, bytes32 evidenceHash) external onlyAuthority {
        address a = _debitHold(id, amt);
        totalSupply -= amt;
        emit Transfer(a, address(0), amt);
        _log(A_BURN, keccak256(abi.encode(id, amt)), evidenceHash);
    }

    /// @notice Add (`allowed`) or remove a designated custody account. Adding a destination for
    ///         irreversible transfers is permissive (slow tier); removing one is restrictive.
    function setCustody(address a, bool allowed, bytes32 evidenceHash) external onlyAuthority {
        if (a == address(0)) revert NotCustody(address(0));
        isCustody[a] = allowed;
        emit CustodySet(a, allowed);
        _log(A_CUSTODY, keccak256(abi.encode(a, allowed)), evidenceHash);
    }

    function _debitHold(bytes32 id, uint96 amt) internal returns (address a) {
        Hold storage h = holds[id];
        a = h.account;
        if (a == address(0)) revert UnknownHold();
        if (h.amount == 0) revert UnknownHold(); // retired tombstone: nothing left to debit
        if (amt > h.amount) revert ExceedsHold();
        unchecked {
            h.amount -= amt; // at 0 the record stays as a tombstone (account non-zero, amount 0)
        }
        Account storage x = _acct[a];
        x.held -= uint112(amt);
        x.balance -= uint112(amt);
    }

    function _log(uint8 action, bytes32 paramsHash, bytes32 evidenceHash) internal {
        uint256 seq = logCount;
        bytes32 head = keccak256(abi.encode(logHead, seq, action, paramsHash, evidenceHash));
        logHead = head;
        logCount = seq + 1;
        emit ComplianceAction(seq, action, paramsHash, evidenceHash, head);
    }
}
