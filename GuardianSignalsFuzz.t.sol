// SPDX-License-Identifier: GPL-2.0-or-later
pragma solidity 0.8.36;

import {Id} from "@lido-lend/src/interfaces/IMorpho.sol";
import {GuardianSignals} from "../../src/GuardianSignals.sol";
import {OssifiableProxy} from "../../src/proxy/OssifiableProxy.sol";

interface Vm {
    function warp(uint256) external;
    function roll(uint256) external;
    function prank(address) external;
    function expectRevert() external;
}

contract GuardianSignalsFuzzTest {
    Vm internal constant vm =
        Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    GuardianSignals internal gs;

    address internal constant G1 = address(0x4001);
    address internal constant G2 = address(0x4002);
    address internal constant G3 = address(0x4003);

    address internal constant BOB = address(0x5001);
    address internal constant UNAUTHORIZED = address(0x9999);

    Id internal constant MARKET =
        Id.wrap(bytes32(uint256(0xA11CE)));

    function setUp() public {
        vm.roll(1000);
        vm.warp(1_000_000);

        address impl = address(new GuardianSignals());

        address[] memory guardians = new address[](3);
        guardians[0] = G1;
        guardians[1] = G2;
        guardians[2] = G3;

        bytes memory initData = abi.encodeWithSignature(
            "initialize(address,address[],uint256)",
            address(this),
            guardians,
            uint256(2)
        );

        gs = GuardianSignals(
            address(new OssifiableProxy(impl, address(this), initData))
        );

        gs.grantRole(gs.MANAGER_ROLE(), address(this));
        gs.grantRole(gs.ACCESS_LIMITER_ROLE(), address(this));
        gs.grantRole(gs.ACCESS_RESTORER_ROLE(), address(this));
    }

    function _guardian(uint256 i) internal pure returns (address) {
        if (i == 0) return G1;
        if (i == 1) return G2;
        return G3;
    }

    function _flag(address guardian, address account) internal {
        address[] memory accounts = new address[](1);
        accounts[0] = account;

        vm.prank(guardian);
        gs.flag(MARKET, guardian, accounts);
    }

    function _assertTrue(bool value) internal pure {
        require(value, "Expected true");
    }

    function _assertFalse(bool value) internal pure {
        require(!value, "Expected false");
    }

    // PROPERTY 1:
    // A derived ban must follow the current quorum.
    // We keep the initial flag count below 3 so it is never latched.
    function testFuzz_DerivedBanTracksCurrentQuorum(
        uint8 rawFlagCount,
        uint8 rawQuorum
    ) public {
        uint256 flagCount = uint256(rawFlagCount) % 3;
        uint256 quorum = (uint256(rawQuorum) % 3) + 1;

        gs.setQuorum(3);

        for (uint256 i; i < flagCount; ++i) {
            _flag(_guardian(i), BOB);
        }

        gs.setQuorum(quorum);

        bool expected = flagCount >= quorum;

        _assertTrue(gs.isBanned(MARKET, BOB) == expected);
        _assertTrue(gs.getOpinion(MARKET, BOB).banned == expected);
    }

    // PROPERTY 2:
    // Once a ban is latched, changing quorum must never remove it.
    function testFuzz_LatchedBanSurvivesQuorumChanges(
        uint8 rawInitialQuorum,
        uint8 rawNewQuorum
    ) public {
        uint256 initialQuorum =
            (uint256(rawInitialQuorum) % 3) + 1;

        uint256 newQuorum =
            (uint256(rawNewQuorum) % 3) + 1;

        gs.setQuorum(initialQuorum);

        for (uint256 i; i < initialQuorum; ++i) {
            _flag(_guardian(i), BOB);
        }

        _assertTrue(gs.isBanned(MARKET, BOB));

        gs.setQuorum(newQuorum);

        _assertTrue(gs.isBanned(MARKET, BOB));
        _assertTrue(gs.getOpinion(MARKET, BOB).banned);
    }

    // PROPERTY 3:
    // Repeated flags from the same guardian must not count as
    // multiple independent guardian votes.
    function testFuzz_DuplicateFlagsDoNotIncreaseQuorum(
        uint8 rawRepeats
    ) public {
        gs.setQuorum(2);

        _flag(G1, BOB);

        uint256 repeats = uint256(rawRepeats) % 20;

        for (uint256 i; i < repeats; ++i) {
            _flag(G1, BOB);
        }

        _assertFalse(gs.isBanned(MARKET, BOB));

        _flag(G2, BOB);

        _assertTrue(gs.isBanned(MARKET, BOB));
    }

    // PROPERTY 4:
    // An unauthorized address must not be able to unban an account.
    function test_UnauthorizedAddressCannotUnban() public {
        gs.setQuorum(2);

        _flag(G1, BOB);
        _flag(G2, BOB);

        _assertTrue(gs.isBanned(MARKET, BOB));

        vm.prank(UNAUTHORIZED);
        vm.expectRevert();

        gs.unban(MARKET, BOB);

        _assertTrue(gs.isBanned(MARKET, BOB));
    }

    // PROPERTY 5:
    // An authorized restorer can clear a ban.
    function test_AuthorizedRestorerCanUnban() public {
        gs.setQuorum(2);

        _flag(G1, BOB);
        _flag(G2, BOB);

        _assertTrue(gs.isBanned(MARKET, BOB));

        gs.unban(MARKET, BOB);

        _assertFalse(gs.isBanned(MARKET, BOB));
    }

    // PROPERTY 6:
    // Quorum must never be zero or exceed guardian count.
    function testFuzz_InvalidQuorumMustRevert(uint256 quorum) public {
        if (quorum >= 1 && quorum <= 3) return;

        vm.expectRevert();
        gs.setQuorum(quorum);
    }

    // PROPERTY 7:
    // A guardian cannot be removed if that would leave fewer
    // guardians than the configured quorum.
    function test_RemovingGuardianBelowQuorumMustRevert() public {
        gs.setQuorum(3);

        vm.expectRevert();
        gs.removeGuardian(G1);
    }

    // SECURITY TEST: A removed guardian's old flag revives if re-added before prune.
    function testFuzz_RemovedGuardianFlagRevivesAfterReaddition(
        uint160 rawAccount
    ) public {
        address account = address(rawAccount);
        if (account == address(0)) account = BOB;

        _flag(G1, account);

        gs.removeGuardian(G1);
        gs.addGuardian(G1);

        // G1's old flag plus G2's new flag reaches quorum 2.
        _flag(G2, account);

        _assertTrue(gs.isBanned(MARKET, account));
    }

    // CONTROL TEST: Pruning before re-addition prevents the old flag from counting.
    function testFuzz_PrunePreventsOldFlagRevival(
        uint160 rawAccount
    ) public {
        address account = address(rawAccount);
        if (account == address(0)) account = BOB;

        _flag(G1, account);

        gs.removeGuardian(G1);
        gs.prune(MARKET, account);
        gs.addGuardian(G1);

        _flag(G2, account);

        _assertFalse(gs.isBanned(MARKET, account));
    }

}
