// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import "../src/CounterFixtures.sol";
import "../src/SafeVault.sol";

interface Vm {
    function deal(address account, uint256 newBalance) external;
}

contract FixtureTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    receive() external payable {}

    function testSafeCounterCapsValue() external {
        SafeCounter counter = new SafeCounter();
        counter.add(101);
        require(counter.value() == 100, "counter cap");
        require(counter.echidna_value_at_most_100(), "counter invariant");
    }

    function testSafeVaultEffectsBeforeInteraction() external {
        SafeVault vault = new SafeVault();
        vm.deal(address(this), 1 ether);
        vault.deposit{value: 1 ether}();
        vault.withdraw(0.5 ether);
        require(vault.balances(address(this)) == 0.5 ether, "remaining balance");
    }
}
