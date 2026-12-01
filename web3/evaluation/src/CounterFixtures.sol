// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

contract VulnerableCounter {
    uint256 public value;

    function add(uint256 amount) external {
        value += amount;
    }

    function echidna_value_at_most_100() external view returns (bool) {
        return value <= 100;
    }
}

contract SafeCounter {
    uint256 public value;

    function add(uint256 amount) external {
        uint256 next = value + amount;
        value = next > 100 ? 100 : next;
    }

    function echidna_value_at_most_100() external view returns (bool) {
        return value <= 100;
    }
}
