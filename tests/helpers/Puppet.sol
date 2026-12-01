// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Test helper: a contract account that forwards calls (so it can register keys, mint, list and
/// deliver like a user) and whose receive() can be set to misbehave when it is paid.
contract Puppet {
    uint8 public constant ACCEPT = 0;
    uint8 public constant REJECT = 1;      // revert
    uint8 public constant BURN_GAS = 2;    // loop until out of gas
    uint8 public constant RETURN_BOMB = 3; // return ~300 KB of data

    uint8 public mode;

    function setMode(uint8 m) external {
        mode = m;
    }

    function exec(address target, bytes calldata data) external payable returns (bytes memory) {
        (bool ok, bytes memory ret) = target.call{value: msg.value}(data);
        if (!ok) {
            assembly {
                revert(add(ret, 32), mload(ret))
            }
        }
        return ret;
    }

    receive() external payable {
        uint8 m = mode;
        if (m == REJECT) revert("rejected");
        if (m == BURN_GAS) {
            while (true) {}
        }
        if (m == RETURN_BOMB) {
            assembly {
                return(0, 300000)
            }
        }
    }
}
