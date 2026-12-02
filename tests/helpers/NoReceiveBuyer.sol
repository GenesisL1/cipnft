// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Test helper: a contract buyer with no receive() or fallback function, so it cannot accept
/// native coin. Used to check that refunds to such buyers are credited, not lost (Sherlock #13).
interface ICIPNFT {
    function acceptTos(uint256 version) external;
    function setEncryptionPublicKey(bytes32 pubKey) external;
    function createOffer(uint256 tokenId, uint64 expiry) external payable;
    function cancelOffer(uint256 tokenId) external;
    function withdrawPayments(address payable to) external;
}

contract NoReceiveBuyer {
    function setup(ICIPNFT cip, uint256 tosVersion, bytes32 pubKey) external {
        cip.acceptTos(tosVersion);
        cip.setEncryptionPublicKey(pubKey);
    }

    function offer(ICIPNFT cip, uint256 tokenId, uint64 expiry) external payable {
        cip.createOffer{value: msg.value}(tokenId, expiry);
    }

    function cancel(ICIPNFT cip, uint256 tokenId) external {
        cip.cancelOffer(tokenId);
    }

    function withdraw(ICIPNFT cip, address payable to) external {
        cip.withdrawPayments(to);
    }
}
