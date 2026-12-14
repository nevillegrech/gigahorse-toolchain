pragma solidity >= 0.8.26;

// A fixed-size array set in the constructor and only read afterwards. Built with via-IR, the
// index check is `if iszero(lt(i, 157)) { panic(0x32) }`: the jump goes to the revert and the
// read is on the fallthrough.
contract StaticArrayReadOnly {
    uint256 public owner;
    uint256[157] internal table;
    uint256 public tail;

    constructor() {
        for (uint256 i = 0; i < 157; i++) table[i] = i * 3;
        owner = 1;
        tail = 2;
    }

    function at(uint256 x) external view returns (uint256) {
        return table[(x >> 6) & 0x3ff];
    }
}
