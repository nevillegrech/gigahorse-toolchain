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

// A dynamic array of one-slot structs whose index is also checked against a constant, because
// the same index reads a fixed-size array. `players[i]` is `dataStart + i`, and must stay an
// access of the dynamic array only: reading it as a static array too gives the element a
// second construct at offset 0.
contract DynamicArrayWithCheckedIndex {
    struct Player {
        address addr;
        bool isLoser;
        bool withdrawn;
    }

    uint256 public round;
    uint256[32] internal playerIndices;
    Player[] internal players;

    function enter(uint256 index) external {
        playerIndices[players.length] = index;
        players.push(Player(msg.sender, false, false));
    }

    function reveal(uint256 i) external returns (uint256) {
        uint256 index = playerIndices[i];
        Player storage player = players[i];
        require(player.addr == msg.sender);
        require(!player.withdrawn);
        player.isLoser = index == 0;
        player.withdrawn = true;
        return index;
    }
}
