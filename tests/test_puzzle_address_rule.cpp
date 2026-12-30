// Puzzle-address payout rule (ConsensusRules.h): from its activation height a
// reward address equal to a built-in puzzle target counts as no address on
// every payout path (peer announcements, new commitments, rehydration from
// blocks at or above the height, the chain split and the payout). Blocks
// below the height are read as before.
#include <catch2/catch_test_macros.hpp>

#include <filesystem>
#include <map>
#include <memory>
#include <random>
#include <string>
#include <vector>

#include "Config.h"
#include "ConsensusRules.h"
#include "HexMath.h"
#include "Logger.h"
#include "NetworkManager.h"
#include "PuzzleManager.h"
#include "support/NetworkManagerTestAccess.h"

namespace {

using TA = NetworkManagerTestAccess;
namespace fs = std::filesystem;

struct QuietLogs {
    QuietLogs() { Logger::initialize(Logger::Level::Error); }
    ~QuietLogs() { Logger::initialize(Logger::Level::Info); }
};

const std::string kPuzzle71 = "1PWo3JeB9jrGwfHDNpdGK54CRas7fsVzXU";  // puzzle 71's target
const std::string kPuzzle72 = "1JTK7s9YVYywfm5XUH7RNhHJH1LshCaRFR";  // puzzle 72's target
const std::string kFinder = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
const std::string kA = "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy";

constexpr uint64_t kRule = 4;  // test activation height

struct RuleNode {
    fs::path dir;
    Config cfg;
    std::unique_ptr<NetworkManager> nm;
    PuzzleInfo puzzle;
    explicit RuleNode(const std::string& tag, uint64_t rule_height = kRule) {
        std::random_device rd;
        dir = fs::temp_directory_path() / ("bcd_puzzle_rule_" + tag + "_" + std::to_string(rd()));
        fs::create_directories(dir);
        cfg.data_directory = dir.string();
        cfg.electrum_servers.clear();
        cfg.bitcoin_backend = "none";
        cfg.network.bootstrap_nodes.clear();
        cfg.network.enable_upnp = false;
        cfg.network.enable_coordinator_mode = false;
        cfg.network.chunk_claim_timeout_s = 0;
        cfg.network.node_uuid = "dddddddd-2222-3333-4444-555555555555";
        cfg.network.puzzle_address_rule_height = rule_height;
        nm = std::make_unique<NetworkManager>(cfg, nullptr);
        nm->initializePuzzle();
        puzzle = nm->getCurrentPuzzle();
    }
    ~RuleNode() {
        nm.reset();
        std::error_code ec;
        fs::remove_all(dir, ec);
    }
    std::string at(uint64_t off) const { return HexMath::addU64(puzzle.range_start, off); }
    void mint(uint64_t off, uint64_t keys, const std::string& miner) {
        REQUIRE(TA::mintBlock(*nm, at(off), at(off + keys - 1), keys, miner));
    }
    void mintWith(uint64_t off, uint64_t keys, const std::string& miner, const std::string& addr) {
        REQUIRE(TA::mintBlockWithAddress(*nm, at(off), at(off + keys - 1), keys, miner, addr));
    }
    // Mint filler blocks (miner "filler00000x", no address) until the next block is at `h`.
    void advanceTo(uint64_t h) {
        uint64_t off = 0x100000;
        while (TA::nextBlockHeight(*nm) < h) {
            mint(off, 0x10, "filler000001");
            off += 0x10;
        }
        REQUIRE(TA::nextBlockHeight(*nm) == h);
    }
    std::string bookAddr(const std::string& peer) {
        const auto book = TA::rewardSystem(*nm).rewardAddressBook();
        auto it = book.find(peer);
        return it == book.end() ? std::string() : it->second;
    }
    std::string splitAddr(const std::string& miner) {
        for (const auto& c : nm->chainSplitFor(puzzle.range_start, puzzle.range_end).contributions)
            if (c.peer_id == miner) return c.reward_address;
        return "<missing>";
    }
};

std::map<std::string, uint64_t> byAddr(const std::vector<PayoutOutput>& v) {
    std::map<std::string, uint64_t> m;
    for (const auto& o : v) m[o.address] += o.amount_satoshis;
    return m;
}

}  // namespace

TEST_CASE("Puzzle-address rule: constants and predicate", "[puzzle_rule]") {
    CHECK(consensus_v4::puzzleAddressRuleHeight(0) == consensus_v4::kDefaultPuzzleAddressRuleHeight);
    CHECK(consensus_v4::puzzleAddressRuleHeight(7) == 7);
    CHECK(consensus_v4::kDefaultPuzzleAddressRuleHeight > consensus_v4::kDefaultActivationHeight);
    CHECK_FALSE(consensus_v4::puzzleAddressIgnoredAt(10, 9, kPuzzle71));
    CHECK(consensus_v4::puzzleAddressIgnoredAt(10, 10, kPuzzle71));
    CHECK(consensus_v4::puzzleAddressIgnoredAt(10, 11, kPuzzle72));
    CHECK(consensus_v4::puzzleAddressIgnoredAt(10, 11, "  " + kPuzzle71 + " "));
    CHECK_FALSE(consensus_v4::puzzleAddressIgnoredAt(10, 11, kA));
    CHECK_FALSE(consensus_v4::puzzleAddressIgnoredAt(10, 11, ""));
    CHECK_FALSE(consensus_v4::puzzleAddressIgnoredAt(0, 99999, kPuzzle71));
}

TEST_CASE("Puzzle-address rule: below the height everything is as before", "[puzzle_rule]") {
    QuietLogs quiet;
    RuleNode n("below", /*rule_height=*/1000);
    REQUIRE(n.nm->puzzleAddressRuleHeight() == 1000);
    TA::recvRewardAddr(*n.nm, "pzpeer000001", kPuzzle71);
    CHECK(n.bookAddr("pzpeer000001") == kPuzzle71);
    TA::recvPeerAddr(*n.nm, "relay0000001", "203.0.113.9:3338|" + kPuzzle72 + "|pzpeer000002");
    CHECK(n.bookAddr("pzpeer000002") == kPuzzle72);
    const auto b = TA::buildBlock(*n.nm, n.at(0), n.at(0xFF), 0x100, "pzpeer000001");
    CHECK(b.commitments.front().reward_address == kPuzzle71);
    n.mint(0x0, 0x1000, "pzpeer000001");
    CHECK(n.splitAddr("pzpeer000001") == kPuzzle71);
    std::vector<RewardSystem::PeerContribution> pool;
    uint64_t total = 0;
    TA::payoutPoolFor(*n.nm, n.puzzle, pool, total);
    const auto m = byAddr(TA::payoutsFromPool(*n.nm, 100000000, kFinder, 0.9, pool, total, "finder000001"));
    CHECK(m.at(kPuzzle71) == 10000000);
    CHECK(m.at(kFinder) == 90000000);
    // Rehydration from a below-height block keeps the old reading.
    n.mintWith(0x2000, 0x100, "pzpeer000009", kPuzzle72);
    REQUIRE(n.bookAddr("pzpeer000009").empty());
    TA::rehydrateRewardAddresses(*n.nm);
    CHECK(n.bookAddr("pzpeer000009") == kPuzzle72);
}

TEST_CASE("Puzzle-address rule: at/above the height a puzzle address is no address on the write paths",
          "[puzzle_rule]") {
    QuietLogs quiet;
    RuleNode n("write");
    n.advanceTo(kRule);
    TA::recvRewardAddr(*n.nm, "pzpeer000001", kPuzzle71);
    CHECK(n.bookAddr("pzpeer000001").empty());
    TA::recvPeerAddr(*n.nm, "relay0000001",
                     "203.0.113.9:3338|" + kPuzzle72 + "|pzpeer000002,203.0.113.10:3338|" + kA + "|apeer0000001");
    CHECK(n.bookAddr("pzpeer000002").empty());
    CHECK(n.bookAddr("apeer0000001") == kA);
    // An entry stored before the height (or loaded from the ledger) is not
    // written into a new commitment.
    TA::setPeerRewardAddress(*n.nm, "pzpeer000003", kPuzzle71);
    const auto b = TA::buildBlock(*n.nm, n.at(0), n.at(0xFF), 0x100, "pzpeer000003");
    REQUIRE(b.header.height == kRule);
    CHECK(b.commitments.front().reward_address.empty());
    const auto ok = TA::buildBlock(*n.nm, n.at(0), n.at(0xFF), 0x100, "apeer0000001");
    CHECK(ok.commitments.front().reward_address == kA);
}

TEST_CASE("Puzzle-address rule: at/above the height reconstruction and payout ignore a puzzle address",
          "[puzzle_rule]") {
    QuietLogs quiet;
    RuleNode n("read");
    // Below the height: an old-style commitment with a puzzle address.
    TA::setPeerRewardAddress(*n.nm, "apeer0000001", kA);
    n.mintWith(0x0000, 0x1000, "pzpeer000001", kPuzzle71);  // height 0..
    n.advanceTo(kRule);
    // At/above the height, an older node still writes a puzzle address.
    n.mintWith(0x2000, 0x1000, "pzpeer000002", kPuzzle72);
    n.mint(0x4000, 0x2000, "apeer0000001");

    REQUIRE(n.bookAddr("pzpeer000001").empty());
    REQUIRE(n.bookAddr("pzpeer000002").empty());
    TA::rehydrateRewardAddresses(*n.nm);
    CHECK(n.bookAddr("pzpeer000001") == kPuzzle71);  // its block is below the height
    CHECK(n.bookAddr("pzpeer000002").empty());       // at/above: no address

    // The split and the payout are computed now (at/above the height): no
    // puzzle address anywhere; those shares go to the finder.
    CHECK(n.splitAddr("pzpeer000001").empty());
    CHECK(n.splitAddr("pzpeer000002").empty());
    CHECK(n.splitAddr("apeer0000001") == kA);
    std::vector<RewardSystem::PeerContribution> pool;
    uint64_t total = 0;
    TA::payoutPoolFor(*n.nm, n.puzzle, pool, total);
    const auto m = byAddr(TA::payoutsFromPool(*n.nm, 100000000, kFinder, 0.9, pool, total, "finder000001"));
    CHECK(m.count(kPuzzle71) == 0);
    CHECK(m.count(kPuzzle72) == 0);
    REQUIRE(m.count(kA) == 1);
    CHECK(m.at(kA) + m.at(kFinder) == 100000000);
    // Ledger fallback pool and a puzzle finder address are covered too.
    std::vector<RewardSystem::PeerContribution> ledger(1);
    ledger[0].peer_id = "pzpeer000009";
    ledger[0].reward_address = kPuzzle71;
    ledger[0].keys_checked = 100;
    const auto lm = byAddr(TA::payoutsFromPool(*n.nm, 100000000, kFinder, 0.9, ledger, 200, "finder000001"));
    CHECK(lm.size() == 1);
    CHECK(lm.at(kFinder) == 100000000);
    const auto pf = TA::payoutsFromPool(*n.nm, 100000000, kPuzzle71, 0.9, pool, total, "finder000001");
    for (const auto& o : pf) CHECK(o.address != kPuzzle71);
}

TEST_CASE("Puzzle-address rule: an old node's puzzle-address commitment reconstructs like a new node's",
          "[puzzle_rule]") {
    QuietLogs quiet;
    // Same chain, except that at/above the height node `oldw` wrote the puzzle
    // address into the commitment (as an older binary does) and node `neww`
    // wrote none (as this binary does). Both must give the same split/payout.
    auto run = [](RuleNode& n, bool old_writer) {
        TA::setPeerRewardAddress(*n.nm, "apeer0000001", kA);
        n.advanceTo(kRule);
        if (old_writer) n.mintWith(0x0, 0x3000, "pzpeer000001", kPuzzle71);
        else n.mintWith(0x0, 0x3000, "pzpeer000001", "");
        n.mint(0x3000, 0x1000, "apeer0000001");
        TA::rehydrateRewardAddresses(*n.nm);
        std::vector<RewardSystem::PeerContribution> pool;
        uint64_t total = 0;
        TA::payoutPoolFor(*n.nm, n.puzzle, pool, total);
        return byAddr(TA::payoutsFromPool(*n.nm, 100000000, kFinder, 0.9, pool, total, "finder000001"));
    };
    RuleNode oldw("mixold"), neww("mixnew");
    const auto a = run(oldw, true);
    const auto b = run(neww, false);
    CHECK(a == b);
    CHECK(a.count(kPuzzle71) == 0);
    CHECK(oldw.bookAddr("pzpeer000001").empty());
}
