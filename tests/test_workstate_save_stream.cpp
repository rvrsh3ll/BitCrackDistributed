// WorkState saves stream the file and keep memory bounded.
//
// Seeds grew to 4+ GB: every completion and every block rebuilt one JSON
// document of the whole state, including a mirror of every chain block, and
// "recent" kept a second copy of every completion. The file keeps the same
// keys so older builds still read it.
#include <catch2/catch_test_macros.hpp>

#include <filesystem>
#include <fstream>
#include <random>
#include <string>

#include "KeyspaceBlock.h"
#include "Logger.h"
#include "WorkState.h"
#include "json.hpp"

namespace {

std::filesystem::path freshDir(const char* tag) {
    std::random_device rd;
    auto dir = std::filesystem::temp_directory_path() / (std::string(tag) + std::to_string(rd()));
    std::filesystem::create_directories(dir);
    return dir;
}

nlohmann::json readJson(const std::filesystem::path& p) {
    std::ifstream f(p);
    nlohmann::json j;
    f >> j;
    return j;
}

}  // namespace

TEST_CASE("Workstate save is streamed, readable and bounded", "[workstate][wsmem]") {
    Logger::initialize(Logger::Level::Error);
    const auto dir = freshDir("bitcrack_wsmem_");
    const auto file = dir / "workstate_p71.json";
    {
        WorkState ws(dir.string());
        ws.setContext(71, "1PWo3JeB9jrGwfHDNpdGK54CRas7fsVzXU", "400000000000000000", "7FFFFFFFFFFFFFFFFF", 10000000);
        for (int i = 0; i < 100; ++i) {
            const std::string s = "4000000000000" + std::to_string(10000 + i);
            REQUIRE(ws.recordChunkDoneIfNew("chunk_" + std::to_string(i), s, s + "F", i % 2 ? "nodeA" : "node\"B",
                                            1000 + i, i != 7));
        }
        KeyspaceBlock kb;
        kb.header.height = 5;
        kb.header.prev_hash = "00";
        kb.commitments.push_back(KeyspaceCommitment{"00", "FF", 42, "nodeA", "bc1qexample"});
        ws.recordKeyspaceBlock(kb);
        REQUIRE(ws.blockCount() == 1);
    }
    CHECK_FALSE(std::filesystem::exists(dir / "workstate_p71.json.tmp"));
    auto j = readJson(file);
    CHECK(j["puzzle_number"] == 71);
    CHECK(j["format_version"] == 2);
    CHECK(j["range_end"] == "7FFFFFFFFFFFFFFFFF");
    CHECK(j["completed_details"].size() == 100);
    CHECK(j["completed"].size() == 100);
    CHECK(j["recent"].size() == WorkState::kRecentKeep);
    CHECK(j["blocks"].size() == 1);
    CHECK(j["completed_details"][0]["peer"] == "node\"B");  // escaped and read back
    CHECK(j["completed_details"][7]["unrewarded"] == true);
    CHECK_FALSE(j["completed_details"][8].contains("unrewarded"));

    WorkState ws2(dir.string());
    ws2.setContext(71, "1PWo3JeB9jrGwfHDNpdGK54CRas7fsVzXU", "400000000000000000", "7FFFFFFFFFFFFFFFFF", 10000000);
    REQUIRE(ws2.load());
    CHECK(ws2.completedCount() == 100);
    CHECK(ws2.blockCount() == 1);
    const auto details = ws2.completedDetails();
    REQUIRE(details.size() == 100);
    CHECK(details[7].rewarded == false);
    CHECK(details[99].keys == 1099);

    // Dropping the block mirror empties it in memory and on disk.
    ws2.dropBlocks();
    CHECK(ws2.blockCount() == 0);
    CHECK(readJson(file)["blocks"].empty());
    CHECK(readJson(file)["completed_details"].size() == 100);
    std::filesystem::remove_all(dir);
}
