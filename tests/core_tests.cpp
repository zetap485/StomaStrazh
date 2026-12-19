#include "stoma/Scanner.hpp"
#include "stoma/SignatureEngine.hpp"

#include <sqlite3.h>
#ifdef _WIN32
#include <windows.h>
#endif

#include <atomic>
#include <chrono>
#include <filesystem>
#include <set>
#include <thread>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <memory>
#include <random>
#include <stdexcept>
#include <stop_token>
#include <string>
#include <string_view>
#include <vector>

namespace fs = std::filesystem;
using namespace stoma;

namespace {
constexpr auto fixture = "StomaStrazh safe test file\n";
constexpr auto fixtureHash = "d3794e1619d5fcc9c3681a208b490e5aff1bc385d3b31f7b5cfa1e02aab4bebe";
constexpr auto emptyHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

void require(bool condition, std::string_view message) {
    if (!condition) throw std::runtime_error(std::string(message));
}

class TempDirectory {
public:
    fs::path root;
    TempDirectory() {
        std::random_device random;
        do {
            root = fs::temp_directory_path() /
                   ("stomastorazh-tests-" + std::to_string(random()));
        } while (!fs::create_directory(root));
    }
    ~TempDirectory() {
        std::error_code ignored;
        fs::remove_all(root, ignored);
    }
};

void writeFile(const fs::path& path, std::string_view contents) {
    fs::create_directories(path.parent_path());
    std::ofstream out;
    out.exceptions(std::ios::badbit | std::ios::failbit);
    out.open(path, std::ios::binary);
    out.write(contents.data(), static_cast<std::streamsize>(contents.size()));
    out.close();
}

std::string readFile(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    require(in.is_open(), "fixture missing after scan");
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

void createDatabase(const fs::path& path) {
    auto utf8 = path.u8string();
    sqlite3* raw = nullptr;
    int rc = sqlite3_open(reinterpret_cast<const char*>(utf8.c_str()), &raw);
    std::unique_ptr<sqlite3, decltype(&sqlite3_close)> db(raw, sqlite3_close);
    require(rc == SQLITE_OK, "could not create test database");
    const std::string sql =
        "CREATE TABLE signatures (sha256 TEXT PRIMARY KEY, threat_name TEXT NOT NULL,"
        "source TEXT, signature_version INTEGER, created_at TEXT);"
        "INSERT INTO signatures VALUES ('" + std::string(fixtureHash) +
        "', 'StomaStrazh.Test', 'lab', 1, '2026-01-01T00:00:00Z');";
    require(sqlite3_exec(db.get(), sql.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK,
            "could not seed test database");
}

void testSignature(const fs::path& root, SignatureEngine& signatures) {
    const auto signature = signatures.lookup(fixtureHash);
    require(signature && signature->threatName == "StomaStrazh.Test", "lookup lost threat metadata");
    require(!signatures.lookup(emptyHash), "unknown digest matched");

    const auto file = root / "neutral-name.txt";
    writeFile(file, fixture);
    Scanner scanner(signatures);
    const auto known = scanner.scanFile(file);
    require(known.status == ScanStatus::Threat && known.sha256 == fixtureHash &&
            known.threatName == "StomaStrazh.Test", "known fixture must match by digest");
    require(readFile(file) == fixture, "scanner modified the matched file");
    const auto changed = std::string(fixture) + "x";
    writeFile(file, changed);
    require(scanner.scanFile(file).status == ScanStatus::Clean, "one extra byte must break exact match");
    require(readFile(file) == changed, "scanner modified the clean file");
}

void testHashing(const fs::path& root, SignatureEngine& signatures) {
    Scanner scanner(signatures);
    const auto empty = root / "empty";
    writeFile(empty, "");
    const auto result = scanner.scanFile(empty);
    require(result.status == ScanStatus::Clean && result.sha256 == emptyHash, "incorrect empty-file digest");
    const auto big = root / fs::path(u8"Документы") / fs::path(u8"снимок.bin");
    const std::string data(1024 * 1024 + 123, 'a');
    writeFile(big, data);
    const auto large = scanner.scanFile(big);
    require(large.status == ScanStatus::Clean &&
            large.sha256 == "6e9f2fac62e5299f225da6c413dab9b663355dcc302463c46561f10273c2e3d9",
            "incorrect digest for large file with Unicode path");
    require(readFile(big) == data, "scanner modified the large file");
}

void testTraversal(const fs::path& root, SignatureEngine& signatures) {
    const auto profile = root / "profile";
    const auto excluded = profile / "archive";
    const auto known = profile / "archive-old" / "sub" / "fixture.bin";
    const auto skipped = excluded / "fixture.bin";
    writeFile(known, fixture);
    writeFile(skipped, fixture);
    for (int i = 0; i < 100; ++i) writeFile(profile / "docs" / std::to_string(i), "clean");
    // A link to an ancestor must never turn the recursive walk into a cycle.
    std::error_code linkError;
    fs::create_directory_symlink(profile, profile / "docs" / "back", linkError);
    Scanner scanner(signatures, {excluded});
    auto excludedResult = scanner.scanFile(skipped);
    require(excludedResult.status == ScanStatus::Skipped && excludedResult.sha256.empty(),
            "direct scan of excluded descendant must skip hashing");
    std::vector<fs::path> threats;
    const auto result = scanner.scan({profile}, [&](const ScanResult& entry) {
        if (entry.status == ScanStatus::Threat) threats.push_back(entry.path);
    });
    require(result.scanned == 101 && result.threats == 1 && result.skipped >= 1 &&
            result.errors == 0 && !result.interrupted, "incorrect recursive scan summary");
    require(threats == std::vector<fs::path>{known}, "exclusions affected a sibling or missed a descendant");
}

void testPathBoundaries(const fs::path& root, SignatureEngine& signatures) {
    Scanner scanner(signatures);
    const auto dir = root / "data";
    const auto known = root / "known";
    fs::create_directories(dir);
    writeFile(known, fixture);
    require(scanner.scanFile(dir / ".." / "known").status == ScanStatus::Threat,
            "ordinary directory parent should normalize correctly");
    for (const auto& badPrefix : {root / "missing", known}) {
        const auto result = scanner.scanFile(badPrefix / ".." / "known");
        require(result.status == ScanStatus::Error && result.sha256.empty(),
                "invalid path prefix was discarded before reading another file");
    }
#ifndef _WIN32
    const auto outside = root / "outside";
    const auto link = root / "shortcut";
    fs::create_directories(outside / "nested");
    fs::create_directory_symlink(outside / "nested", link);
    const auto ambiguous = scanner.scanFile(link / ".." / "known");
    require(ambiguous.sha256.empty(), "symlink plus .. incorrectly selected another file");

    // Change the parent path while the iterator still holds the original directory.
    for (const auto& name : {"a", "b", "c"}) {
        writeFile(dir / name, "clean");
        writeFile(outside / name, fixture);
    }
    bool swapped = false;
    const auto result = scanner.scan({dir}, [&](const ScanResult&) {
        if (!swapped) {
            fs::rename(dir, root / "moved");
            fs::create_directory_symlink(outside, dir);
            swapped = true;
        }
    });
    require(swapped && result.threats == 0 && result.scanned == 1,
            "directory replaced by symlink led scan outside its selected tree");
#endif
}

void testReadErrors(const fs::path& root, SignatureEngine& signatures) {
    Scanner scanner(signatures);
    const auto missing = root / "missing";
    const auto clean = root / "exists";
    writeFile(clean, "");
    const auto result = scanner.scan({missing, clean}, [](const ScanResult&) {});
    require(result.errors == 1 && result.scanned == 1 && !result.interrupted,
            "unavailable target prevented scanning another target");
#ifdef _WIN32
    const auto busy = root / "busy";
    writeFile(busy, fixture);
    const HANDLE handle = CreateFileW(busy.c_str(), GENERIC_READ, 0, nullptr,
                                      OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    require(handle != INVALID_HANDLE_VALUE, "could not lock the fixture");
    const auto denied = scanner.scan({busy, clean}, [](const ScanResult&) {});
    CloseHandle(handle);
    require(denied.errors == 1 && denied.scanned == 1, "sharing violation stopped scan");
#else
    const auto privateFile = root / "private";
    writeFile(privateFile, fixture);
    fs::permissions(privateFile, fs::perms::none);
    if (!std::ifstream(privateFile).is_open()) {
        const auto denied = scanner.scan({privateFile, clean}, [](const ScanResult&) {});
        require(denied.errors == 1 && denied.scanned == 1, "unreadable file stopped scan");
    }
#endif
}

void testCancellation(const fs::path& root, SignatureEngine& signatures) {
    Scanner scanner(signatures);
    std::stop_source stop;
    stop.request_stop();
    const auto stopped = scanner.scan({root}, [](const ScanResult&) {}, stop.get_token());
    require(stopped.interrupted && stopped.scanned == 0, "pre-cancelled job scanned files");
    const auto dir = root / "cancel";
    for (int i = 0; i < 64; ++i) writeFile(dir / std::to_string(i), "clean");
    std::stop_source active;
    const auto partial = scanner.scan({dir}, [&](const ScanResult&) { active.request_stop(); },
                                      active.get_token());
    require(partial.interrupted && partial.scanned > 0 && partial.scanned < 64,
            "active cancellation failed to return partial statistics");
}

void testHeuristics(const fs::path& root, SignatureEngine& signatures) {
    Scanner scanner(signatures);
    const auto masked = root / "Temp" / "report.PDF.ExE";
    writeFile(masked, "safe fixture");
    auto result = scanner.scanFile(masked);
    require(result.status == ScanStatus::Suspicious && result.heuristicScore == 80 &&
            result.code == "AV200" && !result.reason.empty(), "double extension was not explained");
    require(readFile(masked) == "safe fixture", "heuristic modified input");

    // A safe 68-byte fixture containing only the two PE markers used by the rule.
    std::string markers(68, '\0');
    markers[0] = 'M';
    markers[1] = 'Z';
    markers[60] = 64;
    markers[64] = 'P';
    markers[65] = 'E';
    const auto image = root / "scan.jpg";
    writeFile(image, markers);
    result = scanner.scanFile(image);
    require(result.status == ScanStatus::Suspicious && result.heuristicScore == 50,
            "executable masquerading as an image was missed");
    markers[63] = static_cast<char>(255);
    writeFile(image, markers);
    require(scanner.scanFile(image).status == ScanStatus::Clean, "invalid PE offset accepted");

    ScanOptions options;
    options.heuristicThreshold = 90;
    Scanner strict(signatures, {}, options);
    require(strict.scanFile(masked).status == ScanStatus::Clean, "threshold ignored");
    writeFile(masked, fixture);
    require(scanner.scanFile(masked).status == ScanStatus::Threat, "heuristics overrode exact match");
}

void testParallel(const fs::path& root, SignatureEngine& signatures) {
    const auto dir = root / "parallel";
    for (int i = 0; i < 80; ++i) writeFile(dir / std::to_string(i), "clean");
    writeFile(dir / "skip", "clean");
    writeFile(dir / "known", fixture);
    writeFile(dir / "also-known", "other engine");
    writeFile(dir / "broken", "external error");
    std::atomic_int active = 0, peak = 0, calls = 0, pauses = 0;
    ScanOptions options;
    options.workers = 3;
    options.waitIfPaused = [&](std::stop_token) { ++pauses; };
    options.extraCheck = [&](const fs::path& file, std::stop_token) -> std::optional<std::string> {
        ++calls;
        const int n = ++active;
        int previous = peak;
        while (previous < n && !peak.compare_exchange_weak(previous, n)) {}
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
        --active;
        if (file.filename() == "also-known") return "Test.Clam";
        if (file.filename() == "broken") throw std::runtime_error("engine timeout");
        return {};
    };
    Scanner scanner(signatures, {dir / "skip"}, options);
    const auto caller = std::this_thread::get_id();
    std::set<fs::path> paths;
    const auto result = scanner.scan({dir / "0", dir, dir}, [&](const ScanResult& item) {
        require(std::this_thread::get_id() == caller, "worker called receiver");
        require(paths.insert(item.path).second, "duplicate result");
    });
    require(peak > 1 && peak <= 3 && !active && pauses > 0, "pool or pause hook failed");
    require(calls == 82 && result.scanned == 82 && result.threats == 2 &&
            result.errors == 1 && result.skipped == 1, "wrong external engine result or root deduplication");

    // The external engine must not be allowed to combine its verdict with a stale digest.
#ifndef _WIN32
    options.extraCheck = [&](const fs::path& file, std::stop_token) -> std::optional<std::string> {
        writeFile(file, "changed during scan");
        return {};
    };
    require(Scanner(signatures, {}, options).scanFile(dir / "0").status == ScanStatus::Error,
            "concurrent replacement reported CLEAN");
#endif
}

void testInvalidDatabase(const fs::path& root) {
    const auto missing = root / "absent.sqlite";
    const auto damaged = root / "damaged.sqlite";
    writeFile(damaged, "invalid database");
    for (const auto& path : {missing, damaged}) {
        bool failed = false;
        try {
            SignatureEngine invalid(path);
            (void)invalid.lookup(fixtureHash);
        } catch (const std::exception&) {
            failed = true;
        }
        require(failed, "unavailable database silently produced a clean verdict");
    }
    require(!fs::exists(missing), "opening a missing database created it");
}
}  // namespace

int main(int argc, char** argv) {
    try {
        require(argc == 2, "expected a scenario name");
        TempDirectory temp;
        const std::string scenario(argv[1]);
        if (scenario == "invalid_database") {
            testInvalidDatabase(temp.root);
        } else {
            const auto db = temp.root / "signatures.sqlite";
            createDatabase(db);
            SignatureEngine signatures(db);
            using Test = void (*)(const fs::path&, SignatureEngine&);
            const std::map<std::string, Test> tests{
                {"signature", testSignature}, {"hashing", testHashing}, {"traversal", testTraversal},
                {"path_boundaries", testPathBoundaries}, {"read_errors", testReadErrors}, {"cancellation", testCancellation},
                {"heuristics", testHeuristics}, {"parallel", testParallel}};
            tests.at(scenario)(temp.root, signatures);
        }
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
