#include "stoma/HashService.hpp"
#include "stoma/Storage.hpp"

#include <sqlite3.h>
#include <fstream>
#include <iostream>
#include <random>
#include <stdexcept>

namespace fs = std::filesystem;
using namespace stoma;

namespace {

void require(bool ok, const char* message) {
    if (!ok) throw std::runtime_error(message);
}

template<class Action>
void mustFail(Action action) {
    try {
        action();
    } catch (const std::exception&) {
        return;
    }
    throw std::runtime_error("expected operation to fail");
}

struct TemporaryDirectory {
    fs::path path;
    TemporaryDirectory() {
        do {
            path = fs::temp_directory_path() / ("stoma-storage-" + std::to_string(std::random_device{}()));
        } while (!fs::create_directory(path));
    }
    ~TemporaryDirectory() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
};

void write(const fs::path& path, const std::string& value) {
    std::ofstream out(path, std::ios::binary);
    out.exceptions(std::ios::failbit | std::ios::badbit);
    out << value;
}

std::string read(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    require(in.is_open(), "expected file");
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

void interruptedMove(const fs::path& database) {
    sqlite3* raw = nullptr;
    auto name = database.u8string();
    auto status = sqlite3_open_v2(reinterpret_cast<const char*>(name.c_str()), &raw,
                                  SQLITE_OPEN_READWRITE, nullptr);
    std::unique_ptr<sqlite3, decltype(&sqlite3_close)> connection(raw, sqlite3_close);
    require(status == SQLITE_OK, "could not open test state");
    require(sqlite3_exec(raw, "UPDATE quarantine SET state='moving' WHERE state='held'",
                         nullptr, nullptr, nullptr) == SQLITE_OK, "simulate interrupted move");
}

void testStorage() {
    TemporaryDirectory folder;
    auto state = folder.path / "state";
    auto file = folder.path / fs::path(u8"снимок.doc.exe");
    const std::string contents = "private content not for export";
    write(file, contents);
    ScanResult result{file, ScanStatus::Suspicious, sha256File(file), {}, "Double extension", "AV200", 55};
    const auto json = folder.path / "export.json";
    const auto csv = folder.path / "export.csv";
    Id session, quarantine;
    {
        Storage db(state);
        session = db.beginScan("Выборочная");
        auto clean = result;
        clean.status = ScanStatus::Clean;
        mustFail([&] { db.quarantine(clean); });
        for (int i = 0; i < 1100; ++i) db.record(session, clean);
        db.record(session, result);
        ScanSummary summary{};
        summary.scanned = 1101;
        summary.suspicious = 1;
        summary.interrupted = true;
        summary.durationSeconds = 1.25;
        db.finishScan(session, summary);
        require(db.results(session).size() == 1000, "row limit ignored");
        auto findings = db.findings(session);
        require(findings.size() == 1 && findings.front().heuristicScore == 55 &&
                findings.front().path == file, "findings beyond the first page lost");
        db.event("test", "=a,\"b\"\n\\c");
        db.exportLog(json, true);
        db.exportLog(csv, false);
        mustFail([&] { db.exportLog(csv, true); });
        require(read(json).find("\\\"b\\\"\\u000a\\\\c") != std::string::npos, "JSON escaping");
        require(read(csv).find("'=a,\"\"b\"\"") != std::string::npos, "CSV escaping");
        require(read(json).find(contents) == std::string::npos &&
                read(csv).find(contents) == std::string::npos, "file contents leaked");
        write(file, "changed");
        mustFail([&] { db.quarantine(result); });
        require(read(file) == "changed", "moved a changed file");
        write(file, contents);
        quarantine = db.quarantine(result);
        require(!fs::exists(file), "original still accessible");
        auto unfinished = db.beginScan("Прерванная");
        db.record(unfinished, result);
    }
    interruptedMove(state / "history.sqlite");
    {
        Storage db(state);
        const auto sessions = db.sessions();
        require(sessions.size() == 2 && sessions.front().summary.interrupted &&
                sessions.front().summary.suspicious == 1 &&
                sessions.back().summary.scanned == 1101 && sessions.back().summary.interrupted &&
                sessions.back().summary.durationSeconds == 1.25, "session persistence / recovery");
        auto objects = db.quarantineItems();
        require(objects.size() == 1 && objects.front().path == file &&
                objects.front().id == quarantine, "quarantine recovery");
        write(file, "existing");
        mustFail([&] { db.restore(quarantine); });
        require(read(file) == "existing", "restore overwrote another file");
        fs::remove(file);
        auto container = fs::directory_iterator(state / "Quarantine")->path();
        const auto sealed = read(container);
#ifdef _WIN32
        require(sealed.find(contents) == std::string::npos, "plaintext in quarantine");
        auto tampered = sealed;
        tampered.back() ^= 1;
        write(container, tampered);
        mustFail([&] { db.restore(quarantine); });
        mustFail([&] { db.remove(quarantine, true); });
        require(!fs::exists(file), "restored a tampered file");
#endif
        write(container, "broken");
        mustFail([&] { db.restore(quarantine); });
        require(!fs::exists(file), "restored a damaged file");
        write(container, sealed);
        db.restore(quarantine);
        require(read(file) == contents && db.quarantineItems().empty(), "restore changed file");
        auto second = db.quarantine(result);
        mustFail([&] { db.remove(second, false); });
        require(db.quarantineItems().size() == 1, "deleted without confirmation");
        db.remove(second, true);
        require(db.quarantineItems().empty() && fs::is_empty(state / "Quarantine"), "deletion failed");
        mustFail([&] { db.restore(second); });

        for (auto size : {0, 2 * 1024 * 1024 + 17}) {
            std::string bytes(size, '\0');
            if (size) bytes.back() = 'x';
            write(file, bytes);
            result.sha256 = sha256File(file);
            auto id = db.quarantine(result);
            require(!fs::exists(file), "original still exists");
            db.restore(id);
            require(read(file) == bytes, "empty or multiblock restore failed");
        }
    }
}
} // namespace

int main() {
    try {
        testStorage();
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
