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

fs::path utf8Path(const std::string& value) {
    return fs::path(std::u8string(value.begin(), value.end()));
}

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

void testLegacyJournal() {
    TemporaryDirectory folder;
    auto name = (folder.path / "history.sqlite").u8string();
    sqlite3* raw = nullptr;
    auto status = sqlite3_open(reinterpret_cast<const char*>(name.c_str()), &raw);
    std::unique_ptr<sqlite3, decltype(&sqlite3_close)> connection(raw, sqlite3_close);
    require(status == SQLITE_OK, "open legacy journal");
    require(sqlite3_exec(raw, "CREATE TABLE events(id INTEGER PRIMARY KEY,time TEXT,action TEXT,detail TEXT);"
                               "INSERT INTO events VALUES(1,'2024-01-02 12:00:00','AV301','legacy.txt');",
                         nullptr, nullptr, nullptr) == SQLITE_OK, "legacy schema");
    {
        Storage db(folder.path);
        const auto events = db.events();
        require(events.size() == 1 && events[0].detail == "legacy.txt" && events[0].path == "legacy.txt" &&
                events[0].code == "AV301" && events[0].result == "ERROR", "legacy row lost");
        db.event("AV401", "confidential update details");
        auto notes = db.events();
        require(notes[0].code == "AV401" && notes[0].severity == "ERROR", "update failure missing");
    }
    sqlite3_stmt* statement = nullptr;
    require(sqlite3_prepare_v2(raw, "SELECT code,message FROM diagnostics", -1, &statement, nullptr) == SQLITE_OK,
            "missing diagnostic log");
    std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)> log(statement, sqlite3_finalize);
    require(sqlite3_step(statement) == SQLITE_ROW &&
            std::string(reinterpret_cast<const char*>(sqlite3_column_text(statement, 0))) == "AV401" &&
            std::string(reinterpret_cast<const char*>(sqlite3_column_text(statement, 1))).find("confidential") ==
                std::string::npos, "unsafe diagnostic log");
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
        auto detected = db.events(1, {{}, {}, "Анализ файла", "SUSPICIOUS"});
        require(detected.size() == 1 && detected[0].session == session &&
                detected[0].code == "AV200" && detected[0].severity == "WARN" &&
                utf8Path(detected[0].path) == file, "structured finding or filter failure");
        require(db.events(5, {{}, {}, "Проверка", "SUSPICIOUS"}).empty(), "event filter mismatch");
        require(db.events(5, {"2099-12-31 23:59:59", {}, {}, {}}).empty(), "lower bound ignored");
        require(db.events(5, {{}, "2000-01-01 00:00:00", {}, {}}).empty(), "upper bound ignored");
        EventFilter filter{detected[0].time, detected[0].time, "Анализ файла", "SUSPICIOUS"};
        const auto filtered = folder.path / "filtered.json";
        db.exportLog(filtered, true, filter);
        const auto report = read(filtered);
        require(report.find(R"("result":"SUSPICIOUS")") != std::string::npos &&
                report.find(R"("path":)") != std::string::npos &&
                report.find("AV100") == std::string::npos && report.find("AV200") != std::string::npos,
                "filtered JSON mismatch");
        db.exportLog(json, true);
        db.exportLog(csv, false);
        mustFail([&] { db.exportLog(csv, true); });
        require(read(json).find("\\\"b\\\"\\u000a\\\\c") != std::string::npos, "JSON escaping");
        require(read(csv).find("path,result,code,severity,session_id") != std::string::npos,
                "missing CSV fields");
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
        if (Storage::canRemove()) {
            db.remove(second, true);
            require(db.quarantineItems().empty() && fs::is_empty(state / "Quarantine"), "deletion failed");
            mustFail([&] { db.restore(second); });
        } else {
            mustFail([&] { db.remove(second, true); });
            db.restore(second);
        }

        write(file, contents);
        auto alternate = db.quarantine(result);
        write(file, "existing");
        auto target = folder.path / fs::path(u8"восстановлено.txt");
        mustFail([&] { db.restore(alternate, "relative.txt"); });
        mustFail([&] { db.restore(alternate, state / "Quarantine" / "unsafe.txt"); });
        mustFail([&] { db.restore(alternate, folder.path / ".." / "unsafe.txt"); });
        mustFail([&] { db.restore(alternate, file); });
#ifndef _WIN32
        auto redirect = folder.path / "link";
        fs::create_directory_symlink(folder.path, redirect);
        mustFail([&] { db.restore(alternate, redirect / "unsafe.txt"); });
        fs::create_symlink(target, folder.path / "dangling");
        mustFail([&] { db.restore(alternate, folder.path / "dangling"); });
#endif
        db.restore(alternate, target);
        require(read(target) == contents && read(file) == "existing" && db.quarantineItems().empty(),
                "unsafe alternate restore");
        auto restored = db.events(1);
        require(restored[0].result == "RESTORED" && utf8Path(restored[0].path) == target,
                "wrong destination in journal");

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
        testLegacyJournal();
        testStorage();
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
