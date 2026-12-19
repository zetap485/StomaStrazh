#pragma once

#include "stoma/Scanner.hpp"

#include <memory>

namespace stoma {

using Id = std::int64_t;

struct Session {
    Id id;
    std::string type, started, finished, status;
    ScanSummary summary;
};

struct Event {
    std::string time, action, detail, path, result, code, severity;
    Id session = 0;
};

struct EventFilter {
    // Inclusive local timestamps in SQLite format. Empty fields match all.
    std::string since, until, action, result;
};

struct Quarantined {
    Id id;
    std::filesystem::path path;
    std::string sha256, reason, time;
};

// One instance per profile. All methods may be called by the scanner and GUI
// concurrently. A failed operation throws with a message suitable for the user.
class Storage {
public:
    explicit Storage(const std::filesystem::path& stateDirectory);
    ~Storage();

    Id beginScan(const std::string& type);
    void record(Id id, const ScanResult& result);
    void finishScan(Id id, const ScanSummary& summary);
    std::vector<Session> sessions(int limit = 100);
    std::vector<ScanResult> results(Id id, int limit = 1000);
    std::vector<ScanResult> findings(Id id, int limit = 1000);

    void event(const std::string& action, const std::string& detail);
    std::vector<Event> events(int limit = 1000, const EventFilter& filter = {});
    void exportLog(const std::filesystem::path& target, bool json, const EventFilter& filter = {});

    Id quarantine(const ScanResult& result);
    std::vector<Quarantined> quarantineItems();
    void restore(Id id, const std::filesystem::path& destination = {});
    static bool canRemove();
    void remove(Id id, bool confirmed);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace stoma
