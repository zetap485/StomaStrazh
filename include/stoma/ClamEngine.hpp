#pragma once

#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <stop_token>
#include <string>

namespace stoma {

// Construction verifies and compiles the signed databases. Retain a shared
// instance across scans; its read-only scan method supports multiple workers.
class ClamEngine {
public:
    ClamEngine(const std::filesystem::path& engineDirectory,
               const std::filesystem::path& databaseDirectory);
    ~ClamEngine();
    std::optional<std::string> scan(const std::filesystem::path& file) const;
    unsigned definitions() const;
    unsigned version() const;
    std::int64_t databaseTime() const; // Daily publication time in Unix seconds.
private:
    struct State;
    std::unique_ptr<State> state_;
};

bool hasClamDatabase(const std::filesystem::path& engineDirectory,
                     const std::filesystem::path& databaseDirectory);

std::shared_ptr<ClamEngine> updateClam(const std::filesystem::path& engineDirectory,
                                      const std::filesystem::path& databaseDirectory,
                                      std::stop_token stop = {},
                                      std::function<void(const std::string&)> progress = {},
                                      std::shared_ptr<ClamEngine> activeEngine = {});
} // namespace stoma
