#pragma once

#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <stop_token>
#include <string>
#include <vector>

namespace stoma {

class SignatureEngine;

enum class ScanStatus { Clean, Threat, Error, Skipped };

struct ScanResult {
    std::filesystem::path path;
    ScanStatus status;
    std::string sha256;
    std::string threatName;
    std::string reason;
    std::string code;
};

struct ScanSummary {
    std::uint64_t scanned = 0; // Files with a completed signature lookup.
    std::uint64_t threats = 0; // Included in scanned.
    std::uint64_t skipped = 0;
    std::uint64_t errors = 0;
    bool interrupted = false;
    double durationSeconds = 0;
};

class Scanner {
public:
    explicit Scanner(SignatureEngine& signatures,
                     std::vector<std::filesystem::path> exclusions = {});

    ScanResult scanFile(const std::filesystem::path& path, std::stop_token stop = {}) const;
    ScanSummary scan(const std::vector<std::filesystem::path>& paths,
                     std::function<void(const ScanResult&)> onResult = {},
                     std::stop_token stop = {}) const;

private:
    // Returns no result for a directory eligible for traversal.
    std::optional<ScanResult> inspect(const std::filesystem::path& path,
                                      std::stop_token stop) const;

    SignatureEngine& signatures_;
    std::vector<std::filesystem::path> exclusions_;
};

} // namespace stoma
