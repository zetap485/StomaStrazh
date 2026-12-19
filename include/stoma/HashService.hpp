#pragma once

#include <filesystem>
#include <functional>
#include <span>
#include <stop_token>
#include <string>

namespace stoma {

struct FileChecks {
    std::function<void(std::span<const unsigned char>)> inspectHeader;
    // The read handle stays open until this callback finishes. Verify the file
    // identity and timestamps again before returning the final result.
    std::function<void(const std::string&)> inspectDigest;
};

// Returns a lowercase SHA-256 digest. Read failures and cancellation throw
// std::runtime_error; a partial digest is never returned.
std::string sha256File(const std::filesystem::path& path, std::stop_token stop = {},
                       const FileChecks& checks = {});

} // namespace stoma
