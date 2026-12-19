#pragma once

#include <filesystem>
#include <string>

namespace stoma {

struct LocalDatabase {
    std::filesystem::path path;
    int version;
    std::string sha256; // SHA-256 of the last applied payload, empty for the bundled set.
};

// Keep the bundled database immutable. The caller serializes updates with scans.
LocalDatabase resolveLocalDatabase(const std::filesystem::path& bundled,
                                   const std::filesystem::path& profile);
LocalDatabase installLocalUpdate(const std::filesystem::path& package,
                                 const std::filesystem::path& bundled,
                                 const std::filesystem::path& profile);

} // namespace stoma
