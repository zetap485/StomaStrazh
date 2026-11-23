#pragma once

#include <filesystem>
#include <stop_token>
#include <string>

namespace stoma {

// Returns a lowercase SHA-256 digest. Read failures and cancellation throw
// std::runtime_error; a partial digest is never returned.
std::string sha256File(const std::filesystem::path& path, std::stop_token stop = {});

} // namespace stoma
