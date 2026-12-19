#pragma once

#include <filesystem>
#include <span>
#include <string>

namespace stoma {

struct RiskAssessment {
    int score = 0;
    std::string reasons;
};

// Uses only the name, attributes and the initial block already read for SHA-256.
RiskAssessment analyzeFile(const std::filesystem::path& path,
                           std::span<const unsigned char> header);

} // namespace stoma
