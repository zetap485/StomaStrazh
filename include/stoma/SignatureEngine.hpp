#pragma once

#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>

namespace stoma {

struct Signature {
    std::string sha256;
    std::string threatName;
    std::string source;
    std::int64_t signatureVersion;
    std::string createdAt;
};

class SignatureEngine {
public:
    explicit SignatureEngine(const std::filesystem::path& database);
    ~SignatureEngine();

    // Returns nullopt only after a successful query with no matching row.
    std::optional<Signature> lookup(const std::string& sha256) const;

private:
    struct Connection;
    std::unique_ptr<Connection> connection_;
};

} // namespace stoma
