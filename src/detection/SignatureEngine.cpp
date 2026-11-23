#include "stoma/SignatureEngine.hpp"

#include <sqlite3.h>

#include <mutex>
#include <stdexcept>

namespace stoma {
namespace {

using Database = std::unique_ptr<sqlite3, decltype(&sqlite3_close)>;
using Statement = std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)>;

Statement prepare(sqlite3* db, const char* sql) {
    sqlite3_stmt* raw = nullptr;
    int status = sqlite3_prepare_v2(db, sql, -1, &raw, nullptr);
    Statement statement(raw, sqlite3_finalize);
    if (status != SQLITE_OK) {
        throw std::runtime_error("Ошибка структуры или чтения базы сигнатур.");
    }
    return statement;
}

std::string textColumn(sqlite3_stmt* statement, int column) {
    const auto* value = sqlite3_column_text(statement, column);
    if (!value) {
        if (sqlite3_column_type(statement, column) == SQLITE_NULL) {
            return {};
        }
        throw std::runtime_error("Не удалось прочитать поле сигнатуры.");
    }
    return {reinterpret_cast<const char*>(value),
            static_cast<std::size_t>(sqlite3_column_bytes(statement, column))};
}

} // namespace

struct SignatureEngine::Connection {
    Database db{nullptr, sqlite3_close};
    Statement lookup{nullptr, sqlite3_finalize};
    std::mutex mutex;
};

SignatureEngine::SignatureEngine(const std::filesystem::path& database)
    : connection_(std::make_unique<Connection>()) {
    const auto path = std::filesystem::absolute(database).u8string();
    sqlite3* raw = nullptr;
    int status = sqlite3_open_v2(reinterpret_cast<const char*>(path.c_str()), &raw,
                                 SQLITE_OPEN_READONLY, nullptr);
    connection_->db.reset(raw);
    if (status != SQLITE_OK) {
        throw std::runtime_error("Не удалось открыть базу сигнатур.");
    }
    auto check = prepare(raw, "PRAGMA quick_check(1)");
    if (sqlite3_step(check.get()) != SQLITE_ROW || textColumn(check.get(), 0) != "ok") {
        throw std::runtime_error("Нарушена целостность базы сигнатур.");
    }
    connection_->lookup = prepare(raw,
        "SELECT threat_name, source, signature_version, created_at "
        "FROM signatures WHERE sha256 = ?1");
}

SignatureEngine::~SignatureEngine() = default;

std::optional<Signature> SignatureEngine::lookup(const std::string& sha256) const {
    if (sha256.size() != 64 || sha256.find_first_not_of("0123456789ABCDEFabcdef") != std::string::npos) {
        throw std::invalid_argument("Некорректный формат SHA-256.");
    }
    std::string digest = sha256;
    for (char& c : digest) {
        if (c >= 'A' && c <= 'F') {
            c = static_cast<char>(c + ('a' - 'A'));
        }
    }
    const std::lock_guard lock(connection_->mutex);
    sqlite3_stmt* statement = connection_->lookup.get();
    if (sqlite3_bind_text(statement, 1, digest.c_str(), 64, SQLITE_TRANSIENT) != SQLITE_OK) {
        throw std::runtime_error("Не удалось передать SHA-256 для поиска.");
    }
    // Finish the read transaction on every exit, including a metadata error.
    const std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_reset)> reset(statement, sqlite3_reset);
    const int status = sqlite3_step(statement);
    if (status == SQLITE_DONE) {
        return std::nullopt;
    }
    if (status != SQLITE_ROW) {
        throw std::runtime_error("Не удалось выполнить поиск по базе сигнатур.");
    }
    auto name = textColumn(statement, 0);
    if (name.empty()) {
        throw std::runtime_error("Отсутствует имя угрозы в базе сигнатур.");
    }
    return Signature{digest, name, textColumn(statement, 1),
                     sqlite3_column_int64(statement, 2), textColumn(statement, 3)};
}

} // namespace stoma
