#include <stoma/LocalUpdate.hpp>
#include <stoma/HashService.hpp>
#include <stoma/SignatureEngine.hpp>

#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLockFile>
#include <QSaveFile>
#include <QTemporaryDir>
#include <sqlite3.h>

#include <memory>
#include <stdexcept>

namespace stoma {
namespace fs = std::filesystem;
namespace {
using Database = std::unique_ptr<sqlite3, decltype(&sqlite3_close)>;
using Query = std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)>;
constexpr qint64 maxPackage = 16 * 1024 * 1024;

QString native(const fs::path& path) {
#ifdef _WIN32
    return QString::fromStdWString(path.native());
#else
    return QString::fromStdString(path.native());
#endif
}

void require(bool ok, const char* message) {
    if (!ok) throw std::runtime_error(message);
}

bool digest(const QString& hash) {
    if (hash.size() != 64) return false;
    for (const auto c : hash)
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    return true;
}

QJsonObject readJson(const fs::path& path, qint64 limit) {
    QFile input(native(path));
    require(input.open(QIODevice::ReadOnly), "Не удалось открыть пакет или указатель базы.");
    const auto bytes = input.read(limit + 1);
    require(!bytes.isEmpty() && bytes.size() <= limit && input.atEnd() && input.error() == QFile::NoError,
            "Неверный размер пакета или ошибка чтения.");
    auto doc = QJsonDocument::fromJson(bytes);
    require(doc.isObject(), "Повреждён JSON пакета или указателя базы.");
    return doc.object();
}

Database open(const fs::path& path, int mode) {
    sqlite3* raw = nullptr;
    auto utf8 = fs::absolute(path).u8string();
    auto result = sqlite3_open_v2(reinterpret_cast<const char*>(utf8.c_str()), &raw, mode, nullptr);
    Database db(raw, sqlite3_close);
    require(result == SQLITE_OK, "Не удалось открыть локальную базу сигнатур.");
    sqlite3_db_config(raw, SQLITE_DBCONFIG_TRUSTED_SCHEMA, 0, nullptr);
    return db;
}

Query prepare(sqlite3* db, const char* sql) {
    sqlite3_stmt* statement = nullptr;
    require(sqlite3_prepare_v2(db, sql, -1, &statement, nullptr) == SQLITE_OK,
            "Ошибка структуры локальной базы сигнатур.");
    return Query(statement, sqlite3_finalize);
}

int versionOf(const fs::path& path) {
    auto db = open(path, SQLITE_OPEN_READONLY);
    auto schema = prepare(db.get(), "PRAGMA user_version");
    require(sqlite3_step(schema.get()) == SQLITE_ROW && sqlite3_column_int(schema.get(), 0) == 1,
            "Неподдерживаемая версия схемы базы сигнатур.");
    auto current = prepare(db.get(), "SELECT MAX(signature_version) FROM signatures");
    require(sqlite3_step(current.get()) == SQLITE_ROW && sqlite3_column_int(current.get(), 0) > 0,
            "Не удалось определить версию локальной базы.");
    return sqlite3_column_int(current.get(), 0);
}

void execute(sqlite3* db, const char* sql) {
    require(sqlite3_exec(db, sql, nullptr, nullptr, nullptr) == SQLITE_OK,
            "Ошибка транзакции обновления сигнатур.");
}

void bind(sqlite3_stmt* stmt, int index, const QString& value) {
    const auto utf8 = value.toUtf8();
    require(sqlite3_bind_text(stmt, index, utf8.constData(), static_cast<int>(utf8.size()),
                             SQLITE_TRANSIENT) == SQLITE_OK, "Ошибка записи сигнатуры.");
}

// Only data crosses the trust boundary. No SQL, file paths or SQLite objects
// are ever imported from a package. A failed transaction affects only staging.
std::string apply(const fs::path& file, const QJsonArray& rows, int version, const QString& created) {
    auto db = open(file, SQLITE_OPEN_READWRITE);
    execute(db.get(), "PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; BEGIN IMMEDIATE;");
    auto stmt = prepare(db.get(),
        "INSERT INTO signatures(sha256,threat_name,source,signature_version,created_at) VALUES(?,?,?,?,?)");
    std::string first;
    for (const auto& row : rows) {
        const auto item = row.toObject();
        auto hash = item.value("sha256").toString();
        auto name = item.value("threat_name").toString().trimmed();
        auto source = item.value("source").toString("SSUPD").trimmed();
        require(digest(hash) && !name.isEmpty() && name.size() <= 256 && !source.isEmpty() &&
                source.size() <= 128 && !name.contains(QChar::Null) && !source.contains(QChar::Null),
                "Некорректная запись сигнатуры в пакете.");
        if (first.empty()) first = hash.toStdString();
        bind(stmt.get(), 1, hash);
        bind(stmt.get(), 2, name);
        bind(stmt.get(), 3, source);
        require(sqlite3_bind_int(stmt.get(), 4, version) == SQLITE_OK, "Ошибка записи версии.");
        bind(stmt.get(), 5, created);
        require(sqlite3_step(stmt.get()) == SQLITE_DONE, "Повтор SHA-256 или ошибка записи сигнатуры.");
        sqlite3_reset(stmt.get());
    }
    execute(db.get(), "COMMIT");
    return first;
}

void atomicWrite(const fs::path& target, const QByteArray& data) {
    QSaveFile file(native(target));
    file.setDirectWriteFallback(false);
    require(file.open(QIODevice::WriteOnly) && file.write(data) == data.size() && file.commit(),
            "Не удалось сохранить обновление. Проверьте права и свободное место.");
}

} // namespace

LocalDatabase resolveLocalDatabase(const fs::path& bundled, const fs::path& profile) {
    const auto dir = profile / "local-signatures";
    if (!fs::exists(dir / "current.json")) {
        SignatureEngine check(bundled);
        return {bundled, versionOf(bundled), {}};
    }
    const auto marker = readJson(dir / "current.json", 2048);
    const auto slot = marker.value("slot").toString();
    const auto hash = marker.value("sha256").toString();
    const int version = marker.value("version").toInt();
    require((slot == "a.db" || slot == "b.db") && digest(hash) && version > 0,
            "Повреждён указатель базы сигнатур.");
    const auto file = dir / slot.toStdString();
    require(sha256File(file) == marker.value("database_sha256").toString().toStdString() &&
            versionOf(file) == version, "Повреждена установленная база сигнатур.");
    SignatureEngine check(file);
    return {file, version, hash.toStdString()};
}

LocalDatabase installLocalUpdate(const fs::path& package, const fs::path& bundled, const fs::path& profile) {
    const auto dir = profile / "local-signatures";
    fs::create_directories(dir);
    QLockFile lock(native(dir / "update.lock"));
    require(lock.tryLock(0), "Обновление локальной базы уже выполняется.");
    auto active = resolveLocalDatabase(bundled, profile);
    const auto outer = readJson(package, maxPackage);
    const auto manifest = outer.value("manifest").toObject();
    const int version = manifest.value("signature_version").toInt();
    const auto created = manifest.value("created_at").toString();
    const auto hash = manifest.value("sha256").toString();
    require(manifest.value("format_version").toInt() == 1 && created.size() <= 64 &&
            QDateTime::fromString(created, Qt::ISODate).isValid(), "Неверный формат манифеста обновления.");
    require(version > active.version, "Версия пакета должна быть выше установленной.");
    const auto payload = QByteArray::fromBase64(outer.value("payload").toString().toLatin1(),
                                                QByteArray::AbortOnBase64DecodingErrors);
    require(!payload.isEmpty() && digest(hash) &&
            QCryptographicHash::hash(payload, QCryptographicHash::Sha256).toHex() == hash.toLatin1(),
            "Пакет обновления повреждён. Не совпадает SHA-256.");
    const auto data = QJsonDocument::fromJson(payload).object();
    const auto rows = data.value("signatures").toArray();
    require(data.value("schema_version").toInt() == 1 && data.value("signature_version").toInt() == version &&
            !rows.isEmpty() && rows.size() <= 50000, "Неверная схема или версия данных пакета.");

    QTemporaryDir temporary(native(dir / "pending-XXXXXX"));
    require(temporary.isValid(), "Не удалось создать временный каталог обновления.");
    const auto staged = fs::path(temporary.path().toStdU16String()) / "signatures.db";
    require(QFile::copy(native(active.path), native(staged)), "Не удалось подготовить копию базы.");
    auto first = apply(staged, rows, version, created);
    auto test = [&](const fs::path& path) {
        SignatureEngine engine(path);
        auto result = engine.lookup(first);
        require(versionOf(path) == version && result && result->signatureVersion == version,
                "Тестовый запрос к обновлённой базе не выполнен.");
    };
    test(staged);

    // Keep the entire previous database in place until the next successful
    // update. A crash or I/O error cannot expose a partially written set.
    const QString slot = active.path == dir / "a.db" ? "b.db" : "a.db";
    const auto target = dir / slot.toStdString();
    const auto expected = sha256File(staged);
    QSaveFile output(native(target));
    QFile input(native(staged));
    require(input.open(QIODevice::ReadOnly) && output.open(QIODevice::WriteOnly),
            "Не удалось открыть новый слот базы.");
    while (!input.atEnd()) {
        auto block = input.read(1024 * 1024);
        require(!block.isEmpty() && output.write(block) == block.size(), "Ошибка копирования базы.");
    }
    require(output.commit() && sha256File(target) == expected, "Ошибка сохранения новой базы.");
    test(target);
    QJsonObject marker{{"slot", slot}, {"version", version}, {"sha256", hash},
                       {"database_sha256", QString::fromStdString(expected)}};
    LocalDatabase result{target, version, hash.toStdString()};
    atomicWrite(dir / "current.json", QJsonDocument(marker).toJson(QJsonDocument::Compact));
    return result;
}

} // namespace stoma
