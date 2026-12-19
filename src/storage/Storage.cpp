#include "stoma/Storage.hpp"
#include "stoma/HashService.hpp"

#include <sqlite3.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <mutex>
#include <stdexcept>
#include <string_view>
#include <system_error>

#ifdef _WIN32
#include <windows.h>
#include <wincrypt.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace stoma {
namespace fs = std::filesystem;
namespace {
using Error = std::runtime_error;

std::string utf8(const fs::path& path) {
    auto u = path.u8string();
    return {reinterpret_cast<const char*>(u.data()), u.size()};
}

fs::path fromUtf8(const std::string& value) {
    return fs::path(std::u8string(reinterpret_cast<const char8_t*>(value.data()), value.size()));
}

const char* statusName(ScanStatus status) {
    switch (status) {
    case ScanStatus::Clean: return "CLEAN";
    case ScanStatus::Threat: return "THREAT";
    case ScanStatus::Suspicious: return "SUSPICIOUS";
    case ScanStatus::Skipped: return "SKIPPED";
    case ScanStatus::Error: return "ERROR";
    }
    throw Error("Неизвестный результат проверки.");
}

ScanStatus parseStatus(const std::string& name) {
    for (auto s : {ScanStatus::Clean, ScanStatus::Threat, ScanStatus::Suspicious,
                   ScanStatus::Skipped, ScanStatus::Error}) {
        if (name == statusName(s)) return s;
    }
    throw Error("Некорректная запись журнала.");
}

void check(int code) {
    if (code != SQLITE_OK) {
        throw Error("Ошибка локального журнала SQLite, код " + std::to_string(code) + ".");
    }
}

class Statement {
    sqlite3_stmt* query_ = nullptr;
public:
    Statement(sqlite3* db, const char* sql) {
        check(sqlite3_prepare_v2(db, sql, -1, &query_, nullptr));
    }
    Statement(const Statement&) = delete;
    Statement& operator=(const Statement&) = delete;
    ~Statement() { sqlite3_finalize(query_); }

    void bind(int index, std::string_view value) {
        check(sqlite3_bind_text64(query_, index, value.data(), value.size(), SQLITE_TRANSIENT, SQLITE_UTF8));
    }
    void bind(int index, Id value) { check(sqlite3_bind_int64(query_, index, value)); }
    void real(int index, double value) { check(sqlite3_bind_double(query_, index, value)); }
    Id number(int i) const { return sqlite3_column_int64(query_, i); }
    double decimal(int i) const { return sqlite3_column_double(query_, i); }
    std::string text(int i) const {
        auto value = reinterpret_cast<const char*>(sqlite3_column_text(query_, i));
        if (!value) return {};
        return {value, static_cast<std::size_t>(sqlite3_column_bytes(query_, i))};
    }
    bool next() {
        int code = sqlite3_step(query_);
        if (code == SQLITE_ROW) return true;
        if (code != SQLITE_DONE) check(code);
        return false;
    }
    void execute() {
        int code = sqlite3_step(query_);
        sqlite3_reset(query_);
        if (code != SQLITE_DONE) check(code);
    }
};

std::string randomName() {
    std::array<unsigned char, 16> random{};
    sqlite3_randomness(static_cast<int>(random.size()), random.data());
    constexpr char digits[] = "0123456789abcdef";
    std::string name;
    for (auto b : random) {
        name += digits[b >> 4];
        name += digits[b & 15];
    }
    return name;
}

// Reject links and Windows junctions, including redirected parent directories.
void checkPath(const fs::path& path) {
    if (!path.is_absolute() || path.filename().empty() || path != path.lexically_normal())
        throw Error("Для карантина требуется полный путь к файлу.");
    auto prefix = path.root_path();
    for (const auto& part : path.relative_path()) {
        prefix /= part;
        std::error_code ec;
        auto info = fs::symlink_status(prefix, ec);
        if (ec == std::errc::no_such_file_or_directory && prefix == path) return;
        if (ec || fs::is_symlink(info))
            throw Error("Путь недоступен или содержит ссылку.");
#ifdef _WIN32
        DWORD attributes = GetFileAttributesW(prefix.c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_REPARSE_POINT))
            throw Error("Путь недоступен или содержит точку повторной обработки.");
#endif
    }
}

#ifndef _WIN32
void verify(const fs::path& path, const std::string& digest) {
    checkPath(path);
    if (sha256File(path) != digest)
        throw Error("Контрольная сумма изменилась. Требуется повторная проверка.");
}

#endif

// Return false only for a volume boundary. Never replace an unrelated file.
bool renameExclusive(const fs::path& from, const fs::path& to) {
#ifdef _WIN32
    if (MoveFileExW(from.c_str(), to.c_str(), MOVEFILE_WRITE_THROUGH)) return true;
    if (GetLastError() == ERROR_NOT_SAME_DEVICE) return false;
#elif defined(__linux__)
    if (renameat2(AT_FDCWD, from.c_str(), AT_FDCWD, to.c_str(), RENAME_NOREPLACE) == 0) return true;
    if (errno == EXDEV) return false;
#else
    std::error_code ec;
    fs::create_hard_link(from, to, ec);
    if (ec == std::errc::cross_device_link) return false;
    if (!ec && fs::remove(from, ec)) return true;
#endif
    throw Error("Перемещение невозможно. Проверьте права, блокировку и наличие файла назначения.");
}

#ifdef _WIN32
// Keep the source locked until its verified replacement is durable. Delete
// through the same handle so a concurrent rename cannot redirect deletion.
using Handle = std::unique_ptr<void, decltype(&CloseHandle)>;
using Bytes = std::vector<BYTE>;
constexpr DWORD chunk = 1024 * 1024;
constexpr DWORD zoneLimit = 64 * 1024;

Handle openLocked(const fs::path& path, bool create) {
    checkPath(path);
    if (path.relative_path().native().find(L':') != std::wstring::npos)
        throw Error("Нельзя изолировать отдельный поток файла.");
    Handle file(CreateFileW(path.c_str(), GENERIC_READ | DELETE | (create ? GENERIC_WRITE : 0),
        create ? 0 : FILE_SHARE_READ, nullptr, create ? CREATE_NEW : OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT, nullptr), CloseHandle);
    if (file.get() == INVALID_HANDLE_VALUE) {
        file.release();
        throw Error("Файл недоступен, заблокирован или уже существует.");
    }
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(file.get(), &info) || GetFileType(file.get()) != FILE_TYPE_DISK ||
        info.nNumberOfLinks != 1 || (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY |
            FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_ENCRYPTED)))
        throw Error("Карантин поддерживает только обычные файлы без дополнительных ссылок.");
    return file;
}

DWORD readBytes(HANDLE file, void* data, DWORD capacity) {
    DWORD count{};
    if (!ReadFile(file, data, capacity, &count, nullptr)) throw Error("Ошибка чтения файла.");
    return count;
}

void writeBytes(HANDLE file, const void* data, DWORD size) {
    DWORD count{};
    if (!WriteFile(file, data, size, &count, nullptr) || count != size)
        throw Error("Ошибка записи. Проверьте свободное место.");
}

// Preserve Mark of the Web. Never silently discard other NTFS streams.
Bytes readZone(const fs::path& path, HANDLE file) {
    Bytes zone{1}; // format version
    DWORD flags{};
    if (!GetVolumeInformationByHandleW(file, nullptr, 0, nullptr, nullptr, &flags, nullptr, 0))
        throw Error("Не удалось определить свойства диска.");
    if (!(flags & FILE_NAMED_STREAMS)) return zone;
    WIN32_FIND_STREAM_DATA stream{};
    std::unique_ptr<void, decltype(&FindClose)> cursor(
        FindFirstStreamW(path.c_str(), FindStreamInfoStandard, &stream, 0), FindClose);
    if (cursor.get() == INVALID_HANDLE_VALUE) {
        cursor.release();
        if (GetLastError() == ERROR_HANDLE_EOF) return zone;
        throw Error("Не удалось проверить потоки файла.");
    }
    do {
        if (!_wcsicmp(stream.cStreamName, L"::$DATA")) continue;
        if (_wcsicmp(stream.cStreamName, L":Zone.Identifier:$DATA") ||
            stream.StreamSize.QuadPart <= 0 || stream.StreamSize.QuadPart > zoneLimit)
            throw Error("У файла есть дополнительные потоки. Изоляция отменена во избежание потери данных.");
        Handle input(CreateFileW((path.native() + L":Zone.Identifier").c_str(), GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr), CloseHandle);
        DWORD size = static_cast<DWORD>(stream.StreamSize.QuadPart);
        zone.resize(1 + size);
        if (input.get() == INVALID_HANDLE_VALUE || readBytes(input.get(), zone.data() + 1, size) != size)
            throw Error("Не удалось прочитать метку происхождения файла.");
    } while (FindNextStreamW(cursor.get(), &stream));
    if (GetLastError() != ERROR_HANDLE_EOF) throw Error("Ошибка чтения потоков файла.");
    return zone;
}

// DPAPI protects each bounded record under the current Windows user. Bind
// records to their container and position. The journal stores the whole-file
// SHA-256, independently checked on every read, including before deletion.
void protect(HANDLE output, BYTE* bytes, DWORD size, std::string context) {
    DATA_BLOB input{size, bytes}, blob{};
    DATA_BLOB entropy{static_cast<DWORD>(context.size()), reinterpret_cast<BYTE*>(context.data())};
    if (!CryptProtectData(&input, nullptr, &entropy, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &blob))
        throw Error("Windows не удалось зашифровать файл для текущей учётной записи.");
    std::unique_ptr<void, decltype(&LocalFree)> memory(blob.pbData, LocalFree);
    writeBytes(output, &blob.cbData, sizeof(DWORD));
    writeBytes(output, blob.pbData, blob.cbData);
}

Bytes unseal(HANDLE input, const std::string& context, const std::string& digest, HANDLE output = nullptr) {
    HCRYPTPROV provider{};
    HCRYPTHASH hash{};
    if (!CryptAcquireContextW(&provider, nullptr, nullptr, PROV_RSA_AES, CRYPT_VERIFYCONTEXT))
        throw Error("Недоступен поставщик SHA-256.");
    struct Cleanup {
        HCRYPTPROV provider;
        HCRYPTHASH& hash;
        ~Cleanup() { if (hash) CryptDestroyHash(hash); CryptReleaseContext(provider, 0); }
    } cleanup{provider, hash};
    if (!CryptCreateHash(provider, CALG_SHA_256, 0, 0, &hash))
        throw Error("Недоступен SHA-256.");
    Bytes zone, encoded(chunk + zoneLimit);
    for (std::uint64_t index = 0;; ++index) {
        DWORD size{};
        DWORD got = readBytes(input, &size, sizeof(size));
        if (!got && index) break;
        if (got != sizeof(size) || size < 16 || size > encoded.size() ||
            readBytes(input, encoded.data(), size) != size)
            throw Error("Контейнер карантина повреждён.");
        auto key = context + std::to_string(index);
        DATA_BLOB record{size, encoded.data()}, plain{};
        DATA_BLOB entropy{static_cast<DWORD>(key.size()), reinterpret_cast<BYTE*>(key.data())};
        if (!CryptUnprotectData(&record, nullptr, &entropy, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &plain))
            throw Error("Контейнер повреждён или создан другой учётной записью Windows.");
        std::unique_ptr<void, decltype(&LocalFree)> memory(plain.pbData, LocalFree);
        if (!plain.cbData || plain.cbData > chunk) throw Error("Некорректный блок карантина.");
        if (!index) {
            if (plain.pbData[0] != 1 || plain.cbData > zoneLimit + 1)
                throw Error("Некорректный заголовок контейнера.");
            zone.assign(plain.pbData, plain.pbData + plain.cbData);
        } else {
            if (!CryptHashData(hash, plain.pbData, plain.cbData, 0)) throw Error("Ошибка SHA-256.");
            if (output) writeBytes(output, plain.pbData, plain.cbData);
        }
    }
    BYTE bytes[32];
    DWORD size = sizeof(bytes);
    if (!CryptGetHashParam(hash, HP_HASHVAL, bytes, &size, 0) || size != sizeof(bytes))
        throw Error("Ошибка SHA-256.");
    std::string actual;
    for (BYTE b : bytes) {
        actual += "0123456789abcdef"[b >> 4];
        actual += "0123456789abcdef"[b & 15];
    }
    if (actual != digest) throw Error("Контрольная сумма изменилась. Требуется повторная проверка.");
    return zone;
}

void discard(HANDLE file) {
    FILE_DISPOSITION_INFO info{TRUE};
    if (!SetFileInformationByHandle(file, FileDispositionInfo, &info, sizeof(info)))
        throw Error("Не удалось удалить исходный файл. Проверьте наличие обеих копий.");
}

void transfer(const fs::path& from, const fs::path& to, const std::string& digest, bool restore) {
    auto input = openLocked(from, false);
    checkPath(to);
    if (fs::exists(to)) throw Error("Файл с таким именем уже существует.");
    const auto context = utf8((restore ? from : to).filename()) + digest + "/";
    auto staging = to.parent_path() / (randomName() + ".partial");
    auto output = openLocked(staging, true);
    try {
        if (restore) {
            auto zone = unseal(input.get(), context, digest, output.get());
            if (zone.size() > 1) {
                Handle mark(CreateFileW((staging.native() + L":Zone.Identifier").c_str(), GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, CREATE_NEW, 0, nullptr),
                    CloseHandle);
                if (mark.get() == INVALID_HANDLE_VALUE) throw Error("Не удалось восстановить метку загрузки.");
                writeBytes(mark.get(), zone.data() + 1, static_cast<DWORD>(zone.size() - 1));
                if (!FlushFileBuffers(mark.get())) throw Error("Ошибка записи метки загрузки.");
            }
        } else {
            auto zone = readZone(from, input.get());
            protect(output.get(), zone.data(), static_cast<DWORD>(zone.size()), context + "0");
            Bytes bytes(chunk);
            std::uint64_t index = 1;
            while (DWORD n = readBytes(input.get(), bytes.data(), chunk))
                protect(output.get(), bytes.data(), n, context + std::to_string(index++));
        }
        if (!FlushFileBuffers(output.get()) || !SetFilePointerEx(output.get(), {}, nullptr, FILE_BEGIN))
            throw Error("Не удалось сохранить файл.");
        if (!restore && unseal(output.get(), context, digest) != readZone(from, input.get()))
            throw Error("Изменилась метка происхождения файла.");

        // Publish the exact staged object, without replacing an existing file.
        DWORD length = static_cast<DWORD>(to.native().size() * sizeof(wchar_t));
        Bytes storage(sizeof(FILE_RENAME_INFO) + length);
        auto* rename = reinterpret_cast<FILE_RENAME_INFO*>(storage.data());
        rename->FileNameLength = length;
        std::memcpy(rename->FileName, to.c_str(), length);
        if (!SetFileInformationByHandle(output.get(), FileRenameInfo, rename, static_cast<DWORD>(storage.size())))
            throw Error("Невозможно переместить файл. Проверьте права и имя назначения.");
    } catch (...) {
        discard(output.get());
        throw;
    }
    discard(input.get());
}
#else
void transfer(const fs::path& from, const fs::path& to, const std::string& digest, bool) {
    verify(from, digest);
    checkPath(to);
    if (fs::exists(to)) throw Error("Файл с таким именем уже существует.");
    if (fs::hard_link_count(from) > 1)
        throw Error("Объект имеет несколько жёстких ссылок. Изоляция невозможна.");
    if (renameExclusive(from, to)) {
        try {
            verify(to, digest);
        } catch (...) {
            // If another file appeared concurrently, preserve both copies.
            renameExclusive(to, from);
            throw;
        }
        return;
    }

    // Across volumes, publish only a completely copied, verified file.
    auto staging = to.parent_path() / (randomName() + ".partial");
    if (!fs::copy_file(from, staging)) throw Error("Ошибка копирования файла.");
    try {
        verify(staging, digest);
        if (!renameExclusive(staging, to)) throw Error("Не удалось завершить копирование.");
    } catch (...) {
        std::error_code ignored;
        fs::remove(staging, ignored);
        throw;
    }
    verify(to, digest);
    verify(from, digest);
    if (!fs::remove(from)) throw Error("Не удалось убрать исходный файл.");
}

#endif

std::string quote(std::string_view field, bool json) {
    std::string out = "\"";
    if (!json && field.find_first_of("=+-@\t\r\n") == 0) out += '\'';
    for (unsigned char c : field) {
        if (c == '"') {
            out += json ? "\\\"" : "\"\"";
        } else if (json && c == '\\') {
            out += "\\\\";
        } else if (json && c < 32) {
            constexpr char hex[] = "0123456789abcdef";
            out += "\\u00";
            out += hex[c >> 4];
            out += hex[c & 15];
        } else {
            out += static_cast<char>(c);
        }
    }
    return out + '"';
}

} // namespace

struct Storage::Impl {
    std::mutex mutex;
    fs::path vault;
    std::unique_ptr<sqlite3, decltype(&sqlite3_close)> connection{nullptr, sqlite3_close};
    std::unique_ptr<Statement> insertItem;
    unsigned buffered = 0;

    sqlite3* db() const { return connection.get(); }
    void exec(const char* sql) { check(sqlite3_exec(db(), sql, nullptr, nullptr, nullptr)); }

    void flush() {
        if (!sqlite3_get_autocommit(db())) exec("COMMIT");
        buffered = 0;
    }

    void log(const std::string& action, const std::string& detail) {
        Statement statement(db(), "INSERT INTO events(action,detail) VALUES(?,?)");
        statement.bind(1, action);
        statement.bind(2, detail);
        statement.execute();
    }

    struct Item : Quarantined {
        fs::path container;
        std::string state;
    };
    Item item(Id id, bool pending = false) {
        Statement q(db(), "SELECT path,sha256,reason,time,name,state FROM quarantine WHERE id=?");
        q.bind(1, id);
        if (!q.next() || (!pending && q.text(5) != "held"))
            throw Error("Объект отсутствует в карантине.");
        auto name = q.text(4);
        if (name.size() != 32 || name.find_first_not_of("0123456789abcdef") != std::string::npos)
            throw Error("Некорректное имя контейнера.");
        return {{id, fromUtf8(q.text(0)), q.text(1), q.text(2), q.text(3)},
                vault / (name + ".qtn"), q.text(5)};
    }
    void state(Id id, std::string_view status) {
        Statement q(db(), "UPDATE quarantine SET state=? WHERE id=?");
        q.bind(1, status);
        q.bind(2, id);
        q.execute();
    }

    // The intent is committed before moving the file. On restart only reconcile
    // metadata. Never perform a destructive operation as part of recovery.
    void recover(Id id) {
        const auto row = item(id, true);
        std::error_code ec;
        bool present = fs::exists(fs::symlink_status(row.container, ec));
        if (ec && ec != std::errc::no_such_file_or_directory)
            throw Error("Не удалось проверить контейнер карантина.");
        state(id, present ? "held" : "closed");
    }

    explicit Impl(const fs::path& root) : vault(fs::absolute(root).lexically_normal() / "Quarantine") {
        fs::create_directories(vault);
        checkPath(vault);
#ifndef _WIN32
        fs::permissions(vault, fs::perms::owner_all, fs::perm_options::replace);
#endif
        sqlite3* raw = nullptr;
        const auto file = utf8(vault.parent_path() / "history.sqlite");
        int status = sqlite3_open_v2(file.c_str(), &raw, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr);
        connection.reset(raw);
        check(status);
        sqlite3_busy_timeout(raw, 3000);
        exec(R"(
            PRAGMA journal_mode=WAL;
            PRAGMA synchronous=FULL;
            PRAGMA foreign_keys=ON;
            CREATE TABLE IF NOT EXISTS scan_sessions(
                id INTEGER PRIMARY KEY, type TEXT NOT NULL, started TEXT DEFAULT(datetime('now','localtime')),
                finished TEXT, status TEXT DEFAULT 'В работе', scanned INTEGER DEFAULT 0,
                threats INTEGER DEFAULT 0, suspicious INTEGER DEFAULT 0,
                skipped INTEGER DEFAULT 0, errors INTEGER DEFAULT 0, duration REAL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS scan_items(
                session_id INTEGER NOT NULL REFERENCES scan_sessions(id), path TEXT NOT NULL,
                status TEXT NOT NULL, sha256 TEXT, threat TEXT, reason TEXT, code TEXT, score INTEGER);
            CREATE INDEX IF NOT EXISTS session_items ON scan_items(session_id);
            CREATE TABLE IF NOT EXISTS events(
                id INTEGER PRIMARY KEY, time TEXT DEFAULT(datetime('now','localtime')),
                action TEXT NOT NULL, detail TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS quarantine(
                id INTEGER PRIMARY KEY, path TEXT NOT NULL, sha256 TEXT NOT NULL, reason TEXT NOT NULL,
                time TEXT DEFAULT(datetime('now','localtime')), name TEXT NOT NULL UNIQUE, state TEXT NOT NULL);
            UPDATE scan_sessions SET finished=datetime('now','localtime'), status='Прервана',
                scanned=(SELECT count(*) FROM scan_items WHERE session_id=scan_sessions.id
                         AND status IN ('CLEAN','THREAT','SUSPICIOUS')),
                threats=(SELECT count(*) FROM scan_items WHERE session_id=scan_sessions.id AND status='THREAT'),
                suspicious=(SELECT count(*) FROM scan_items WHERE session_id=scan_sessions.id AND status='SUSPICIOUS'),
                skipped=(SELECT count(*) FROM scan_items WHERE session_id=scan_sessions.id AND status='SKIPPED'),
                errors=(SELECT count(*) FROM scan_items WHERE session_id=scan_sessions.id AND status='ERROR')
                WHERE finished IS NULL;
        )");
        Statement pending(raw, "SELECT id FROM quarantine WHERE state IN ('moving','restoring','deleting')");
        while (pending.next()) {
            recover(pending.number(0));
            log("Карантин", "Состояние восстановлено после прерывания операции.");
        }
        insertItem = std::make_unique<Statement>(raw,
            "INSERT INTO scan_items(session_id,path,status,sha256,threat,reason,code,score) VALUES(?,?,?,?,?,?,?,?)");
    }

    std::vector<ScanResult> read(Id id, bool findings, int limit) {
        std::lock_guard lock(mutex);
        std::string sql = "SELECT path,status,sha256,threat,reason,code,score FROM scan_items WHERE session_id=? ";
        if (findings)
            sql += "AND status != 'CLEAN' ORDER BY CASE status WHEN 'THREAT' THEN 0 "
                   "WHEN 'SUSPICIOUS' THEN 1 WHEN 'ERROR' THEN 2 ELSE 3 END, rowid ";
        else
            sql += "ORDER BY rowid ";
        Statement rows(db(), (sql + "LIMIT ?").c_str());
        rows.bind(1, id);
        rows.bind(2, limit);
        std::vector<ScanResult> values;
        while (rows.next()) {
            ScanResult result{};
            result.path = fromUtf8(rows.text(0));
            result.status = parseStatus(rows.text(1));
            result.sha256 = rows.text(2);
            result.threatName = rows.text(3);
            result.reason = rows.text(4);
            result.code = rows.text(5);
            result.heuristicScore = static_cast<int>(rows.number(6));
            values.push_back(std::move(result));
        }
        return values;
    }
};

Storage::Storage(const fs::path& root) : impl_(std::make_unique<Impl>(root)) {}
Storage::~Storage() {
    if (!sqlite3_get_autocommit(impl_->db()))
        sqlite3_exec(impl_->db(), "COMMIT", nullptr, nullptr, nullptr);
}

Id Storage::beginScan(const std::string& type) {
    std::lock_guard lock(impl_->mutex);
    impl_->flush();
    Statement start(impl_->db(), "INSERT INTO scan_sessions(type) VALUES(?)");
    start.bind(1, type);
    start.execute();
    Id id = sqlite3_last_insert_rowid(impl_->db());
    impl_->log("AV100", type);
    return id;
}

void Storage::record(Id id, const ScanResult& r) {
    std::lock_guard lock(impl_->mutex);
    if (sqlite3_get_autocommit(impl_->db())) impl_->exec("BEGIN");
    auto& q = *impl_->insertItem;
    const auto path = utf8(r.path);
    q.bind(1, id);
    q.bind(2, path);
    q.bind(3, statusName(r.status));
    q.bind(4, r.sha256);
    q.bind(5, r.threatName);
    q.bind(6, r.reason);
    q.bind(7, r.code);
    q.bind(8, r.heuristicScore);
    q.execute();
    if (r.status != ScanStatus::Clean)
        impl_->log(std::string(statusName(r.status)) + " " + r.code, path + " " + r.threatName + " " + r.reason);
    if (++impl_->buffered >= 256) impl_->flush();
}

void Storage::finishScan(Id id, const ScanSummary& summary) {
    std::lock_guard lock(impl_->mutex);
    const char* status = summary.interrupted ? "Прервана" : (summary.errors ? "Завершена с ошибками" : "Завершена");
    Statement q(impl_->db(), "UPDATE scan_sessions SET finished=datetime('now','localtime'),status=?,"
                             "scanned=?,threats=?,suspicious=?,skipped=?,errors=?,duration=? WHERE id=?");
    q.bind(1, status);
    q.bind(2, summary.scanned);
    q.bind(3, summary.threats);
    q.bind(4, summary.suspicious);
    q.bind(5, summary.skipped);
    q.bind(6, summary.errors);
    q.real(7, summary.durationSeconds);
    q.bind(8, id);
    q.execute();
    impl_->log("AV101", std::string(status) + ". Проверено файлов: " + std::to_string(summary.scanned));
    impl_->flush();
}

std::vector<Session> Storage::sessions(int limit) {
    std::lock_guard lock(impl_->mutex);
    Statement rows(impl_->db(), "SELECT id,type,started,finished,status,scanned,threats,suspicious,skipped,errors,"
                                "duration FROM scan_sessions ORDER BY id DESC LIMIT ?");
    rows.bind(1, limit);
    std::vector<Session> values;
    while (rows.next()) {
        Session item{rows.number(0), rows.text(1), rows.text(2), rows.text(3), rows.text(4), {}};
        item.summary.scanned = rows.number(5);
        item.summary.threats = rows.number(6);
        item.summary.suspicious = rows.number(7);
        item.summary.skipped = rows.number(8);
        item.summary.errors = rows.number(9);
        item.summary.durationSeconds = rows.decimal(10);
        item.summary.interrupted = item.status == "Прервана";
        values.push_back(std::move(item));
    }
    return values;
}

std::vector<ScanResult> Storage::results(Id id, int limit) { return impl_->read(id, false, limit); }
std::vector<ScanResult> Storage::findings(Id id, int limit) { return impl_->read(id, true, limit); }

void Storage::event(const std::string& action, const std::string& detail) {
    std::lock_guard lock(impl_->mutex);
    impl_->log(action, detail);
}

std::vector<Event> Storage::events(int limit) {
    std::lock_guard lock(impl_->mutex);
    Statement rows(impl_->db(), "SELECT time,action,detail FROM events ORDER BY id DESC LIMIT ?");
    rows.bind(1, limit);
    std::vector<Event> values;
    while (rows.next()) values.push_back({rows.text(0), rows.text(1), rows.text(2)});
    return values;
}

void Storage::exportLog(const fs::path& target, bool json) {
    std::lock_guard lock(impl_->mutex);
    auto temporary = target.parent_path() / (randomName() + ".partial");
    try {
        std::ofstream out;
        out.exceptions(std::ios::failbit | std::ios::badbit);
        out.open(temporary, std::ios::binary);
        out << (json ? "[\n" : "\xEF\xBB\xBFtime,action,detail\r\n");
        Statement rows(impl_->db(), "SELECT time,action,detail FROM events ORDER BY id");
        bool first = true;
        while (rows.next()) {
            if (json) {
                if (!first) out << ",\n";
                first = false;
                out << "{\"time\":" << quote(rows.text(0), true)
                    << ",\"action\":" << quote(rows.text(1), true)
                    << ",\"detail\":" << quote(rows.text(2), true) << "}";
            } else {
                out << quote(rows.text(0), false) << ',' << quote(rows.text(1), false)
                    << ',' << quote(rows.text(2), false) << "\r\n";
            }
        }
        if (json) out << "\n]\n";
        out.close();
        if (!renameExclusive(temporary, target)) throw Error("Ошибка публикации отчёта.");
    } catch (...) {
        std::error_code ignored;
        fs::remove(temporary, ignored);
        throw Error("Не удалось сохранить журнал. Выберите новое имя и доступную папку.");
    }
}

Id Storage::quarantine(const ScanResult& result) {
    if (result.status != ScanStatus::Threat && result.status != ScanStatus::Suspicious)
        throw Error("Поместить в карантин можно только обнаруженный объект.");
    std::lock_guard lock(impl_->mutex);
    impl_->flush();
    auto name = randomName();
    auto source = fs::absolute(result.path).lexically_normal();
    auto path = utf8(source);
    Statement q(impl_->db(), "INSERT INTO quarantine(path,sha256,reason,name,state) VALUES(?,?,?,?,'moving')");
    q.bind(1, path);
    q.bind(2, result.sha256);
    q.bind(3, result.threatName.empty() ? result.reason : result.threatName);
    q.bind(4, name);
    q.execute();
    const auto id = sqlite3_last_insert_rowid(impl_->db());
    try {
        transfer(source, impl_->vault / (name + ".qtn"), result.sha256, false);
        impl_->state(id, "held");
        impl_->log("Карантин", path);
    } catch (...) {
        impl_->recover(id);
        impl_->log("AV301", path);
        throw;
    }
    return id;
}

std::vector<Quarantined> Storage::quarantineItems() {
    std::lock_guard lock(impl_->mutex);
    Statement q(impl_->db(), "SELECT id,path,sha256,reason,time FROM quarantine WHERE state='held' ORDER BY id DESC");
    std::vector<Quarantined> items;
    while (q.next())
        items.push_back({q.number(0), fromUtf8(q.text(1)), q.text(2), q.text(3), q.text(4)});
    return items;
}

void Storage::restore(Id id) {
    std::lock_guard lock(impl_->mutex);
    impl_->flush();
    auto item = impl_->item(id);
    impl_->state(id, "restoring");
    try {
        transfer(item.container, item.path, item.sha256, true);
        impl_->state(id, "closed");
        impl_->log("Восстановлено", utf8(item.path));
    } catch (...) {
        impl_->recover(id);
        impl_->log("AV301", utf8(item.path));
        throw;
    }
}

void Storage::remove(Id id, bool confirmed) {
    if (!confirmed) throw Error("Удаление требует подтверждения.");
    std::lock_guard lock(impl_->mutex);
    impl_->flush();
    auto item = impl_->item(id);
    impl_->state(id, "deleting");
    try {
#ifdef _WIN32
        auto file = openLocked(item.container, false);
        unseal(file.get(), utf8(item.container.filename()) + item.sha256 + "/", item.sha256);
        discard(file.get());
        file.reset();
#else
        verify(item.container, item.sha256);
        if (!fs::remove(item.container)) throw Error("Не удалось удалить объект карантина.");
#endif
        impl_->state(id, "closed");
        impl_->log("Удалено из карантина", utf8(item.path));
    } catch (...) {
        impl_->recover(id);
        impl_->log("AV301", utf8(item.path));
        throw;
    }
}

} // namespace stoma
