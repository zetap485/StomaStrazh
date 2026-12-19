#include "stoma/ClamEngine.hpp"

#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QLockFile>
#include <QProcess>
#include <QSaveFile>
#include <QTemporaryDir>
#include <QTemporaryFile>

#include <array>
#include <cstdint>
#include <stdexcept>
#include <string_view>
#ifdef _WIN32
#include <windows.h>
#else
#include <dlfcn.h>
#endif

namespace stoma {
namespace fs = std::filesystem;
namespace {
constexpr auto databaseNames = std::array{"main", "daily", "bytecode"};
constexpr std::uint64_t mebibyte = 1024 * 1024;
constexpr std::uint64_t maxFileSize = 100 * mebibyte;

QString nativePath(const fs::path& path) {
#ifdef _WIN32
    return QDir::toNativeSeparators(QString::fromStdWString(path.native()));
#else
    return QString::fromStdString(path.native());
#endif
}

std::string utf8(const fs::path& path) {
    return nativePath(path).toStdString();
}

// Stable public libclamav 1.5 ABI. Use its own allocator and free routines.
// Restrict the library search to the supplied runtime directory and system.
struct Engine;
struct ScanOptions {
    std::uint32_t general, parse, heuristic, mail, dev;
};
struct Library {
#ifdef _WIN32
    HMODULE handle;
#else
    void* handle;
#endif

    template<class T>
    T resolve(const char* name) const {
#ifdef _WIN32
        auto address = GetProcAddress(handle, name);
#else
        auto address = dlsym(handle, name);
#endif
        if (!address) throw std::runtime_error("Несовместимый модуль ClamAV.");
        return reinterpret_cast<T>(address);
    }

    Engine* (*create)();
    int (*destroy)(Engine*);
    int (*load)(const char*, Engine*, unsigned*, unsigned);
    int (*compile)(Engine*);
    int (*setNumber)(Engine*, int, long long);
    int (*setText)(Engine*, int, const char*);
    int (*scanFile)(const char*, int*, const char**, std::uint64_t*, const Engine*, ScanOptions*,
                    void*, const char*, char**, const char*, const char*, char**);

    explicit Library(const fs::path& directory) {
#ifdef _WIN32
        handle = LoadLibraryExW((directory / "libclamav.dll").c_str(), nullptr,
                               LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
#else
        handle = dlopen((directory / "libclamav.so.12").c_str(), RTLD_NOW | RTLD_LOCAL);
#endif
        if (!handle) throw std::runtime_error("Не удалось загрузить библиотеку ClamAV.");
        const auto version = resolve<const char* (*)()>("cl_retver")();
        if (!version || !std::string_view(version).starts_with("1.5."))
            throw std::runtime_error("Ожидается ClamAV версии 1.5.x.");
        create = resolve<decltype(create)>("cl_engine_new");
        destroy = resolve<decltype(destroy)>("cl_engine_free");
        load = resolve<decltype(load)>("cl_load");
        compile = resolve<decltype(compile)>("cl_engine_compile");
        setNumber = resolve<decltype(setNumber)>("cl_engine_set_num");
        setText = resolve<decltype(setText)>("cl_engine_set_str");
        scanFile = resolve<decltype(scanFile)>("cl_scanfile_ex");
        if (resolve<int (*)(unsigned)>("cl_init")(0) != 0)
            throw std::runtime_error("Ошибка инициализации ClamAV.");
    }
};

Library& library(const fs::path& directory) {
    // libclamav installs process-wide crypto callbacks at init. Keep it loaded.
    static Library api(fs::absolute(directory));
    return api;
}

unsigned revision(const fs::path& path, std::int64_t* published = nullptr) {
    QFile file(path);
    if (!fs::is_regular_file(path) || !file.open(QIODevice::ReadOnly))
        throw std::runtime_error("База ClamAV недоступна.");
    const auto block = file.read(512);
    const auto header = block.split(':');
    bool valid = false;
    const unsigned value = header.value(2).toUInt(&valid);
    if (block.size() != 512 || !valid || !value || header.value(0) != "ClamAV-VDB")
        throw std::runtime_error("Повреждён заголовок базы ClamAV.");
    if (published) *published = header.value(8).trimmed().toLongLong();
    return value;
}

fs::path databaseSet(const fs::path& engine, const fs::path& storage) {
    QFile marker(storage / "current");
    if (!marker.exists()) return engine / "seed";
    if (!marker.open(QIODevice::ReadOnly)) throw std::runtime_error("Не удалось прочитать версию базы.");
    const auto slot = marker.read(8);
    if (slot != "slot-A" && slot != "slot-B") throw std::runtime_error("Повреждён указатель базы.");
    return storage / slot.toStdString();
}

void runFreshClam(const fs::path& engine, const fs::path& stage, std::stop_token stop) {
    QTemporaryFile config(nativePath(stage / "freshclam-XXXXXX.conf"));
    // Download CVDs with verifiable signatures, not locally patched CLDs.
    // We compile the entire staged set below before activating it.
    const QByteArray text = "DatabaseMirror database.clamav.net\nScriptedUpdates no\n"
                            "MaxAttempts 2\nConnectTimeout 15\nReceiveTimeout 90\nTestDatabases no\n";
    if (!config.open() || config.write(text) != text.size() || !config.flush())
        throw std::runtime_error("Не удалось подготовить настройки FreshClam.");
    config.close();
    QProcess fresh;
    auto environment = QProcessEnvironment::systemEnvironment();
    environment.insert("CVD_CERTS_DIR", nativePath(engine / "certs"));
    fresh.setProcessEnvironment(environment);
    fresh.setWorkingDirectory(nativePath(engine));
    fresh.setStandardOutputFile(QProcess::nullDevice());
    fresh.setStandardErrorFile(QProcess::nullDevice());
#ifdef _WIN32
    const auto program = engine / "freshclam.exe";
#else
    const auto program = engine / "freshclam";
#endif
    fresh.start(nativePath(program), {"--config-file=" + QDir::toNativeSeparators(config.fileName()),
                                      "--datadir=" + nativePath(stage),
                                      "--cvdcertsdir=" + nativePath(engine / "certs")});
    if (!fresh.waitForStarted(5000)) throw std::runtime_error("Не удалось запустить FreshClam.");
    QElapsedTimer timer;
    timer.start();
    while (fresh.state() != QProcess::NotRunning && !fresh.waitForFinished(150)) {
        if (stop.stop_requested() || timer.elapsed() >= 900000) {
            fresh.kill();
            fresh.waitForFinished();
            throw std::runtime_error(stop.stop_requested() ? "Обновление отменено." :
                                     "Превышено время ожидания обновления.");
        }
    }
    if (fresh.exitStatus() != QProcess::NormalExit || fresh.exitCode() != 0)
        throw std::runtime_error("FreshClam не смог обновить базу. Код " + std::to_string(fresh.exitCode()) + ".");
}

} // namespace

struct ClamEngine::State {
    Library& api;
    std::unique_ptr<Engine, int(*)(Engine*)> engine;
    unsigned count = 0;
    unsigned dailyVersion = 0;
    std::int64_t published = 0;

    explicit State(const fs::path& directory)
        : api(library(directory)), engine(api.create(), api.destroy) {
        if (!engine) throw std::runtime_error("Недостаточно памяти для ClamAV.");
    }
};

ClamEngine::ClamEngine(const fs::path& engineDirectory, const fs::path& databaseDirectory)
    : state_(std::make_unique<State>(engineDirectory)) {
    const auto folder = databaseSet(engineDirectory, databaseDirectory);
    auto& api = state_->api;
    auto engine = state_->engine.get();
    // Field numbers in libclamav 1.5 enum cl_engine_field.
    enum Field { ScanSize = 0, FileSize = 1, Recursion = 2, Files = 3, ScanTime = 31, Certificates = 37 };
    if (api.setText(engine, Certificates, utf8(engineDirectory / "certs").c_str()) ||
        api.setNumber(engine, ScanSize, 400 * mebibyte) ||
        api.setNumber(engine, FileSize, maxFileSize) ||
        api.setNumber(engine, Recursion, 16) || api.setNumber(engine, Files, 10000) ||
        api.setNumber(engine, ScanTime, 30000))
        throw std::runtime_error("Ошибка настройки ограничений ClamAV.");
    constexpr unsigned standard = 0x2 | 0x8 | 0x2000; // phishing, URLs and signed bytecode
    constexpr unsigned officialOnly = 0x1000;
    for (const auto* name : databaseNames) {
        const auto file = folder / (std::string(name) + ".cvd");
        if (std::string_view(name) == "daily") state_->dailyVersion = revision(file, &state_->published);
        else revision(file);
        const auto previous = state_->count;
        if (api.load(utf8(file).c_str(), engine, &state_->count, standard | officialOnly) ||
            state_->count <= previous)
            throw std::runtime_error("Ошибка проверки подписи или чтения базы ClamAV " + std::string(name) + ".");
    }
    if (api.compile(engine)) throw std::runtime_error("Ошибка подготовки базы ClamAV.");
}

ClamEngine::~ClamEngine() = default;
unsigned ClamEngine::definitions() const { return state_->count; }
unsigned ClamEngine::version() const { return state_->dailyVersion; }
std::int64_t ClamEngine::databaseTime() const { return state_->published; }

std::optional<std::string> ClamEngine::scan(const fs::path& file) const {
    std::error_code ec;
    auto size = fs::file_size(file, ec);
    if (ec) throw std::runtime_error("ClamAV не смог получить размер файла.");
    if (size > maxFileSize) throw std::runtime_error("Размер превышает лимит ClamAV в 100 МиБ.");
    // Parse all supported containers. Signal limits and inaccessible encrypted content.
    ScanOptions options{0x4, 0x1fff, 0x4 | 0x40 | 0x80, 0, 0};
    const char* alert = nullptr;
    int verdict = 0;
    int result = state_->api.scanFile(utf8(file).c_str(), &verdict, &alert, nullptr,
                                      state_->engine.get(), &options, nullptr, nullptr, nullptr,
                                      nullptr, nullptr, nullptr);
    // cl_scanfile_ex sets a verdict independently of its return code.
    // 1.5.5 can report both CL_VIRUS and a valid alert for the same scan.
    constexpr int strongIndicator = 2, potentiallyUnwanted = 3;
    if (verdict != strongIndicator && verdict != potentiallyUnwanted) {
        if (result != 0)
            throw std::runtime_error("Ошибка сканирования ClamAV, код " + std::to_string(result) + ".");
        if (verdict == 0 || verdict == 1) return std::nullopt;
        throw std::runtime_error("Неизвестный результат проверки ClamAV.");
    }
    const std::string_view name = alert ? alert : "";
    if (name.starts_with("Heuristics.Limits.Exceeded") || name.starts_with("Heuristics.Encrypted"))
        throw std::runtime_error("ClamAV не смог полностью проверить содержимое из-за шифрования или лимитов.");
    if (name.empty()) throw std::runtime_error("ClamAV вернул неопределённый результат.");
    return std::string(name);
}

bool hasClamDatabase(const fs::path& engine, const fs::path& storage) {
    try {
        const auto folder = databaseSet(engine, storage);
        for (const auto* name : databaseNames) revision(folder / (std::string(name) + ".cvd"));
        return true;
    } catch (const std::runtime_error&) {
        return false;
    }
}

std::shared_ptr<ClamEngine> updateClam(const fs::path& engineDirectory, const fs::path& databaseDirectory,
                                      std::stop_token stop, std::function<void(const std::string&)> progress,
                                      std::shared_ptr<ClamEngine> activeEngine) {
    const auto engine = fs::absolute(engineDirectory);
    const auto storage = fs::absolute(databaseDirectory);
    auto report = [&](const char* text) {
        if (stop.stop_requested()) throw std::runtime_error("Обновление отменено.");
        if (progress) progress(text);
    };
    report("Подготовка обновления…");
    fs::create_directories(storage);
    QLockFile lock(nativePath(storage / "update.lock"));
    if (!lock.tryLock(0)) throw std::runtime_error("Обновление уже выполняется.");
    fs::path previous;
    try {
        previous = databaseSet(engine, storage);
    } catch (const std::runtime_error&) {
        if (activeEngine) throw;
        // A corrupt pointer must not prevent a repair from the signed source.
        previous = engine / "seed";
    }
    const std::string next = previous.filename() == "slot-A" ? "slot-B" : "slot-A";
    const auto target = storage / next;
    QTemporaryDir staging(nativePath(storage / "incoming-XXXXXX"));
    if (!staging.isValid()) throw std::runtime_error("Недостаточно места для обновления.");
    const fs::path candidateRoot = QFileInfo(staging.path()).filesystemFilePath();
    const auto stage = candidateRoot / "slot-A";
    fs::create_directory(stage);
    // If startup rejected a corrupt set, let FreshClam retrieve fresh copies.
    if (activeEngine) {
        for (const auto* name : databaseNames) {
            const auto file = std::string(name) + ".cvd";
            if (!fs::is_regular_file(previous / file)) continue;
            fs::copy_file(previous / file, stage / file);
            const auto signature = std::string(name) + "-" + std::to_string(revision(previous / file)) + ".cvd.sign";
            if (fs::is_regular_file(previous / signature)) fs::copy_file(previous / signature, stage / signature);
        }
    }
    if (fs::is_regular_file(storage / "freshclam.dat"))
        fs::copy_file(storage / "freshclam.dat", stage / "freshclam.dat");
    report("Проверка обновлений на сервере ClamAV…");
    try {
        runFreshClam(engine, stage, stop);
    } catch (...) {
        // FreshClam records the mirror's retry delay on rate-limited requests.
        // Keep that delay across retries even though we discard this candidate.
        std::error_code ignored;
        fs::copy_file(stage / "freshclam.dat", storage / "freshclam.dat",
                      fs::copy_options::overwrite_existing, ignored);
        throw;
    }
    report("Проверка версии и подписи баз…");
    bool unchanged = activeEngine != nullptr;
    for (const auto* name : databaseNames) {
        const auto file = std::string(name) + ".cvd";
        const auto candidateVersion = revision(stage / file);
        if (activeEngine && std::string_view(name) == "daily" && candidateVersion < activeEngine->version())
            throw std::runtime_error("Версия базы ClamAV ниже установленной.");
        const auto reference = activeEngine ? previous : engine / "seed";
        if (!fs::is_regular_file(reference / file)) {
            unchanged = false;
            continue;
        }
        unsigned previousVersion = 0;
        try {
            previousVersion = revision(reference / file);
        } catch (const std::runtime_error&) {
            if (activeEngine) throw;
        }
        if (candidateVersion < previousVersion)
            throw std::runtime_error("Версия базы ClamAV ниже установленной.");
        if (candidateVersion != previousVersion) unchanged = false;
    }
    if (fs::is_regular_file(stage / "freshclam.dat"))
        fs::copy_file(stage / "freshclam.dat", storage / "freshclam.dat", fs::copy_options::overwrite_existing);
    // Keep the already verified engine on a no-op update. Never activate the
    // uncompiled staging directory just because the version numbers match.
    if (unchanged && activeEngine->version() == revision(stage / "daily.cvd")) {
        report("Установлены актуальные базы.");
        return activeEngine;
    }
    // Use an isolated candidate pointer to validate exactly the files we will publish.
    report("Подготовка новых сигнатур…");
    const auto stagedConfig = candidateRoot / "current";
    QFile pointer(stagedConfig);
    if (!pointer.open(QIODevice::WriteOnly) || pointer.write("slot-A") != 6)
        throw std::runtime_error("Ошибка записи каталога обновления.");
    pointer.close();
    auto candidate = std::make_shared<ClamEngine>(engine, candidateRoot);
    report("Сохранение проверенной базы…");
    if (fs::exists(target)) fs::remove_all(target);
    fs::rename(stage, target);
    QSaveFile marker(nativePath(storage / "current"));
    if (!marker.open(QIODevice::WriteOnly) || marker.write(next.c_str()) != 6 || !marker.commit())
        throw std::runtime_error("Ошибка переключения базы ClamAV.");
    return candidate;
}
} // namespace stoma
