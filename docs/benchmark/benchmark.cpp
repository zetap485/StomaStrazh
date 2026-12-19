#include <stoma/ClamEngine.hpp>
#include <stoma/Scanner.hpp>
#include <stoma/SignatureEngine.hpp>
#include <stoma/Storage.hpp>

#include <QCoreApplication>
#include <QFileInfo>
#include <QTemporaryDir>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <vector>

using namespace stoma;
namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;

static double elapsed(Clock::time_point start) {
    return std::chrono::duration<double>(Clock::now() - start).count();
}

static void generate(const fs::path& folder, int count, int size) {
    std::vector<char> bytes(size, '1');
    for (int i = 0; i < count; ++i) {
        const auto dir = folder / std::to_string(i / 40);
        fs::create_directories(dir);
        for (int j = 0; j < 4; ++j) bytes[j] = static_cast<char>((i >> (8 * j)) & 255);
        std::ofstream file;
        file.exceptions(std::ios::badbit | std::ios::failbit);
        file.open(dir / (std::to_string(i) + "-" + std::to_string(size) + ".bin"), std::ios::binary);
        file.write(bytes.data(), size);
        file.close();
    }
}

int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    const auto args = app.arguments();
    bool valid = false;
    const auto workers = args.value(3).toUInt(&valid);
    if (args.size() != 4 || !valid || workers < 1 || workers > 8) {
        std::cerr << "Usage: stoma-benchmark ENGINE_DIR SIGNATURES_DB WORKERS\n";
        return 2;
    }
    try {
        QTemporaryDir folder;
        if (!folder.isValid()) throw std::runtime_error("Cannot create temporary folder");
        const auto root = QFileInfo(folder.path()).filesystemFilePath();
        auto files = root / "files";
        generate(files, 4096, 4096);
        generate(files, 512, 256 * 1024);
        generate(files, 16, 8 * 1024 * 1024);

        const auto start = Clock::now();
        auto engine = std::make_shared<ClamEngine>(
            fs::absolute(QFileInfo(args[1]).filesystemFilePath()), root / "clamdb");
        std::cout << "Daily " << engine->version() << " loaded in " << elapsed(start) << " s\n";
        Storage storage(root / "state");
        ScanOptions options;
        options.workers = workers;
        options.extraCheck = [engine](const fs::path& path, std::stop_token) { return engine->scan(path); };
        for (int iteration = 1; iteration <= 3; ++iteration) {
            const auto time = Clock::now();
            SignatureEngine signatures(QFileInfo(args[2]).filesystemFilePath());
            Scanner scanner(signatures, {}, options);
            auto session = storage.beginScan("Benchmark");
            auto result = scanner.scan({files}, [&](const ScanResult& item) { storage.record(session, item); });
            storage.finishScan(session, result);
            std::cout << iteration << ": " << result.scanned << " scanned in " << elapsed(time)
                      << " s, " << result.errors << " errors, " << result.skipped << " skipped\n";
            if (result.scanned != 4624 || result.threats || result.suspicious ||
                result.errors || result.skipped || result.interrupted) return 1;
        }
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 2;
    }
}
