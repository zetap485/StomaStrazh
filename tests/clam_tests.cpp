#include "stoma/ClamEngine.hpp"
#include <QCoreApplication>
#include <QTemporaryDir>
#include <QFileInfo>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <thread>
#include <future>
#include <vector>

namespace fs = std::filesystem;
using namespace stoma;

void require(bool ok, const char* message) {
    if (!ok) throw std::runtime_error(message);
}

int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    try {
        QTemporaryDir temp;
        require(temp.isValid(), "temporary directory");
        const fs::path data = QFileInfo(temp.path()).filesystemFilePath();
        auto runtime = fs::path(argv[1] ? argv[1] : "engine");
        require(!hasClamDatabase(data, data), "empty directories");
        std::stop_source stop;
        stop.request_stop();
        try {
            updateClam(runtime, data, stop.get_token());
            return 1;
        } catch (const std::runtime_error&) {
            require(!fs::exists(data / "current"), "cancelled update changed active set");
        }
        std::ofstream(data / "current") << "slot-Ax";
        require(!hasClamDatabase(runtime, data), "invalid update marker accepted");
        fs::remove(data / "current");
        // A truncated header can still contain a plausible version number.
        fs::create_directory(data / "seed");
        for (auto file : {"main.cvd", "daily.cvd", "bytecode.cvd"})
            std::ofstream(data / "seed" / file) << "ClamAV-VDB:date:1234";
        require(!hasClamDatabase(data, data), "truncated database accepted");
        if (argc == 1) return 0;
        require(hasClamDatabase(runtime, data), "packaged databases");
        auto db = std::make_shared<ClamEngine>(runtime, data);
        require(db->databaseTime() > 0 && db->version() && db->definitions(), "missing daily metadata");
        std::cout << "Daily " << db->version() << ", definitions " << db->definitions() << std::endl;
        const auto text = data / fs::path(u8"Проверка.txt");
        std::ofstream(text) << "This is an ordinary document.";
        require(!db->scan(text), "false positive");
        if (argc > 2) {
            // Optional external EICAR fixture and/or EICAR in an archive.
            std::vector<std::future<std::optional<std::string>>> checks;
            for (int i = 0; i < 4; ++i) {
                checks.emplace_back(std::async(std::launch::async, [&, i] {
                    return db->scan(argv[2 + i % (argc - 2)]);
                }));
            }
            for (auto& thread : checks) {
                auto result = thread.get();
                require(result && !result->empty(), "missed test sample");
                std::cout << *result << std::endl;
            }
        }
        const auto big = data / "large.bin";
        std::ofstream(big).put('x');
        fs::resize_file(big, 101 * 1024 * 1024);
        try {
            db->scan(big);
            return 1;
        } catch (const std::runtime_error&) {
            require(!fs::exists(data / "current"), "file scan wrote update marker");
        }
        // A corrupt update may not masquerade as an empty database or replace
        // a running engine. Each worker continues to use the previous engine.
        fs::create_directory(data / "slot-A");
        std::ofstream(data / "current") << "slot-A";
        std::ofstream(data / "slot-A" / "main.cvd") << "invalid database";
        require(!hasClamDatabase(runtime, data), "corrupted set accepted");
        try {
            ClamEngine broken(runtime, data);
            return 1;
        } catch (const std::runtime_error&) {
            require(!db->scan(text), "active engine lost after failed load");
        }
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
