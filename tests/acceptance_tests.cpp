#include "stoma/Background.hpp"
#include "stoma/ClamEngine.hpp"
#include "stoma/HashService.hpp"
#include "stoma/Scanner.hpp"
#include "stoma/SignatureEngine.hpp"
#include "stoma/Storage.hpp"

#include <QCoreApplication>
#include <QElapsedTimer>
#include <QFileInfo>
#include <QSettings>
#include <QTemporaryDir>
#include <QThread>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <stdexcept>

namespace fs = std::filesystem;
using namespace stoma;

namespace {
void require(bool ok, const char* message) {
    if (!ok) throw std::runtime_error(message);
}

void writeFixture(const fs::path& path, const std::string& content) {
    std::ofstream out(path, std::ios::binary);
    out.exceptions(std::ios::failbit | std::ios::badbit);
    out << content;
    out.close();
}

bool logged(Storage& history, const std::string& action, const std::string& result,
            const std::string& code, Id session, const fs::path& path = {}) {
    const auto events = history.events();
    return std::any_of(events.begin(), events.end(), [&](const Event& e) {
        return e.action == action && e.result == result && e.code == code && e.session == session &&
               fs::path(std::u8string(e.path.begin(), e.path.end())) == path && !e.time.empty();
    });
}

void monitorTest(const QString& folder, Scanner& scanner, Storage& history, const fs::path& marker) {
    fs::create_directory(QFileInfo(folder).filesystemFilePath());
    QStringList pending;
    QString error;
    Background monitor;
    require(monitor.start({folder}, {}, [&](QStringList paths) { pending.append(paths); },
                          [&](QString reason) { error = reason; }), "T09: cannot start monitor");

    // Complete a real monitor -> scan -> history cycle within the ten-second deadline.
    auto receive = [&](const QString& name, bool disappear) {
        const auto target = folder + "/" + name;
        const auto path = QFileInfo(target).filesystemFilePath();
        fs::copy_file(marker, path);
        QElapsedTimer elapsed;
        elapsed.start();
        while (!pending.contains(target) && error.isEmpty() && elapsed.elapsed() < 10000) {
            QCoreApplication::processEvents();
            QThread::msleep(20);
        }
        require(error.isEmpty() && pending.contains(target), "T09: file notification missing");
        pending.clear();
        // T14: the file vanishes after delivery but before the scanner opens it.
        if (disappear) require(fs::remove(path), "T14: fixture removal failed");
        const auto id = history.beginScan("Мониторинг");
        auto summary = scanner.scan({path}, [&](const ScanResult& item) { history.record(id, item); });
        history.finishScan(id, summary);
        if (disappear) {
            require(summary.errors == 1 && summary.scanned == 0 && monitor.running() &&
                    logged(history, "Анализ файла", "ERROR", "AV300", id, path), "T14: lost deletion event");
        } else {
            require(summary.threats == 1 && !summary.errors &&
                    logged(history, "Анализ файла", "THREAT", "AV201", id, path), "T09: missing detection");
            require(elapsed.elapsed() <= 10000, "T09: detection exceeded ten seconds");
            std::cout << "T09 notification, detection and logging: " << elapsed.elapsed() << " ms\n";
        }
    };
    receive("vanished.bin", true);
    receive("monitored.bin", false);
    monitor.stop();
}

void run(const QStringList& args, const QString& workspace) {
    const auto root = QFileInfo(workspace).filesystemFilePath().lexically_normal();
    const auto database = QFileInfo(args[1]).filesystemFilePath();
    SignatureEngine signatures(database);
    ScanOptions options;
    if (args.size() == 3) {
        auto engine = std::make_shared<ClamEngine>(fs::absolute(QFileInfo(args[2]).filesystemFilePath()),
                                                  root / "clamdb");
        options.extraCheck = [engine](const fs::path& path, std::stop_token) { return engine->scan(path); };
    }
    Scanner scanner(signatures, {}, options);

    // Mirror quick roots without targeting the logged-in user's actual folders.
    const std::vector<fs::path> roots{root / "Downloads", root / "Desktop", root / "Temp"};
    for (const auto& dir : roots) fs::create_directory(dir);
    auto nested = roots[1] / fs::path(u8"Документы");
    fs::create_directory(nested);
    std::map<fs::path, std::string> original;
    for (int i = 0; i < 120; ++i) {
        auto file = (i % 5 == 0 ? nested : roots[i % 3]) / (std::to_string(i) + ".txt");
        writeFixture(file, "Ordinary sample document " + std::to_string(i));
        original[file] = sha256File(file);
    }
    const auto image = nested / "image.png";
    fs::copy_file(database.parent_path() / "icon.png", image);
    original[image] = sha256File(image);
    const auto marker = roots[0] / "known.bin";
    writeFixture(marker, "StomaStrazh lab 3\n");
    const auto digest = sha256File(marker);
    const auto ambiguous = roots[2] / "report.pdf.exe";
    writeFixture(ambiguous, "Harmless text fixture");
    const auto riskDigest = sha256File(ambiguous);
    const auto state = root / "state";
    Id session, held;
    {
        Storage history(state);
        session = history.beginScan("Быстрая");
        auto summary = scanner.scan(roots, [&](const ScanResult& r) { history.record(session, r); });
        history.finishScan(session, summary);
        auto sessions = history.sessions();
        require(!summary.interrupted && !summary.errors && !summary.skipped && summary.scanned == 123 &&
                summary.threats == 1 && summary.suspicious == 1 && sessions.size() == 1 &&
                sessions.front().summary.durationSeconds > 0 && sessions.front().summary.scanned == 123 &&
                logged(history, "Проверка", "STARTED", "AV100", session) &&
                logged(history, "Проверка", "OK", "AV101", session), "T02: wrong summary");

        auto clean = original;
        std::optional<ScanResult> threat, suspicious;
        for (const auto& result : history.results(session)) {
            if (result.status == ScanStatus::Threat) threat = result;
            if (result.status == ScanStatus::Suspicious) suspicious = result;
            if (result.status == ScanStatus::Clean) {
                require(clean.at(result.path) == result.sha256, "T03: wrong digest");
                clean.erase(result.path);
            }
        }
        require(clean.empty(), "T04: missed a nested document");
        for (const auto& [path, hash] : original)
            require(sha256File(path) == hash, "T18: clean file modified");
        require(threat && threat->path == marker && threat->sha256 == digest &&
                threat->threatName == "StomaStrazh.Test.Lab3", "T05: missing local signature");
        require(suspicious && suspicious->path == ambiguous && suspicious->heuristicScore >= 50 &&
                !suspicious->reason.empty(), "T06: missing risk assessment");
        require(history.quarantineItems().empty() && sha256File(ambiguous) == riskDigest,
                "T20: unsolicited file operation");
        held = history.quarantine(*threat);
        require(!fs::exists(marker) && logged(history, "Карантин", "QUARANTINED", "", 0, marker), "T07: isolation failed");
    }
    Storage reopened(state);
    const auto items = reopened.quarantineItems();
    require(items.size() == 1 && items.front().id == held && items.front().path == marker &&
            items.front().sha256 == digest && !items.front().time.empty() && !items.front().reason.empty() &&
            reopened.findings(session).size() == 2, "T07/T16: missing persisted metadata");
    reopened.restore(held);
    require(sha256File(marker) == digest && reopened.quarantineItems().empty() &&
            logged(reopened, "Карантин", "RESTORED", "", 0, marker), "T08: restoration failed");
    monitorTest(workspace + "/watched", scanner, reopened, marker);
}
} // namespace

int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    app.setApplicationName("StomaStrazhAcceptance");
    app.setOrganizationName("StomaStrazhTest");
    try {
        require(argc == 2 || argc == 3, "Usage: acceptance_tests signatures.db [engine]");
        QTemporaryDir directory;
        require(directory.isValid(), "temporary root unavailable");
        QSettings::setDefaultFormat(QSettings::IniFormat);
        QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, directory.path());
        run(app.arguments(), directory.path());
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
