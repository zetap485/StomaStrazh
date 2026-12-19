#include <stoma/HashService.hpp>
#include <stoma/LocalUpdate.hpp>
#include <stoma/SignatureEngine.hpp>

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTemporaryDir>

#include <iostream>
#include <stdexcept>

namespace fs = std::filesystem;
using namespace stoma;

namespace {

void require(bool ok, const char* message) {
    if (!ok) throw std::runtime_error(message);
}

QString hash(const QByteArray& bytes) {
    return QString::fromLatin1(QCryptographicHash::hash(bytes, QCryptographicHash::Sha256).toHex());
}

QByteArray package(int version, const QString& digest, bool damaged = false, bool duplicate = false) {
    QJsonObject signature{{"sha256", digest}, {"threat_name", "StomaStrazh.Test.Update"}};
    QJsonArray rows{signature};
    if (duplicate) rows.push_back(signature);
    QJsonObject data{{"schema_version", 1}, {"signature_version", version}, {"signatures", rows}};
    auto bytes = QJsonDocument(data).toJson(QJsonDocument::Compact);
    QJsonObject manifest{{"format_version", 1}, {"created_at", "2026-01-01T10:00:00Z"},
                         {"signature_version", version}, {"sha256", hash(bytes)}};
    if (damaged) bytes[bytes.indexOf("StomaStrazh")] = 's';
    return QJsonDocument(QJsonObject{{"manifest", manifest},
                                    {"payload", QString::fromLatin1(bytes.toBase64())}}).toJson();
}

void write(const QString& path, const QByteArray& bytes) {
    QFile file(path);
    require(file.open(QIODevice::WriteOnly) && file.write(bytes) == bytes.size(), "write failed");
}

template<class Action>
void mustFail(Action action, const char* expected = "") {
    try { action(); }
    catch (const std::exception& e) {
        require(std::string(e.what()).find(expected) != std::string::npos, "unexpected update failure");
        return;
    }
    throw std::runtime_error("invalid input accepted");
}
} // namespace

int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    try {
        require(argc == 2, "usage: local_update_tests signatures.db");
        QTemporaryDir tmp;
        require(tmp.isValid(), "temporary folder");
        auto bundled = QFileInfo(app.arguments()[1]).filesystemFilePath();
        auto profile = QFileInfo(tmp.path()).filesystemFilePath();
        auto filename = tmp.filePath("Обновление.ssupd");
        auto file = QFileInfo(filename).filesystemFilePath();
        auto baseline = sha256File(bundled);
        auto resolve = [&] { return resolveLocalDatabase(bundled, profile); };
        auto install = [&] { return installLocalUpdate(file, bundled, profile); };
        auto known = hash("StomaStrazh lab 3\n").toStdString();
        auto added = hash("StomaStrazh offline update test\n");
        auto next = hash("second update\n");
        require(resolve().version == 1 && !SignatureEngine(bundled).lookup(added.toStdString()), "baseline");

        // T11: a successful import remains visible to a newly opened scanner.
        write(filename, package(2, added));
        const auto active = install();
        require(active.version == 2 && active.path != bundled && active.sha256.size() == 64, "activation");
        auto reopened = resolve();
        require(reopened.path == active.path && reopened.version == 2, "restart");
        auto detection = SignatureEngine(reopened.path).lookup(added.toStdString());
        require(detection && detection->threatName == "StomaStrazh.Test.Update", "new signature absent");
        require(SignatureEngine(reopened.path).lookup(known).has_value(), "bundled entry lost");
        const auto prior = sha256File(active.path);
        mustFail(install); // Version replay.
        write(filename, package(1, next));
        mustFail(install); // Downgrade.

        // T15: alter one byte after calculating the payload SHA-256.
        write(filename, package(3, next, true));
        mustFail(install, "SHA-256");
        write(filename, package(3, next, false, true));
        mustFail(install); // A later record fails after the first INSERT.
        write(filename, package(3, "invalid"));
        mustFail(install);
        write(filename, "{");
        mustFail(install);
        require(resolve().path == active.path && sha256File(active.path) == prior, "bad update changed database");

        write(filename, package(3, next));
        auto latest = install();
        require(latest.version == 3 && latest.path != active.path && sha256File(active.path) == prior,
                "backup was not retained");
        require(SignatureEngine(latest.path).lookup(next.toStdString()).has_value(), "second update failed");
        require(sha256File(bundled) == baseline, "changed bundled database");
        std::cout << "T11 and T15 passed\n";
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
