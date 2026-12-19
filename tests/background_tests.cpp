#include "stoma/Background.hpp"

#include <QCoreApplication>
#include <QDate>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QSettings>
#include <QTemporaryDir>
#include <QThread>

#include <functional>
#include <iostream>
#include <stdexcept>

namespace {
void require(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

bool waitUntil(const std::function<bool()>& condition, int milliseconds = 6000) {
    QElapsedTimer clock;
    clock.start();
    while (!condition() && clock.elapsed() < milliseconds) {
        QCoreApplication::processEvents();
        QThread::msleep(20);
    }
    return condition();
}

void write(const QString& path, QByteArray contents) {
    QFile file(path);
    require(file.open(QIODevice::WriteOnly), "create temporary file");
    require(file.write(contents) == contents.size(), "write temporary file");
}

void monitoring(const QString& root, bool nestedTest) {
    const auto nested = nestedTest ? root + "/Документы" : root;
    const auto excluded = root + "/Архив";
    const auto sample = nested + "/снимок.bin";
    require(QDir().mkpath(nested) && QDir().mkpath(excluded), "create test tree");
    stoma::Background monitor;
    QStringList events;
    QString error;
    auto receive = [&](QStringList paths) { events.append(paths); };
    auto report = [&](QString reason) { error = reason; };
    require(!monitor.start({root + "/absent"}, {}, receive, report), "reject missing root");
    require(!monitor.running() && !error.isEmpty(), "missing root must report error");
    error.clear();
    require(monitor.start({nested, root + "/../absent-stomastrazh"}, {}, receive, report), "keep valid root");
    require(waitUntil([&]{ return !error.isEmpty(); }) && monitor.running(), "missing partial coverage warning");
    monitor.stop();
    error.clear();
    require(monitor.start({root, nested}, {excluded}, receive, report), "start monitor");
    write(sample, "first");
    write(sample, "second");
    write(excluded + "/skip.bin", "excluded");
    require(waitUntil([&] { return !events.isEmpty(); }), "created file not detected");
    require(events == QStringList{sample} && error.isEmpty(), "coalescing or exclusion failure");
    events.clear();
    write(sample, "modified again");
    require(waitUntil([&] { return events.contains(sample); }), "modification not detected");
    events.clear();
    const auto moved = nested + "/переименован.bin";
    require(QFile::rename(sample, moved), "rename temporary file");
    require(waitUntil([&] { return events.contains(moved); }), "rename not detected");
    events.clear();
    write(sample, "discard pending");
    monitor.stop();
    require(!monitor.running(), "stop monitor");
    require(!waitUntil([&] { return !events.isEmpty(); }, 500), "late delivery after stop");
}

void schedule(const QString& root) {
    stoma::Background background;
    const auto time = QTime(0, 0);
    int calls = 0;
    auto receive = [&](QStringList targets) {
        require(targets == QStringList{root}, "wrong profile");
        ++calls;
    };
    background.schedule(true, time, {root}, receive);
    QCoreApplication::processEvents();
    require(calls == 0, "new past-time schedule should start tomorrow");
    QSettings().setValue("Background/lastDue", QDate::currentDate().addDays(-2));
    background.schedule(true, time, {root}, receive);
    require(waitUntil([&] { return calls == 1; }, 500), "missed check not recovered");
    background.schedule(true, time, {root}, receive);
    QCoreApplication::processEvents();
    require(calls == 1, "duplicate scheduled job");
    background.schedule(false, time, {}, {});
}
} // namespace

int main(int argc, char** argv) {
    QCoreApplication application(argc, argv);
    application.setApplicationName("StomaStrazhBackgroundTest");
    application.setOrganizationName("StomaStrazhTest");
    try {
        QTemporaryDir directory;
        require(directory.isValid(), "temporary root unavailable");
        QSettings::setDefaultFormat(QSettings::IniFormat);
        QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, directory.path());
        monitoring(directory.path(), !application.arguments().contains("--direct"));
        schedule(directory.path());
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
