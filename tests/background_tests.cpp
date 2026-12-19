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
    using stoma::Schedule;
    stoma::Background background;
    const auto database = root + "/schedules.sqlite";
    QList<Schedule> calls;
    auto receive = [&](Schedule task) { calls.push_back(task); };
    auto fail = [](const QString& message) { throw std::runtime_error(message.toStdString()); };
    background.schedule(database, receive, fail);

    Schedule task;
    task.mode = Schedule::Folder;
    task.path = root + "/Документы";
    task.time = QTime(0, 0);
    task.days = 1; // Monday
    background.saveSchedule(task);
    auto first = background.schedules().front();
    require(first.path == task.path && !first.lastRun.isValid(), "persist Cyrillic schedule");
    task.mode = Schedule::Quick;
    task.path.clear();
    task.runMissed = false;
    background.saveSchedule(task);
    task.mode = Schedule::Full;
    task.enabled = false;
    background.saveSchedule(task);
    QCoreApplication::processEvents();
    require(calls.isEmpty(), "new past-time schedule should wait for next week");
    require(background.hasSchedules() && background.schedules().size() == 3, "missing schedules");

    const QDateTime sunday(first.lastDue.addDays(6), QTime(23, 59));
    const auto monday = sunday.addSecs(60);
    background.checkSchedules(sunday, receive);
    require(calls.isEmpty(), "wrong weekday");
    background.checkSchedules(monday, receive);
    require(calls.size() == 2 && calls[0].path == first.path && calls[1].mode == Schedule::Quick,
            "multiple tasks due at the same time");
    background.schedule(database, receive, fail);
    background.checkSchedules(monday, receive);
    require(calls.size() == 2 && background.schedules()[0].lastRun == monday,
            "restart repeated a scheduled job or lost last run");

    const auto missed = monday.addDays(23);
    background.checkSchedules(missed, receive);
    background.checkSchedules(missed, receive);
    require(calls.size() == 3 && calls.back().path == first.path, "catch up once, only when enabled");
    task.days = 0;
    bool rejected = false;
    try { background.saveSchedule(task); }
    catch (const std::invalid_argument&) { rejected = true; }
    require(rejected, "empty weekday mask was accepted");
    for (const auto& saved : background.schedules()) background.removeSchedule(saved.id);
    require(!background.hasSchedules() && background.schedules().isEmpty(), "schedule deletion");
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
