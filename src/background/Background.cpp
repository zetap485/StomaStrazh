#include "stoma/Background.hpp"

#include <QCoreApplication>
#include <sqlite3.h>
#include <QDateTime>
#include <QDir>
#include <QFileInfo>
#include <QHash>
#include <QSettings>
#include <QSet>
#include <QTimer>

#include <algorithm>
#include <array>
#include <chrono>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#endif

namespace stoma {
namespace {
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;
constexpr qsizetype maxPending = 4096;
constexpr qsizetype maxRoots = 32;

#ifdef _WIN32
constexpr auto caseMode = Qt::CaseInsensitive;
#else
constexpr auto caseMode = Qt::CaseSensitive;
#endif

bool below(const QString& path, const QString& base) {
    return path.compare(base, caseMode) == 0 ||
           path.startsWith(base.endsWith('/') ? base : base + '/', caseMode);
}

bool covered(const QString& path, const QStringList& paths) {
    return std::any_of(paths.begin(), paths.end(), [&](const QString& base) {
        return below(path, base);
    });
}

QStringList normalized(const QStringList& input) {
    QStringList result;
    for (const auto& entry : input) {
        if (entry.isEmpty()) continue;
        const QString path = QDir::cleanPath(QFileInfo(entry).absoluteFilePath());
        if (covered(path, result)) continue;
        result.removeIf([&](const QString& other) { return below(other, path); });
        result.push_back(path);
    }
    return result;
}

bool linkInPath(QString path) {
    for (;;) {
#ifdef _WIN32
        const DWORD attributes = GetFileAttributesW(QDir::toNativeSeparators(path).toStdWString().c_str());
        if (attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_REPARSE_POINT))
            return true;
#else
        if (QFileInfo(path).isSymLink()) return true;
#endif
        const auto parent = QFileInfo(path).absolutePath();
        if (parent == path) return false;
        path = parent;
    }
}

#ifdef _WIN32
class Watch {
public:
    explicit Watch(QString folder) : root(std::move(folder)) {
        const auto native = QDir::toNativeSeparators(root).toStdWString();
        directory = CreateFileW(native.c_str(), FILE_LIST_DIRECTORY,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
            OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED |
                           FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    }

    ~Watch() {
        if (pending) {
            CancelIoEx(directory, &operation);
            DWORD ignored{};
            // OVERLAPPED and buffer must outlive the cancellation completion.
            GetOverlappedResult(directory, &operation, &ignored, TRUE);
        }
        if (directory != INVALID_HANDLE_VALUE) CloseHandle(directory);
        if (event) CloseHandle(event);
    }

    bool arm() {
        if (!event || directory == INVALID_HANDLE_VALUE) return false;
        ResetEvent(event);
        operation = {};
        operation.hEvent = event;
        pending = ReadDirectoryChangesW(directory, buffer.data(), static_cast<DWORD>(buffer.size()),
            TRUE, FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME |
                  FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE,
            nullptr, &operation, nullptr);
        return pending;
    }

    template<class Changed, class Overflow>
    bool process(Changed changed, Overflow overflow) {
        DWORD bytes = 0;
        const bool ok = GetOverlappedResult(directory, &operation, &bytes, FALSE);
        pending = false;
        if (!ok && GetLastError() != ERROR_NOTIFY_ENUM_DIR) return false;
        if (!bytes) {
            overflow();
        } else {
            const DWORD header = offsetof(FILE_NOTIFY_INFORMATION, FileName);
            DWORD offset = 0;
            while (offset < bytes) {
                if (bytes - offset < header) {
                    overflow();
                    break;
                }
                const auto* record = reinterpret_cast<const FILE_NOTIFY_INFORMATION*>(buffer.data() + offset);
                if (record->FileNameLength > bytes - offset - header || record->FileNameLength % 2) {
                    overflow();
                    break;
                }
                if (record->Action == FILE_ACTION_ADDED || record->Action == FILE_ACTION_MODIFIED ||
                    record->Action == FILE_ACTION_RENAMED_NEW_NAME) {
                    const auto relative = QString::fromWCharArray(record->FileName, record->FileNameLength / 2);
                    const auto path = QDir::cleanPath(QDir(root).filePath(relative));
                    if (below(path, root)) changed(path, record->Action != FILE_ACTION_MODIFIED);
                }
                if (!record->NextEntryOffset) break;
                if (record->NextEntryOffset < header + record->FileNameLength ||
                    record->NextEntryOffset > bytes - offset || record->NextEntryOffset % 4) {
                    overflow();
                    break;
                }
                offset += record->NextEntryOffset;
            }
        }
        return arm();
    }

    const QString root;
    HANDLE event = nullptr;
private:
    HANDLE directory = INVALID_HANDLE_VALUE;
    OVERLAPPED operation{};
    alignas(FILE_NOTIFY_INFORMATION) std::array<unsigned char, 64 * 1024> buffer{};
    bool pending = false;
};
#endif

struct Pending {
    Clock::time_point due;
    qint64 size = -1;
    qint64 modified = -1;
    unsigned retries = 0;
    bool directoryPossible = false;
};

struct Batch {
    QStringList paths;
    QString error;
    bool fatal = false;
};

// One I/O worker owns the watch handles and the pending-change table. The GUI
// consumes batches through a bounded mailbox, never a queued event per write.
class Monitor {
public:
    Monitor(QStringList roots, QStringList exclusions)
        : roots_(std::move(roots)), exclusions_(std::move(exclusions)) {}

    QString start() {
        if (roots_.empty() || roots_.size() > maxRoots)
            return "Для наблюдения нужно выбрать от 1 до 32 папок.";
        QStringList active, unavailable;
        for (const auto& root : roots_) {
            if (covered(root, exclusions_) || linkInPath(root) || !QFileInfo(root).isDir()) {
                unavailable.push_back(root);
                continue;
            }
#ifdef _WIN32
            auto watch = std::make_unique<Watch>(root);
            if (!watch->arm()) {
                unavailable.push_back(root);
                continue;
            }
            handles_.push_back(watch->event);
            watches_.push_back(std::move(watch));
#endif
            active.push_back(root);
        }
        if (!unavailable.isEmpty()) {
            auto message = QString("Не удалось включить наблюдение за папками — ") + unavailable.join(", ");
            if (active.isEmpty()) return message;
            mailbox_.error = message;
        }
        roots_ = std::move(active);
#ifndef _WIN32
        // The reference snapshot algorithm is used for small development trees.
        if (!snapshot(previous_, {})) return "Не удалось получить начальное состояние папок.";
#endif
        worker_ = std::jthread([this](std::stop_token stop) {
            try {
                watchLoop(stop);
            } catch (const std::exception&) {
                fail("Ошибка фонового наблюдения. Включите защиту повторно.");
            }
        });
        return {};
    }

    Batch take() {
        std::lock_guard guard(mailboxMutex_);
        return std::exchange(mailbox_, {});
    }

private:
    void fail(const QString& message) {
        std::lock_guard guard(mailboxMutex_);
        mailbox_.error = message;
        mailbox_.fatal = true;
    }

    void overflow() {
        changes_.clear();
        std::lock_guard guard(mailboxMutex_);
        mailbox_.paths = roots_;
        mailbox_.error = "Очередь наблюдения переполнена. Папки направлены на повторную проверку.";
    }

    void changed(const QString& path, bool directoryPossible) {
        if (covered(path, exclusions_)) return;
        if (changes_.size() >= maxPending) {
            overflow();
            return;
        }
        auto& pending = changes_[path];
        pending.due = Clock::now() + 400ms;
        pending.directoryPossible |= directoryPossible;
    }

    void flush(std::stop_token stop) {
        QStringList ready;
        QString error;
        const auto now = Clock::now();
        for (auto it = changes_.begin(); it != changes_.end() && !stop.stop_requested();) {
            auto& pending = it.value();
            if (pending.due > now) {
                ++it;
                continue;
            }
            const auto& path = it.key();
            const QFileInfo info(path);
            if (!linkInPath(path) && info.exists()) {
                if (info.isFile()) {
                    const auto modified = info.lastModified().toMSecsSinceEpoch();
                    bool busy = pending.size != info.size() || pending.modified != modified;
#ifdef _WIN32
                    if (!busy) {
                        HANDLE check = CreateFileW(QDir::toNativeSeparators(path).toStdWString().c_str(),
                            GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                            FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
                        busy = check == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION;
                        if (check != INVALID_HANDLE_VALUE) CloseHandle(check);
                    }
#endif
                    if (busy && ++pending.retries < 16) {
                        pending.size = info.size();
                        pending.modified = modified;
                        pending.due = now + 300ms;
                        ++it;
                        continue;
                    }
                    // If the writer is still busy the scanner will record an error.
                    ready.push_back(path);
                } else if (pending.directoryPossible && info.isDir()) {
                    ready.push_back(path);
                }
            }
            it = changes_.erase(it);
        }
        if (ready.isEmpty()) return;
        std::lock_guard guard(mailboxMutex_);
        if (mailbox_.paths.size() + ready.size() > maxPending) {
            mailbox_.paths = roots_;
            mailbox_.error = "Очередь заполнена. Папки будут проверены повторно.";
        } else {
            mailbox_.paths.append(ready);
        }
    }

#ifndef _WIN32
    using Snapshot = QHash<QString, std::pair<qint64, qint64>>;
    bool snapshot(Snapshot& output, std::stop_token stop) const {
        auto dirs = roots_;
        int visited = 0;
        while (!dirs.isEmpty() && !stop.stop_requested()) {
            const auto dir = dirs.takeLast();
            if (!QFileInfo(dir).isDir() || linkInPath(dir)) return false;
            const auto entries = QDir(dir).entryInfoList(
                QDir::Files | QDir::Dirs | QDir::Hidden | QDir::NoDotAndDotDot | QDir::NoSymLinks,
                QDir::NoSort);
            for (const auto& file : entries) {
                if (stop.stop_requested()) return false;
                const auto path = file.absoluteFilePath();
                if (covered(path, exclusions_)) continue;
                if (++visited > 30000) return false;
                if (file.isDir()) dirs.push_back(path);
                else if (file.isFile()) output.insert(path, {file.size(), file.lastModified().toMSecsSinceEpoch()});
            }
        }
        return true;
    }
    Snapshot previous_;
#else
    std::vector<std::unique_ptr<Watch>> watches_;
    std::vector<HANDLE> handles_;
#endif

    void watchLoop(std::stop_token stop) {
        auto nextCheck = Clock::now();
        while (!stop.stop_requested()) {
#ifdef _WIN32
            const auto status = WaitForMultipleObjects(static_cast<DWORD>(handles_.size()),
                                                       handles_.data(), FALSE, 150);
            if (status == WAIT_FAILED) {
                fail("Сбой ожидания файловых событий. Проверьте папки наблюдения.");
                return;
            }
            // Drain every signalled root, even if the first is continually busy.
            for (size_t i = watches_.size(); i-- > 0;) {
                const auto& watch = watches_[i];
                if (WaitForSingleObject(watch->event, 0) != WAIT_OBJECT_0) continue;
                if (!watch->process([this](const QString& path, bool dir) { changed(path, dir); },
                                    [this] { overflow(); })) {
                    const auto message = "Отключена папка наблюдения — " + watch->root;
                    if (watches_.size() == 1) {
                        fail(message);
                        return;
                    }
                    roots_.removeAt(static_cast<qsizetype>(i));
                    handles_.erase(handles_.begin() + i);
                    watches_.erase(watches_.begin() + i);
                    std::lock_guard guard(mailboxMutex_);
                    mailbox_.error = message;
                }
            }
#else
            for (int i = 0; i < 4 && !stop.stop_requested(); ++i)
                std::this_thread::sleep_for(100ms);
            Snapshot current;
            if (!snapshot(current, stop)) {
                if (!stop.stop_requested()) fail("Наблюдение остановлено. Папка недоступна или превышен лимит объектов.");
                return;
            }
            for (auto it = current.cbegin(); it != current.cend(); ++it) {
                auto old = previous_.constFind(it.key());
                if (old == previous_.cend() || old.value() != it.value()) changed(it.key(), false);
            }
            previous_ = std::move(current);
#endif
            if (Clock::now() >= nextCheck) {
                flush(stop);
                nextCheck = Clock::now() + 100ms;
            }
        }
    }

    QStringList roots_;
    QStringList exclusions_;
    QHash<QString, Pending> changes_;
    std::mutex mailboxMutex_;
    Batch mailbox_;
    std::jthread worker_; // Last member, so it stops and joins before handles are freed.
};

#ifdef _WIN32
const QString runKey = "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
const QString exclusionsKey = "HKEY_LOCAL_MACHINE\\SOFTWARE\\StomaStrazh";
QString startupCommand() {
    return "\"" + QDir::toNativeSeparators(QCoreApplication::applicationFilePath()) + "\" --tray";
}
#endif

} // namespace

struct Background::State {
    std::unique_ptr<Monitor> monitor;
    QTimer dispatch;
    QTimer scheduler;
    QSet<qint64> waiting;
    std::function<bool()> canStart;
    std::unique_ptr<sqlite3, decltype(&sqlite3_close)> scheduleDb{nullptr, sqlite3_close};
    bool hasSchedules = false;
    Files deliver;
    Error report;

    State() {
        dispatch.setInterval(250);
        QObject::connect(&dispatch, &QTimer::timeout, &dispatch, [this] {
            auto batch = monitor->take();
            if (batch.fatal) {
                dispatch.stop();
                monitor.reset();
            }
            // Callbacks may display a modal dialog or reconfigure the protection.
            const auto onError = report;
            const auto onFiles = deliver;
            if (!batch.paths.isEmpty() && onFiles) onFiles(std::move(batch.paths));
            if (!batch.error.isEmpty() && onError) onError(batch.error);
        });
    }
};

Background::Background() : state_(std::make_unique<State>()) {}
Background::~Background() = default;

bool Background::start(QStringList roots, QStringList exclusions, Files onFiles, Error onError) {
    stop();
    auto monitor = std::make_unique<Monitor>(normalized(roots), normalized(exclusions));
    const auto error = monitor->start();
    if (!error.isEmpty()) {
        if (onError) onError(error);
        return false;
    }
    state_->monitor = std::move(monitor);
    state_->deliver = std::move(onFiles);
    state_->report = std::move(onError);
    state_->dispatch.start();
    return true;
}

void Background::stop() {
    state_->dispatch.stop();
    state_->monitor.reset();
    state_->deliver = {};
    state_->report = {};
}

bool Background::running() const {
    return state_->monitor != nullptr;
}

namespace {
using StatementPtr = std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)>;
void checkScheduleDb(int rc) {
    if (rc != SQLITE_OK && rc != SQLITE_DONE)
        throw std::runtime_error("Не удалось прочитать или сохранить расписание. Проверьте права и свободное место.");
}

StatementPtr prepare(sqlite3* db, const char* sql) {
    sqlite3_stmt* raw = nullptr;
    checkScheduleDb(sqlite3_prepare_v2(db, sql, -1, &raw, nullptr));
    return {raw, sqlite3_finalize};
}

void bindText(sqlite3_stmt* row, int field, const QString& value) {
    const auto bytes = value.toUtf8();
    checkScheduleDb(sqlite3_bind_text(row, field, bytes.constData(), bytes.size(), SQLITE_TRANSIENT));
}

bool validTask(const Schedule& task) {
    return task.time.isValid() && task.days > 0 && task.days <= 127 &&
        ((task.mode == Schedule::Folder && QDir::isAbsolutePath(task.path)) ||
         task.mode == Schedule::Quick || task.mode == Schedule::Full);
}

// The last eligible date is the occurrence identifier. This avoids duplicate
// dispatch after restarting, setting the clock back or skipping several days.
QDate latestDue(const Schedule& task, const QDateTime& now) {
    auto day = now.date();
    if (now.time() < task.time) day = day.addDays(-1);
    for (int i = 0; i < 7; ++i, day = day.addDays(-1))
        if (task.days & (1 << (day.dayOfWeek() - 1))) return day;
    return {};
}
}

void Background::schedule(const QString& path, std::function<void(Schedule)> onDue, Error onError,
                          std::function<bool()> canStart) {
    state_->canStart = std::move(canStart);
    state_->waiting.clear();
    auto& timer = state_->scheduler;
    timer.stop();
    timer.disconnect();
    sqlite3* db = nullptr;
    auto rc = sqlite3_open_v2(path.toUtf8().constData(), &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr);
    state_->scheduleDb.reset(db);
    checkScheduleDb(rc);
    checkScheduleDb(sqlite3_exec(db, R"(
        CREATE TABLE IF NOT EXISTS schedules(
          id INTEGER PRIMARY KEY AUTOINCREMENT, mode INTEGER NOT NULL, path TEXT NOT NULL,
          days INTEGER NOT NULL, time TEXT NOT NULL, enabled INTEGER NOT NULL,
          run_missed INTEGER NOT NULL, last_due TEXT NOT NULL, last_run TEXT NOT NULL DEFAULT ''
        )
    )", nullptr, nullptr, nullptr));
    QObject::connect(&timer, &QTimer::timeout, &timer, [this, onDue, onError] {
        state_->scheduler.start(30000);
        try {
            checkSchedules(QDateTime::currentDateTime(), onDue);
        } catch (const std::exception& error) {
            state_->scheduler.stop();
            if (onError) onError(QString::fromUtf8(error.what()));
        }
    });
    timer.start(0);
}

bool Background::resumeSchedules() {
    if (state_->waiting.isEmpty() || !state_->scheduler.isActive()) return false;
    if (state_->canStart && !state_->canStart()) return false;
    state_->scheduler.start(0);
    return true;
}

QList<Schedule> Background::schedules() const {
    auto statement = prepare(state_->scheduleDb.get(),
        "SELECT id,mode,path,days,time,enabled,run_missed,last_due,last_run FROM schedules ORDER BY time,id");
    auto* row = statement.get();
    auto text = [row](int n) {
        return QString::fromUtf8(reinterpret_cast<const char*>(sqlite3_column_text(row, n)));
    };
    QList<Schedule> tasks;
    int rc;
    while ((rc = sqlite3_step(row)) == SQLITE_ROW) {
        Schedule task;
        task.id = sqlite3_column_int64(row, 0);
        task.mode = static_cast<Schedule::Mode>(sqlite3_column_int(row, 1));
        task.path = text(2);
        task.days = sqlite3_column_int(row, 3);
        task.time = QTime::fromString(text(4), "HH:mm");
        task.enabled = sqlite3_column_int(row, 5) != 0;
        task.runMissed = sqlite3_column_int(row, 6) != 0;
        task.lastDue = QDate::fromString(text(7), Qt::ISODate);
        task.lastRun = QDateTime::fromString(text(8), Qt::ISODate);
        if (!validTask(task) || !task.lastDue.isValid())
            throw std::runtime_error("Нарушена целостность расписания.");
        tasks.push_back(task);
    }
    checkScheduleDb(rc);
    state_->hasSchedules = std::any_of(tasks.begin(), tasks.end(), [](const auto& t) { return t.enabled; });
    return tasks;
}

bool Background::hasSchedules() const {
    return state_->hasSchedules && state_->scheduler.isActive();
}

void Background::saveSchedule(const Schedule& task) {
    if (!validTask(task)) throw std::invalid_argument("Проверьте дни, время и профиль проверки.");
    auto stmt = prepare(state_->scheduleDb.get(), task.id
        ? "UPDATE schedules SET mode=?,path=?,days=?,time=?,enabled=?,run_missed=?,last_due=? WHERE id=?"
        : "INSERT INTO schedules(mode,path,days,time,enabled,run_missed,last_due) VALUES(?,?,?,?,?,?,?)");
    auto* row = stmt.get();
    checkScheduleDb(sqlite3_bind_int(row, 1, task.mode));
    bindText(row, 2, task.path);
    checkScheduleDb(sqlite3_bind_int(row, 3, task.days));
    bindText(row, 4, task.time.toString("HH:mm"));
    checkScheduleDb(sqlite3_bind_int(row, 5, task.enabled));
    checkScheduleDb(sqlite3_bind_int(row, 6, task.runMissed));
    bindText(row, 7, latestDue(task, QDateTime::currentDateTime()).toString(Qt::ISODate));
    if (task.id) checkScheduleDb(sqlite3_bind_int64(row, 8, task.id));
    checkScheduleDb(sqlite3_step(row));
    state_->waiting.remove(task.id);
    schedules();
}

void Background::removeSchedule(qint64 id) {
    auto stmt = prepare(state_->scheduleDb.get(), "DELETE FROM schedules WHERE id=?");
    checkScheduleDb(sqlite3_bind_int64(stmt.get(), 1, id));
    checkScheduleDb(sqlite3_step(stmt.get()));
    state_->waiting.remove(id);
    schedules();
}

void Background::checkSchedules(const QDateTime& now, const std::function<void(Schedule)>& onDue) {
    for (auto task : schedules()) {
        const bool alreadyWaiting = state_->waiting.remove(task.id);
        if (!task.enabled) continue;
        const auto due = latestDue(task, now);
        if (due <= task.lastDue) continue;
        const bool currentMinute = now.date() == due && task.time.secsTo(now.time()) < 60;
        const bool dispatch = task.runMissed || currentMinute || alreadyWaiting;
        // A full scan can occupy the engine for hours. Don't consume a due date
        // until a worker is free. On restart runMissed still applies normally.
        if (dispatch && state_->canStart && !state_->canStart()) {
            state_->waiting.insert(task.id);
            continue;
        }
        if (dispatch) task.lastRun = now;
        auto update = prepare(state_->scheduleDb.get(),
            "UPDATE schedules SET last_due=?,last_run=? WHERE id=? AND enabled=1 AND last_due=?");
        bindText(update.get(), 1, due.toString(Qt::ISODate));
        bindText(update.get(), 2, task.lastRun.toString(Qt::ISODate));
        checkScheduleDb(sqlite3_bind_int64(update.get(), 3, task.id));
        bindText(update.get(), 4, task.lastDue.toString(Qt::ISODate));
        checkScheduleDb(sqlite3_step(update.get()));
        if (dispatch && sqlite3_changes(state_->scheduleDb.get()) == 1) {
            task.lastDue = due;
            onDue(task);
        }
    }
}

bool Background::setAutostart(bool enabled) {
#ifdef _WIN32
    QSettings run(runKey, QSettings::NativeFormat);
    if (enabled) run.setValue("StomaStrazh", startupCommand());
    else run.remove("StomaStrazh");
    run.sync();
    return run.status() == QSettings::NoError && autostartEnabled() == enabled;
#else
    return !enabled;
#endif
}

bool Background::autostartEnabled() {
#ifdef _WIN32
    return QSettings(runKey, QSettings::NativeFormat).value("StomaStrazh").toString()
        .compare(startupCommand(), Qt::CaseInsensitive) == 0;
#else
    return false;
#endif
}

QStringList Background::systemExclusions() {
#ifdef _WIN32
    return QSettings(exclusionsKey, QSettings::Registry64Format).value("Exclusions").toStringList();
#else
    return {};
#endif
}

bool Background::setSystemExclusions(const QStringList& paths) {
#ifdef _WIN32
    QSettings registry(exclusionsKey, QSettings::Registry64Format);
    const auto validated = normalized(paths);
    registry.setValue("Exclusions", validated);
    registry.sync();
    return registry.status() == QSettings::NoError && systemExclusions() == validated;
#else
    return paths.isEmpty();
#endif
}

} // namespace stoma
