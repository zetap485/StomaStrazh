#include "stoma/Background.hpp"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QFileInfo>
#include <QHash>
#include <QSettings>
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

void Background::schedule(bool enabled, QTime dailyTime, QStringList targets, Files onDue) {
    auto& timer = state_->scheduler;
    timer.stop();
    timer.disconnect();
    QSettings settings;
    const QString key = "Background/lastDue";
    const QString config = "Background/scheduleId";
    if (!enabled || !onDue || !dailyTime.isValid()) {
        settings.remove(config);
        return;
    }
    const auto id = QCryptographicHash::hash(
        (dailyTime.toString(Qt::ISODateWithMs) + '\n' + targets.join('\n')).toUtf8(),
        QCryptographicHash::Sha256);
    if (settings.value(config).toByteArray() != id) {
        const auto now = QDateTime::currentDateTime();
        settings.setValue(key, now.time() < dailyTime ? now.date().addDays(-1) : now.date());
        settings.setValue(config, id);
    }
    QObject::connect(&timer, &QTimer::timeout, &timer, [&timer, dailyTime, targets, onDue, key] {
        timer.start(30000);
        const auto now = QDateTime::currentDateTime();
        const auto due = now.time() >= dailyTime ? now.date() : now.date().addDays(-1);
        QSettings state;
        if (state.value(key).toDate() < due) {
            state.setValue(key, due);
            state.sync();
            onDue(targets);
        }
    });
    timer.start(0);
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
