#pragma once

#include <QStringList>
#include <QDateTime>

#include <functional>
#include <memory>

namespace stoma {

struct Schedule {
    enum Mode : int { Quick, Folder, Full };
    qint64 id = 0;
    Mode mode = Quick;
    QString path;
    int days = 127; // Monday is bit zero, Sunday is bit six.
    QTime time{19, 0};
    bool enabled = true;
    bool runMissed = true;
    QDate lastDue;
    QDateTime lastRun;
};

// Construct, configure and destroy on the application thread. Callbacks run there too.
class Background final {
public:
    using Files = std::function<void(QStringList)>;
    using Error = std::function<void(QString)>;

    Background();
    ~Background();
    Background(const Background&) = delete;
    Background& operator=(const Background&) = delete;

    bool start(QStringList roots, QStringList exclusions, Files onFiles, Error onError);
    void stop();
    bool running() const;

    // Scheduling is independent of monitoring. stop() only stops monitoring.
    void schedule(const QString& database, std::function<void(Schedule)> onDue, Error onError,
                  std::function<bool()> canStart = {});
    // Wake deferred schedules before processing lower-priority file events.
    bool resumeSchedules();
    QList<Schedule> schedules() const;
    bool hasSchedules() const;
    void saveSchedule(const Schedule& task);
    void removeSchedule(qint64 id);
    void checkSchedules(const QDateTime& now, const std::function<void(Schedule)>& onDue);

    static bool setAutostart(bool enabled);
    static bool autostartEnabled();
    static QStringList systemExclusions();
    static bool setSystemExclusions(const QStringList& paths);

private:
    struct State;
    std::unique_ptr<State> state_;
};

} // namespace stoma
