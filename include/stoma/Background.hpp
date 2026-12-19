#pragma once

#include <QStringList>
#include <QTime>

#include <functional>
#include <memory>

namespace stoma {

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

    // An empty target list denotes the quick profile. stop() only stops monitoring.
    void schedule(bool enabled, QTime dailyTime, QStringList targets, Files onDue);

    static bool setAutostart(bool enabled);
    static bool autostartEnabled();
    static QStringList systemExclusions();
    static bool setSystemExclusions(const QStringList& paths);

private:
    struct State;
    std::unique_ptr<State> state_;
};

} // namespace stoma
