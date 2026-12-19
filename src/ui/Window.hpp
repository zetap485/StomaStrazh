#pragma once

#include <stoma/Background.hpp>
#include <stoma/ClamEngine.hpp>
#include <stoma/Scanner.hpp>
#include <stoma/Storage.hpp>

#include <QtWidgets>
#include <atomic>
#include <condition_variable>
#include <filesystem>
#include <mutex>
#include <thread>

namespace stoma::ui {
namespace fs = std::filesystem;
inline fs::path filePath(const QString& path) {
#ifdef _WIN32
    return QDir::toNativeSeparators(path).toStdWString();
#else
    return path.toStdString();
#endif
}
inline QString displayPath(const fs::path& path) {
#ifdef _WIN32
    return QString::fromStdWString(path.native());
#else
    return QString::fromStdString(path.native());
#endif
}
inline QString text(const std::string& value) { return QString::fromStdString(value); }
using Action = std::function<void()>;
QLabel* label(const QString& value, const char* role = "");
QPushButton* button(const QString& value, Action action, const char* role = "");
QVBoxLayout* card(QBoxLayout* parent, int stretch = 0);
QTableWidget* table(const QStringList& headings, int stretchColumn);
void addRow(QTableWidget* table, const QStringList& fields);
void inform(QWidget* owner, const QString& message);
bool confirm(QWidget* owner, const QString& message, const QString& action);
QString duration(double seconds);
QString verdict(ScanStatus status);
QString stats(const ScanSummary& summary);

class Window final : public QMainWindow {
public:
    Window(const fs::path& stateDir, bool smoke);
    ~Window() override;
    void launch(bool hidden);

private:
    friend struct ControlTest;
    enum Page { Home, Scan, Quarantine, Journal, Protection, Updates, PageCount };
    struct Job {
        QString name;
        std::vector<fs::path> targets;
        bool background = false;
    };

    fs::path state_, app_, database_;
    Storage storage_;
    QSettings settings_;
    Background background_;
    bool smoke_ = false, closing_ = false, busy_ = false, updating_ = false;
    bool initialLoad_ = false, managing_ = false, foreground_ = false;
    std::shared_ptr<ClamEngine> engine_;
    std::stop_source scanStop_;
    std::mutex pauseMutex_;
    std::condition_variable_any pauseCondition_;
    std::atomic_bool paused_{false};
    std::jthread scanWorker_, updateWorker_, fileWorker_;
    Action addFolderSchedule_;
    QTabWidget* settingsTabs_ = nullptr;
    QWidget* scheduleTab_ = nullptr;
    std::optional<Job> requested_;
    EventFilter eventFilter_;
    int localVersion_ = 0;
    QTableWidget* scheduleTable_ = nullptr;
    QLabel* localState_ = nullptr;
    QPushButton* installLocal_ = nullptr;
    QSpinBox* threshold_ = nullptr;
    QSet<QString> pending_;
    QString monitorError_, updateError_, localError_;
    std::vector<Session> sessions_;
    std::vector<ScanResult> findings_;
    std::vector<Quarantined> isolated_;
    std::optional<Id> selectedSession_;
    std::array<QPushButton*, PageCount> navigation_{};
    std::array<QVBoxLayout*, PageCount> pages_{};
    QStackedWidget* stack_ = nullptr;
    QSystemTrayIcon* tray_ = nullptr;
    QLabel *heroTitle_, *heroText_, *monitorState_, *baseState_, *lastTime_, *lastStats_,
           *quarantineCount_, *scanTitle_, *scanPath_, *scanStats_, *historyHint_, *version_, *upStatus_,
           *signatureCount_, *protectionState_, *isolationHint_, *scanHint_;
    QProgressBar *progress_, *updateProgress_;
    QPushButton *mainScan_, *pause_, *stop_, *isolate_, *restore_, *remove_, *update_, *details_;
    QWidget* choices_;
    QTableWidget *hits_, *quarantine_, *history_, *events_;
    QCheckBox *watch_, *autoUpdate_, *autoStart_, *notifications_;
    void schedulePage(QVBoxLayout* page);
    void installPackage();
    QSpinBox* workers_;
    QListWidget *roots_, *exclusions_;
    QTimer* queueTimer_;

    void createLayout();
    void homePage();
    void scanPage();
    void openSchedules();
    void startDefaultScan();
#ifdef _WIN32
    static constexpr auto defaultScanText = "Проверить весь ПК";
#else
    static constexpr auto defaultScanText = "Быстрая проверка";
#endif
    void journalPage();
    void quarantinePage();
    void protectionPage();
    void updatesPage();
    void configureTray();
    void go(Page page);
    void showWindow();
    void closeEvent(QCloseEvent* event) override;
    void requestExit();
    void checkExit();
    void refresh();
    void status();
    void recordEvent(const QString& name, const QString& detail);
    void notify(const QString& message, bool warning = false);
    void handleError(const QString& message);
    void start(Job job);
    void runScan(const Job& job, ScanOptions options, std::vector<fs::path> excluded,
                 const std::shared_ptr<ClamEngine>& engine, std::stop_token stop);
    void togglePause();
    void stopScan();
    void drainQueue();
    void showFindings(Id id);
    void showResults(const Session& session);
    void manage(const QString& status, Action action);
    void exportJournal(bool json);
    void isolate();
    void recover(bool permanently);
    void configureBackground();
    void savePreferences();
    void updateEngine(bool initial = false, bool automatic = false);
    void checkUpdates();
    QStringList excludedPaths() const;
};
} // namespace stoma::ui
