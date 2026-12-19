#include "Window.hpp"
#ifdef _WIN32
#include <windows.h>
#endif

#include <algorithm>
#include <iostream>
#include <stdexcept>

namespace stoma::ui {
namespace {
void require(bool ok, const char* message) {
    if (!ok) throw std::runtime_error(message);
}

void writeSample(const QString& path, const QByteArray& data) {
    QFile file(path);
    require(file.open(QIODevice::WriteOnly | QIODevice::NewOnly) && file.write(data) == data.size(),
            "cannot prepare control files");
}
} // namespace

struct ControlTest {
    static void waitForScan(Window& window) {
        QElapsedTimer timer;
        timer.start();
        while (window.busy_ && timer.elapsed() < 15000) {
            QApplication::processEvents(QEventLoop::AllEvents, 25);
            QThread::msleep(5);
        }
        require(!window.busy_ && window.choices_->isEnabled(), "scan controls did not recover");
    }

    static QPushButton* findButton(QWidget* parent, const QString& caption) {
        for (auto* control : parent->findChildren<QPushButton*>())
            if (control->text() == caption) return control;
        return nullptr;
    }

    static void profiles() {
        QTemporaryDir root;
        require(root.isValid(), "profile directory unavailable");
        const auto profile = filePath(root.filePath("profile"));
        const auto first = root.filePath("Архив");
        const auto second = root.filePath("Фото");
        require(QDir().mkpath(first) && QDir().mkpath(second), "folder creation failed");
        {
            Window window(profile, true);
            window.show();
#ifdef _WIN32
            require(window.mainScan_->text() == "Проверить весь ПК", "wrong Windows home action");
            auto* full = findButton(window.choices_, "Проверить весь ПК");
            require(full && full->objectName() == "primary", "full scan is not the primary mode");
            std::vector<fs::path> expected;
            for (const auto& drive : QDir::drives()) {
                auto path = filePath(drive.absoluteFilePath());
                if (GetDriveTypeW(path.c_str()) == DRIVE_FIXED) expected.push_back(path);
            }
            require(!expected.empty(), "no fixed drive available for Windows test");
            // Verify both buttons without ever reading the contents of the runner's disks.
            window.initialLoad_ = true;
            for (auto* control : {window.mainScan_, full}) {
                bool listed = false;
                QTimer::singleShot(0, &window, [&] {
                    auto* box = qobject_cast<QMessageBox*>(QApplication::activeModalWidget());
                    if (!box) return;
                    listed = std::all_of(expected.begin(), expected.end(), [&](const auto& path) {
                        return box->text().contains(displayPath(path), Qt::CaseInsensitive);
                    });
                    for (auto* b : box->buttons()) {
                        if (box->buttonRole(b) == QMessageBox::AcceptRole) { b->click(); return; }
                    }
                    box->reject();
                });
                control->click();
                require(listed && window.requested_ && window.requested_->name == "Полная" &&
                        window.requested_->targets == expected && !window.busy_, "wrong full scan drive list");
                window.stop_->click();
            }
            window.initialLoad_ = false;
            std::cout << "Verified full scan selection for " << expected.size() << " fixed drive(s)" << std::endl;
#endif
            window.navigation_[Window::Scan]->click();
            auto add = [&](QPushButton* action, const QString& path, const QString& day, QTime time) {
                require(action && action->isVisible(), "missing folder schedule button");
                bool correct = false;
                QTimer::singleShot(0, &window, [&] {
                    auto* dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget());
                    if (!dialog) return;
                    auto* mode = dialog->findChild<QComboBox*>("scheduleMode");
                    auto* field = dialog->findChild<QLineEdit*>("schedulePath");
                    auto* clock = dialog->findChild<QTimeEdit*>("scheduleTime");
                    auto* save = findButton(dialog, "Сохранить задание");
                    if (!mode || mode->currentIndex() != Schedule::Folder || !field ||
                        !field->isVisible() || !clock || !save) { dialog->reject(); return; }
                    field->setText(path);
                    clock->setTime(time);
                    for (auto* choice : dialog->findChildren<QCheckBox*>()) {
                        if (choice->text().size() == 2) {
                            choice->setChecked(choice->text() == day);
                            correct |= choice->isChecked();
                        }
                    }
                    if (correct) save->click();
                    else dialog->reject();
                });
                action->click();
                require(correct && window.scheduleTable_->isVisible(), "schedule editor did not open");
            };
            add(findButton(&window, "Расписание для папки"), first, "Пн", {8, 30});
            add(findButton(window.scheduleTab_, "Задание для папки"), second, "Сб", {19, 15});
            require(window.scheduleTable_->rowCount() == 2, "expected two scheduled folders");
#ifdef _WIN32
            bool fullByDefault = false;
            QTimer::singleShot(0, &window, [&] {
                auto* dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget());
                if (!dialog) return;
                auto* mode = dialog->findChild<QComboBox*>("scheduleMode");
                fullByDefault = mode && mode->currentIndex() == Schedule::Full;
                dialog->reject();
            });
            auto* create = findButton(window.scheduleTab_, "Добавить");
            require(create, "missing new schedule button");
            create->click();
            require(fullByDefault, "default schedule should target all fixed drives");
#endif
        }
        Window reopened(profile, true);
        reopened.show();
        auto* schedules = findButton(&reopened, "Расписание");
        require(schedules, "missing schedule shortcut");
        schedules->click();
        const auto tasks = reopened.background_.schedules();
        require(reopened.scheduleTable_->isVisible() && tasks.size() == 2 &&
            tasks[0].mode == Schedule::Folder && tasks[0].path == first && tasks[0].days == 1 &&
            tasks[0].time == QTime(8, 30) && tasks[1].mode == Schedule::Folder &&
            tasks[1].path == second && tasks[1].days == 32 && tasks[1].time == QTime(19, 15),
            "folder-specific settings lost on restart");
    }

    static void run() {
        QTemporaryDir folder;
        require(folder.isValid(), "cannot create temporary folder");
        const auto profile = filePath(folder.filePath("profile"));
        const auto samples = folder.filePath("samples");
        require(QDir().mkpath(samples), "cannot create sample tree");
        const QByteArray block(256 * 1024, 'x');
        for (int i = 0; i < 80; ++i)
            writeSample(samples + "/" + QString::number(i) + ".txt", block);
        const auto marker = folder.filePath("маркер.bin");
        const QByteArray contents("StomaStrazh lab 3\n");
        writeSample(marker, contents);

        {
            // Skip launch() so the app never starts its normal watches or updater.
            Window window(profile, true);
            require(window.localError_.isEmpty(), "bundled local signatures unavailable");
            window.smoke_ = false;
            window.show();
            window.navigation_[Window::Protection]->click();
            window.watch_->setChecked(false);
            window.autoUpdate_->setChecked(false);
            window.notifications_->setChecked(false);
            window.workers_->setValue(1);
            window.threshold_->setValue(65);
            window.savePreferences();
            require(!window.background_.running(), "monitoring unexpectedly started");

            window.start({"Тест остановки", {filePath(samples)}});
            require(window.busy_ && window.stop_->isEnabled(), "scan not running");
            window.pause_->click();
            require(window.paused_ && window.progress_->isHidden(), "pause failed");
            window.pause_->click();
            require(!window.paused_ && !window.progress_->isHidden(), "resume failed");
            window.pause_->click();
            window.stop_->click();
            waitForScan(window);
            require(window.sessions_.size() == 1 && window.sessions_[0].summary.interrupted &&
                    window.scanTitle_->text().contains("прервана пользователем"),
                    "user cancellation missing from session summary or UI");
            const auto journal = window.storage_.events();
            require(std::any_of(journal.begin(), journal.end(), [](const Event& e) {
                return e.code == "AV101" && e.result == "CANCELLED";
            }), "cancellation missing from journal");
            window.navigation_[Window::Journal]->click();
            require(window.history_->rowCount() == 1, "journal unavailable after stop");

            // A second job must complete successfully without restarting the UI.
            window.start({"Тест сигнатуры", {filePath(marker)}});
            waitForScan(window);
            require(window.findings_.size() == 1 && window.findings_[0].status == ScanStatus::Threat,
                    "test marker not recognized after stop");
            window.hits_->setCurrentCell(0, 0);
            require(window.isolate_->isEnabled(), "quarantine action unavailable");
            QTimer::singleShot(0, &window, [] {
                auto* dialog = qobject_cast<QMessageBox*>(QApplication::activeModalWidget());
                if (!dialog) return;
                for (auto* b : dialog->buttons()) {
                    if (dialog->buttonRole(b) == QMessageBox::AcceptRole) {
                        b->click();
                        return;
                    }
                }
                dialog->reject();
            });
            window.isolate_->click();
            QElapsedTimer timer;
            timer.start();
            while (window.managing_ && timer.elapsed() < 15000) {
                QApplication::processEvents(QEventLoop::AllEvents, 25);
                QThread::msleep(5);
            }
            require(!window.managing_ && !QFileInfo::exists(marker), "marker remained at original path");
        }
        {
            Window reopened(profile, true);
            reopened.show();
            reopened.navigation_[Window::Protection]->click();
            require(!reopened.watch_->isChecked() && !reopened.autoUpdate_->isChecked() &&
                    !reopened.notifications_->isChecked() && reopened.workers_->value() == 1 &&
                    reopened.threshold_->value() == 65, "settings missing after restart");
            reopened.navigation_[Window::Journal]->click();
            require(reopened.history_->rowCount() == 2 && reopened.sessions_[1].summary.interrupted,
                    "scan history missing after restart");
            reopened.navigation_[Window::Quarantine]->click();
            require(reopened.quarantine_->rowCount() == 1 && reopened.isolated_.size() == 1,
                    "quarantine missing after restart");
            reopened.storage_.restore(reopened.isolated_[0].id);
            QFile restored(marker);
            require(restored.open(QIODevice::ReadOnly) && restored.readAll() == contents,
                    "restored marker has different contents");
            restored.close();
#ifdef _WIN32
            // Opt-in check on a fresh disposable Windows CI runner only.
            if (qEnvironmentVariable("STOMA_TEST_ADMIN_FILTERS") == "1" &&
                qEnvironmentVariable("GITHUB_ACTIONS") == "true" &&
                qEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted") {
                require(Background::systemExclusions().isEmpty() && Storage::canRemove(), "expected clean elevated CI");
                struct Reset { ~Reset() { Background::setSystemExclusions({}); } } reset;
                reopened.smoke_ = false;
                reopened.exclusions_->addItem(samples);
                reopened.savePreferences();
                require(Background::systemExclusions().contains(samples, Qt::CaseInsensitive), "excluded path missing");
                const auto changes = reopened.storage_.events();
                require(std::any_of(changes.begin(), changes.end(), [](const Event& e) {
                    return e.action == "Изменены исключения";
                }), "exclusions not logged");
                writeSample(samples + "/known.bin", contents);
                reopened.start({"Исключения", {filePath(samples + "/known.bin")}});
                waitForScan(reopened);
                require(reopened.sessions_.front().summary.skipped == 1, "T10: excluded file scanned");
                reopened.exclusions_->clear();
                reopened.savePreferences();
                require(Background::systemExclusions().isEmpty(), "cleanup test exclusion");
                std::cout << "T10 verified in disposable Windows CI" << std::endl;
            }
#endif
        }
    }
};
} // namespace stoma::ui

int main(int argc, char** argv) {
    QApplication app(argc, argv);
    app.setApplicationName("StomaStrazhControlsTest");
    app.setOrganizationName("StomaStrazhTest");
    app.setQuitOnLastWindowClosed(false);
    try {
        if (app.arguments().contains("--profiles")) stoma::ui::ControlTest::profiles();
        else stoma::ui::ControlTest::run();
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
