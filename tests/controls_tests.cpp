#include "Window.hpp"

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
        stoma::ui::ControlTest::run();
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
