#include "Window.hpp"
#include <stoma/Profiles.hpp>
#include <stoma/SignatureEngine.hpp>

namespace stoma::ui {

QString duration(double seconds) {
    if (seconds < 1) return QString("%1 мс").arg(qRound(seconds * 1000));
    const auto whole = static_cast<qint64>(seconds);
    if (whole < 60) return QString("%1 с").arg(whole);
    return QString("%1 мин %2 с").arg(whole / 60).arg(whole % 60);
}

QString stats(const ScanSummary& summary) {
    return QString("Проверено %1   ·   Угроз %2   ·   Подозрительных %3   ·   Пропущено %4   ·   Ошибок %5")
        .arg(summary.scanned).arg(summary.threats).arg(summary.suspicious)
        .arg(summary.skipped).arg(summary.errors);
}

QString verdict(ScanStatus status) {
    switch (status) {
    case ScanStatus::Threat: return "Угроза";
    case ScanStatus::Suspicious: return "Подозрение";
    case ScanStatus::Skipped: return "Пропуск";
    case ScanStatus::Error: return "Ошибка";
    case ScanStatus::Clean: return "Чисто";
    }
    return {};
}

void Window::startDefaultScan() {
#ifdef _WIN32
    auto roots = fullRoots();
    if (roots.empty()) {
        handleError("Нет доступных локальных дисков для полной проверки.");
        return;
    }
    QStringList names;
    for (const auto& root : roots) names << displayPath(root);
    if (!confirm(this, "Проверить все локальные диски?\n\n" + names.join("    ") +
        "\n\nПроверка может занять несколько часов. Её можно приостановить или остановить. "
        "Съёмные и сетевые диски, ссылки и исключения не входят в полную проверку.", "Начать")) return;
    start({"Полная", std::move(roots)});
#else
    start({"Быстрая", quickRoots()});
#endif
}

void Window::scanPage() {
    auto* layout = pages_[Scan];
    auto* options = card(layout);
    options->addWidget(choices_ = new QWidget);
    auto* buttons = new QHBoxLayout(choices_);
    buttons->setContentsMargins(0, 0, 0, 0);
#ifdef _WIN32
    buttons->addWidget(button(defaultScanText, [this] { startDefaultScan(); }, "primary"));
    buttons->addWidget(button("Быстрая", [this] { start({"Быстрая", quickRoots()}); }));
#else
    buttons->addWidget(button("Быстрая", [this] { startDefaultScan(); }, "primary"));
#endif
    buttons->addWidget(button("Выбрать файлы", [this] {
        auto paths = QFileDialog::getOpenFileNames(this, "Выберите файлы для проверки");
        if (paths.empty()) return;
        Job job{"Выборочная", {}};
        for (const auto& path : paths) job.targets.push_back(filePath(path));
        start(std::move(job));
    }));
    buttons->addWidget(button("Папка или диск", [this] {
        auto dir = QFileDialog::getExistingDirectory(this, "Папка, диск или съёмный носитель", {},
                        QFileDialog::ShowDirsOnly | QFileDialog::DontResolveSymlinks);
        if (!dir.isEmpty()) start({"Выборочная", {filePath(dir)}});
    }));
    auto* schedule = new QHBoxLayout;
    schedule->addWidget(label("Для каждой папки можно выбрать свои дни и время проверки.", "hint"), 1);
    schedule->addWidget(button("Расписание для папки", [this] {
        openSchedules();
        if (addFolderSchedule_) addFolderSchedule_();
    }));
    options->addLayout(schedule);
    options->addWidget(scanHint_ = label("", "hint"));
    auto* heading = new QHBoxLayout;
    heading->addWidget(scanTitle_ = label("Готово к проверке", "title"), 1);
    heading->addWidget(pause_ = button("Пауза", [this] { togglePause(); }));
    heading->addWidget(stop_ = button("Остановить", [this] { stopScan(); }, "danger"));
    pause_->hide();
    stop_->hide();
    options->addLayout(heading);
    options->addWidget(progress_ = new QProgressBar);
    progress_->setTextVisible(false);
    progress_->setRange(0, 0);
    progress_->hide();
#ifdef _WIN32
    options->addWidget(scanPath_ = label("Полная проверка охватывает локальные диски. Быстрая проверяет загрузки, рабочий стол и временные файлы.", "hint"));
#else
    options->addWidget(scanPath_ = label("Быстрая проверка охватывает загрузки, рабочий стол и временные файлы.", "hint"));
#endif
    scanPath_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    options->addWidget(scanStats_ = label(""));
    auto* reports = card(layout, 1);
    auto* head = new QHBoxLayout;
    head->addWidget(label("Обнаружения и ошибки", "title"), 1);
    head->addWidget(isolate_ = button("В карантин", [this] { isolate(); }, "primary"));
    reports->addLayout(head);
    reports->addWidget(hits_ = table({"Статус", "Объект", "Причина"}, 1));
    hits_->setColumnWidth(0, 125);
    hits_->setColumnWidth(2, 245);
    hits_->setMinimumHeight(155);
    reports->addWidget(label("Выберите обнаружение для изоляции. Двойной щелчок открывает подробности.", "hint"));
    isolate_->setEnabled(false);
    connect(hits_, &QTableWidget::itemSelectionChanged, this, [this] {
        int row = hits_->currentRow();
        bool available = row >= 0 && row < static_cast<int>(findings_.size()) && !busy_ && !managing_;
        if (available) {
            const auto& item = findings_[row];
            available = item.status == ScanStatus::Threat || item.status == ScanStatus::Suspicious;
        }
        isolate_->setEnabled(available);
    });
    connect(hits_, &QTableWidget::cellDoubleClicked, this, [this](int row, int) {
        if (row < 0 || row >= static_cast<int>(findings_.size())) return;
        const auto& result = findings_[row];
        inform(this, verdict(result.status) + "   " + text(result.code) + "\n" + displayPath(result.path) +
               "\n\n" + text(result.threatName) + "\n" + text(result.reason) +
               (result.sha256.empty() ? "" : "\n\nSHA-256\n" + text(result.sha256)));
    });
}

void Window::start(Job job) {
    if (closing_) return;
    if (job.targets.empty()) {
        recordEvent("Проверка", "Нет доступных объектов для проверки");
        if (!job.background) handleError("Нет доступных объектов для проверки.");
        return;
    }
    if (!localError_.isEmpty()) {
        handleError(localError_);
        return;
    }
    if (busy_ || managing_ || requested_) {
        if (!job.background) handleError("Дождитесь завершения текущей операции.");
        return;
    }
    if (initialLoad_) {
        requested_ = std::move(job);
        choices_->setEnabled(false);
        scanTitle_->setText("Ожидание загрузки баз ClamAV");
        scanPath_->clear();
        stop_->show();
        stop_->setEnabled(true);
        go(Scan);
        status();
        return;
    }
    std::vector<fs::path> excluded;
    for (const auto& path : excludedPaths()) excluded.push_back(filePath(path));
    scanStop_ = std::stop_source{};
    paused_ = false;
    busy_ = true;
    foreground_ = !job.background;
    if (foreground_) {
        go(Scan);
        findings_.clear();
        hits_->setRowCount(0);
        selectedSession_.reset();
        scanTitle_->setText(job.name + " проверка");
        scanPath_->setText("Обход выбранных объектов…");
        scanStats_->setText(stats({}));
        scanHint_->setText(engine_ ? "Активны ClamAV, SHA-256 и эвристика." : "Доступны SHA-256 и эвристика. Базы ClamAV не загружены.");
        pause_->setText("Пауза");
        pause_->setEnabled(true);
        pause_->show();
    } else {
        scanHint_->setText(engine_ ? "Мониторинг папок работает в фоне." : "Мониторинг папок работает без ClamAV.");
    }
    stop_->setEnabled(true);
    stop_->show();
    progress_->show();
    choices_->setEnabled(false);
    isolate_->setEnabled(false);
    ScanOptions options;
    options.heuristicThreshold = std::clamp(settings_.value("threshold", 50).toInt(), 10, 100);
    options.workers = job.background ? 1u : settings_.value("workers", 0).toUInt();
    options.waitIfPaused = [this](std::stop_token token) {
        if (!paused_) return;
        std::unique_lock lock(pauseMutex_);
        pauseCondition_.wait(lock, token, [this] { return !paused_; });
    };
    status();
    scanWorker_ = std::jthread([this, job = std::move(job), options, excluded = std::move(excluded),
                                engine = engine_, stop = scanStop_.get_token()]() mutable {
        runScan(job, options, std::move(excluded), engine, stop);
    });
}

void Window::runScan(const Job& job, ScanOptions options, std::vector<fs::path> excluded,
                     const std::shared_ptr<ClamEngine>& engine, std::stop_token stop) {
    ScanSummary summary;
    std::optional<Id> session;
    QString error, firstHit;
    if (engine) {
        options.extraCheck = [engine](const fs::path& path, std::stop_token) { return engine->scan(path); };
    }
    try {
        SignatureEngine signatures(database_);
        Scanner scanner(signatures, std::move(excluded), options);
        const auto mode = engine ? QString(" · Daily %1").arg(engine->version()) : QString(" · без ClamAV");
        session = storage_.beginScan((job.name + QString(" · SHA v%1").arg(localVersion_) + mode).toStdString());
        QElapsedTimer elapsed;
        elapsed.start();
        qint64 last = -150;
        summary = scanner.scan(job.targets, [&](const ScanResult& item) {
            storage_.record(*session, item);
            if (firstHit.isEmpty() && (item.status == ScanStatus::Threat || item.status == ScanStatus::Suspicious)) {
                const auto kind = item.status == ScanStatus::Threat ? "Обнаружена угроза" : "Объект подозрительный";
                firstHit = QString("%1 · %2\n%3\nФайл оставлен на месте. Для изоляции откройте результаты в журнале.")
                    .arg(kind, displayPath(item.path), text(item.threatName.empty() ? item.reason : item.threatName));
            }
            switch (item.status) {
            case ScanStatus::Threat: ++summary.threats; ++summary.scanned; break;
            case ScanStatus::Suspicious: ++summary.suspicious; ++summary.scanned; break;
            case ScanStatus::Clean: ++summary.scanned; break;
            case ScanStatus::Skipped: ++summary.skipped; break;
            case ScanStatus::Error: ++summary.errors; break;
            }
            if (elapsed.elapsed() - last < 140) return;
            if (job.background) {
                last = elapsed.elapsed();
                QMetaObject::invokeMethod(this, [this, summary] {
                    scanHint_->setText("Мониторинг папок   ·   " + stats(summary));
                }, Qt::QueuedConnection);
                return;
            }
            last = elapsed.elapsed();
            const auto path = displayPath(item.path);
            QMetaObject::invokeMethod(this, [this, summary, path] {
                scanPath_->setText(scanPath_->fontMetrics().elidedText(path, Qt::ElideMiddle,
                                        std::max(100, scanPath_->width() - 6)));
                scanPath_->setToolTip(path);
                scanStats_->setText(stats(summary));
            }, Qt::QueuedConnection);
        }, stop);
    } catch (const std::exception& e) {
        error = text(e.what());
        ++summary.errors;
        summary.interrupted = true;
    }
    if (session) {
        try { storage_.finishScan(*session, summary); }
        catch (const std::exception& e) { error = text(e.what()); }
    }
    QMetaObject::invokeMethod(this, [this, summary, session, error, firstHit, background = job.background] {
        busy_ = false;
        foreground_ = false;
        choices_->setEnabled(true);
        progress_->hide();
        pause_->hide();
        stop_->hide();
        if (background) {
            scanHint_->setText(summary.interrupted ? "Фоновая проверка остановлена" :
                QString("Последняя фоновая проверка   ·   %1").arg(stats(summary)));
            if (int row = hits_->currentRow(); row >= 0 && row < static_cast<int>(findings_.size())) {
                const auto status = findings_[row].status;
                isolate_->setEnabled(status == ScanStatus::Threat || status == ScanStatus::Suspicious);
            }
        } else {
            scanTitle_->setText(!error.isEmpty() ? "Ошибка проверки" :
                               summary.interrupted ? "Проверка прервана пользователем" : "Проверка завершена");
            scanPath_->setText("Время проверки — " + duration(summary.durationSeconds));
            scanPath_->setToolTip("");
            scanStats_->setText(stats(summary));
            if (session) showFindings(*session);
        }
        if (smoke_) {
            const bool expectThreat = qEnvironmentVariableIsSet("STOMA_TEST_THREAT");
            const bool valid = error.isEmpty() && summary.scanned == 1 && summary.errors == 0 &&
                summary.threats == (expectThreat ? 1u : 0u) && summary.suspicious == 0;
            qApp->exit(valid ? 0 : 2);
            return;
        }
        if (!error.isEmpty()) handleError(error);
        else if (summary.threats || summary.suspicious) {
            notify(firstHit, true);
            if (!background) scanHint_->setText("Файлы оставлены на месте. Выберите обнаружение для помещения в карантин.");
            if (!tray_->isVisible() && background && !closing_) inform(this, firstHit);
        } else if (!background) notify(scanTitle_->text() + ". " + stats(summary));
        refresh();
        checkExit();
    }, Qt::QueuedConnection);
}

void Window::togglePause() {
    if (!busy_ || scanStop_.stop_requested()) return;
    {
        std::lock_guard lock(pauseMutex_);
        paused_ = !paused_;
    }
    pauseCondition_.notify_all();
    pause_->setText(paused_ ? "Продолжить" : "Пауза");
    scanTitle_->setText(paused_ ? "Проверка приостановлена" : "Идёт проверка");
    progress_->setVisible(!paused_);
}

void Window::stopScan() {
    if (requested_) {
        requested_.reset();
        choices_->setEnabled(true);
        stop_->hide();
        scanTitle_->setText("Проверка отменена");
        status();
    }
    if (!busy_) return;
    scanStop_.request_stop();
    paused_ = false;
    pauseCondition_.notify_all();
    pause_->setEnabled(false);
    stop_->setEnabled(false);
    if (foreground_) scanTitle_->setText("Остановка проверки…");
}

void Window::drainQueue() {
    if (busy_ || initialLoad_ || managing_ || closing_ || !localError_.isEmpty()) return;
    try {
        if (requested_) {
            auto job = std::move(*requested_);
            requested_.reset();
            start(std::move(job));
        } else if (!background_.resumeSchedules() && !pending_.empty()) {
            Job job{"Мониторинг", {}, true};
            while (!pending_.empty() && job.targets.size() < 128) {
                auto first = pending_.begin();
                job.targets.push_back(filePath(*first));
                pending_.erase(first);
            }
            start(std::move(job));
        }
    } catch (const std::exception& e) {
        handleError(text(e.what()));
    }
}
} // namespace stoma::ui
