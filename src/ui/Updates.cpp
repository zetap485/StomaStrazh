#include "Window.hpp"
#include <stoma/LocalUpdate.hpp>

namespace stoma::ui {

void Window::updatesPage() {
    auto* layout = pages_[Updates];
    auto* bases = card(layout);
    bases->addWidget(label("Сигнатуры ClamAV", "title"));
    bases->addWidget(version_ = label("", "number"));
    bases->addWidget(signatureCount_ = label("", "hint"));
    bases->addWidget(updateProgress_ = new QProgressBar);
    updateProgress_->setRange(0, 0);
    updateProgress_->setTextVisible(false);
    updateProgress_->hide();
    bases->addWidget(upStatus_ = label("Ожидание запуска"));
    auto* actions = new QHBoxLayout;
    actions->addWidget(update_ = button("Обновить базы", [this] { updateEngine(); }, "primary"));
    actions->addWidget(button("Настроить обновления", [this] { go(Protection); }));
    actions->addStretch();
    bases->addLayout(actions);
    auto* local = card(layout);
    local->addWidget(label("База SHA-256", "title"));
    local->addWidget(localState_ = label(""));
    auto* importRow = new QHBoxLayout;
    importRow->addWidget(installLocal_ = button("Установить пакет из файла", [this] { installPackage(); }));
    importRow->addStretch();
    local->addLayout(importRow);
    local->addWidget(label("Используйте пакеты .ssupd только из доверенного источника. Программа проверяет версию, формат и контрольную сумму.", "hint"));
    local->addWidget(label("В комплект входят базы ClamAV, локальные контрольные суммы и правила эвристики. FreshClam получает обновления с серверов ClamAV. Файлы проверяются на этом компьютере.", "hint"));
    local->addWidget(label("ClamAV проверяет файлы до 100 МиБ. Если содержимое недоступно или достигнут лимит, проверьте сообщения в журнале.", "hint"));
    layout->addStretch();
}

void Window::status() {
    const bool watching = background_.running();
    monitorState_->setText(watching ? "Включён" : "Выключен");
    protectionState_->setText(monitorError_.isEmpty() ?
        (watching ? "Ожидаем изменения в выбранных папках" : "Наблюдение остановлено") : monitorError_);
    update_->setEnabled(!updating_ && !closing_);
    installLocal_->setEnabled(!closing_ && !busy_ && !requested_ && !managing_);
    localState_->setText(localError_.isEmpty() ?
        QString("Версия %1  ·  %2").arg(localVersion_).arg(localVersion_ == 1 ? "Встроенные сигнатуры" : "Локальный пакет") :
        localError_);
    updateProgress_->setVisible(updating_);
    quick_->setText(busy_ || requested_ ? "К проверке" : "Быстрая проверка");
    quick_->setEnabled(!closing_ && !managing_ && localError_.isEmpty());
    const auto version = engine_ ? QString("Daily %1").arg(engine_->version()) :
        (initialLoad_ ? QString("Загрузка…") : QString("Недоступны"));
    version_->setText(version);
    baseState_->setText(version);
    QStringList details;
    const auto created = engine_ ? QDateTime::fromSecsSinceEpoch(engine_->databaseTime()) : QDateTime();
    const bool stale = engine_ && (engine_->databaseTime() <= 0 ||
        created.secsTo(QDateTime::currentDateTimeUtc()) > 7 * 86400);
    if (engine_) {
        details << "Сигнатур в памяти — " + QLocale().toString(engine_->definitions());
        if (engine_->databaseTime() > 0) details << "Выпуск — " + created.toString("dd.MM.yyyy HH:mm");
        if (stale) details << "Рекомендуется обновление";
    }
    const auto checked = settings_.value("updated").toDateTime();
    if (checked.isValid()) details << "Проверка обновлений — " + checked.toLocalTime().toString("dd.MM.yyyy HH:mm");
    signatureCount_->setText(details.join("   ·   "));
    QString title, note;
    if (!localError_.isEmpty()) {
        title = "Ошибка базы SHA-256";
        note = localError_;
    } else if (initialLoad_) {
        title = "Подготовка баз";
        note = "Можно выбрать файлы. Проверка начнётся после загрузки сигнатур.";
    } else if (busy_) {
        title = foreground_ ? "Идёт проверка" : "Фоновая проверка";
        note = "Результаты сохраняются в журнале.";
    } else if (!engine_) {
        title = "Ограниченная проверка";
        note = "Доступны SHA-256 и эвристика. Откройте «Обновления» для загрузки баз ClamAV.";
    } else if (!updateError_.isEmpty()) {
        title = "Ошибка обновления";
        note = "Проверки продолжаются с предыдущей базой. Подробности в разделе «Обновления».";
    } else if (!monitorError_.isEmpty()) {
        title = "Проверьте мониторинг";
        note = monitorError_;
    } else if (stale) {
        title = "Обновите базы";
        note = "Откройте «Обновления» и загрузите свежие сигнатуры ClamAV.";
    } else if (watching) {
        title = "Мониторинг включён";
        note = "Новые и изменённые файлы в выбранных папках проверяются автоматически.";
    } else {
        title = "Мониторинг отключён";
        note = "Для автоматической проверки выберите папки в настройках мониторинга.";
    }
    heroTitle_->setText(title);
    heroText_->setText(note);
}

void Window::installPackage() {
    const auto filename = QFileDialog::getOpenFileName(
        this, "Выберите локальный пакет обновления", {}, "Обновление СтомаСтраж (*.ssupd)");
    if (filename.isEmpty()) return;
    if (!confirm(this, "Установить пакет из доверенного источника?\n\n" + filename +
        "\n\nПроверка SHA-256 выявляет повреждение пакета, но не подтверждает личность отправителя.",
        "Проверить и установить")) return;
    const int previous = localVersion_;
    manage("Локальная база SHA-256 обновлена.", [this, filename, previous] {
        try {
            auto result = installLocalUpdate(filePath(filename), app_ / "data" / "signatures.db", state_);
            QMetaObject::invokeMethod(this, [this, previous, result] {
                database_ = result.path;
                localVersion_ = result.version;
                localError_.clear();
                recordEvent("AV400", QString("База SHA-256 · %1 → %2 · %3")
                    .arg(previous).arg(localVersion_).arg(text(result.sha256)));
            }, Qt::QueuedConnection);
        } catch (const std::exception& e) {
            const auto reason = text(e.what());
            QMetaObject::invokeMethod(this, [this, reason] { recordEvent("AV401", reason); }, Qt::QueuedConnection);
            throw;
        }
    });
}

void Window::checkUpdates() {
    if (closing_ || smoke_ || updating_ || !settings_.value("autoUpdate", true).toBool()) return;
    const auto last = settings_.value("attempt").toDateTime();
    const auto now = QDateTime::currentDateTimeUtc();
    const auto period = updateError_.isEmpty() ? 24 * 3600 : 3600;
    if (!last.isValid() || last > now || last.secsTo(now) >= period) updateEngine(false, true);
}

void Window::updateEngine(bool initial, bool automatic) {
    if (closing_ || updating_) return;
    initialLoad_ = initial;
    updating_ = true;
    if (!initial) settings_.setValue("attempt", QDateTime::currentDateTimeUtc());
    upStatus_->setText(initial ? "Загрузка локальных баз…" : "Подготовка обновления…");
    status();
    updateWorker_ = std::jthread([this, initial, automatic, active = engine_](std::stop_token stop) {
        std::shared_ptr<ClamEngine> candidate;
        QString error;
        try {
            const auto directory = app_ / "engine";
            const auto database = state_ / "clamdb";
            if (initial) {
                candidate = std::make_shared<ClamEngine>(directory, database);
            } else {
                candidate = updateClam(directory, database, stop, [this](const std::string& message) {
                    QMetaObject::invokeMethod(this, [this, message] { upStatus_->setText(text(message)); },
                                              Qt::QueuedConnection);
                }, active);
            }
        } catch (const std::exception& e) {
            error = text(e.what());
        }
        QMetaObject::invokeMethod(this, [this, initial, automatic, error, candidate] {
            initialLoad_ = updating_ = false;
            updateError_ = error;
            if (candidate) {
                engine_ = candidate;
                if (!initial) settings_.setValue("updated", QDateTime::currentDateTimeUtc());
                const auto message = initial ? "Локальные базы загружены" : "Проверка обновлений завершена";
                upStatus_->setText(message);
                recordEvent(initial ? "ClamAV" : "AV400", QString("%1 · Daily %2").arg(message).arg(engine_->version()));
            } else {
                upStatus_->setText(error);
                recordEvent(initial ? "AV302" : "AV401", error);
                if (!initial && !automatic && !closing_) handleError(error);
            }
            status();
            drainQueue();
            checkExit();
            if (initial) checkUpdates();
        }, Qt::QueuedConnection);
    });
}
} // namespace stoma::ui
