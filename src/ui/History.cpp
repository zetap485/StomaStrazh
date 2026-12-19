#include "Window.hpp"

#include <algorithm>

namespace stoma::ui {

QTableWidget* table(const QStringList& headings, int stretchColumn) {
    auto* view = new QTableWidget(0, headings.size());
    view->setHorizontalHeaderLabels(headings);
    view->setSelectionBehavior(QAbstractItemView::SelectRows);
    view->setSelectionMode(QAbstractItemView::SingleSelection);
    view->setEditTriggers(QAbstractItemView::NoEditTriggers);
    view->setShowGrid(false);
    view->setWordWrap(false);
    view->setTextElideMode(Qt::ElideMiddle);
    view->verticalHeader()->hide();
    view->verticalHeader()->setDefaultSectionSize(38);
    view->horizontalHeader()->setMinimumSectionSize(68);
    view->horizontalHeader()->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    view->horizontalHeader()->setSectionResizeMode(stretchColumn, QHeaderView::Stretch);
    view->setMinimumHeight(190);
    return view;
}

void addRow(QTableWidget* view, const QStringList& fields) {
    const int row = view->rowCount();
    view->insertRow(row);
    for (int i = 0; i < fields.size(); ++i) {
        auto* item = new QTableWidgetItem(fields[i]);
        item->setToolTip(Qt::convertFromPlainText(fields[i]));
        view->setItem(row, i, item);
    }
}

void Window::journalPage() {
    auto* layout = card(pages_[Journal], 1);
    auto* actions = new QHBoxLayout;
    actions->addWidget(label("История проверок и событий", "title"), 1);
    actions->addWidget(button("Экспорт CSV", [this] { exportJournal(false); }));
    actions->addWidget(button("Экспорт JSON", [this] { exportJournal(true); }));
    layout->addLayout(actions);
    auto* tabs = new QTabWidget;
    history_ = table({"Начало", "Режим", "Статус", "Файлов", "Угроз", "Риск"}, 2);
    history_->setColumnWidth(0, 170);
    history_->setColumnWidth(1, 125);
    history_->setColumnWidth(3, 83);
    history_->setColumnWidth(4, 70);
    history_->setColumnWidth(5, 68);
    history_->horizontalHeaderItem(5)->setToolTip("Число подозрительных файлов");
    events_ = table({"Время", "Событие", "Подробности"}, 2);
    events_->setColumnWidth(0, 170);
    events_->setColumnWidth(1, 160);
    tabs->addTab(history_, "Проверки");
    tabs->addTab(events_, "События");
    layout->addWidget(tabs, 1);
    auto* footer = new QHBoxLayout;
    footer->addWidget(historyHint_ = label("", "hint"), 1);
    details_ = button("Результаты", [this] {
        int row = history_->currentRow();
        if (row >= 0 && row < static_cast<int>(sessions_.size())) showResults(sessions_[row]);
    }, "primary");
    footer->addWidget(details_);
    layout->addLayout(footer);
    connect(tabs, &QTabWidget::currentChanged, this, [this](int index) {
        details_->setVisible(index == 0);
        historyHint_->setVisible(index == 0);
    });
    connect(history_, &QTableWidget::itemSelectionChanged, this, [this] {
        const int row = history_->currentRow();
        const bool valid = row >= 0 && row < static_cast<int>(sessions_.size());
        details_->setEnabled(valid && !sessions_[row].finished.empty() && !busy_ && !managing_);
        if (valid) historyHint_->setText(stats(sessions_[row].summary));
    });
    connect(history_, &QTableWidget::cellDoubleClicked, this, [this](int, int) {
        if (details_->isEnabled()) details_->click();
    });
    connect(events_, &QTableWidget::cellDoubleClicked, this, [this](int row, int) {
        inform(this, events_->item(row, 0)->text() + "  " + events_->item(row, 1)->text()
               + "\n\n" + events_->item(row, 2)->text());
    });
    layout->addWidget(label("Последние 100 проверок и 1 000 событий. Экспорт сохраняет весь журнал событий.", "hint"));
}

void Window::quarantinePage() {
    auto* layout = card(pages_[Quarantine], 1);
    auto* actions = new QHBoxLayout;
    actions->addWidget(label("Изолированные файлы", "title"), 1);
    actions->addWidget(restore_ = button("Восстановить", [this] { recover(false); }));
    actions->addWidget(remove_ = button("Удалить навсегда", [this] { recover(true); }, "danger"));
    layout->addLayout(actions);
    layout->addWidget(quarantine_ = table({"Дата", "Исходный путь", "Причина"}, 1), 1);
    quarantine_->setColumnWidth(0, 170);
    quarantine_->setColumnWidth(2, 220);
    layout->addWidget(isolationHint_ = label("", "hint"));
    connect(quarantine_, &QTableWidget::itemSelectionChanged, this, [this] {
        const int row = quarantine_->currentRow();
        bool available = row >= 0 && row < static_cast<int>(isolated_.size()) && !busy_ && !managing_;
        restore_->setEnabled(available);
        remove_->setEnabled(available);
    });
    connect(quarantine_, &QTableWidget::cellDoubleClicked, this, [this](int row, int) {
        if (managing_ || row < 0 || row >= static_cast<int>(isolated_.size())) return;
        const auto& item = isolated_[row];
        inform(this, displayPath(item.path) + "\n\n" + text(item.reason) + "\n\nSHA-256\n" + text(item.sha256));
    });
}

void Window::refresh() {
    if (closing_) return;
    if (managing_) {
        history_->setRowCount(0);
        quarantine_->setRowCount(0);
        events_->setRowCount(0);
        return;
    }
    try {
        isolated_ = storage_.quarantineItems();
        quarantineCount_->setText(QString::number(isolated_.size()));
        sessions_ = storage_.sessions();
        const auto last = std::find_if(sessions_.begin(), sessions_.end(),
                                      [](const Session& s) { return !s.finished.empty(); });
        if (last == sessions_.end()) {
            lastTime_->setText("Завершённых проверок пока нет");
            lastStats_->setText("Запустите быструю проверку или выберите файлы и папки.");
        } else {
            lastTime_->setText(text(last->type) + "   ·   " + text(last->finished) +
                               "   ·   " + duration(last->summary.durationSeconds) + "   ·   " + text(last->status));
            lastStats_->setText(stats(last->summary));
        }
        // Avoid populating hidden tables for every automatic scan.
        if (stack_->currentIndex() == Journal) {
            history_->setRowCount(0);
            details_->setEnabled(false);
            historyHint_->setText("В журнале ещё нет проверок.");
            for (const auto& s : sessions_) {
                addRow(history_, {text(s.started), text(s.type), text(s.status),
                                  QString::number(s.summary.scanned), QString::number(s.summary.threats),
                                  QString::number(s.summary.suspicious)});
            }
            if (!sessions_.empty()) {
                auto selected = std::find_if(sessions_.begin(), sessions_.end(),
                    [this](const Session& session) { return session.id == selectedSession_; });
                int row = selected == sessions_.end() ? 0 : static_cast<int>(selected - sessions_.begin());
                history_->setCurrentCell(row, 0);
            }
            events_->setRowCount(0);
            for (const auto& event : storage_.events())
                addRow(events_, {text(event.time), text(event.action), text(event.detail)});
        }
        if (stack_->currentIndex() == Quarantine) {
            quarantine_->setRowCount(0);
            remove_->setEnabled(false);
            restore_->setEnabled(false);
            for (const auto& item : isolated_)
                addRow(quarantine_, {text(item.time), displayPath(item.path), text(item.reason)});
            isolationHint_->setText(isolated_.empty() ? "Карантин пуст." :
                "Для восстановления выберите файл. СтомаСтраж проверит его SHA-256 и доступность исходного пути.");
        }
    } catch (const std::exception& e) {
        handleError(text(e.what()));
    }
    status();
}

void Window::showFindings(Id id) {
    try {
        const auto records = storage_.findings(id, 1001);
        selectedSession_ = id;
        hits_->setRowCount(0);
        isolate_->setEnabled(false);
        findings_.clear();
        for (const auto& item : records) {
            if (findings_.size() == 1000) break;
            findings_.push_back(item);
            addRow(hits_, {verdict(item.status), displayPath(item.path),
                           text(item.threatName.empty() ? item.reason : item.threatName)});
            if (item.status == ScanStatus::Threat || item.status == ScanStatus::Suspicious) {
                auto* cell = hits_->item(hits_->rowCount() - 1, 0);
                cell->setForeground(item.status == ScanStatus::Threat ? QColor("#ac303e") : QColor("#925a11"));
            }
        }
        if (records.size() > 1000)
            scanPath_->setText(scanPath_->text() + "  ·  Показано 1 000 записей. Полный список доступен в экспорте событий.");
    } catch (const std::exception& e) {
        handleError(text(e.what()));
    }
}

void Window::showResults(const Session& session) {
    if (busy_ || managing_ || requested_ || session.finished.empty()) return;
    scanTitle_->setText(text(session.type) + "   ·   " + text(session.status));
    scanHint_->setText("Результаты из журнала");
    scanPath_->setText(text(session.finished) + "   ·   " + duration(session.summary.durationSeconds));
    scanPath_->setToolTip({});
    scanStats_->setText(stats(session.summary));
    showFindings(session.id);
    go(Scan);
}

void Window::manage(const QString& message, Action action) {
    if (managing_ || closing_ || busy_ || requested_) {
        handleError("Дождитесь завершения текущей операции.");
        return;
    }
    managing_ = true;
    restore_->setEnabled(false);
    remove_->setEnabled(false);
    isolate_->setEnabled(false);
    choices_->setEnabled(false);
    statusBar()->showMessage("Выполняется операция…");
    status();
    fileWorker_ = std::jthread([this, action = std::move(action), message] {
        QString error;
        try {
            action();
        } catch (const std::exception& e) {
            error = text(e.what());
        }
        QMetaObject::invokeMethod(this, [this, error, message] {
            managing_ = false;
            choices_->setEnabled(true);
            statusBar()->showMessage(error.isEmpty() ? message : "Ошибка операции", 6000);
            refresh();
            if (!error.isEmpty()) handleError(error);
            checkExit();
        }, Qt::QueuedConnection);
    });
}

void Window::isolate() {
    const int row = hits_->currentRow();
    if (row < 0 || row >= static_cast<int>(findings_.size())) return;
    const auto item = findings_[row];
    if (item.status != ScanStatus::Threat && item.status != ScanStatus::Suspicious) return;
    if (std::any_of(isolated_.begin(), isolated_.end(), [&](const Quarantined& entry) {
            return entry.path == item.path && entry.sha256 == item.sha256;
        }) && !QFileInfo::exists(displayPath(item.path))) {
        inform(this, "Файл уже помещён в карантин.");
        return;
    }
    if (!confirm(this, "Переместить файл в карантин?\n\n" + displayPath(item.path), "Изолировать")) return;
    manage("Файл перемещён в карантин.", [this, item] { storage_.quarantine(item); });
}

void Window::recover(bool permanently) {
    const int row = quarantine_->currentRow();
    if (row < 0 || row >= static_cast<int>(isolated_.size())) return;
    const auto item = isolated_[row];
    if (permanently) {
        if (!confirm(this, "Безвозвратно удалить файл из карантина?\n\n" + displayPath(item.path),
                     "Удалить навсегда")) return;
        manage("Файл удалён из карантина.", [this, id = item.id] { storage_.remove(id, true); });
    } else {
        if (!confirm(this, "Вернуть файл на исходное место? Восстанавливайте только файлы, которым доверяете.\n\n"
                     + displayPath(item.path), "Восстановить")) return;
        manage("Файл восстановлен.", [this, id = item.id] { storage_.restore(id); });
    }
}

void Window::exportJournal(bool json) {
    const QString suffix = json ? "json" : "csv";
    const auto name = "StomaStrazh-" + QDateTime::currentDateTime().toString("yyyyMMdd-HHmmss") + "." + suffix;
    const auto file = QFileDialog::getSaveFileName(this, "Сохранить журнал под новым именем", name,
                                                  json ? "JSON (*.json)" : "CSV (*.csv)");
    if (file.isEmpty()) return;
    manage("Журнал сохранён.", [this, path = filePath(file), json] { storage_.exportLog(path, json); });
}

} // namespace stoma::ui
