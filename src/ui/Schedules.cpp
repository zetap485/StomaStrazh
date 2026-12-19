#include "Window.hpp"
#include <stoma/Profiles.hpp>

namespace stoma::ui {
namespace {
const QStringList weekdays{"Пн", "Вт", "Ср", "Чт", "Пт", "Сб", "Вс"};
// Keep the order aligned with Schedule::Mode and the existing SQLite rows.
const QStringList profiles{"Быстрая", "Папка или диск", "Весь компьютер"};

QString targetText(const Schedule& task) {
    return task.mode == Schedule::Folder ? QDir::toNativeSeparators(task.path) : profiles[task.mode];
}

QString daysText(int mask) {
    if (mask == 127) return "Ежедневно";
    if (mask == 31) return "По будням";
    if (mask == 96) return "Сб, Вс";
    QStringList days;
    for (int i = 0; i < 7; ++i)
        if (mask & (1 << i)) days << weekdays[i];
    return days.join(", ");
}

bool editSchedule(QWidget* owner, Schedule& item) {
    QDialog dialog(owner);
    dialog.setWindowTitle(item.id ? "Изменить задание" : "Новое задание");
    dialog.setMinimumWidth(530);
    auto* layout = new QVBoxLayout(&dialog);
    layout->setSpacing(14);
    auto* row = new QHBoxLayout;
    auto* mode = new QComboBox;
    mode->setObjectName("scheduleMode");
    mode->addItems(profiles);
#ifndef _WIN32
    mode->removeItem(Schedule::Full);
#endif
    mode->setCurrentIndex(item.mode);
    auto* time = new QTimeEdit(item.time);
    time->setObjectName("scheduleTime");
    time->setDisplayFormat("HH:mm");
    row->addWidget(label("Проверка"));
    row->addWidget(mode, 1);
    row->addWidget(label("Время"));
    row->addWidget(time);
    layout->addLayout(row);

    auto* folder = new QWidget;
    auto* pathRow = new QHBoxLayout(folder);
    pathRow->setContentsMargins(0, 0, 0, 0);
    auto* path = new QLineEdit(item.path);
    path->setObjectName("schedulePath");
    path->setPlaceholderText("Выберите папку или диск");
    path->setReadOnly(true);
    pathRow->addWidget(path, 1);
    pathRow->addWidget(button("Выбрать", [&] {
        const auto dir = QFileDialog::getExistingDirectory(&dialog, "Папка для проверки", path->text(),
            QFileDialog::ShowDirsOnly | QFileDialog::DontResolveSymlinks);
        if (!dir.isEmpty()) path->setText(dir);
    }));
    layout->addWidget(folder);
    folder->setVisible(item.mode == Schedule::Folder);
    QObject::connect(mode, &QComboBox::currentIndexChanged, folder, [folder](int profile) {
        folder->setVisible(profile == Schedule::Folder);
    });

    auto* days = new QHBoxLayout;
    days->addWidget(label("Дни недели"));
    std::array<QCheckBox*, 7> choices{};
    for (int i = 0; i < 7; ++i) {
        choices[i] = new QCheckBox(weekdays[i]);
        choices[i]->setChecked(item.days & (1 << i));
        days->addWidget(choices[i]);
    }
    layout->addLayout(days);
    auto* enabled = new QCheckBox("Задание включено");
    enabled->setChecked(item.enabled);
    layout->addWidget(enabled);
    auto* missed = new QCheckBox("Однократно выполнить пропущенную проверку при запуске");
    missed->setChecked(item.runMissed);
    layout->addWidget(missed);
    auto* actions = new QHBoxLayout;
    actions->addStretch();
    actions->addWidget(button("Отмена", [&] { dialog.reject(); }));
    actions->addWidget(button("Сохранить задание", [&] {
        int mask = 0;
        for (int i = 0; i < 7; ++i)
            if (choices[i]->isChecked()) mask |= 1 << i;
        if (!mask) { inform(&dialog, "Выберите хотя бы один день недели."); return; }
        if (mode->currentIndex() == Schedule::Folder && path->text().isEmpty()) {
            inform(&dialog, "Выберите папку или диск.");
            return;
        }
        item.mode = static_cast<Schedule::Mode>(mode->currentIndex());
        item.path = item.mode == Schedule::Folder ? path->text() : QString();
        item.days = mask;
        item.time = time->time();
        item.enabled = enabled->isChecked();
        item.runMissed = missed->isChecked();
        dialog.accept();
    }, "primary"));
    layout->addLayout(actions);
    return dialog.exec() == QDialog::Accepted;
}
}

void Window::schedulePage(QVBoxLayout* page) {
    auto* actions = new QHBoxLayout;
    page->addLayout(actions);
    scheduleTable_ = table({"Проверка", "Дни", "Время", "Включено", "Запуск"}, 0);
    scheduleTable_->setColumnWidth(1, 150);
    scheduleTable_->setColumnWidth(2, 80);
    scheduleTable_->setColumnWidth(3, 92);
    scheduleTable_->setColumnWidth(4, 135);
    page->addWidget(scheduleTable_);
    page->addWidget(label("Для каждой папки можно задать свои дни и время. Проверки идут по местному времени, пока СтомаСтраж работает. Можно свернуть его в трей.", "hint"));

    auto populate = [this] {
        scheduleTable_->setRowCount(0);
        for (const auto& task : background_.schedules()) {
            addRow(scheduleTable_, {targetText(task), daysText(task.days), task.time.toString("HH:mm"),
                task.enabled ? "Да" : "Нет", task.lastRun.isValid() ? task.lastRun.toString("dd.MM.yy HH:mm") : "—"});
            scheduleTable_->item(scheduleTable_->rowCount() - 1, 0)->setData(Qt::UserRole, task.id);
        }
    };
    auto report = [this](const QString& error) {
        recordEvent("Расписание", error);
        handleError(error);
    };
    try {
        background_.schedule(displayPath(state_ / "schedules.sqlite"), [this, populate, report](const Schedule& task) {
            if (closing_) return;
            Job job{"По расписанию · " + targetText(task), {}};
            try {
                if (task.mode == Schedule::Quick) job.targets = quickRoots();
                else if (task.mode == Schedule::Full) job.targets = fullRoots();
                else job.targets = {filePath(task.path)};
                start(std::move(job));
            } catch (const std::exception& e) {
                // A failed drive lookup must not stop the timer for independent folder jobs.
                report(targetText(task) + " · " + text(e.what()));
            }
            populate();
        }, report, [this] {
            return !closing_ && !busy_ && !initialLoad_ && !managing_ && !requested_ && localError_.isEmpty();
        });
        if (settings_.value("schedule", false).toBool() && background_.schedules().isEmpty()) {
            Schedule legacy;
            legacy.path = settings_.value("path").toString();
            legacy.mode = legacy.path.isEmpty() ? Schedule::Quick : Schedule::Folder;
            legacy.time = settings_.value("time", QTime(19, 0)).toTime();
            background_.saveSchedule(legacy);
        }
        settings_.remove("schedule");
        populate();
    } catch (const std::exception& e) {
        page->addWidget(label(text(e.what()), "hint"));
        return;
    }
    enum class Change { Add, AddFolder, Edit, Remove };
    auto change = [this, populate, report](Change action) {
        try {
            Schedule task;
            if (action == Change::AddFolder) task.mode = Schedule::Folder;
#ifdef _WIN32
            if (action == Change::Add) task.mode = Schedule::Full;
#endif
            if (action == Change::Edit || action == Change::Remove) {
                if (scheduleTable_->currentRow() < 0) { inform(this, "Выберите задание."); return; }
                auto id = scheduleTable_->item(scheduleTable_->currentRow(), 0)->data(Qt::UserRole).toLongLong();
                for (const auto& current : background_.schedules())
                    if (current.id == id) { task = current; break; }
                if (!task.id) { populate(); return; }
            }
            if (action == Change::Remove) {
                if (!confirm(this, "Удалить выбранное задание из расписания?", "Удалить")) return;
                background_.removeSchedule(task.id);
            } else {
                if (!editSchedule(this, task)) return;
                background_.saveSchedule(task);
            }
            const QString result = action == Change::Remove ? "Задание удалено" : "Задание сохранено";
            recordEvent(result, targetText(task) + " · " + daysText(task.days) + " · " + task.time.toString("HH:mm"));
            statusBar()->showMessage(result, 4000);
            populate();
        } catch (const std::exception& e) {
            report(text(e.what()));
        }
    };
    addFolderSchedule_ = [change]{ change(Change::AddFolder); };
    actions->addWidget(button("Добавить", [change]{ change(Change::Add); }, "primary"));
    actions->addWidget(button("Задание для папки", addFolderSchedule_));
    actions->addStretch();
    actions->addWidget(button("Изменить", [change]{ change(Change::Edit); }));
    actions->addWidget(button("Удалить", [change]{ change(Change::Remove); }));
    connect(scheduleTable_, &QTableWidget::cellDoubleClicked, this, [change](int, int){ change(Change::Edit); });
}
} // namespace stoma::ui
