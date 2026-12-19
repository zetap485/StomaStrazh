#include "Window.hpp"
#include <stoma/Profiles.hpp>

namespace stoma::ui {
namespace {
const QStringList weekdays{"Пн", "Вт", "Ср", "Чт", "Пт", "Сб", "Вс"};
const QStringList profiles{"Быстрая", "Выборочная", "Полная"};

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
    mode->addItems(profiles);
#ifndef _WIN32
    mode->removeItem(Schedule::Full);
#endif
    mode->setCurrentIndex(item.mode);
    auto* time = new QTimeEdit(item.time);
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
    actions->addWidget(label("Задания", "title"), 1);
    page->addLayout(actions);
    scheduleTable_ = table({"Проверка", "Дни", "Время", "Включено", "Запуск"}, 0);
    scheduleTable_->setColumnWidth(1, 150);
    scheduleTable_->setColumnWidth(2, 80);
    scheduleTable_->setColumnWidth(3, 92);
    scheduleTable_->setColumnWidth(4, 135);
    page->addWidget(scheduleTable_);
    page->addWidget(label("Задания сохраняются сразу и выполняются по местному времени, пока СтомаСтраж работает. Для работы в фоне включите автозапуск.", "hint"));

    auto populate = [this] {
        scheduleTable_->setRowCount(0);
        for (const auto& task : background_.schedules()) {
            const auto title = task.mode == Schedule::Folder
                ? profiles[task.mode] + " · " + QDir::toNativeSeparators(task.path) : profiles[task.mode];
            addRow(scheduleTable_, {title, daysText(task.days), task.time.toString("HH:mm"),
                task.enabled ? "Да" : "Нет", task.lastRun.isValid() ? task.lastRun.toString("dd.MM.yy HH:mm") : "—"});
            scheduleTable_->item(scheduleTable_->rowCount() - 1, 0)->setData(Qt::UserRole, task.id);
        }
    };
    auto report = [this](const QString& error) {
        recordEvent("Расписание", error);
        handleError(error);
    };
    try {
        background_.schedule(displayPath(state_ / "schedules.sqlite"), [this, populate](const Schedule& task) {
            if (closing_) return;
            Job job{"По расписанию · " + profiles[task.mode], {}};
            if (task.mode == Schedule::Quick) job.targets = quickRoots();
            else if (task.mode == Schedule::Full) job.targets = fullRoots();
            else job.targets = {filePath(task.path)};
            scheduled_.push_back(std::move(job));
            drainQueue();
            populate();
        }, report);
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
    auto change = [this, populate, report](bool create, bool remove) {
        try {
            Schedule task;
            if (!create) {
                if (scheduleTable_->currentRow() < 0) { inform(this, "Выберите задание."); return; }
                auto id = scheduleTable_->item(scheduleTable_->currentRow(), 0)->data(Qt::UserRole).toLongLong();
                for (const auto& current : background_.schedules())
                    if (current.id == id) { task = current; break; }
                if (!task.id) { populate(); return; }
            }
            if (remove) {
                if (!confirm(this, "Удалить выбранное задание из расписания?", "Удалить")) return;
                background_.removeSchedule(task.id);
            } else {
                if (!editSchedule(this, task)) return;
                background_.saveSchedule(task);
            }
            recordEvent(remove ? "Задание удалено" : "Задание сохранено",
                        profiles[task.mode] + " · " + daysText(task.days) + " · " + task.time.toString("HH:mm"));
            populate();
        } catch (const std::exception& e) {
            report(text(e.what()));
        }
    };
    actions->addWidget(button("Добавить", [change]{ change(true, false); }, "primary"));
    actions->addWidget(button("Изменить", [change]{ change(false, false); }));
    actions->addWidget(button("Удалить", [change]{ change(false, true); }));
    connect(scheduleTable_, &QTableWidget::cellDoubleClicked, this, [change](int, int){ change(false, false); });
}
} // namespace stoma::ui
