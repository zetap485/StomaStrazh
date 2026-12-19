#include "Window.hpp"
#include <stoma/Profiles.hpp>

namespace stoma::ui {
namespace {
QStringList listPaths(const QListWidget* list) {
    QStringList paths;
    for (int i = 0; i < list->count(); ++i) paths << list->item(i)->text();
    return paths;
}

QListWidget* folderList(QVBoxLayout* page, const QString& heading, const QStringList& paths) {
    auto* row = new QHBoxLayout;
    auto* list = new QListWidget;
    list->addItems(paths);
    list->setMinimumHeight(85);
    list->setMaximumHeight(120);
    row->addWidget(label(heading, "title"), 1);
    row->addWidget(button("Добавить", [list] {
        auto path = QFileDialog::getExistingDirectory(list, "Выберите папку", {},
                        QFileDialog::ShowDirsOnly | QFileDialog::DontResolveSymlinks);
        if (!path.isEmpty() && list->findItems(path, Qt::MatchFixedString).isEmpty()) list->addItem(path);
    }));
    row->addWidget(button("Убрать", [list] { delete list->takeItem(list->currentRow()); }));
    page->addLayout(row);
    page->addWidget(list);
    return list;
}
}

void Window::protectionPage() {
    auto* box = card(pages_[Protection]);
    auto* tabs = new QTabWidget;
    box->addWidget(tabs);
    auto tab = [&](const QString& name) {
        auto* panel = new QWidget;
        auto* layout = new QVBoxLayout(panel);
        layout->setSpacing(13);
        tabs->addTab(panel, name);
        return layout;
    };
    auto* folders = tab("Мониторинг");
    folders->addWidget(watch_ = new QCheckBox("Проверять новые и изменённые файлы"));
    folders->addWidget(protectionState_ = label("", "hint"));
    QStringList defaults;
    for (const auto& path : quickRoots()) {
        auto root = QDir::cleanPath(displayPath(path));
        if (root != QDir::tempPath()) defaults << root;
    }
    roots_ = folderList(folders, "Папки наблюдения", settings_.value("roots", defaults).toStringList());
    watch_->setChecked(settings_.value("watch", !defaults.isEmpty()).toBool());
    folders->addWidget(label("Проверка начинается после завершения записи файла. Для работы в фоне сверните приложение в область уведомлений.", "hint"));
    folders->addStretch();
    auto* schedule = tab("Расписание");
    schedule->addWidget(scheduledScan_ = new QCheckBox("Запускать проверку каждый день"));
    scheduledScan_->setChecked(settings_.value("schedule", false).toBool());
    time_ = new QTimeEdit(settings_.value("time", QTime(19, 0)).toTime());
    time_->setDisplayFormat("HH:mm");
    schedule->addWidget(time_);
    schedule->addWidget(label("Оставьте поле пустым для быстрой проверки или выберите папку.", "hint"));
    auto* paths = new QHBoxLayout;
    paths->addWidget(schedulePath_ = new QLineEdit(settings_.value("path").toString()), 1);
    schedulePath_->setReadOnly(true);
    schedulePath_->setPlaceholderText("Быстрая проверка");
    paths->addWidget(button("Выбрать", [this] {
        const auto dir = QFileDialog::getExistingDirectory(this, "Папка для ежедневной проверки");
        if (!dir.isEmpty()) schedulePath_->setText(dir);
    }));
    paths->addWidget(button("Сбросить", [this] { schedulePath_->clear(); }));
    schedule->addLayout(paths);
    schedule->addWidget(label("Расписание действует, пока работает СтомаСтраж. Пропущенная проверка запускается при следующем старте.", "hint"));
    schedule->addStretch();
    auto* general = tab("Параметры");
    general->addWidget(autoStart_ = new QCheckBox("Запускать в трее при входе в Windows"));
    autoStart_->setChecked(Background::autostartEnabled());
#ifndef _WIN32
    autoStart_->setEnabled(false);
#endif
    general->addWidget(notifications_ = new QCheckBox("Показывать уведомления"));
    notifications_->setChecked(settings_.value("notify", true).toBool());
    general->addWidget(autoUpdate_ = new QCheckBox("Проверять обновления баз раз в сутки"));
    autoUpdate_->setChecked(settings_.value("autoUpdate", true).toBool());
    general->addWidget(label("Потоки сканирования", "title"));
    workers_ = new QSpinBox;
    workers_->setRange(0, 8);
    workers_->setSpecialValueText("Автоматически (до 4)");
    workers_->setValue(settings_.value("workers", 0).toInt());
    general->addWidget(workers_);
    general->addWidget(label("Для меньшей нагрузки на диск выберите один поток. Фоновая проверка всегда использует один поток.", "hint"));
    general->addStretch();
    auto* exclusions = tab("Исключения");
    exclusions_ = folderList(exclusions, "Системные исключения", Background::systemExclusions());
    exclusions->addWidget(label("Исключённые папки и их содержимое пропускаются при каждой проверке. Для изменения списка нужны права администратора Windows.", "hint"));
    exclusions->addStretch();
    auto* row = new QHBoxLayout;
    row->addStretch();
    row->addWidget(button("Сохранить настройки", [this]{ savePreferences(); }, "primary"));
    box->addLayout(row);
    pages_[Protection]->addStretch();
}

QStringList Window::excludedPaths() const {
    auto paths = Background::systemExclusions();
    paths << displayPath(state_) << displayPath(app_ / "engine");
    return paths;
}

void Window::savePreferences() {
    const auto paths = listPaths(roots_);
    if (watch_->isChecked() && (paths.isEmpty() || paths.size() > 32)) {
        inform(this, "Выберите от 1 до 32 папок для мониторинга.");
        return;
    }
    const auto exclusions = listPaths(exclusions_);
    if (exclusions != Background::systemExclusions()) {
        if (!Background::setSystemExclusions(exclusions)) {
            exclusions_->clear();
            exclusions_->addItems(Background::systemExclusions());
            inform(this, "Не удалось записать исключения. Проверьте права администратора.");
            return;
        }
        recordEvent("Изменены исключения", exclusions.join(" · "));
    }
    if (autoStart_->isChecked() != Background::autostartEnabled() &&
        !Background::setAutostart(autoStart_->isChecked())) {
        autoStart_->setChecked(Background::autostartEnabled());
        inform(this, "Не удалось изменить автозапуск.");
        return;
    }
    settings_.setValue("roots", paths);
    settings_.setValue("watch", watch_->isChecked());
    settings_.setValue("notify", notifications_->isChecked());
    settings_.setValue("autoUpdate", autoUpdate_->isChecked());
    settings_.setValue("workers", workers_->value());
    settings_.setValue("schedule", scheduledScan_->isChecked());
    settings_.setValue("time", time_->time());
    settings_.setValue("path", schedulePath_->text());
    settings_.sync();
    if (settings_.status() != QSettings::NoError) {
        inform(this, "Ошибка сохранения настроек.");
        return;
    }
    configureBackground();
    recordEvent("Настройки", "Обновлены параметры приложения");
    statusBar()->showMessage(monitorError_.isEmpty() ? "Настройки сохранены" : monitorError_, 6000);
}

void Window::configureBackground() {
    background_.stop();
    monitorError_.clear();
    pending_.clear();
    if (watch_->isChecked()) {
        const auto roots = listPaths(roots_);
        background_.start(roots, excludedPaths(), [this, roots](const QStringList& files) {
            for (const auto& file : files) {
                if (pending_.size() >= 4096) {
                    pending_ = QSet<QString>(roots.begin(), roots.end());
                    recordEvent("Мониторинг", "Очередь заполнена. Назначена повторная проверка папок.");
                    break;
                }
                pending_.insert(file);
            }
            drainQueue();
        }, [this](const QString& error) {
            monitorError_ = error;
            recordEvent("AV500", error);
            notify(error, true);
            status();
        });
    }
    QStringList targets;
    if (!schedulePath_->text().isEmpty()) targets << schedulePath_->text();
    scheduled_.reset();
    background_.schedule(scheduledScan_->isChecked(), time_->time(), targets, [this](const QStringList& files) {
        Job job{"По расписанию", {}};
        if (files.empty()) job.targets = quickRoots();
        else for (const auto& path : files) job.targets.push_back(filePath(path));
        scheduled_ = std::move(job);
        drainQueue();
    });
    status();
}
} // namespace stoma::ui
