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

void Window::openSchedules() {
    settingsTabs_->setCurrentWidget(scheduleTab_);
    go(Protection);
}

void Window::protectionPage() {
    auto* box = card(pages_[Protection]);
    auto* tabs = settingsTabs_ = new QTabWidget;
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
    auto* schedules = tab("Расписание");
    scheduleTab_ = schedules->parentWidget();
    schedulePage(schedules);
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
    auto* risk = new QHBoxLayout;
    risk->addWidget(label("Порог подозрения в баллах", "title"), 1);
    risk->addWidget(threshold_ = new QSpinBox);
    threshold_->setRange(10, 100);
    threshold_->setValue(settings_.value("threshold", 50).toInt());
    general->addLayout(risk);
    general->addWidget(label("По умолчанию 50. Снижение порога увеличивает число предупреждений. Для изоляции всегда требуется подтверждение.", "hint"));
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
    settings_.setValue("threshold", threshold_->value());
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
    if (background_.running()) recordEvent("Мониторинг", "Включён");
    else if (!watch_->isChecked()) recordEvent("AV500", "Мониторинг отключён");
    status();
}
} // namespace stoma::ui
