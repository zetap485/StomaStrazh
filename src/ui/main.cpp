#include "Window.hpp"

using namespace stoma::ui;

int main(int argc, char** argv) {
    QApplication app(argc, argv);
    app.setApplicationName("StomaStrazh");
    app.setOrganizationName("StomaStrazh");
    app.setApplicationVersion(STOMA_VERSION);
    app.setApplicationDisplayName("СтомаСтраж");
    app.setWindowIcon(QIcon(QCoreApplication::applicationDirPath() + "/data/icon.png"));
    app.setStyle("Fusion");
    QLocale::setDefault(QLocale(QLocale::Russian));
    const bool smoke = app.arguments().contains("--smoke-test");
    std::unique_ptr<QTemporaryDir> temporary;
    auto directory = QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
    if (smoke) {
        temporary = std::make_unique<QTemporaryDir>();
        if (!temporary->isValid()) return 2;
        directory = temporary->path();
    }
    try {
        if (directory.isEmpty() || !QDir().mkpath(directory))
            throw std::runtime_error("Не удалось создать каталог приложения.");
        QLockFile lock(directory + "/session.lock");
        if (!lock.tryLock(0)) {
            if (!smoke) inform(nullptr, "Не удалось открыть хранилище. Если СтомаСтраж уже запущен, откройте его из области уведомлений.");
            return 2;
        }
        Window window(filePath(directory), smoke);
        window.launch(app.arguments().contains("--tray") && !smoke);
        return app.exec();
    } catch (const std::exception& e) {
        qCritical().noquote() << text(e.what());
        if (!smoke) inform(nullptr, text(e.what()));
        return 2;
    }
}
