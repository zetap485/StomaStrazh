#include "Window.hpp"
#include <stoma/LocalUpdate.hpp>
#include <stoma/TrafficReport.hpp>

namespace stoma::ui {
namespace {
constexpr auto appStyle = R"(
QWidget { font-size: 14px; color: #233750; }
QMainWindow, QStackedWidget, QScrollArea, QWidget#page { background: #f2f6fa; }
QFrame#rail, QFrame#rail QWidget { background: #102640; color: #d3e2f0; }
QFrame#rail QLabel#brand { font-size: 20px; font-weight: 700; color: white; }
QFrame#rail QLabel#navTitle { font-size: 11px; color: #98afc4; font-weight: 700; }
QFrame#rail QPushButton { text-align: left; padding: 13px 10px 13px 14px; border: 0; border-radius: 9px; font-weight: 500; }
QFrame#rail QPushButton:hover { background: #1b3857; }
QFrame#rail QPushButton:checked { background: #204459; color: #73f1d8; font-weight: 700; }
QFrame#rail QPushButton:focus { border: 1px solid #6ad8c4; }
QFrame#card { background: white; border-radius: 14px; border: 1px solid #dce5ed; }
QLabel { background: transparent; }
QLabel#heading { font-size: 27px; font-weight: 700; color: #112941; }
QLabel#title { font-size: 17px; font-weight: 600; }
QLabel#number { font-size: 23px; font-weight: 700; color: #123759; }
QLabel#hint { font-size: 13px; color: #566d83; }
QLabel#heroTitle { font-size: 25px; font-weight: 700; color: white; }
QLabel#heroText { font-size: 14px; color: #d4e6f4; }
QPushButton { background: #fff; padding: 9px 14px; border: 1px solid #c8d6e3; border-radius: 8px; color: #18476a; font-weight: 600; }
QPushButton:hover { background: #edf6ff; border-color: #9ab4c9; }
QPushButton:pressed { background: #d6e8f4; }
QPushButton#primary { background: #00796d; color: white; border: 1px solid #00796d; }
QPushButton#primary:hover { background: #00645b; }
QPushButton#danger { color: #a5343d; }
QPushButton#light { background: #64e7cd; color: #092f3c; border: 0; padding: 12px 19px; }
QPushButton#light:hover { background: #8af5df; }
QPushButton#ghost { background: transparent; color: white; border: 1px solid #809caf; padding: 11px 18px; }
QPushButton#ghost:hover { background: #264968; }
QPushButton:focus { border: 1px solid #198fbc; }
QPushButton:disabled, QPushButton#primary:disabled, QPushButton#danger:disabled { background: #edf1f5; color: #8190a0; border-color: #dae3ee; }
QTableWidget, QListWidget { background: white; border: 1px solid #dce5ed; border-radius: 6px; outline: 0; selection-background-color: #daf2ef; selection-color: #0e4b46; }
QTableWidget::item { padding: 5px 8px; border-bottom: 1px solid #ecf1f5; }
QListWidget::item { padding: 6px; }
QHeaderView::section { border: 0; background: #f0f5f9; color: #48627d; font-weight: 600; text-align: left; padding: 8px; font-size: 13px; }
QLineEdit, QTimeEdit, QSpinBox { background: white; border: 1px solid #cfdce8; border-radius: 5px; padding: 5px; }
QProgressBar { background: #dfeaf1; border: 0; border-radius: 4px; max-height: 8px; }
QProgressBar::chunk { background: #11ac9a; border-radius: 4px; }
QCheckBox { spacing: 9px; }
QTabWidget::pane { border: 0; }
QTabBar::tab { background: transparent; padding: 10px 14px; color: #48617a; }
QTabBar::tab:selected { border-bottom: 2px solid #00796d; color: #00796d; font-weight: 600; }
QToolTip { color: #e6f3ff; background: #142e49; padding: 5px; }
)";

class Hero final : public QWidget {
public:
    using QWidget::QWidget;
protected:
    void paintEvent(QPaintEvent*) override {
        QPainter paint(this);
        paint.setRenderHint(QPainter::Antialiasing);
        QLinearGradient surface(0, 0, width(), height());
        surface.setColorAt(0, QColor("#123555"));
        surface.setColorAt(1, QColor("#12576a"));
        QPainterPath boundary;
        boundary.addRoundedRect(QRectF(rect()), 17, 17);
        paint.fillPath(boundary, surface);
        paint.setClipPath(boundary);
        if (width() < 630) return;
        paint.translate(width() - 112, height() / 2);
        for (int i = 0; i < 6; ++i) {
            paint.setPen(QPen(QColor(119, 231, 217, 46 - i * 6), 1.4));
            const int r = 76 + i * 19;
            paint.drawEllipse(QPoint(0, 0), r, r);
        }
        paint.setPen(Qt::NoPen);
        paint.setBrush(QColor("#7ce6da"));
        for (auto point : {QPoint(0, -76), QPoint(-95, 0), QPoint(80, 81), QPoint(66, -68)})
            paint.drawEllipse(point, 3, 3);
        if (!windowIcon().isNull()) windowIcon().paint(&paint, QRect(-53, -53, 106, 106));
    }
};

QIcon navIcon(int id) {
    QPixmap pixels(44, 44);
    pixels.fill(Qt::transparent);
    QPainter p(&pixels);
    p.setRenderHint(QPainter::Antialiasing);
    p.scale(2, 2);
    p.setPen(QPen(QColor("#9be5de"), 1.65, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
    switch (id) {
    case 0:
        for (int i : {3, 12}) for (int j : {3, 12}) p.drawRoundedRect(i, j, 7, 7, 1, 1);
        break;
    case 1:
        p.drawEllipse(3, 3, 12, 12);
        p.drawLine(13, 13, 19, 19);
        break;
    case 2:
        p.drawRoundedRect(4, 9, 14, 11, 2, 2);
        p.drawArc(7, 2, 8, 14, 0, 180 * 16);
        p.drawLine(11, 13, 11, 16);
        break;
    case 3:
        p.drawEllipse(3, 3, 16, 16);
        p.drawPolyline(QPolygon({{11, 6}, {11, 11}, {15, 13}}));
        break;
    case 4:
        for (int x : {4, 11, 18}) {
            int y = x == 11 ? 14 : 7;
            p.drawLine(x, 3, x, y - 2);
            p.drawEllipse(QPoint(x, y), 2, 2);
            p.drawLine(x, y + 2, x, 19);
        }
        break;
    case 5:
        p.drawArc(3, 3, 16, 16, 20 * 16, 290 * 16);
        p.drawPolyline(QPolygon({{13, 7}, {19, 8}, {19, 2}}));
        break;
    }
    return QIcon(pixels);
}
} // namespace

QLabel* label(const QString& value, const char* role) {
    auto* result = new QLabel(value);
    result->setTextFormat(Qt::PlainText);
    result->setObjectName(role);
    result->setWordWrap(true);
    result->setMinimumWidth(0);
    return result;
}

QPushButton* button(const QString& value, Action action, const char* role) {
    auto* result = new QPushButton(value);
    result->setObjectName(role);
    result->setCursor(Qt::PointingHandCursor);
    QObject::connect(result, &QPushButton::clicked, result, [action = std::move(action), result] {
        try {
            action();
        } catch (const std::exception& e) {
            inform(result->window(), text(e.what()));
        }
    });
    return result;
}

QVBoxLayout* card(QBoxLayout* parent, int stretch) {
    auto* panel = new QFrame;
    panel->setObjectName("card");
    auto* box = new QVBoxLayout(panel);
    box->setContentsMargins(18, 16, 18, 16);
    box->setSpacing(10);
    parent->addWidget(panel, stretch);
    return box;
}

void inform(QWidget* owner, const QString& message) {
    QMessageBox box(QMessageBox::Information, "СтомаСтраж", "", QMessageBox::Ok, owner);
    box.setTextFormat(Qt::PlainText);
    box.setText(message);
    box.exec();
}

bool confirm(QWidget* owner, const QString& message, const QString& action) {
    QMessageBox box(QMessageBox::Question, "СтомаСтраж", "", QMessageBox::NoButton, owner);
    box.setTextFormat(Qt::PlainText);
    box.setText(message);
    auto* accept = box.addButton(action, QMessageBox::AcceptRole);
    auto* cancel = box.addButton("Отмена", QMessageBox::RejectRole);
    box.setDefaultButton(cancel);
    box.exec();
    return box.clickedButton() == accept;
}

Window::Window(const fs::path& directory, bool smoke)
    : state_(directory), app_(filePath(QCoreApplication::applicationDirPath())),
      database_(app_ / "data" / "signatures.db"), storage_(directory),
      settings_(displayPath(directory / "preferences.ini"), QSettings::IniFormat), smoke_(smoke) {
    try {
        auto local = resolveLocalDatabase(database_, state_);
        database_ = local.path;
        localVersion_ = local.version;
    } catch (const std::exception& e) {
        localError_ = text(e.what());
        storage_.event("AV302", localError_.toStdString());
    }
    setWindowTitle("СтомаСтраж");
    setMinimumSize(900, 630);
    resize(1110, 750);
    setStyleSheet(appStyle);
    createLayout();
    configureTray();
    queueTimer_ = new QTimer(this);
    queueTimer_->setInterval(750);
    connect(queueTimer_, &QTimer::timeout, this, &Window::drainQueue);
    queueTimer_->start();
    refresh();
}

Window::~Window() {
    closing_ = true;
    background_.stop();
    scanStop_.request_stop();
    paused_ = false;
    pauseCondition_.notify_all();
    updateWorker_.request_stop();
    if (scanWorker_.joinable()) scanWorker_.join();
    if (updateWorker_.joinable()) updateWorker_.join();
    if (fileWorker_.joinable()) fileWorker_.join();
}

void Window::createLayout() {
    auto* root = new QWidget;
    auto* row = new QHBoxLayout(root);
    row->setSpacing(0);
    row->setContentsMargins(0, 0, 0, 0);
    auto* rail = new QFrame;
    rail->setObjectName("rail");
    rail->setFixedWidth(215);
    auto* side = new QVBoxLayout(rail);
    side->setContentsMargins(14, 25, 14, 19);
    side->setSpacing(5);
    auto* brand = new QHBoxLayout;
    auto* logo = new QLabel;
    logo->setPixmap(windowIcon().pixmap(34, 34));
    brand->addWidget(logo);
    brand->addWidget(label("СтомаСтраж", "brand"), 1);
    side->addLayout(brand);
    side->addSpacing(30);
    const QStringList names{"Обзор", "Проверка", "Карантин", "Журнал", "Настройки", "Обновления"};
    stack_ = new QStackedWidget;
    for (int i = 0; i < PageCount; ++i) {
        if (i == Protection) side->addSpacing(21);
        auto* nav = button("  " + names[i], [this, i] { go(static_cast<Page>(i)); });
        nav->setCheckable(true);
        nav->setIcon(navIcon(i));
        nav->setIconSize({21, 21});
        navigation_[i] = nav;
        side->addWidget(nav);
        auto* page = new QWidget;
        page->setObjectName("page");
        auto* layout = new QVBoxLayout(page);
        layout->setContentsMargins(28, 24, 28, 23);
        layout->setSpacing(16);
        layout->addWidget(label(names[i], "heading"));
        pages_[i] = layout;
        auto* scroll = new QScrollArea;
        scroll->setFrameShape(QFrame::NoFrame);
        scroll->setWidgetResizable(true);
        scroll->setWidget(page);
        stack_->addWidget(scroll);
    }
    side->addStretch();
    side->addWidget(button("О программе", [this] {
        inform(this, "СтомаСтраж " + QCoreApplication::applicationVersion() + "\n\nЛокальная проверка файлов по SHA-256, эвристическим признакам и базам ClamAV. Фоновая проверка реагирует на изменения в выбранных папках и не блокирует запуск файлов.\n\nДанные приложения и карантин\n" + displayPath(state_));
    }));
    row->addWidget(rail);
    row->addWidget(stack_, 1);
    setCentralWidget(root);
    homePage();
    scanPage();
    journalPage();
    quarantinePage();
    protectionPage();
    updatesPage();
    go(Home);
}

void Window::homePage() {
    auto* layout = pages_[Home];
    auto* hero = new Hero;
    hero->setMinimumHeight(213);
    auto* content = new QVBoxLayout(hero);
    content->setContentsMargins(26, 22, 185, 23);
    content->setSpacing(12);
    content->addWidget(heroTitle_ = label("", "heroTitle"));
    content->addWidget(heroText_ = label("", "heroText"));
    content->addStretch();
    auto* actions = new QHBoxLayout;
    actions->addWidget(mainScan_ = button(defaultScanText, [this] {
        if (busy_ || requested_) go(Scan);
        else startDefaultScan();
    }, "light"));
    actions->addWidget(button("Выбрать режим", [this] { go(Scan); }, "ghost"));
    actions->addStretch();
    content->addLayout(actions);
    layout->addWidget(hero);
    auto* cards = new QHBoxLayout;
    cards->setSpacing(14);
    auto* watch = card(cards, 1);
    watch->addWidget(label("Мониторинг папок", "hint"));
    watch->addWidget(monitorState_ = label("", "title"));
    auto* bases = card(cards, 1);
    bases->addWidget(label("Базы ClamAV", "hint"));
    bases->addWidget(baseState_ = label("", "title"));
    auto* items = card(cards, 1);
    items->addWidget(label("В карантине", "hint"));
    items->addWidget(quarantineCount_ = label("", "title"));
    layout->addLayout(cards);
    auto* recent = card(layout);
    auto* top = new QHBoxLayout;
    top->addWidget(label("Последняя проверка", "title"), 1);
    top->addWidget(button("Журнал", [this] { go(Journal); }));
    recent->addLayout(top);
    recent->addWidget(lastTime_ = label("", "hint"));
    recent->addWidget(lastStats_ = label(""));
    auto* foot = new QHBoxLayout;
    foot->addWidget(button("Расписание", [this] { openSchedules(); }));
    foot->addWidget(button("Проверить обновления", [this] { go(Updates); }));
    foot->addWidget(button("Анализ файла PCAP", [this] { openTrafficReport(this); }));
    foot->addStretch();
    layout->addLayout(foot);
    layout->addStretch();
}

void Window::go(Page page) {
    for (int i = 0; i < PageCount; ++i) navigation_[i]->setChecked(i == page);
    stack_->setCurrentIndex(page);
    if (page == Journal || page == Quarantine) refresh();
}

void Window::launch(bool hidden) {
    if (!hidden || !tray_->isVisible()) show();
    if (smoke_) {
        const bool testEngine = qApp->arguments().contains("--load-engine");
        if (testEngine) updateEngine(true);
        auto* ready = new QTimer(this);
        connect(ready, &QTimer::timeout, this, [this, ready, testEngine] {
            if (initialLoad_) return;
            ready->stop();
            if (testEngine && !engine_) { qCritical().noquote() << updateError_; qApp->exit(2); return; }
            auto out = qEnvironmentVariable("STOMA_TEST_SCREEN");
            if (!out.isEmpty()) {
                grab().save(out);
                for (int i = 1; i < PageCount; ++i) {
                    go(static_cast<Page>(i));
                    grab().save(out + QString::number(i) + ".png");
                }
                go(Home);
            }
            if (!localError_.isEmpty()) { qApp->exit(2); return; }
            auto sample = qEnvironmentVariable("STOMA_TEST_THREAT");
            start({"Проверка запуска", {sample.isEmpty() ? database_ : filePath(sample)}});
        });
        ready->start(200);
        QTimer::singleShot(testEngine ? 120000 : 30000, this, [] { qApp->exit(3); });
        return;
    }
    configureBackground();
    updateEngine(true);
    auto* updates = new QTimer(this);
    connect(updates, &QTimer::timeout, this, &Window::checkUpdates);
    updates->start(60 * 60 * 1000);
    QTimer::singleShot(6000, this, &Window::checkUpdates);
}

void Window::configureTray() {
    tray_ = new QSystemTrayIcon(windowIcon(), this);
    if (smoke_ || !QSystemTrayIcon::isSystemTrayAvailable()) return;
    auto* menu = new QMenu(this);
    menu->addAction("Открыть СтомаСтраж", this, &Window::showWindow);
    menu->addAction("Завершить работу", this, &Window::requestExit);
    tray_->setContextMenu(menu);
    tray_->setToolTip("СтомаСтраж");
    connect(tray_, &QSystemTrayIcon::activated, this, [this](QSystemTrayIcon::ActivationReason reason) {
        if (reason == QSystemTrayIcon::Trigger || reason == QSystemTrayIcon::DoubleClick) showWindow();
    });
    connect(tray_, &QSystemTrayIcon::messageClicked, this, [this] {
        showWindow();
        go(Journal);
    });
    tray_->show();
}

void Window::showWindow() {
    showNormal();
    raise();
    activateWindow();
}

void Window::closeEvent(QCloseEvent* event) {
    if (closing_ && !busy_ && !updating_ && !managing_) {
        event->accept();
        return;
    }
    event->ignore();
    if (tray_->isVisible() && (watch_->isChecked() || background_.hasSchedules() || busy_ || updating_)) {
        hide();
        tray_->showMessage("СтомаСтраж", "Приложение продолжает работу. Для выхода откройте меню значка.");
    } else {
        requestExit();
    }
}

void Window::requestExit() {
    if (closing_) return;
    if ((busy_ || updating_ || managing_) &&
        !confirm(this, "Прервать проверку и обновление, дождаться завершения файловых операций и выйти?", "Завершить работу")) return;
    closing_ = true;
    background_.stop();
    queueTimer_->stop();
    stopScan();
    updateWorker_.request_stop();
    checkExit();
}

void Window::checkExit() {
    if (closing_ && !busy_ && !updating_ && !managing_) qApp->quit();
}

void Window::recordEvent(const QString& name, const QString& detail) {
    try { storage_.event(name.toStdString(), detail.toStdString()); }
    catch (const std::exception& e) { handleError(text(e.what())); }
}

void Window::notify(const QString& message, bool warning) {
    if (notifications_->isChecked() && tray_->isVisible())
        tray_->showMessage("СтомаСтраж", message, warning ? QSystemTrayIcon::Warning : QSystemTrayIcon::Information);
}

void Window::handleError(const QString& message) {
    if (smoke_) {
        qCritical().noquote() << message;
        qApp->exit(2);
    } else if (isVisible() && !closing_) inform(this, message);
    else notify(message, true);
}

} // namespace stoma::ui
