#include "stoma/TrafficReport.hpp"
#include "FlowAnalyzer.h"
#include "HeuristicAnalyzer.h"
#include "PcapReader.h"

#include <QDialog>
#include <QDialogButtonBox>
#include <QFileDialog>
#include <QFileInfo>
#include <QLabel>
#include <QPlainTextEdit>
#include <QThread>
#include <QVBoxLayout>

namespace {

QString analyze(const std::filesystem::path& path) {
    std::error_code ec;
    if (!std::filesystem::is_regular_file(std::filesystem::symlink_status(path, ec)) ||
        std::filesystem::file_size(path, ec) > 256u * 1024u * 1024u || ec)
        return "Выберите обычный файл PCAP размером до 256 МиБ.";

    TrafficData traffic;
    std::string error;
    if (!PcapReader{}.read(path, traffic, error)) return QString::fromStdString(error);
    const auto flows = FlowAnalyzer{}.build(traffic.packets);
    const auto alerts = HeuristicAnalyzer{}.check(traffic.packets);
    QStringList lines{
        QString("Пакетов TCP/UDP IPv4 — %1   ·   Потоков — %2")
            .arg(traffic.packets.size()).arg(flows.size()),
        QString("Пропущено — %1   ·   Повреждено — %2")
            .arg(traffic.skippedPackets).arg(traffic.damagedPackets),
        QString("\nСетевые признаки (%1)").arg(alerts.size())
    };
    for (const auto& alert : alerts) {
        lines << QString::fromStdString(alert.title) << QString::fromStdString(alert.details);
    }
    if (!flows.empty()) {
        lines << "\nДо 100 самых активных потоков";
        for (size_t i = 0; i < std::min<size_t>(flows.size(), 100); ++i) {
            const auto& f = flows[i];
            lines << QString("%1   %2:%3 → %4:%5    %6 пак.")
                .arg(QString::fromStdString(protocolName(f.protocol)),
                     QString::fromStdString(f.sourceIp)).arg(f.sourcePort)
                .arg(QString::fromStdString(f.destinationIp)).arg(f.destinationPort).arg(f.packets);
        }
    }
    return lines.join('\n');
}
}

void stoma::openTrafficReport(QWidget* parent) {
    auto filename = QFileDialog::getOpenFileName(parent, "Открыть запись трафика", {}, "PCAP (*.pcap *.cap)");
    if (filename.isEmpty()) return;
    QDialog dialog(parent);
    dialog.setWindowTitle("Анализ трафика");
    dialog.resize(730, 510);
    auto* layout = new QVBoxLayout(&dialog);
    auto* name = new QLabel(&dialog);
    name->setTextFormat(Qt::PlainText);
    name->setText(QFileInfo(filename).fileName());
    name->setWordWrap(true);
    layout->addWidget(name);
    auto* viewer = new QPlainTextEdit(&dialog);
    viewer->setReadOnly(true);
    viewer->setPlainText("Анализ заголовков пакетов…");
    layout->addWidget(viewer);
    auto* close = new QDialogButtonBox(QDialogButtonBox::Close, &dialog);
    QObject::connect(close, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    layout->addWidget(close);

    QString result;
    std::unique_ptr<QThread> worker(QThread::create([&] {
        try {
#ifdef _WIN32
            result = analyze(filename.toStdWString());
#else
            result = analyze(filename.toStdString());
#endif
        } catch (const std::exception&) {
            result = "Не удалось прочитать запись трафика.";
        }
    }));
    QObject::connect(worker.get(), &QThread::finished, viewer, [&]{ viewer->setPlainText(result); });
    worker->start();
    dialog.exec();
    worker->requestInterruption();
    worker->wait();
}
