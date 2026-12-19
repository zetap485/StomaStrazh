#include "stoma/Profiles.hpp"
#include "stoma/Scanner.hpp"
#include "stoma/SignatureEngine.hpp"

#include <atomic>
#include <chrono>
#include <csignal>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <string>
#include <stdexcept>
#include <string_view>
#include <thread>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#endif

namespace fs = std::filesystem;
using namespace std::chrono_literals;

namespace {

std::atomic_flag interruptRequested = ATOMIC_FLAG_INIT;

void requestInterrupt(int) {
    interruptRequested.test_and_set(std::memory_order_relaxed);
}

void usage(std::ostream& out) {
    out << "СтомаСтраж — локальные сигнатуры и эвристика\n"
        << "  stomastrazh --db БАЗА [--exclude ПУТЬ]... [--] ПУТЬ...\n"
        << "  stomastrazh --db БАЗА [--exclude ПУТЬ]... --quick\n"
        << "  stomastrazh --db БАЗА [--exclude ПУТЬ]... --full\n"
        << "  --workers N    Число рабочих потоков от 1 до 8 (автоматически до 4)\n"
        << "  --quiet        Только обнаружения, ошибки и итог\n"
        << "  --quick   Загрузки, рабочий стол и временный каталог\n"
        << "  --full    Локальные фиксированные диски Windows\n"
        << "  Ctrl+C    Остановить и вывести промежуточный итог\n";
}

enum class Mode { Selected, Quick, Full };

struct Options {
    fs::path database;
    std::vector<fs::path> exclusions;
    std::vector<fs::path> targets;
    Mode mode = Mode::Selected;
    unsigned workers = 0;
    bool quiet = false;
};

Options parse(const std::vector<fs::path>& args) {
    Options options;
    bool onlyPaths = false;
    for (std::size_t i = 0; i < args.size(); ++i) {
        const auto& arg = args[i];
        if (onlyPaths) {
            options.targets.push_back(arg);
        } else if (arg == "--") {
            onlyPaths = true;
        } else if (arg == "--quiet") {
            options.quiet = true;
        } else if (arg == "--workers") {
            if (++i == args.size() || args[i].native().size() != 1 ||
                args[i].native()[0] < '1' || args[i].native()[0] > '8') {
                throw std::invalid_argument("Укажите число потоков от 1 до 8.");
            }
            options.workers = static_cast<unsigned>(args[i].native()[0] - '0');
        } else if (arg == "--db" || arg == "--exclude") {
            if (++i == args.size() || args[i].empty())
                throw std::invalid_argument("После параметра требуется путь.");
            if (arg == "--exclude") {
                options.exclusions.push_back(args[i]);
            } else {
                if (!options.database.empty())
                    throw std::invalid_argument("Укажите одну базу сигнатур.");
                options.database = args[i];
            }
        } else if (arg == "--quick" || arg == "--full") {
            if (options.mode != Mode::Selected)
                throw std::invalid_argument("Выберите один режим проверки.");
            options.mode = arg == "--quick" ? Mode::Quick : Mode::Full;
        } else if (arg.native().starts_with(fs::path("-").native())) {
            throw std::invalid_argument("Неизвестный параметр. Перед путями с дефисом укажите --.");
        } else {
            options.targets.push_back(arg);
        }
    }
    if (options.database.empty())
        throw std::invalid_argument("Укажите базу сигнатур через --db.");
    if (options.mode == Mode::Selected && options.targets.empty())
        throw std::invalid_argument("Укажите хотя бы один путь для проверки.");
    if (options.mode != Mode::Selected && !options.targets.empty())
        throw std::invalid_argument("Пути для выборочной проверки и параметры --quick или --full заданы одновременно.");
    return options;
}

std::string_view label(stoma::ScanStatus status) {
    switch (status) {
    case stoma::ScanStatus::Suspicious: return "SUSPICIOUS";
    case stoma::ScanStatus::Clean:   return "CLEAN";
    case stoma::ScanStatus::Threat:  return "THREAT";
    case stoma::ScanStatus::Error:   return "ERROR";
    case stoma::ScanStatus::Skipped: return "SKIPPED";
    }
    return "ERROR";
}

// A file name or signature name must stay within a single terminal record.
std::string printable(std::string_view value) {
    std::string output;
    constexpr char hex[] = "0123456789abcdef";
    for (unsigned char byte : value) {
        if (byte < 32 || byte == 127) {
            output += "\\x";
            output += hex[byte >> 4];
            output += hex[byte & 15];
        } else {
            output += static_cast<char>(byte);
        }
    }
    return output;
}

void printResult(const stoma::ScanResult& result) {
    auto path = result.path.u8string();
    std::cout << label(result.status) << '\t'
              << printable(std::string_view(reinterpret_cast<const char*>(path.data()), path.size()));
    for (const auto* field : {&result.sha256, &result.threatName, &result.code, &result.reason})
        if (!field->empty()) std::cout << '\t' << printable(*field);
    if (result.heuristicScore) std::cout << "\tБаллы: " << result.heuristicScore;
    std::cout << '\n';
}

int run(const std::vector<fs::path>& args) {
    if (args.empty() || (args.size() == 1 && args.front() == "--help")) {
        usage(args.empty() ? std::cerr : std::cout);
        return args.empty() ? 2 : 0;
    }
    try {
        auto options = parse(args);
        if (options.mode == Mode::Quick) options.targets = stoma::quickRoots();
        if (options.mode == Mode::Full) options.targets = stoma::fullRoots();
        if (options.targets.empty()) throw std::runtime_error("Нет доступных каталогов для проверки.");

        stoma::SignatureEngine signatures(options.database);
        stoma::ScanOptions settings;
        settings.workers = options.workers;
        stoma::Scanner scanner(signatures, options.exclusions, settings);
        std::stop_source cancellation;
        std::signal(SIGINT, requestInterrupt);
        // Translate the signal into cooperative cancellation outside the handler.
        std::jthread interrupts([&](std::stop_token done) {
            while (!done.stop_requested()) {
                if (interruptRequested.test(std::memory_order_relaxed)) {
                    cancellation.request_stop();
                    return;
                }
                std::this_thread::sleep_for(25ms);
            }
        });
        std::cout << "AV100 Проверка запущена\n";
        auto summary = scanner.scan(options.targets, [&](const stoma::ScanResult& result) {
            if (!options.quiet || (result.status != stoma::ScanStatus::Clean &&
                                   result.status != stoma::ScanStatus::Skipped)) {
                printResult(result);
            }
        }, cancellation.get_token());
        std::cout << "AV101 " << (summary.interrupted ? "Проверка прервана пользователем" : "Проверка завершена")
                  << ". Проверено: " << summary.scanned << ", угроз: " << summary.threats
                  << ", подозрительных: " << summary.suspicious
                  << ", пропущено: " << summary.skipped << ", ошибок: " << summary.errors
                  << ", время: " << std::fixed << std::setprecision(3) << summary.durationSeconds << " с\n";
        if (summary.interrupted) return 130;
        if (summary.errors) return 2;
        return (summary.threats || summary.suspicious) ? 1 : 0;
    } catch (const std::exception& error) {
        std::cerr << "Ошибка: " << printable(error.what()) << '\n';
        return 2;
    }
}
} // namespace

#ifdef _WIN32
int wmain(int argc, wchar_t* argv[]) {
    SetConsoleOutputCP(CP_UTF8);
#else
int main(int argc, char* argv[]) {
#endif
    return run(std::vector<fs::path>(argv + 1, argv + argc));
}
