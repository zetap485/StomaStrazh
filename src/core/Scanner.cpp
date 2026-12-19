#include "stoma/Scanner.hpp"

#include "stoma/HashService.hpp"
#include "stoma/Heuristics.hpp"
#include "stoma/SignatureEngine.hpp"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <thread>
#include <stdexcept>
#include <system_error>
#include <utility>

#ifdef _WIN32
#include <windows.h>
#endif

namespace stoma {
namespace fs = std::filesystem;

namespace {

bool sameComponent(const fs::path& left, const fs::path& right) {
#ifdef _WIN32
    return CompareStringOrdinal(left.c_str(), -1, right.c_str(), -1, TRUE) == CSTR_EQUAL;
#else
    return left == right;
#endif
}

bool inside(const fs::path& path, const fs::path& root) {
    auto current = path.begin();
    for (const auto& component : root) {
        if (current == path.end() || !sameComponent(*current, component)) {
            return false;
        }
        ++current;
    }
    return true;
}

ScanResult skipped(const fs::path& path, std::string reason) {
    return {path, ScanStatus::Skipped, {}, {}, std::move(reason), {}};
}

ScanResult fileError(const fs::path& path, std::string reason, std::error_code ec = {}) {
    if (ec) {
        reason += " (код ОС " + std::to_string(ec.value()) + ")";
    }
    return {path, ScanStatus::Error, {}, {}, std::move(reason), "AV300"};
}

// A junction or another name-surrogate reparse point can redirect traversal on Windows.
bool isLink(const fs::path& path, std::error_code& ec) {
#ifdef _WIN32
    const auto attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        ec.assign(static_cast<int>(GetLastError()), std::system_category());
        return false;
    }
    return (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
#else
    return fs::is_symlink(fs::symlink_status(path, ec));
#endif
}

fs::path normalized(const fs::path& input, std::error_code& ec) {
    if (input.empty()) {
        ec = std::make_error_code(std::errc::invalid_argument);
        return {};
    }
    const auto absolute = input.is_absolute() ? input : fs::absolute(input, ec);
    if (ec) {
        return {};
    }

    // Folding "name/.." is valid only if name actually traverses a directory.
    // In particular a POSIX symlink may lead to a different parent directory.
    const auto relative = absolute.relative_path();
    auto parents = std::count(relative.begin(), relative.end(), fs::path(".."));
    auto prefix = absolute.root_path();
    for (const auto& component : relative) {
        if (parents == 0) {
            break;
        }
        if (component == "..") {
            prefix = prefix.parent_path();
            --parents;
        } else if (component != "." && !component.empty()) {
            prefix /= component;
            if (isLink(prefix, ec)) {
                ec = std::make_error_code(std::errc::too_many_symbolic_link_levels);
                return {};
            }
            if (ec) {
                return {};
            }
            if (!fs::is_directory(fs::symlink_status(prefix, ec))) {
                if (!ec) {
                    ec = std::make_error_code(std::errc::not_a_directory);
                }
                return {};
            }
        }
    }

    auto path = absolute.lexically_normal();
    if (path.has_relative_path() && path.filename().empty()) {
        path = path.parent_path();
    }
    return path;
}

std::optional<ScanResult> checkParents(const fs::path& path) {
    for (auto parent = path.parent_path(); parent.has_relative_path(); parent = parent.parent_path()) {
        std::error_code ec;
        if (isLink(parent, ec)) {
            return skipped(path, "Один из родительских каталогов является ссылкой.");
        }
        if (ec) {
            return fileError(path, "Не удалось проверить родительский каталог.", ec);
        }
    }
    return std::nullopt;
}

// Keep traversal and delivery on the caller's thread. Only file checks run in
// parallel. Backpressure limits the number of paths and results held in memory.
class ScanQueue {
public:
    using Receiver = std::function<void(const ScanResult&)>;

    ScanQueue(const Scanner& scanner, unsigned configured, Receiver receiver,
              std::stop_token callerStop)
        : scanner_(scanner), receiver_(std::move(receiver)),
          workerCount_(configured ? configured : std::clamp(std::thread::hardware_concurrency(), 1u, 4u)),
          parentStop_(callerStop, [this] { cancellation_.request_stop(); }) {}

    ~ScanQueue() {
        cancellation_.request_stop();
    }

    void submit(const fs::path& path) {
        if (cancellation_.stop_requested()) return;
        // A single selected file should not pay the thread-pool startup cost.
        if (workerCount_ == 1 || first_) {
            first_ = false;
            receiver_(scanner_.scanFile(path, cancellation_.get_token()));
            return;
        }
        if (threads_.empty()) {
            for (unsigned i = 0; i < workerCount_; ++i) {
                threads_.emplace_back([this] { work(); });
            }
        }
        std::unique_lock lock(mutex_);
        while (outstanding_ >= workerCount_ * 4 || !results_.empty()) {
            if (!deliver(lock)) return;
        }
        if (cancellation_.stop_requested()) return;
        jobs_.push_back(path);
        ++outstanding_;
        lock.unlock();
        jobAvailable_.notify_one();
    }

    void finish() {
        std::unique_lock lock(mutex_);
        while (outstanding_ && deliver(lock)) {}
    }

private:
    bool deliver(std::unique_lock<std::mutex>& lock) {
        const auto token = cancellation_.get_token();
        if (!resultAvailable_.wait(lock, token, [&] { return !results_.empty(); })) return false;
        auto result = std::move(results_.front());
        results_.pop_front();
        --outstanding_;
        lock.unlock();
        receiver_(result);
        lock.lock();
        return !token.stop_requested();
    }

    void work() {
        const auto token = cancellation_.get_token();
        while (!token.stop_requested()) {
            std::unique_lock lock(mutex_);
            if (!jobAvailable_.wait(lock, token, [&] { return !jobs_.empty(); })) return;
            auto path = std::move(jobs_.front());
            jobs_.pop_front();
            lock.unlock();
            ScanResult result;
            try {
                result = scanner_.scanFile(path, token);
            } catch (const std::exception&) {
                result = fileError(path, "Не удалось завершить проверку файла.");
            }
            lock.lock();
            results_.push_back(std::move(result));
            lock.unlock();
            resultAvailable_.notify_one();
        }
    }

    const Scanner& scanner_;
    Receiver receiver_;
    unsigned workerCount_;
    bool first_ = true;
    unsigned outstanding_ = 0;
    std::mutex mutex_;
    std::deque<fs::path> jobs_;
    std::deque<ScanResult> results_;
    std::condition_variable_any jobAvailable_, resultAvailable_;
    std::stop_source cancellation_;
    std::stop_callback<std::function<void()>> parentStop_;
    // Join threads before the condition variables and the queues are destroyed.
    std::vector<std::jthread> threads_;
};

} // namespace

Scanner::Scanner(SignatureEngine& signatures, std::vector<fs::path> exclusions, ScanOptions options)
    : signatures_(signatures), options_(std::move(options)) {
    if (options_.workers > 8 || options_.heuristicThreshold < 1) {
        throw std::invalid_argument("Некорректное число потоков или порог эвристики.");
    }
    for (const auto& entry : exclusions) {
        std::error_code ec;
        auto path = normalized(entry, ec);
        if (ec) {
            throw std::invalid_argument("Некорректный путь исключения.");
        }
        exclusions_.push_back(std::move(path));
    }
}

std::optional<ScanResult> Scanner::inspect(const fs::path& path, std::stop_token stop) const {
    if (options_.waitIfPaused) options_.waitIfPaused(stop);
    if (stop.stop_requested()) {
        return skipped(path, "Проверка прервана пользователем.");
    }
    for (const auto& excluded : exclusions_) {
        if (inside(path, excluded)) {
            return skipped(path, "Путь входит в список исключений.");
        }
    }

    if (auto issue = checkParents(path)) {
        return issue;
    }

    std::error_code ec;
#ifdef _WIN32
    if (isLink(path, ec)) {
        return skipped(path, "Пропущена точка повторной обработки.");
    }
    if (ec) {
        return fileError(path, "Не удалось получить атрибуты объекта.", ec);
    }
#endif
    const auto status = fs::symlink_status(path, ec);
    if (ec || !fs::exists(status)) {
        return fileError(path, "Объект недоступен.", ec);
    }
    if (fs::is_directory(status)) {
        return std::nullopt;
    }
    if (!fs::is_regular_file(status)) {
        return skipped(path, "Пропущена ссылка или специальный файл.");
    }

    RiskAssessment risk;
    ScanResult result{path, ScanStatus::Clean, {}, {}, {}, {}};
    FileChecks checks;
    checks.inspectHeader = [&](auto header) { risk = analyzeFile(path, header); };
    checks.inspectDigest = [&](const std::string& hash) {
        try {
            if (const auto signature = signatures_.lookup(hash)) {
                result.status = ScanStatus::Threat;
                result.threatName = signature->threatName;
                result.reason = "SHA-256 совпал с записью базы сигнатур.";
                result.code = "AV201";
                return;
            }
        } catch (const std::runtime_error&) {
            result.status = ScanStatus::Error;
            result.reason = "Ошибка чтения базы сигнатур.";
            result.code = "AV302";
            return;
        }
        if (options_.extraCheck) {
            try {
                if (auto threat = options_.extraCheck(path, stop)) {
                    result.status = ScanStatus::Threat;
                    result.threatName = std::move(*threat);
                    result.reason = "Обнаружение ClamAV.";
                    result.code = "AV201";
                    return;
                }
            } catch (const std::exception& error) {
                result.status = ScanStatus::Error;
                result.reason = std::string("Проверка ClamAV не завершена. ") + error.what();
                result.code = "AV303";
                return;
            }
        }
        result.heuristicScore = risk.score;
        if (risk.score >= options_.heuristicThreshold) {
            result.status = ScanStatus::Suspicious;
            result.code = "AV200";
        }
        result.reason = risk.reasons.empty() ? "Срабатываний нет." : std::move(risk.reasons);
    };
    try {
        result.sha256 = sha256File(path, stop, checks);
    } catch (const std::runtime_error& error) {
        if (stop.stop_requested()) return skipped(path, "Проверка прервана пользователем.");
        return fileError(path, error.what());
    }
    if (auto issue = checkParents(path)) return issue;
    return result;
}

ScanResult Scanner::scanFile(const fs::path& input, std::stop_token stop) const {
    std::error_code ec;
    auto path = normalized(input, ec);
    if (ec) {
        return fileError(input, "Некорректный путь.", ec);
    }
    if (auto result = inspect(path, stop)) {
        return *result;
    }
    return skipped(path, "Для каталога требуется рекурсивная проверка.");
}

ScanSummary Scanner::scan(const std::vector<fs::path>& paths,
                          std::function<void(const ScanResult&)> onResult,
                          std::stop_token stop) const {
    const auto started = std::chrono::steady_clock::now();
    ScanSummary summary;
    auto report = [&](const ScanResult& result) {
        switch (result.status) {
        case ScanStatus::Suspicious:
            ++summary.suspicious;
            ++summary.scanned;
            break;
        case ScanStatus::Threat:
            ++summary.threats;
            [[fallthrough]];
        case ScanStatus::Clean:   ++summary.scanned; break;
        case ScanStatus::Skipped: ++summary.skipped; break;
        case ScanStatus::Error:   ++summary.errors; break;
        }
        if (onResult) {
            onResult(result);
        }
    };

    // Remove overlapping roots without retaining every visited filename.
    std::vector<fs::path> pending;
    for (const auto& input : paths) {
        if (stop.stop_requested()) {
            break;
        }
        std::error_code ec;
        auto path = normalized(input, ec);
        if (ec) {
            report(fileError(input, "Некорректный путь.", ec));
            continue;
        }
        if (std::none_of(pending.begin(), pending.end(), [&](const auto& root) { return inside(path, root); })) {
            std::erase_if(pending, [&](const auto& root) { return inside(root, path); });
            pending.push_back(std::move(path));
        }
    }
    std::reverse(pending.begin(), pending.end());
    ScanQueue queue(*this, options_.workers, report, stop);
    while (!pending.empty() && !stop.stop_requested()) {
        auto path = std::move(pending.back());
        pending.pop_back();
        std::error_code ec;
        if (!fs::is_directory(fs::symlink_status(path, ec))) {
            queue.submit(path);
            continue;
        }
        if (auto result = inspect(path, stop)) {
            report(*result);
            continue;
        }
        fs::directory_iterator entry(path, ec), end;
        while (!ec && entry != end && !stop.stop_requested()) {
            if (options_.waitIfPaused) options_.waitIfPaused(stop);
            std::error_code childError;
            if (fs::is_directory(entry->symlink_status(childError))) {
                pending.push_back(entry->path());
            } else {
                queue.submit(entry->path());
            }
            entry.increment(ec);
        }
        if (ec) {
            report(fileError(path, "Не удалось прочитать каталог.", ec));
        }
    }
    queue.finish();
    summary.interrupted = stop.stop_requested();
    summary.durationSeconds = std::chrono::duration<double>(
        std::chrono::steady_clock::now() - started).count();
    return summary;
}

} // namespace stoma
