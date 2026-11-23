#include "stoma/Scanner.hpp"

#include "stoma/HashService.hpp"
#include "stoma/SignatureEngine.hpp"

#include <algorithm>
#include <chrono>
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

} // namespace

Scanner::Scanner(SignatureEngine& signatures, std::vector<fs::path> exclusions)
    : signatures_(signatures) {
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

    std::string hash;
    try {
        hash = sha256File(path, stop);
    } catch (const std::runtime_error& error) {
        if (stop.stop_requested()) {
            return skipped(path, "Проверка прервана пользователем.");
        }
        return fileError(path, error.what());
    }

    if (auto issue = checkParents(path)) {
        return issue;
    }
    try {
        auto signature = signatures_.lookup(hash);
        if (signature) {
            return ScanResult{path, ScanStatus::Threat, std::move(hash), signature->threatName,
                              "SHA-256 совпал с записью базы сигнатур.", "AV201"};
        }
        return ScanResult{path, ScanStatus::Clean, std::move(hash), {},
                          "Совпадений в базе сигнатур нет.", {}};
    } catch (const std::runtime_error&) {
        return ScanResult{path, ScanStatus::Error, std::move(hash), {},
                          "Ошибка чтения базы сигнатур.", "AV302"};
    }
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
    while (!pending.empty() && !stop.stop_requested()) {
        auto path = std::move(pending.back());
        pending.pop_back();
        if (auto result = inspect(path, stop)) {
            report(*result);
            continue;
        }
        std::error_code ec;
        fs::directory_iterator entry(path, ec), end;
        while (!ec && entry != end && !stop.stop_requested()) {
            const auto child = entry->path();
            if (auto result = inspect(child, stop)) {
                report(*result);
            } else {
                pending.push_back(child);
            }
            entry.increment(ec);
        }
        if (ec) {
            report(fileError(path, "Не удалось прочитать каталог.", ec));
        }
    }
    summary.interrupted = stop.stop_requested();
    summary.durationSeconds = std::chrono::duration<double>(
        std::chrono::steady_clock::now() - started).count();
    return summary;
}

} // namespace stoma
