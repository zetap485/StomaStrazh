#include "stoma/Heuristics.hpp"

#include <algorithm>
#include <cstdint>
#include <initializer_list>
#include <string_view>

#ifdef _WIN32
#include <windows.h>
#endif

namespace stoma {
namespace fs = std::filesystem;

namespace {
using Bytes = std::span<const unsigned char>;

std::string lowerAscii(const fs::path& path) {
    const auto bytes = path.u8string();
    std::string result(bytes.begin(), bytes.end());
    for (auto& ch : result) {
        if (ch >= 'A' && ch <= 'Z') ch += 'a' - 'A';
    }
    return result;
}

bool oneOf(std::string_view value, std::initializer_list<std::string_view> expected) {
    return std::find(expected.begin(), expected.end(), value) != expected.end();
}

bool hasPeHeader(Bytes bytes) {
    if (bytes.size() < 64 || bytes[0] != 'M' || bytes[1] != 'Z') return false;
    const auto offset = std::uint32_t(bytes[60]) | (std::uint32_t(bytes[61]) << 8) |
                        (std::uint32_t(bytes[62]) << 16) | (std::uint32_t(bytes[63]) << 24);
    return offset >= 64 && offset <= bytes.size() - 4 &&
           bytes[offset] == 'P' && bytes[offset + 1] == 'E' &&
           bytes[offset + 2] == 0 && bytes[offset + 3] == 0;
}

bool isHidden(const fs::path& path) {
#ifdef _WIN32
    const auto attributes = GetFileAttributesW(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_HIDDEN);
#else
    return path.filename().native().starts_with('.');
#endif
}

bool inTemporaryDirectory(const fs::path& path) {
    for (const auto& directory : path.parent_path()) {
        if (oneOf(lowerAscii(directory), {"temp", "tmp"})) return true;
    }
    return false;
}
} // namespace

RiskAssessment analyzeFile(const fs::path& path, Bytes header) {
    RiskAssessment risk;
    auto add = [&](int points, std::string_view reason) {
        risk.score += points;
        if (!risk.reasons.empty()) risk.reasons += ", ";
        risk.reasons += reason;
    };
    const auto ext = lowerAscii(path.extension());
    const bool peExtension = oneOf(ext, {".exe", ".dll", ".scr", ".cpl", ".sys", ".ocx", ".com", ".efi", ".pyd"});
    const bool executable = peExtension || oneOf(ext, {".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".hta", ".wsf"});
    if (executable) {
        const auto stem = lowerAscii(path.stem().extension());
        if (oneOf(stem, {".pdf", ".doc", ".docx", ".txt", ".jpg", ".jpeg", ".png", ".xls",
                         ".xlsx", ".zip", ".rtf", ".dcm", ".pptx"})) {
            add(30, "двойное расширение документа и программы");
        }
        if (inTemporaryDirectory(path)) add(25, "исполняемый файл во временном каталоге");
        if (isHidden(path)) add(20, "скрытый исполняемый файл");
        if (oneOf(lowerAscii(path.filename()), {"invoice_copy.exe", "scan_urgent.scr"})) {
            add(15, "подозрительное имя файла");
        }
    }

    const bool pe = hasPeHeader(header);
    if (pe && !peExtension) {
        add(25, "сигнатура PE при нетипичном расширении");
        if (oneOf(ext, {".pdf", ".doc", ".docx", ".txt", ".jpg", ".jpeg", ".png", ".xls",
                        ".xlsx", ".zip", ".dcm", ".rtf", ".pptx"})) {
            add(25, "исполняемый файл под видом документа");
        }
    } else if (!pe && oneOf(ext, {".exe", ".dll", ".scr"})) {
        add(25, "расширение программы без заголовка PE");
    } else if (oneOf(ext, {".png", ".jpg", ".jpeg", ".dcm"}) && header.size() >= 4 &&
               ((header[0] == 'P' && header[1] == 'K' && header[2] == 3 && header[3] == 4) ||
                (header[0] == '%' && header[1] == 'P' && header[2] == 'D' && header[3] == 'F'))) {
        add(25, "заголовок архива или PDF вместо изображения");
    }
    return risk;
}

} // namespace stoma
