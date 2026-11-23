#include "stoma/Profiles.hpp"

#include <algorithm>
#include <cstdlib>
#include <stdexcept>
#include <system_error>

#ifdef _WIN32
#include <windows.h>
#include <shlobj.h>
#endif

namespace stoma {
namespace fs = std::filesystem;
namespace {

#ifdef _WIN32
fs::path knownFolder(REFKNOWNFOLDERID id) {
    PWSTR value = nullptr;
    // Resolve redirected paths, but avoid even probing an implicit UNC share.
    HRESULT result = SHGetKnownFolderPath(id, KF_FLAG_DONT_VERIFY, nullptr, &value);
    fs::path path;
    if (SUCCEEDED(result) && value) {
        path = value;
    }
    CoTaskMemFree(value);
    return path;
}

fs::path temporaryDirectory() {
    std::wstring value(MAX_PATH + 1, L'\0');
    DWORD length = GetTempPathW(static_cast<DWORD>(value.size()), value.data());
    if (length >= value.size()) {
        value.resize(length + 1);
        length = GetTempPathW(static_cast<DWORD>(value.size()), value.data());
    }
    if (!length || length >= value.size()) {
        return {};
    }
    value.resize(length);
    return value;
}

bool localDirectory(const fs::path& path) {
    auto root = path.root_path();
    if (!path.is_absolute() || root.native().starts_with(L"\\\\")) {
        return false;
    }
    const UINT kind = GetDriveTypeW(root.c_str());
    if (kind != DRIVE_FIXED && kind != DRIVE_RAMDISK && kind != DRIVE_REMOVABLE) {
        return false;
    }
    // A local drive letter can still lead to a remote share through a junction.
    auto current = root;
    for (const auto& part : path.relative_path()) {
        current /= part;
        const DWORD flags = GetFileAttributesW(current.c_str());
        if (flags == INVALID_FILE_ATTRIBUTES || !(flags & FILE_ATTRIBUTE_DIRECTORY) ||
            (flags & FILE_ATTRIBUTE_REPARSE_POINT)) {
            return false;
        }
    }
    return true;
}
#else
bool localDirectory(const fs::path& path) {
    std::error_code error;
    return path.is_absolute() && fs::is_directory(fs::symlink_status(path, error));
}
#endif

} // namespace

std::vector<fs::path> quickRoots() {
    std::vector<fs::path> candidates;
#ifdef _WIN32
    candidates.push_back(knownFolder(FOLDERID_Downloads));
    candidates.push_back(knownFolder(FOLDERID_Desktop));
    candidates.push_back(temporaryDirectory());
#else
    if (const char* home = std::getenv("HOME"); home && *home) {
        candidates.push_back(fs::path(home) / "Downloads");
        candidates.push_back(fs::path(home) / "Desktop");
    }
    std::error_code error;
    auto temporary = fs::temp_directory_path(error);
    if (!error) {
        candidates.push_back(temporary);
    }
#endif

    std::vector<fs::path> roots;
    for (const auto& candidate : candidates) {
        auto path = candidate.lexically_normal();
        if (localDirectory(path) && std::find(roots.begin(), roots.end(), path) == roots.end()) {
            roots.push_back(path);
        }
    }
    return roots;
}

std::vector<fs::path> fullRoots() {
#ifdef _WIN32
    const DWORD drives = GetLogicalDrives();
    if (!drives) {
        throw std::runtime_error("Не удалось получить список локальных дисков.");
    }

    std::vector<fs::path> roots;
    for (unsigned i = 0; i < 26; ++i) {
        if (drives & (1u << i)) {
            std::wstring root = L"A:\\";
            root[0] = static_cast<wchar_t>(L'A' + i);
            if (GetDriveTypeW(root.c_str()) == DRIVE_FIXED) {
                roots.emplace_back(root);
            }
        }
    }
    return roots;
#else
    throw std::runtime_error("Автовыбор локальных дисков доступен в Windows. Укажите путь для выборочной проверки.");
#endif
}

} // namespace stoma
