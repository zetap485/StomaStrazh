#include "stoma/HashService.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <memory>
#include <stdexcept>


#ifdef _WIN32
#include <windows.h>
#include <bcrypt.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <openssl/evp.h>
#endif

namespace stoma {
namespace {

using Digest = std::array<unsigned char, 32>;
constexpr std::size_t blockSize = 1024 * 1024;

void checkStop(std::stop_token stop) {
    if (stop.stop_requested()) {
        throw std::runtime_error("Проверка прервана пользователем.");
    }
}

[[noreturn]] void changedFile() {
    throw std::runtime_error("Файл изменился во время чтения. Повторите проверку.");
}

#ifdef _WIN32

struct CloseFile {
    void operator()(HANDLE handle) const { CloseHandle(handle); }
};

using FileHandle = std::unique_ptr<void, CloseFile>;

FileHandle openFile(const std::filesystem::path& path, DWORD access) {
    // Deny writes and deletion for the lifetime of the handle. A busy writer
    // produces a read error instead of a digest of two versions of the file.
    HANDLE handle = CreateFileW(path.c_str(), access, FILE_SHARE_READ, nullptr,
                                OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT |
                                FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        throw std::runtime_error("Не удалось открыть файл. Проверьте доступ и блокировку.");
    }
    return FileHandle(handle);
}

BY_HANDLE_FILE_INFORMATION metadata(HANDLE handle) {
    BY_HANDLE_FILE_INFORMATION info{};
    if (GetFileType(handle) != FILE_TYPE_DISK || !GetFileInformationByHandle(handle, &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) {
        throw std::runtime_error("Объект недоступен или не является обычным файлом.");
    }
    return info;
}

bool sameVersion(const BY_HANDLE_FILE_INFORMATION& a, const BY_HANDLE_FILE_INFORMATION& b) {
    return a.dwVolumeSerialNumber == b.dwVolumeSerialNumber &&
           a.nFileIndexHigh == b.nFileIndexHigh && a.nFileIndexLow == b.nFileIndexLow &&
           a.nFileSizeHigh == b.nFileSizeHigh && a.nFileSizeLow == b.nFileSizeLow &&
           CompareFileTime(&a.ftLastWriteTime, &b.ftLastWriteTime) == 0;
}

class InputFile {
public:
    explicit InputFile(const std::filesystem::path& path)
        : handle_(openFile(path, GENERIC_READ)), before_(metadata(handle_.get())) {}

    std::uint64_t size() const {
        return (static_cast<std::uint64_t>(before_.nFileSizeHigh) << 32) | before_.nFileSizeLow;
    }

    std::size_t read(unsigned char* buffer, std::size_t capacity) const {
        DWORD count{};
        if (!ReadFile(handle_.get(), buffer, static_cast<DWORD>(capacity), &count, nullptr)) {
            throw std::runtime_error("Ошибка чтения файла.");
        }
        return count;
    }

    void verify(const std::filesystem::path& path) const {
        auto current = openFile(path, FILE_READ_ATTRIBUTES);
        if (!sameVersion(before_, metadata(handle_.get())) ||
            !sameVersion(before_, metadata(current.get()))) {
            changedFile();
        }
    }

private:
    FileHandle handle_;
    BY_HANDLE_FILE_INFORMATION before_;
};

struct CloseProvider {
    void operator()(BCRYPT_ALG_HANDLE handle) const { BCryptCloseAlgorithmProvider(handle, 0); }
};
struct CloseHash {
    void operator()(BCRYPT_HASH_HANDLE handle) const { BCryptDestroyHash(handle); }
};

class Sha256 {
public:
    Sha256() {
        static thread_local auto provider = [] {
            BCRYPT_ALG_HANDLE handle{};
            if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&handle, BCRYPT_SHA256_ALGORITHM, nullptr, 0))) {
                throw std::runtime_error("Не удалось открыть поставщик SHA-256.");
            }
            return std::unique_ptr<void, CloseProvider>(handle);
        }();
        BCRYPT_HASH_HANDLE hash{};
        if (!BCRYPT_SUCCESS(BCryptCreateHash(provider.get(), &hash, nullptr, 0, nullptr, 0, 0))) {
            throw std::runtime_error("Не удалось начать вычисление SHA-256.");
        }
        hash_.reset(hash);
    }

    void update(unsigned char* bytes, std::size_t count) {
        if (!BCRYPT_SUCCESS(BCryptHashData(hash_.get(), bytes, static_cast<ULONG>(count), 0))) {
            throw std::runtime_error("Сбой вычисления SHA-256.");
        }
    }

    Digest finish() {
        Digest digest{};
        if (!BCRYPT_SUCCESS(BCryptFinishHash(hash_.get(), digest.data(), static_cast<ULONG>(digest.size()), 0))) {
            throw std::runtime_error("Не удалось получить SHA-256.");
        }
        return digest;
    }

private:
    std::unique_ptr<void, CloseHash> hash_;
};

#else

struct FileDescriptor {
    int fd;
    ~FileDescriptor() { if (fd >= 0) ::close(fd); }
    explicit FileDescriptor(int value) : fd(value) {}
    FileDescriptor(const FileDescriptor&) = delete;
    FileDescriptor& operator=(const FileDescriptor&) = delete;
};

bool sameVersion(const struct stat& a, const struct stat& b) {
#ifdef __APPLE__
    auto writeA = a.st_mtimespec, writeB = b.st_mtimespec;
    auto changeA = a.st_ctimespec, changeB = b.st_ctimespec;
#else
    auto writeA = a.st_mtim, writeB = b.st_mtim;
    auto changeA = a.st_ctim, changeB = b.st_ctim;
#endif
    return a.st_dev == b.st_dev && a.st_ino == b.st_ino && a.st_size == b.st_size &&
           writeA.tv_sec == writeB.tv_sec && writeA.tv_nsec == writeB.tv_nsec &&
           changeA.tv_sec == changeB.tv_sec && changeA.tv_nsec == changeB.tv_nsec;
}

class InputFile {
public:
    explicit InputFile(const std::filesystem::path& path)
        : file_(::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)) {
        if (file_.fd < 0) {
            throw std::runtime_error("Не удалось открыть файл для чтения.");
        }
        if (::fstat(file_.fd, &before_) != 0 || !S_ISREG(before_.st_mode)) {
            throw std::runtime_error("Объект недоступен или не является обычным файлом.");
        }
    }

    std::uint64_t size() const { return static_cast<std::uint64_t>(before_.st_size); }

    std::size_t read(unsigned char* buffer, std::size_t capacity) const {
        ssize_t count;
        do {
            count = ::read(file_.fd, buffer, capacity);
        } while (count < 0 && errno == EINTR);
        if (count < 0) {
            throw std::runtime_error("Ошибка чтения файла.");
        }
        return static_cast<std::size_t>(count);
    }

    void verify(const std::filesystem::path& path) const {
        struct stat after{}, named{};
        if (::fstat(file_.fd, &after) != 0 || ::lstat(path.c_str(), &named) != 0 ||
            !sameVersion(before_, after) || !sameVersion(before_, named)) {
            changedFile();
        }
    }

private:
    FileDescriptor file_;
    struct stat before_{};
};

class Sha256 {
public:
    Sha256() : context_(EVP_MD_CTX_new(), EVP_MD_CTX_free) {
        if (!context_ || EVP_DigestInit_ex(context_.get(), EVP_sha256(), nullptr) != 1) {
            throw std::runtime_error("Не удалось начать вычисление SHA-256.");
        }
    }

    void update(const unsigned char* bytes, std::size_t count) {
        if (EVP_DigestUpdate(context_.get(), bytes, count) != 1) {
            throw std::runtime_error("Сбой вычисления SHA-256.");
        }
    }

    Digest finish() {
        Digest digest{};
        unsigned int length{};
        if (EVP_DigestFinal_ex(context_.get(), digest.data(), &length) != 1 ||
            length != digest.size()) {
            throw std::runtime_error("Не удалось получить SHA-256.");
        }
        return digest;
    }

private:
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context_;
};

#endif

} // namespace

std::string sha256File(const std::filesystem::path& path, std::stop_token stop, const FileChecks& checks) {
    checkStop(stop);
    InputFile input(path);
    Sha256 hash;
    // Use the original size to bound work when a file grows during a scan.
    auto remaining = input.size();
    thread_local auto buffer = std::make_unique_for_overwrite<unsigned char[]>(blockSize);
    if (remaining == 0 && checks.inspectHeader) checks.inspectHeader({});
    bool firstBlock = true;
    while (remaining > 0) {
        checkStop(stop);
        const auto capacity = static_cast<std::size_t>(std::min<std::uint64_t>(remaining, blockSize));
        std::size_t count = 0;
        while (count < capacity) {
            const auto part = input.read(buffer.get() + count, capacity - count);
            if (part == 0) changedFile();
            count += part;
        }
        hash.update(buffer.get(), count);
        if (firstBlock && checks.inspectHeader) checks.inspectHeader({buffer.get(), count});
        firstBlock = false;
        remaining -= count;
    }
    unsigned char extra;
    if (input.read(&extra, 1) != 0) {
        changedFile();
    }
    checkStop(stop);
    constexpr char hex[] = "0123456789abcdef";
    std::string result;
    result.reserve(64);
    for (unsigned char byte : hash.finish()) {
        result.push_back(hex[byte >> 4]);
        result.push_back(hex[byte & 0x0f]);
    }
    if (checks.inspectDigest) checks.inspectDigest(result);
    input.verify(path);
    checkStop(stop);
    return result;
}

} // namespace stoma
