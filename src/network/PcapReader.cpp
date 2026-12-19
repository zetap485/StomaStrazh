#include "PcapReader.h"
#include "PacketAnalyzer.h"

#include <array>
#include <cstdint>
#include <fstream>
#include <vector>

namespace {
std::uint16_t read16(const std::uint8_t* b, bool little) {
    if (little) return static_cast<std::uint16_t>(b[0] | (b[1] << 8));
    return static_cast<std::uint16_t>((b[0] << 8) | b[1]);
}
std::uint32_t read32(const std::uint8_t* b, bool little) {
    if (little) return static_cast<std::uint32_t>(b[0]) |
        (static_cast<std::uint32_t>(b[1]) << 8) |
        (static_cast<std::uint32_t>(b[2]) << 16) |
        (static_cast<std::uint32_t>(b[3]) << 24);
    return (static_cast<std::uint32_t>(b[0]) << 24) |
        (static_cast<std::uint32_t>(b[1]) << 16) |
        (static_cast<std::uint32_t>(b[2]) << 8) | b[3];
}
} // namespace

bool PcapReader::read(const std::filesystem::path& filename, TrafficData& output,
                      std::string& error) const {
    output = {};
    error.clear();
    std::ifstream input(filename, std::ios::binary);
    if (!input) {
        error = "Не удалось открыть файл PCAP.";
        return false;
    }

    std::array<std::uint8_t, 24> global{};
    if (!input.read(reinterpret_cast<char*>(global.data()), global.size())) {
        error = "Слишком короткий заголовок PCAP.";
        return false;
    }
    bool little = false;
    bool nano = false;
    if (global[0] == 0xd4 && global[1] == 0xc3 && global[2] == 0xb2 && global[3] == 0xa1) little = true;
    else if (global[0] == 0xa1 && global[1] == 0xb2 && global[2] == 0xc3 && global[3] == 0xd4) little = false;
    else if (global[0] == 0x4d && global[1] == 0x3c && global[2] == 0xb2 && global[3] == 0xa1) {little = true; nano = true;}
    else if (global[0] == 0xa1 && global[1] == 0xb2 && global[2] == 0x3c && global[3] == 0x4d) {little = false; nano = true;}
    else {
        error = "Неизвестный формат: нужен классический .pcap, не .pcapng.";
        return false;
    }
    if (read16(global.data() + 4, little) != 2) {
        error = "Неизвестная версия PCAP.";
        return false;
    }
    const auto linkType = static_cast<int>(read32(global.data() + 20, little));
    if (linkType != 1 && linkType != 0 && linkType != 12 && linkType != 101) {
        error = "Тип канала PCAP не поддерживается (поддержаны Ethernet и raw/loopback IPv4).";
        return false;
    }

    PacketAnalyzer parser;
    constexpr std::size_t maxRecords = 30000;
    for (std::size_t i = 0; i < maxRecords; ++i) {
        std::array<std::uint8_t, 16> entry{};
        input.read(reinterpret_cast<char*>(entry.data()), entry.size());
        if (input.gcount() == 0 && input.eof()) return true;
        if (input.gcount() != static_cast<std::streamsize>(entry.size())) {
            error = "Оборван заголовок пакета в PCAP.";
            return false;
        }
        const auto sec = read32(entry.data(), little);
        const auto sub = read32(entry.data() + 4, little);
        const auto caplen = read32(entry.data() + 8, little);
        const auto length = read32(entry.data() + 12, little);
        if (caplen > 65535 || caplen > length || sub >= (nano ? 1000000000u : 1000000u)) {
            error = "Повреждён заголовок записи PCAP.";
            return false;
        }
        std::vector<std::uint8_t> bytes(caplen);
        if (caplen && !input.read(reinterpret_cast<char*>(bytes.data()), caplen)) {
            error = "Оборваны данные пакета в PCAP.";
            return false;
        }
        PacketInfo info;
        const double stamp = static_cast<double>(sec) +
            static_cast<double>(sub) / (nano ? 1000000000.0 : 1000000.0);
        const auto state = parser.parse(bytes, linkType, stamp, info);
        if (state == ParseStatus::Good) output.packets.push_back(std::move(info));
        else if (state == ParseStatus::Skipped) ++output.skippedPackets;
        else ++output.damagedPackets;
    }
    if (input.peek() == std::char_traits<char>::eof() && input.eof()) return true;
    error = "В файле более 30 000 пакетов. Выберите меньшую запись.";
    return false;
}
