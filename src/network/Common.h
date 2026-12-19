#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

// Общие структуры для учебного анализатора сетевого трафика.
// Здесь нет кода перехвата: только описание одного пакета и результатов.

struct PacketInfo {
    double timeSeconds = 0.0;
    std::string sourceIp;
    std::string destinationIp;
    std::uint16_t sourcePort = 0;
    std::uint16_t destinationPort = 0;
    std::uint8_t protocol = 0; // 6 = TCP, 17 = UDP
    std::uint8_t tcpFlags = 0;
    std::uint32_t sizeBytes = 0;
    std::vector<std::uint8_t> headerPreview; // не больше 64 байт ЗАГОЛОВКОВ без payload
};

inline std::string protocolName(std::uint8_t protocol) {
    if (protocol == 6) return "TCP";
    if (protocol == 17) return "UDP";
    return "ДРУГОЙ";
}

struct TrafficData {
    std::vector<PacketInfo> packets;
    std::size_t skippedPackets = 0; // например, ARP, IPv6
    std::size_t damagedPackets = 0; // некорректная длина заголовка
};

struct Alert {
    std::string title;
    std::string details;
    int points = 0; // учебная оценка, не вероятность заражения
};
