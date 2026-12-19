#pragma once
#include "Common.h"

#include <cstdint>
#include <string>
#include <vector>

struct FlowInfo {
    std::string sourceIp;
    std::string destinationIp;
    std::uint16_t sourcePort = 0;
    std::uint16_t destinationPort = 0;
    std::uint8_t protocol = 0;
    std::size_t packets = 0;
    std::uint64_t bytes = 0;
    double firstSeen = 0;
    double lastSeen = 0;
};

// Один поток: 5 признаков (IP-источник, порт, IP-назначение, порт, протокол).
// Встречный трафик учитывается отдельным потоком (упрощение).
class FlowAnalyzer {
public:
    std::vector<FlowInfo> build(const std::vector<PacketInfo>& packets) const;
};
