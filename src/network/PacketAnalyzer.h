#pragma once
#include "Common.h"

#include <cstdint>
#include <string>
#include <vector>

// Разбор только заголовков Ethernet, IPv4, TCP и UDP.
// Никакие пакеты не выполняются и не отправляются обратно в сеть.
enum class ParseStatus { Good, Skipped, Damaged };

class PacketAnalyzer {
public:
    ParseStatus parse(const std::vector<std::uint8_t>& bytes,
                      int linkType, double timestamp,
                      PacketInfo& result) const;
};
