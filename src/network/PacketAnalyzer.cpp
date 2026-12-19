#include "PacketAnalyzer.h"

#include <algorithm>
#include <sstream>

namespace {
std::uint16_t word(const std::vector<std::uint8_t>& b, std::size_t at) {
    return static_cast<std::uint16_t>((static_cast<unsigned>(b[at]) << 8) | b[at + 1]);
}

std::string ipv4(const std::vector<std::uint8_t>& b, std::size_t at) {
    std::ostringstream s;
    s << static_cast<unsigned>(b[at]) << '.'
      << static_cast<unsigned>(b[at + 1]) << '.'
      << static_cast<unsigned>(b[at + 2]) << '.'
      << static_cast<unsigned>(b[at + 3]);
    return s.str();
}
} // namespace

ParseStatus PacketAnalyzer::parse(const std::vector<std::uint8_t>& data,
                                  int linkType, double timestamp,
                                  PacketInfo& out) const {
    std::size_t ipOffset = 0;

    if (linkType == 1) { // Ethernet
        if (data.size() < 14) return ParseStatus::Damaged;
        auto etherType = word(data, 12);
        ipOffset = 14;
        if (etherType == 0x8100 || etherType == 0x88a8) { // один VLAN-тег
            if (data.size() < 18) return ParseStatus::Damaged;
            etherType = word(data, 16);
            ipOffset += 4;
        }
        if (etherType != 0x0800) return ParseStatus::Skipped; // не IPv4
    } else if (linkType == 0) { // DLT_NULL, в том числе Npcap Loopback
        if (data.size() < 4) return ParseStatus::Damaged;
        if (data[0] != 2 || data[1] != 0 || data[2] != 0 || data[3] != 0)
            return ParseStatus::Skipped; // семейство AF_INET = 2
        ipOffset = 4;
    } else if (linkType == 12 || linkType == 101) { // raw IPv4
        ipOffset = 0;
    } else {
        return ParseStatus::Skipped;
    }

    if (data.size() < ipOffset + 20) return ParseStatus::Damaged;
    if ((data[ipOffset] >> 4) != 4) return ParseStatus::Skipped;
    const std::size_t ipHeaderBytes = static_cast<std::size_t>(data[ipOffset] & 15u) * 4;
    if (ipHeaderBytes < 20 || data.size() < ipOffset + ipHeaderBytes)
        return ParseStatus::Damaged;
    const auto ipTotal = word(data, ipOffset + 2);
    if (ipTotal < ipHeaderBytes) return ParseStatus::Damaged;

    const auto proto = data[ipOffset + 9];
    if (proto != 6 && proto != 17) return ParseStatus::Skipped;

    // У последующих фрагментов IPv4 нет транспортного заголовка.
    if ((word(data, ipOffset + 6) & 0x1fff) != 0) return ParseStatus::Skipped;
    const std::size_t transport = ipOffset + ipHeaderBytes;
    const std::size_t minHeader = proto == 6 ? 20u : 8u;
    if (ipTotal < ipHeaderBytes + minHeader || data.size() < transport + minHeader)
        return ParseStatus::Damaged;
    std::size_t transportHeaderBytes = minHeader;
    if (proto == 6) {
        const std::size_t tcpHeaderBytes = static_cast<std::size_t>(data[transport + 12] >> 4) * 4;
        if (tcpHeaderBytes < 20 || ipTotal < ipHeaderBytes + tcpHeaderBytes ||
            data.size() < transport + tcpHeaderBytes)
            return ParseStatus::Damaged;
        transportHeaderBytes = tcpHeaderBytes;
    } else {
        const auto udpLength = word(data, transport + 4);
        if (udpLength < 8 || udpLength > ipTotal - ipHeaderBytes)
            return ParseStatus::Damaged;
    }

    PacketInfo packet;
    packet.timeSeconds = timestamp;
    packet.sourceIp = ipv4(data, ipOffset + 12);
    packet.destinationIp = ipv4(data, ipOffset + 16);
    packet.sourcePort = word(data, transport);
    packet.destinationPort = word(data, transport + 2);
    packet.protocol = proto;
    packet.tcpFlags = proto == 6 ? data[transport + 13] : 0;
    packet.sizeBytes = static_cast<std::uint32_t>(data.size());
    const auto headerEnd = transport + transportHeaderBytes;
    // Сохраняем только сетевые и транспортные заголовки (без payload).
    packet.headerPreview.assign(data.begin(), data.begin() + headerEnd);
    out = std::move(packet);
    return ParseStatus::Good;
}
