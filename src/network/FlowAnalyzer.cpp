#include "FlowAnalyzer.h"

#include <algorithm>
#include <limits>
#include <map>
#include <tuple>

std::vector<FlowInfo> FlowAnalyzer::build(const std::vector<PacketInfo>& packets) const {
    using Key = std::tuple<std::string, std::uint16_t, std::string, std::uint16_t, std::uint8_t>;
    std::map<Key, FlowInfo> grouped;
    for (const auto& packet : packets) {
        const Key key{packet.sourceIp, packet.sourcePort, packet.destinationIp,
                      packet.destinationPort, packet.protocol};
        auto& flow = grouped[key];
        if (flow.packets == 0) {
            flow.sourceIp = packet.sourceIp;
            flow.destinationIp = packet.destinationIp;
            flow.sourcePort = packet.sourcePort;
            flow.destinationPort = packet.destinationPort;
            flow.protocol = packet.protocol;
            flow.firstSeen = packet.timeSeconds;
            flow.lastSeen = packet.timeSeconds;
        }
        ++flow.packets;
        flow.bytes += packet.sizeBytes;
        flow.firstSeen = std::min(flow.firstSeen, packet.timeSeconds);
        flow.lastSeen = std::max(flow.lastSeen, packet.timeSeconds);
    }
    std::vector<FlowInfo> result;
    for (const auto& [key, flow] : grouped) result.push_back(flow);
    std::sort(result.begin(), result.end(), [](const auto& a, const auto& b) {
        if (a.packets != b.packets) return a.packets > b.packets;
        return a.bytes > b.bytes;
    });
    return result;
}
