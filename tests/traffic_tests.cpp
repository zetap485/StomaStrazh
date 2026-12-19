#include "FlowAnalyzer.h"
#include "PcapReader.h"
#include "HeuristicAnalyzer.h"

int main(int argc, char** argv) {
    if (argc != 3) return 1;
    TrafficData traffic;
    std::string error;
    PcapReader reader;
    if (!reader.read(argv[1], traffic, error) || traffic.packets.size() != 27 ||
        traffic.skippedPackets != 1 || traffic.damagedPackets != 0) return 2;
    if (FlowAnalyzer{}.build(traffic.packets).size() != 24) return 3;
    if (HeuristicAnalyzer{}.check(traffic.packets).size() != 3) return 4;
    if (reader.read(argv[2], traffic, error) || error.empty()) return 5;
    return 0;
}
