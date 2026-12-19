#pragma once
#include "Common.h"

#include <filesystem>
#include <string>

// Читает обычный .pcap (не pcapng) без сторонних библиотек.
class PcapReader {
public:
    bool read(const std::filesystem::path& filename, TrafficData& output,
              std::string& error) const;
};
