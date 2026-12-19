#include "HeuristicAnalyzer.h"

#include <algorithm>
#include <cmath>
#include <map>
#include <set>
#include <sstream>
#include <tuple>
#include <utility>
#include <vector>

namespace {
struct PortEvent {
    double time;
    std::uint16_t port;
};

bool hasPortSweep(std::vector<PortEvent> events, std::size_t minimum, double seconds,
                  std::size_t& count) {
    std::sort(events.begin(), events.end(), [](const auto& a, const auto& b) {return a.time < b.time;});
    std::map<std::uint16_t, std::size_t> ports;
    std::size_t left = 0;
    for (std::size_t right = 0; right < events.size(); ++right) {
        ++ports[events[right].port];
        while (events[right].time - events[left].time > seconds) {
            auto it = ports.find(events[left].port);
            if (--it->second == 0) ports.erase(it);
            ++left;
        }
        if (ports.size() >= minimum) {
            count = ports.size();
            return true;
        }
    }
    return false;
}

bool hasBurst(std::vector<double> times, std::size_t minimum, double seconds,
              std::size_t& count) {
    std::sort(times.begin(), times.end());
    std::size_t left = 0;
    for (std::size_t right = 0; right < times.size(); ++right) {
        while (times[right] - times[left] > seconds) ++left;
        if (right - left + 1 >= minimum) {
            count = right - left + 1;
            return true;
        }
    }
    return false;
}

bool hasPeriodicity(std::vector<double> times, double& interval) {
    if (times.size() < 5) return false;
    std::sort(times.begin(), times.end());
    // Сравниваем любые пять идущих подряд запросов, а не все подряд за сутки.
    for (std::size_t begin = 0; begin + 5 <= times.size(); ++begin) {
        const double average = (times[begin + 4] - times[begin]) / 4.0;
        if (average < 2.0 || average > 60.0) continue;
        bool regular = true;
        for (std::size_t i = begin + 1; i < begin + 5; ++i) {
            const double delta = times[i] - times[i - 1];
            if (std::abs(delta - average) > std::max(0.5, average * 0.20)) {
                regular = false;
                break;
            }
        }
        if (regular) {
            interval = average;
            return true;
        }
    }
    return false;
}
} // namespace

std::vector<Alert> HeuristicAnalyzer::check(const std::vector<PacketInfo>& packets) const {
    std::map<std::pair<std::string, std::string>, std::vector<PortEvent>> sweeps;
    std::map<std::string, std::vector<double>> dnsQueries;
    using Endpoint = std::tuple<std::string, std::string, std::uint16_t>;
    std::map<Endpoint, std::vector<double>> repeatedConnections;

    for (const auto& p : packets) {
        const bool synOnly = p.protocol == 6 && (p.tcpFlags & 0x02) != 0 && (p.tcpFlags & 0x10) == 0;
        if (synOnly) {
            sweeps[{p.sourceIp, p.destinationIp}].push_back({p.timeSeconds, p.destinationPort});
            repeatedConnections[{p.sourceIp, p.destinationIp, p.destinationPort}].push_back(p.timeSeconds);
        }
        if (p.protocol == 17 && p.destinationPort == 53) {
            dnsQueries[p.sourceIp].push_back(p.timeSeconds);
        }
    }

    std::vector<Alert> alerts;
    for (const auto& [hosts, events] : sweeps) {
        std::size_t ports = 0;
        if (hasPortSweep(events, 6, 15.0, ports)) {
            alerts.push_back({"Возможное сканирование портов",
                              hosts.first + " -> " + hosts.second + ": обращение к " +
                              std::to_string(ports) + " разным TCP-портам за 15 секунд.", 70});
        }
    }
    for (const auto& [source, times] : dnsQueries) {
        std::size_t count = 0;
        if (hasBurst(times, 8, 60.0, count)) {
            alerts.push_back({"Частые DNS-запросы",
                              "Узел " + source + " отправил " + std::to_string(count) +
                              " DNS-запросов за 60 секунд. Само по себе это не вирус.", 35});
        }
    }
    for (const auto& [endpoint, times] : repeatedConnections) {
        double interval = 0.0;
        if (hasPeriodicity(times, interval)) {
            std::ostringstream detail;
            detail << std::get<0>(endpoint) << " -> " << std::get<1>(endpoint)
                   << ':' << std::get<2>(endpoint)
                   << ": повторные TCP-подключения с интервалом примерно "
                   << interval << " с (возможная периодическая связь).";
            alerts.push_back({"Периодические соединения", detail.str(), 50});
        }
    }
    return alerts;
}
