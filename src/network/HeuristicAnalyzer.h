#pragma once
#include "Common.h"

// Простые учебные правила. Сигнал "подозрение" НЕ означает доказанное заражение.
class HeuristicAnalyzer {
public:
    std::vector<Alert> check(const std::vector<PacketInfo>& packets) const;
};
