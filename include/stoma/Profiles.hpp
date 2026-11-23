#pragma once

#include <filesystem>
#include <vector>

namespace stoma {

// Existing local Downloads, Desktop and temporary directories for this user.
std::vector<std::filesystem::path> quickRoots();

// Fixed Windows drives. Other systems require an explicitly selected path.
std::vector<std::filesystem::path> fullRoots();

} // namespace stoma
