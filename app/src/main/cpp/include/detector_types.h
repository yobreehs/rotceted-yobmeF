// CheckResult types shared by all native checks.

#pragma once
#include <string>
#include <vector>

enum class CheckStatus {
    PASS,
    FAIL,
    WARN,
    SKIP
};

struct CheckResult {
    std::string id;
    CheckStatus status;
    std::string detail;
    std::vector<std::string> found_items;
};
