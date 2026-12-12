// Property-area hole scan.

#include "../include/detector_types.h"
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdlib.h>
#include <string>
#include <vector>
#include <unordered_set>
#include <sys/system_properties.h>

namespace prop_area_scan {

constexpr const char* kDirTag  = "/dev/__properties__/";
constexpr uint32_t    kMagic   = 0x504f5250u;
constexpr uint32_t    kVersion = 0xfc6ed0abu;
constexpr uint32_t    kLongFlag = 1u << 16;
constexpr size_t      kAlign    = 4;
constexpr size_t      kBackup   = PROP_VALUE_MAX;
constexpr size_t      kLongOffsetPos = 56;

struct AreaHeader { uint32_t bytes_used, serial, magic, version, reserved[28]; };
struct TrieNode   { uint32_t namelen, prop, left, right, children; };
struct PropRecord { uint32_t serial; char value[PROP_VALUE_MAX]; };

inline size_t alignUp(size_t v) { return (v + (kAlign - 1)) & ~(kAlign - 1); }
inline bool fits(size_t off, size_t need, size_t used) { return off <= used && used - off >= need; }

struct HoleInfo {
    size_t offset;
    size_t length;
    std::string name;
};

struct AreaScan {
    long holes;
    std::vector<HoleInfo> items;
    AreaScan() : holes(-1) {}
};

struct AllocSpan {
    size_t start;
    size_t end;
    std::string name;
};

static std::string join_prop_name(const std::string& prefix, const char* seg,
                                  size_t len) {
    if (len == 0) return std::string();
    for (size_t i = 0; i < len; ++i) {
        unsigned char ch = static_cast<unsigned char>(seg[i]);
        if (ch < 0x21 || ch > 0x7e) return std::string();
    }
    std::string own(seg, len);
    if (prefix.empty()) return own;
    return prefix + "." + own;
}

AreaScan holesInArea(const uint8_t* data, size_t used) {
    AreaScan out;
    std::vector<uint8_t> live(used, 0);
    std::vector<AllocSpan> spans;
    auto mark = [&](uint32_t off, size_t size, const std::string& name) -> bool {
        if (size == 0) return true;
        if (off % kAlign || size % kAlign) return false;
        if (off > used || size > used - off) return false;
        std::fill(live.begin() + off, live.begin() + off + size, 1);
        AllocSpan span;
        span.start = off;
        span.end = off + size;
        span.name = name;
        spans.push_back(std::move(span));
        return true;
    };
    auto cstrlen = [&](uint32_t off) -> long {
        if (off >= used) return -1;
        const void* z = memchr(data + off, 0, used - off);
        return z ? static_cast<long>(static_cast<const uint8_t*>(z) - (data + off)) : -1;
    };

    if (!fits(0, sizeof(TrieNode), used)) return AreaScan();
    const auto* root = reinterpret_cast<const TrieNode*>(data);
    if (root->namelen != 0) return AreaScan();
    if (!mark(0, sizeof(TrieNode), std::string()) ||
        !mark(sizeof(TrieNode), kBackup, std::string())) return AreaScan();

    struct NodeRef { uint32_t off; std::string prefix; };
    struct PropRef { uint32_t off; std::string name; };
    std::unordered_set<uint32_t> seenNode, seenProp;
    std::vector<NodeRef> nstack;
    std::vector<PropRef> pstack;
    auto pushNode = [&](uint32_t o, const std::string& prefix) {
        if (o && seenNode.insert(o).second) {
            NodeRef r;
            r.off = o;
            r.prefix = prefix;
            nstack.push_back(std::move(r));
        }
    };
    auto pushProp = [&](uint32_t o, const std::string& name) {
        if (o && seenProp.insert(o).second) {
            PropRef r;
            r.off = o;
            r.name = name;
            pstack.push_back(std::move(r));
        }
    };
    pushNode(root->left, std::string());
    pushNode(root->right, std::string());
    pushNode(root->children, std::string());
    pushProp(root->prop, std::string());

    while (!nstack.empty()) {
        NodeRef ref = std::move(nstack.back());
        nstack.pop_back();
        uint32_t off = ref.off;
        if (!fits(off, sizeof(TrieNode), used)) return AreaScan();
        const auto* n = reinterpret_cast<const TrieNode*>(data + off);
        long nl = cstrlen(off + sizeof(TrieNode));
        if (nl < 0 || static_cast<uint32_t>(nl) != n->namelen) return AreaScan();
        std::string full = join_prop_name(
            ref.prefix,
            reinterpret_cast<const char*>(data + off + sizeof(TrieNode)),
            static_cast<size_t>(nl));
        if (full.empty()) return AreaScan();
        if (!mark(off, alignUp(sizeof(TrieNode) + n->namelen + 1), full))
            return AreaScan();
        pushNode(n->left, ref.prefix);
        pushNode(n->right, ref.prefix);
        pushNode(n->children, full);
        pushProp(n->prop, full);
    }
    while (!pstack.empty()) {
        PropRef ref = std::move(pstack.back());
        pstack.pop_back();
        uint32_t off = ref.off;
        if (!fits(off, sizeof(PropRecord), used)) return AreaScan();
        const auto* pr = reinterpret_cast<const PropRecord*>(data + off);
        long nl = cstrlen(off + sizeof(PropRecord));
        if (nl < 0) return AreaScan();
        if (!mark(off, alignUp(sizeof(PropRecord) + nl + 1), ref.name))
            return AreaScan();
        if (pr->serial & kLongFlag) {
            uint32_t rel; memcpy(&rel, pr->value + kLongOffsetPos, sizeof(rel));
            if (rel < sizeof(PropRecord)) return AreaScan();
            uint32_t lo = off + rel;
            if (lo >= used) return AreaScan();
            long vl = cstrlen(lo);
            if (vl < 0 || !mark(lo, alignUp(vl + 1), ref.name)) return AreaScan();
        }
    }

    long holes = 0;
    for (size_t i = 0; i < used; ) {
        if (live[i]) { ++i; continue; }
        size_t start = i;
        while (i < used && !live[i]) ++i;
        size_t len = i - start;
        if (start % kAlign || len < kAlign || len % kAlign) return AreaScan();
        ++holes;

        const AllocSpan* prev = nullptr;
        const AllocSpan* next = nullptr;
        for (const auto& s : spans) {
            if (s.end <= start && (prev == nullptr || s.end > prev->end))
                prev = &s;
            if (s.start >= start + len && (next == nullptr || s.start < next->start))
                next = &s;
        }
        std::string owner;
        if (prev != nullptr && prev->end == start && !prev->name.empty())
            owner = prev->name;
        else if (next != nullptr && next->start == start + len && !next->name.empty())
            owner = next->name;
        else if (prev != nullptr)
            owner = prev->name;
        else if (next != nullptr)
            owner = next->name;

        HoleInfo h;
        h.offset = start;
        h.length = len;
        h.name = owner;
        out.items.push_back(std::move(h));
    }
    out.holes = holes;
    return out;
}

struct ScanResult {
    int contexts = 0;
    long totalHoles = 0;
    std::vector<std::string> perCtx;
    std::vector<std::string> holeNames;
};

ScanResult scan() {
    ScanResult out;

    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return out;
    std::string maps;
    char buf[4096];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) maps.append(buf, n);
    fclose(f);
    if (maps.empty()) return out;

    std::unordered_set<std::string> seenCtx;

    size_t pos = 0;
    while (pos < maps.size()) {
        size_t eol = maps.find('\n', pos);
        if (eol == std::string::npos) eol = maps.size();
        std::string line = maps.substr(pos, eol - pos);
        pos = eol + 1;

        size_t tag = line.find(kDirTag);
        if (tag == std::string::npos) continue;

        unsigned long long start64 = 0, end64 = 0;
        char perms[8] = {};
        char path[512] = {};
        int fields = sscanf(line.c_str(), "%llx-%llx %7s %*x %*x:%*x %*u %511s",
                            &start64, &end64, perms, path);
        if (fields < 3 || perms[0] != 'r') continue;

        std::string full_path(path);
        size_t path_tag = full_path.find(kDirTag);
        if (path_tag == std::string::npos) continue;
        std::string ctx = full_path.substr(path_tag + strlen(kDirTag));
        if (ctx.empty()) continue;
        if (ctx == "properties_serial" || ctx == "property_info") continue;
        if (!seenCtx.insert(ctx).second) continue;

        unsigned long start = static_cast<unsigned long>(start64);
        unsigned long end   = static_cast<unsigned long>(end64);
        if (end <= start) continue;
        size_t region = static_cast<size_t>(end - start);
        if (region < sizeof(AreaHeader)) continue;

        const auto* h = reinterpret_cast<const AreaHeader*>(static_cast<uintptr_t>(start));
        size_t dataMax = region - sizeof(AreaHeader);
        if (h->magic != kMagic || h->version != kVersion ||
            h->bytes_used > dataMax || h->bytes_used < sizeof(TrieNode) + kBackup) {
            continue;
        }
        AreaScan area = holesInArea(
            reinterpret_cast<const uint8_t*>(h) + sizeof(AreaHeader),
            h->bytes_used);
        if (area.holes < 0) continue;
        ++out.contexts;
        if (area.holes == 0) continue;

        out.totalHoles += area.holes;

        std::vector<std::string> names;
        for (const auto& hole : area.items) {
            if (hole.name.empty()) continue;
            bool dup = false;
            for (const auto& seen : names) {
                if (seen == hole.name) { dup = true; break; }
            }
            if (!dup) names.push_back(hole.name);
        }

        std::string entry = ctx + ": holes=" + std::to_string(area.holes);
        if (!names.empty()) {
            entry += " near ";
            for (size_t i = 0; i < names.size() && i < 3; ++i) {
                if (i > 0) entry += ", ";
                entry += names[i];
            }
            if (names.size() > 3) entry += ", ...";
        }
        out.perCtx.push_back(entry);

        for (const auto& name : names) {
            if (out.holeNames.size() >= 8) break;
            bool dup = false;
            for (const auto& seen : out.holeNames) {
                if (seen == name) { dup = true; break; }
            }
            if (!dup) out.holeNames.push_back(name);
        }
    }
    return out;
}

}

CheckResult check_prop_area_holes() {
    CheckResult result;
    result.id = "prop_area_holes";
    result.status = CheckStatus::PASS;

    auto r = prop_area_scan::scan();
    if (r.contexts == 0) {
        result.detail = "Property areas not visible from this process";
        return result;
    }
    if (r.totalHoles == 0) {
        result.detail = "Property areas intact (" + std::to_string(r.contexts) +
                        " contexts, 0 holes)";
        return result;
    }
    result.status = CheckStatus::FAIL;
    result.detail = "Prop Holes detected:";
    if (!r.holeNames.empty()) {
        result.found_items = std::move(r.holeNames);
    } else {
        result.found_items = std::move(r.perCtx);
    }
    return result;
}
