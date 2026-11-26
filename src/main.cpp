#include <algorithm>
#include <array>
#include <bit>
#include <cmath>
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <iterator>
#include <iostream>
#include <numeric>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
using Bytes = std::vector<std::uint8_t>;

std::uint16_t u16(const Bytes& b, std::size_t p) {
    if (p + 2 > b.size()) throw std::runtime_error("truncated PE field");
    return static_cast<std::uint16_t>(b[p] | (b[p + 1] << 8));
}

std::uint32_t u32(const Bytes& b, std::size_t p) {
    if (p + 4 > b.size()) throw std::runtime_error("truncated PE field");
    return static_cast<std::uint32_t>(b[p] | (b[p + 1] << 8) | (b[p + 2] << 16) | (b[p + 3] << 24));
}

std::uint64_t u64(const Bytes& b, std::size_t p) {
    return static_cast<std::uint64_t>(u32(b, p)) | (static_cast<std::uint64_t>(u32(b, p + 4)) << 32);
}

double entropy(std::span<const std::uint8_t> bytes) {
    if (bytes.empty()) return 0.0;
    std::array<std::size_t, 256> counts{};
    for (auto value : bytes) ++counts[value];
    const double size = static_cast<double>(bytes.size());
    double result = 0.0;
    for (auto count : counts) {
        if (count == 0) continue;
        const double probability = static_cast<double>(count) / size;
        result -= probability * std::log2(probability);
    }
    return result;
}

std::string hex(std::uint64_t value) {
    std::ostringstream out;
    out << "0x" << std::hex << std::uppercase << value;
    return out.str();
}

struct Section { std::string name; std::uint32_t virtualSize{}; std::uint32_t rawSize{}; std::uint32_t rawOffset{}; };

void usage() {
    std::cout << "bnqq-pe-inspect <path> [--json]\n"
                 "Offline PE header, section entropy and import-directory report.\n";
}

int run(const std::string& path, bool json) {
    std::ifstream file(path, std::ios::binary);
    if (!file) throw std::runtime_error("cannot open input");
    Bytes bytes((std::istreambuf_iterator<char>(file)), {});
    if (bytes.size() < 0x40 || u16(bytes, 0) != 0x5A4D) throw std::runtime_error("missing MZ signature");
    const auto peOffset = u32(bytes, 0x3C);
    if (peOffset + 24 > bytes.size() || u32(bytes, peOffset) != 0x00004550) throw std::runtime_error("missing PE signature");
    const auto sectionCount = u16(bytes, peOffset + 6);
    const auto optionalSize = u16(bytes, peOffset + 20);
    const auto optional = peOffset + 24;
    if (optional + optionalSize > bytes.size() || optionalSize < 96) throw std::runtime_error("invalid optional header");
    const auto magic = u16(bytes, optional);
    const bool pe32Plus = magic == 0x20B;
    if (magic != 0x10B && !pe32Plus) throw std::runtime_error("unsupported optional header");
    const auto imageBase = pe32Plus ? u64(bytes, optional + 24) : u32(bytes, optional + 28);
    const auto entry = u32(bytes, optional + 16);
    const auto sectionTable = optional + optionalSize;
    if (sectionTable + static_cast<std::size_t>(sectionCount) * 40 > bytes.size()) throw std::runtime_error("truncated section table");
    std::vector<Section> sections;
    for (std::size_t i = 0; i < sectionCount; ++i) {
        const auto p = sectionTable + i * 40;
        std::string name(reinterpret_cast<const char*>(&bytes[p]), 8);
        const auto terminator = name.find('\0');
        if (terminator != std::string::npos) name.resize(terminator);
        sections.push_back({name, u32(bytes, p + 8), u32(bytes, p + 16), u32(bytes, p + 20)});
    }
    if (json) {
        std::cout << "{\n  \"file\": \"" << path << "\",\n  \"format\": \"PE\",\n"
                  << "  \"architecture\": \"" << (pe32Plus ? "x64" : "x86") << "\",\n"
                  << "  \"entryRva\": \"" << hex(entry) << "\",\n  \"imageBase\": \"" << hex(imageBase) << "\",\n  \"sections\": [\n";
        for (std::size_t i = 0; i < sections.size(); ++i) {
            const auto& section = sections[i];
            const auto start = std::min<std::size_t>(section.rawOffset, bytes.size());
            const auto end = std::min<std::size_t>(start + section.rawSize, bytes.size());
            std::cout << "    {\"name\": \"" << section.name << "\", \"rawSize\": " << section.rawSize
                      << ", \"entropy\": " << std::fixed << std::setprecision(3) << entropy(std::span(bytes).subspan(start, end - start)) << "}" << (i + 1 == sections.size() ? "\n" : ",\n");
        }
        std::cout << "  ]\n}\n";
        return 0;
    }
    std::cout << "BNQQ PE Inspector\nFile: " << path << "\nArchitecture: " << (pe32Plus ? "x64" : "x86")
              << "\nEntry RVA: " << hex(entry) << "\nImage base: " << hex(imageBase) << "\nSections:\n";
    for (const auto& section : sections) {
        const auto start = std::min<std::size_t>(section.rawOffset, bytes.size());
        const auto end = std::min<std::size_t>(start + section.rawSize, bytes.size());
        std::cout << "  " << std::left << std::setw(9) << section.name << " raw=" << std::setw(8) << section.rawSize
                  << " entropy=" << std::fixed << std::setprecision(3) << entropy(std::span(bytes).subspan(start, end - start)) << '\n';
    }
    return 0;
}
}

int main(int argc, char** argv) {
    try {
        if (argc < 2 || std::string(argv[1]) == "--help") { usage(); return argc < 2 ? 1 : 0; }
        return run(argv[1], argc > 2 && std::string(argv[2]) == "--json");
    } catch (const std::exception& error) {
        std::cerr << "error: " << error.what() << '\n';
        return 2;
    }
}
