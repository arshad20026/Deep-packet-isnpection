#include "dpi_engine.hpp"

#include <chrono>
#include <fstream>
#include <iostream>
#include <regex>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace {

std::string slurp_file(const std::string& path) {
    std::ifstream in(path);
    if (!in.is_open()) {
        return {};
    }
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

uint64_t extract_uint(const std::string& text, const std::string& key, uint64_t fallback) {
    std::regex r("\"" + key + "\"\\s*:\\s*(\\d+)");
    std::smatch m;
    if (std::regex_search(text, m, r) && m.size() > 1) {
        return std::stoull(m[1].str());
    }
    return fallback;
}

bool extract_bool(const std::string& text, const std::string& key, bool fallback) {
    std::regex r("\"" + key + "\"\\s*:\\s*(true|false)");
    std::smatch m;
    if (std::regex_search(text, m, r) && m.size() > 1) {
        return m[1].str() == "true";
    }
    return fallback;
}

std::vector<std::string> extract_string_array(const std::string& text, const std::string& key) {
    std::vector<std::string> out;
    std::regex block_r("\"" + key + "\"\\s*:\\s*\\[([\\s\\S]*?)\\]");
    std::smatch block_m;
    if (!std::regex_search(text, block_m, block_r) || block_m.size() < 2) {
        return out;
    }
    std::string block = block_m[1].str();
    std::regex s_r("\"([^\"]+)\"");
    for (std::sregex_iterator it(block.begin(), block.end(), s_r), end; it != end; ++it) {
        out.push_back((*it)[1].str());
    }
    return out;
}

bool apply_config_file(const std::string& path, dpi::EngineConfig& cfg) {
    const std::string text = slurp_file(path);
    if (text.empty()) {
        return false;
    }

    auto ips = extract_string_array(text, "blacklisted_ips");
    if (!ips.empty()) {
        cfg.blacklisted_ips.clear();
        for (const auto& ip : ips) {
            uint32_t v = dpi::ip_from_string(ip);
            if (v != 0) {
                cfg.blacklisted_ips.insert(v);
            }
        }
    }

    auto blocked = extract_string_array(text, "blocked_sni_substrings");
    if (!blocked.empty()) {
        cfg.blocked_sni_substrings = std::move(blocked);
    }

    cfg.throttle_drop_threshold_packets =
        extract_uint(text, "throttle_drop_threshold_packets", cfg.throttle_drop_threshold_packets);
    cfg.throttle_delay_ms = static_cast<uint32_t>(extract_uint(text, "throttle_delay_ms", cfg.throttle_delay_ms));
    cfg.flow_idle_timeout_us = extract_uint(text, "flow_idle_timeout_us", cfg.flow_idle_timeout_us);
    cfg.flow_eviction_check_interval =
        static_cast<std::size_t>(extract_uint(text, "flow_eviction_check_interval", cfg.flow_eviction_check_interval));
    cfg.throttle_with_delay = extract_bool(text, "throttle_with_delay", cfg.throttle_with_delay);
    cfg.enable_logging = extract_bool(text, "enable_logging", cfg.enable_logging);
    return true;
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr
            << "Usage:\n"
            << "  dpi <pcap_file> [--json <report.json>] [--config <rules.json>] [--benchmark] [--log]\n"
            << "  dpi --live <interface> [--max-packets N] [--json <report.json>] [--config <rules.json>] [--benchmark] [--log]\n"
            << "  dpi --list-interfaces\n";
        return 1;
    }

    std::string json_out;
    std::string config_path;
    std::string pcap_path;
    std::string interface_name;
    bool live_mode = false;
    bool benchmark = false;
    int max_packets = 50000;
    bool force_log = false;
    bool list_interfaces = false;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--json" && i + 1 < argc) {
            json_out = argv[++i];
        } else if (arg == "--config" && i + 1 < argc) {
            config_path = argv[++i];
        } else if (arg == "--live" && i + 1 < argc) {
            live_mode = true;
            interface_name = argv[++i];
        } else if (arg == "--max-packets" && i + 1 < argc) {
            max_packets = std::stoi(argv[++i]);
        } else if (arg == "--benchmark") {
            benchmark = true;
        } else if (arg == "--log") {
            force_log = true;
        } else if (arg == "--list-interfaces") {
            list_interfaces = true;
        } else if (!arg.empty() && arg[0] != '-') {
            pcap_path = arg;
        } else {
            std::cerr << "Unknown or incomplete option: " << arg << "\n";
            return 1;
        }
    }

    if (list_interfaces) {
        char errbuf[PCAP_ERRBUF_SIZE] {};
        pcap_if_t* alldevs = nullptr;
        if (pcap_findalldevs(&alldevs, errbuf) != 0 || alldevs == nullptr) {
            std::cerr << "Failed to enumerate interfaces: " << errbuf << "\n";
            return 1;
        }
        std::cout << "Available interfaces:\n";
        int idx = 1;
        for (pcap_if_t* d = alldevs; d != nullptr; d = d->next) {
            std::cout << "  [" << idx++ << "] " << (d->name ? d->name : "(unknown)");
            if (d->description && std::string(d->description).size() > 0) {
                std::cout << " - " << d->description;
            }
            std::cout << "\n";
        }
        pcap_freealldevs(alldevs);
        return 0;
    }

    if (!live_mode && pcap_path.empty()) {
        std::cerr << "Missing pcap file path.\n";
        return 1;
    }
    if (live_mode && interface_name.empty()) {
        std::cerr << "Missing interface name for --live.\n";
        return 1;
    }

    dpi::EngineConfig cfg;
    cfg.blacklisted_ips.insert(dpi::ip_from_string("10.0.0.66"));
    cfg.blacklisted_ips.insert(dpi::ip_from_string("192.168.1.250"));
    cfg.blocked_sni_substrings = {"youtube.com", "doubleclick.net"};
    cfg.throttle_drop_threshold_packets = 500;
    cfg.enable_logging = force_log;

    if (!config_path.empty() && !apply_config_file(config_path, cfg)) {
        std::cerr << "Failed to read config file: " << config_path << "\n";
        return 1;
    }

    const auto t0 = std::chrono::steady_clock::now();
    dpi::DPIEngine engine(cfg);
    bool ok = false;
    if (live_mode) {
        ok = engine.run_on_interface(interface_name, max_packets);
    } else {
        ok = engine.run_on_pcap(pcap_path);
    }
    if (!ok) {
        if (live_mode) {
            std::cerr << "Failed to capture live traffic on interface: " << interface_name << "\n";
        } else {
            std::cerr << "Failed to process pcap file: " << pcap_path << "\n";
        }
        return 2;
    }
    const auto t1 = std::chrono::steady_clock::now();

    std::cout << engine.render_console_report() << "\n";
    if (benchmark) {
        const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
        const auto& rep = engine.report();
        const double secs = (elapsed_ms <= 0) ? 0.0 : static_cast<double>(elapsed_ms) / 1000.0;
        const double pps = (secs > 0.0) ? static_cast<double>(rep.packets_seen) / secs : 0.0;
        std::cout << "=== Benchmark ===\n";
        std::cout << "Elapsed: " << elapsed_ms << " ms\n";
        std::cout << "Throughput: " << static_cast<uint64_t>(pps) << " packets/sec (seen)\n\n";
    }

    if (!json_out.empty()) {
        if (!engine.export_json(json_out)) {
            std::cerr << "Warning: failed to export JSON to " << json_out << "\n";
            return 3;
        }
        std::cout << "JSON report written to " << json_out << "\n";
    }

    return 0;
}
