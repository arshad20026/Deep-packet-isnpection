#pragma once

#include "thread_safe_queue.hpp"
#include "types.hpp"

#if __has_include(<pcap.h>)
#include <pcap.h>
#elif __has_include(<pcap/pcap.h>)
#include <pcap/pcap.h>
#else
#error "libpcap headers not found. Install libpcap/Npcap development headers."
#endif

#include <atomic>
#include <array>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace dpi {

struct EngineConfig {
    std::unordered_set<uint32_t> blacklisted_ips {};
    std::vector<std::string> blocked_sni_substrings {"youtube.com"};
    uint64_t throttle_drop_threshold_packets {250};
    bool throttle_with_delay {false};
    uint32_t throttle_delay_ms {2};
    uint64_t flow_idle_timeout_us {120000000};
    std::size_t flow_eviction_check_interval {4096};
    bool enable_logging {false};
};

struct EngineReport {
    uint64_t packets_seen {0};
    uint64_t packets_parsed {0};
    uint64_t packets_accepted {0};
    uint64_t total_dropped {0};
    uint64_t tcp_packets {0};
    uint64_t udp_packets {0};
    uint64_t active_flows {0};
    std::unordered_map<std::string, uint64_t> app_sni_stats {};
    std::unordered_map<uint32_t, uint64_t> ip_bytes {};
};

class DPIEngine {
public:
    explicit DPIEngine(EngineConfig config);
    bool run_on_pcap(const std::string& pcap_path);
    bool run_on_interface(const std::string& interface_name, int max_packets = 50000);
    const EngineReport& report() const { return report_; }
    std::string render_console_report() const;
    bool export_json(const std::string& path) const;

private:
    static constexpr int kLoadBalancers = 2;
    static constexpr int kWorkers = 4;

    bool parse_raw_packet(const unsigned char* packet, uint32_t len, uint64_t timestamp_us, ParsedPacket& out);
    std::string parse_tls_sni(const uint8_t* payload, std::size_t length) const;
    std::string classify_sni(const std::string& sni) const;
    bool should_drop_packet(const ParsedPacket& packet, ConnectionState& conn) const;
    bool process_handle(pcap_t* handle, int max_packets);
    void reset_state();

    void load_balancer_loop(int idx);
    void worker_loop(int idx);

    EngineConfig config_;
    EngineReport report_;
    std::atomic<uint64_t> packets_seen_ {0};
    std::atomic<uint64_t> packets_parsed_ {0};
    std::atomic<uint64_t> packets_accepted_ {0};
    std::atomic<uint64_t> total_dropped_ {0};
    std::atomic<uint64_t> tcp_packets_ {0};
    std::atomic<uint64_t> udp_packets_ {0};

    std::array<ThreadSafeQueue<ParsedPacket>, kLoadBalancers> lb_queues_;
    std::array<ThreadSafeQueue<ParsedPacket>, kWorkers> worker_queues_;
    std::array<std::thread, kLoadBalancers> lb_threads_;
    std::array<std::thread, kWorkers> worker_threads_;
    std::array<std::unordered_map<FlowKey, ConnectionState, FlowKeyHash>, kWorkers> connection_tables_;
    std::array<std::unordered_map<std::string, uint64_t>, kWorkers> app_stats_;
    std::array<std::unordered_map<uint32_t, uint64_t>, kWorkers> ip_stats_;
};

std::string ip_to_string(uint32_t ip);
uint32_t ip_from_string(const std::string& ip);

} // namespace dpi
