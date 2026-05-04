#include "dpi_engine.hpp"

#include <pcap.h>

#include <algorithm>
#include <chrono>
#include <cctype>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <thread>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

namespace dpi {

namespace {

constexpr uint16_t ETH_TYPE_IPV4 = 0x0800;

uint16_t read_u16(const uint8_t* p) {
    uint16_t v;
    std::memcpy(&v, p, sizeof(v));
    return ntohs(v);
}

uint32_t read_u32(const uint8_t* p) {
    uint32_t v;
    std::memcpy(&v, p, sizeof(v));
    return ntohl(v);
}

} // namespace

std::string ip_to_string(uint32_t ip) {
    in_addr addr {};
    addr.s_addr = htonl(ip);
    char buf[INET_ADDRSTRLEN] {};
    if (inet_ntop(AF_INET, &addr, buf, sizeof(buf)) == nullptr) {
        return "0.0.0.0";
    }
    return std::string(buf);
}

uint32_t ip_from_string(const std::string& ip) {
    in_addr addr {};
    if (inet_pton(AF_INET, ip.c_str(), &addr) != 1) {
        return 0;
    }
    return ntohl(addr.s_addr);
}

DPIEngine::DPIEngine(EngineConfig config)
    : config_(std::move(config)) {}

bool DPIEngine::run_on_pcap(const std::string& pcap_path) {
    reset_state();
    char errbuf[PCAP_ERRBUF_SIZE] {};
    pcap_t* handle = pcap_open_offline(pcap_path.c_str(), errbuf);
    if (!handle) {
        return false;
    }
    const bool ok = process_handle(handle, -1);
    pcap_close(handle);
    return ok;
}

bool DPIEngine::run_on_interface(const std::string& interface_name, int max_packets) {
    reset_state();
    char errbuf[PCAP_ERRBUF_SIZE] {};
    pcap_t* handle = pcap_open_live(interface_name.c_str(), 65535, 1, 1000, errbuf);
    if (!handle) {
        return false;
    }
    const bool ok = process_handle(handle, max_packets);
    pcap_close(handle);
    return ok;
}

void DPIEngine::reset_state() {
    report_ = EngineReport {};
    packets_seen_.store(0);
    packets_parsed_.store(0);
    packets_accepted_.store(0);
    total_dropped_.store(0);
    tcp_packets_.store(0);
    udp_packets_.store(0);
    for (auto& t : connection_tables_) {
        t.clear();
    }
    for (auto& s : app_stats_) {
        s.clear();
    }
    for (auto& s : ip_stats_) {
        s.clear();
    }
    for (auto& q : lb_queues_) {
        q.reset();
    }
    for (auto& q : worker_queues_) {
        q.reset();
    }
}

bool DPIEngine::process_handle(pcap_t* handle, int max_packets) {
    for (int i = 0; i < kLoadBalancers; ++i) {
        lb_threads_[i] = std::thread(&DPIEngine::load_balancer_loop, this, i);
    }
    for (int i = 0; i < kWorkers; ++i) {
        worker_threads_[i] = std::thread(&DPIEngine::worker_loop, this, i);
    }

    pcap_pkthdr* header = nullptr;
    const u_char* packet = nullptr;
    int ret = 0;
    uint64_t rr = 0;
    int captured = 0;
    while ((ret = pcap_next_ex(handle, &header, &packet)) >= 0) {
        if (ret == 0 || !header || !packet) {
            continue;
        }
        if (max_packets > 0 && captured >= max_packets) {
            break;
        }
        ++captured;
        packets_seen_.fetch_add(1, std::memory_order_relaxed);
        ParsedPacket parsed {};
        uint64_t ts = static_cast<uint64_t>(header->ts.tv_sec) * 1000000ull + static_cast<uint64_t>(header->ts.tv_usec);
        if (parse_raw_packet(packet, header->caplen, ts, parsed)) {
            packets_parsed_.fetch_add(1, std::memory_order_relaxed);
                if (config_.enable_logging && (packets_parsed_.load(std::memory_order_relaxed) % 20000ull == 0)) {
                    std::cout << "[dpi] parsed=" << packets_parsed_.load(std::memory_order_relaxed)
                              << " dropped=" << total_dropped_.load(std::memory_order_relaxed) << "\n";
                }
            lb_queues_[rr % kLoadBalancers].push(std::move(parsed));
            ++rr;
        }
    }

    for (auto& q : lb_queues_) {
        q.close();
    }
    for (auto& t : lb_threads_) {
        if (t.joinable()) {
            t.join();
        }
    }
    for (auto& q : worker_queues_) {
        q.close();
    }
    for (auto& t : worker_threads_) {
        if (t.joinable()) {
            t.join();
        }
    }

    report_.packets_seen = packets_seen_.load();
    report_.packets_parsed = packets_parsed_.load();
    report_.packets_accepted = packets_accepted_.load();
    report_.total_dropped = total_dropped_.load();
    report_.tcp_packets = tcp_packets_.load();
    report_.udp_packets = udp_packets_.load();
    report_.active_flows = 0;

    for (const auto& per_worker : app_stats_) {
        for (const auto& [app, n] : per_worker) {
            report_.app_sni_stats[app] += n;
        }
    }
    for (const auto& per_worker : ip_stats_) {
        for (const auto& [ip, bytes] : per_worker) {
            report_.ip_bytes[ip] += bytes;
        }
    }
    for (const auto& table : connection_tables_) {
        report_.active_flows += table.size();
    }
    return true;
}

bool DPIEngine::parse_raw_packet(const unsigned char* packet, uint32_t len, uint64_t timestamp_us, ParsedPacket& out) {
    if (len < 14) {
        return false;
    }
    const uint8_t* p = reinterpret_cast<const uint8_t*>(packet);
    const uint16_t eth_type = read_u16(p + 12);
    if (eth_type != ETH_TYPE_IPV4) {
        return false;
    }

    if (len < 14 + 20) {
        return false;
    }
    const uint8_t* ip = p + 14;
    const uint8_t version = ip[0] >> 4;
    const uint8_t ihl_words = ip[0] & 0x0F;
    if (version != 4 || ihl_words < 5) {
        return false;
    }
    const uint32_t ihl = static_cast<uint32_t>(ihl_words) * 4;
    if (len < 14 + ihl) {
        return false;
    }

    out.ipv4 = true;
    out.timestamp_us = timestamp_us;
    out.packet_len = len;
    out.src_ip = read_u32(ip + 12);
    out.dst_ip = read_u32(ip + 16);
    out.flow.src_ip = out.src_ip;
    out.flow.dst_ip = out.dst_ip;
    out.flow.protocol = ip[9];

    const uint8_t* l4 = ip + ihl;
    uint32_t l4_len = len - 14 - ihl;
    if (out.flow.protocol == static_cast<uint8_t>(TransportProtocol::TCP)) {
        if (l4_len < 20) {
            return false;
        }
        out.transport = TransportProtocol::TCP;
        out.flow.src_port = read_u16(l4);
        out.flow.dst_port = read_u16(l4 + 2);
        const uint8_t tcp_hl_words = (l4[12] >> 4) & 0x0F;
        const uint32_t tcp_hl = static_cast<uint32_t>(tcp_hl_words) * 4;
        if (tcp_hl < 20 || l4_len < tcp_hl) {
            return false;
        }
        const uint8_t* payload = l4 + tcp_hl;
        const std::size_t payload_len = l4_len - tcp_hl;
        out.payload_prefix_len = std::min<std::size_t>(out.payload_prefix.size(), payload_len);
        if (out.payload_prefix_len > 0) {
            std::memcpy(out.payload_prefix.data(), payload, out.payload_prefix_len);
        }
        if (out.flow.src_port == 443 || out.flow.dst_port == 443) {
            out.sni = parse_tls_sni(payload, payload_len);
        }
    } else if (out.flow.protocol == static_cast<uint8_t>(TransportProtocol::UDP)) {
        if (l4_len < 8) {
            return false;
        }
        out.transport = TransportProtocol::UDP;
        out.flow.src_port = read_u16(l4);
        out.flow.dst_port = read_u16(l4 + 2);
        const uint8_t* payload = l4 + 8;
        const std::size_t payload_len = l4_len - 8;
        out.payload_prefix_len = std::min<std::size_t>(out.payload_prefix.size(), payload_len);
        if (out.payload_prefix_len > 0) {
            std::memcpy(out.payload_prefix.data(), payload, out.payload_prefix_len);
        }
    } else {
        return false;
    }

    return true;
}

std::string DPIEngine::parse_tls_sni(const uint8_t* payload, std::size_t length) const {
    if (length < 5 || payload[0] != 0x16) {
        return {};
    }
    if (payload[1] != 0x03) {
        return {};
    }
    const std::size_t record_len = (static_cast<std::size_t>(payload[3]) << 8) | payload[4];
    if (record_len < 4 || 5 + record_len > length || 5 + 42 > length) {
        return {};
    }
    const uint8_t* hs = payload + 5;
    if (hs[0] != 0x01) {
        return {};
    }
    const std::size_t hs_len = (static_cast<std::size_t>(hs[1]) << 16) | (static_cast<std::size_t>(hs[2]) << 8) | hs[3];
    if (hs_len + 4 > record_len) {
        return {};
    }
    std::size_t pos = 4 + 2 + 32;
    if (pos >= record_len) {
        return {};
    }
    if (5 + pos + 1 > length) {
        return {};
    }
    const uint8_t sid_len = hs[pos];
    pos += 1 + sid_len;
    if (5 + pos + 2 > length) {
        return {};
    }
    const uint16_t cs_len = read_u16(hs + pos);
    pos += 2 + cs_len;
    if (5 + pos + 1 > length) {
        return {};
    }
    const uint8_t comp_len = hs[pos];
    pos += 1 + comp_len;
    if (5 + pos + 2 > length) {
        return {};
    }
    const uint16_t ext_len = read_u16(hs + pos);
    pos += 2;
    if (pos + ext_len > hs_len + 4) {
        return {};
    }
    const std::size_t ext_end = pos + ext_len;
    while (pos + 4 <= ext_end && 5 + pos + 4 <= length) {
        const uint16_t ext_type = read_u16(hs + pos);
        const uint16_t ext_size = read_u16(hs + pos + 2);
        pos += 4;
        if (pos + ext_size > ext_end || 5 + pos + ext_size > length) {
            break;
        }
        if (ext_type == 0x0000 && ext_size >= 5) {
            const uint8_t* ext = hs + pos;
            std::size_t list_pos = 2;
            while (list_pos + 3 <= ext_size) {
                const uint8_t name_type = ext[list_pos];
                const uint16_t name_len = read_u16(ext + list_pos + 1);
                list_pos += 3;
                if (list_pos + name_len > ext_size) {
                    break;
                }
                if (name_type == 0) {
                    return std::string(reinterpret_cast<const char*>(ext + list_pos), name_len);
                }
                list_pos += name_len;
            }
        }
        pos += ext_size;
    }
    return {};
}

std::string DPIEngine::classify_sni(const std::string& sni) const {
    std::string lower = sni;
    std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (lower.find("google") != std::string::npos || lower.find("youtube") != std::string::npos) {
        return "Google";
    }
    if (lower.find("tiktok") != std::string::npos) {
        return "TikTok";
    }
    if (lower.find("telegram") != std::string::npos) {
        return "Telegram";
    }
    if (!lower.empty()) {
        return "Other-SNI";
    }
    return "Unknown";
}

bool DPIEngine::should_drop_packet(const ParsedPacket& packet, ConnectionState& conn) const {
    if (config_.blacklisted_ips.count(packet.src_ip) > 0 || config_.blacklisted_ips.count(packet.dst_ip) > 0) {
        return true;
    }

    if (!packet.sni.empty()) {
        std::string lower = packet.sni;
        std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        for (const auto& blocked : config_.blocked_sni_substrings) {
            if (lower.find(blocked) != std::string::npos) {
                return true;
            }
        }
    }

    if (conn.packets >= config_.throttle_drop_threshold_packets) {
        if (config_.throttle_with_delay) {
            std::this_thread::sleep_for(std::chrono::milliseconds(config_.throttle_delay_ms));
            return false;
        }
        return true;
    }
    return false;
}

void DPIEngine::load_balancer_loop(int idx) {
    while (true) {
        auto item = lb_queues_[idx].pop();
        if (!item.has_value()) {
            break;
        }
        std::size_t h = FlowKeyHash {}(item->flow);
        const int worker = static_cast<int>(h % kWorkers);
        worker_queues_[worker].push(std::move(*item));
    }
}

void DPIEngine::worker_loop(int idx) {
    auto& table = connection_tables_[idx];
    auto& sni_stats = app_stats_[idx];
    auto& ip_stats = ip_stats_[idx];

    std::size_t since_last_evict = 0;
    auto maybe_evict = [&](uint64_t now_us) {
        if (since_last_evict < config_.flow_eviction_check_interval) {
            return;
        }
        since_last_evict = 0;
        for (auto it = table.begin(); it != table.end();) {
            if (now_us > it->second.last_seen_us &&
                now_us - it->second.last_seen_us > config_.flow_idle_timeout_us) {
                it = table.erase(it);
            } else {
                ++it;
            }
        }
    };

    while (true) {
        auto item = worker_queues_[idx].pop();
        if (!item.has_value()) {
            break;
        }
        ParsedPacket pkt = std::move(*item);
        auto& conn = table[pkt.flow];
        if (conn.first_seen_us == 0) {
            conn.first_seen_us = pkt.timestamp_us;
        }
        conn.last_seen_us = pkt.timestamp_us;

        const bool drop = should_drop_packet(pkt, conn);
        if (drop) {
            ++conn.dropped_packets;
            total_dropped_.fetch_add(1, std::memory_order_relaxed);
            ++since_last_evict;
            maybe_evict(pkt.timestamp_us);
            continue;
        }

        ++conn.packets;
        conn.bytes += pkt.packet_len;
        if (!pkt.sni.empty()) {
            conn.last_sni = pkt.sni;
        }

        if (pkt.transport == TransportProtocol::TCP) {
            tcp_packets_.fetch_add(1, std::memory_order_relaxed);
        } else if (pkt.transport == TransportProtocol::UDP) {
            udp_packets_.fetch_add(1, std::memory_order_relaxed);
        }
        packets_accepted_.fetch_add(1, std::memory_order_relaxed);

        ip_stats[pkt.src_ip] += pkt.packet_len;
        sni_stats[classify_sni(pkt.sni)] += 1;
        ++since_last_evict;
        maybe_evict(pkt.timestamp_us);
    }
}

std::string DPIEngine::render_console_report() const {
    std::ostringstream out;
    out << "=== DPI Analytics Report ===\n";
    out << "Packets seen:            " << report_.packets_seen << "\n";
    out << "Packets parsed:          " << report_.packets_parsed << "\n";
    out << "Packets accepted:        " << report_.packets_accepted << "\n";
    out << "Total packets dropped:   " << report_.total_dropped << "\n";
    out << "TCP packets (accepted):  " << report_.tcp_packets << "\n";
    out << "UDP packets (accepted):  " << report_.udp_packets << "\n";
    out << "Active flows:            " << report_.active_flows << "\n";

    out << "\nApplication stats (SNI):\n";
    if (report_.app_sni_stats.empty()) {
        out << "  (none)\n";
    } else {
        for (const auto& [app, count] : report_.app_sni_stats) {
            out << "  " << std::left << std::setw(12) << app << " : " << count << "\n";
        }
    }

    std::vector<std::pair<uint32_t, uint64_t>> top(report_.ip_bytes.begin(), report_.ip_bytes.end());
    std::sort(top.begin(), top.end(), [](const auto& a, const auto& b) { return a.second > b.second; });
    if (top.size() > 10) {
        top.resize(10);
    }
    out << "\nTop talkers (source IP by bytes):\n";
    if (top.empty()) {
        out << "  (none)\n";
    } else {
        for (const auto& [ip, bytes] : top) {
            out << "  " << std::left << std::setw(16) << ip_to_string(ip) << " : " << bytes << " bytes\n";
        }
    }
    return out.str();
}

bool DPIEngine::export_json(const std::string& path) const {
    std::ofstream f(path);
    if (!f.is_open()) {
        return false;
    }
    f << "{\n";
    f << "  \"packets_seen\": " << report_.packets_seen << ",\n";
    f << "  \"packets_parsed\": " << report_.packets_parsed << ",\n";
    f << "  \"packets_accepted\": " << report_.packets_accepted << ",\n";
    f << "  \"total_dropped\": " << report_.total_dropped << ",\n";
    f << "  \"tcp_packets\": " << report_.tcp_packets << ",\n";
    f << "  \"udp_packets\": " << report_.udp_packets << ",\n";
    f << "  \"active_flows\": " << report_.active_flows << ",\n";

    f << "  \"app_sni_stats\": {\n";
    bool first = true;
    for (const auto& [app, count] : report_.app_sni_stats) {
        if (!first) {
            f << ",\n";
        }
        first = false;
        f << "    \"" << app << "\": " << count;
    }
    f << "\n  },\n";

    f << "  \"top_talkers\": [\n";
    std::vector<std::pair<uint32_t, uint64_t>> top(report_.ip_bytes.begin(), report_.ip_bytes.end());
    std::sort(top.begin(), top.end(), [](const auto& a, const auto& b) { return a.second > b.second; });
    if (top.size() > 10) {
        top.resize(10);
    }
    for (std::size_t i = 0; i < top.size(); ++i) {
        f << "    {\"ip\": \"" << ip_to_string(top[i].first) << "\", \"bytes\": " << top[i].second << "}";
        if (i + 1 < top.size()) {
            f << ",";
        }
        f << "\n";
    }
    f << "  ]\n";
    f << "}\n";
    return true;
}

} // namespace dpi
