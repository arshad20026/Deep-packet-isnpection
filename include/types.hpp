#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

namespace dpi {

enum class TransportProtocol : uint8_t {
    UNKNOWN = 0,
    TCP = 6,
    UDP = 17
};

struct FlowKey {
    uint32_t src_ip {0};
    uint32_t dst_ip {0};
    uint16_t src_port {0};
    uint16_t dst_port {0};
    uint8_t protocol {0};

    bool operator==(const FlowKey& other) const {
        return src_ip == other.src_ip && dst_ip == other.dst_ip && src_port == other.src_port &&
               dst_port == other.dst_port && protocol == other.protocol;
    }
};

struct FlowKeyHash {
    std::size_t operator()(const FlowKey& key) const {
        std::size_t h = 1469598103934665603ull;
        auto mix = [&h](std::uint64_t value) {
            h ^= value;
            h *= 1099511628211ull;
        };
        mix(key.src_ip);
        mix(key.dst_ip);
        mix(key.src_port);
        mix(key.dst_port);
        mix(key.protocol);
        return h;
    }
};

struct ParsedPacket {
    FlowKey flow {};
    uint64_t timestamp_us {0};
    uint32_t packet_len {0};
    uint32_t src_ip {0};
    uint32_t dst_ip {0};
    TransportProtocol transport {TransportProtocol::UNKNOWN};
    bool ipv4 {false};
    bool dropped {false};
    std::string sni {};
    std::array<uint8_t, 64> payload_prefix {};
    std::size_t payload_prefix_len {0};
};

struct ConnectionState {
    uint64_t packets {0};
    uint64_t bytes {0};
    uint64_t first_seen_us {0};
    uint64_t last_seen_us {0};
    uint64_t dropped_packets {0};
    std::string last_sni {};
};

} // namespace dpi
