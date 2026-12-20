// KeepConnect Pro — Native C++17 Android TUN Packet & Checksum Utilities
// Provides zero-allocation IPv4/IPv6 header inspection, RFC 1071 internet
// checksums, DNS query name decoding, and TLS ClientHello SNI offset detection.

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

namespace kpc::tun {

enum class IpVersion : uint8_t {
    Unknown = 0,
    IPv4 = 4,
    IPv6 = 6,
};

enum class TransportProto : uint8_t {
    Other = 0,
    ICMP = 1,
    TCP = 6,
    UDP = 17,
    ICMPv6 = 58,
};

struct PacketSummary {
    IpVersion version = IpVersion::Unknown;
    TransportProto protocol = TransportProto::Other;
    uint16_t header_length = 0;
    uint16_t payload_offset = 0;
    uint16_t payload_length = 0;
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    uint8_t tcp_flags = 0;
    std::array<uint8_t, 16> src_addr{};
    std::array<uint8_t, 16> dst_addr{};
    bool valid = false;
};

struct SniSpan {
    size_t offset = 0;
    size_t length = 0;
    bool found = false;
};

// Computes standard RFC 1071 16-bit one's complement internet checksum.
uint16_t compute_rfc1071_checksum(const uint8_t* data, size_t len, uint32_t initial_sum = 0);

// Verifies an IPv4 header checksum without mutating the packet buffer.
bool verify_ipv4_checksum(const uint8_t* packet, size_t len);

// Computes TCP/UDP checksum over IPv4 pseudo-header + transport segment.
uint16_t compute_ipv4_transport_checksum(
    const uint8_t src_ip[4],
    const uint8_t dst_ip[4],
    uint8_t proto,
    const uint8_t* segment,
    size_t segment_len
);

// Parses IPv4 or IPv6 packet headers and extracts transport ports and payload offsets.
PacketSummary inspect_ip_packet(const uint8_t* packet, size_t len);

// Locates the Server Name Indication (SNI) hostname span inside a TLS ClientHello record.
SniSpan find_tls_client_hello_sni(const uint8_t* payload, size_t len);

// Extracts the first queried DNS domain name from a UDP DNS packet payload.
std::string extract_dns_query_name(const uint8_t* dns_payload, size_t len);

// Clamps a requested TUN MTU to safe Android VpnService boundaries [1200..1500].
uint16_t clamp_tun_mtu(uint16_t requested_mtu, bool is_ipv6);

}  // namespace kpc::tun
