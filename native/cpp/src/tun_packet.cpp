// KeepConnect Pro — Native C++17 Android TUN Packet & Checksum Implementation

#include "tun_packet.hpp"

#include <algorithm>
#include <cstring>

namespace kpc::tun {

namespace {

inline uint16_t read_be16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8U) | static_cast<uint16_t>(p[1]));
}

inline uint32_t fold_checksum(uint32_t sum) {
    while ((sum >> 16U) != 0U) {
        sum = (sum & 0xFFFFU) + (sum >> 16U);
    }
    return sum;
}

inline uint32_t sum_bytes_be16(const uint8_t* data, size_t len, uint32_t sum) {
    size_t i = 0;
    while (i + 1U < len) {
        sum += read_be16(data + i);
        i += 2U;
    }
    if (i < len) {
        sum += static_cast<uint32_t>(data[i]) << 8U;
    }
    return sum;
}

inline TransportProto map_proto(uint8_t proto) {
    switch (proto) {
        case 1:  return TransportProto::ICMP;
        case 6:  return TransportProto::TCP;
        case 17: return TransportProto::UDP;
        case 58: return TransportProto::ICMPv6;
        default: return TransportProto::Other;
    }
}

}  // namespace

uint16_t compute_rfc1071_checksum(const uint8_t* data, size_t len, uint32_t initial_sum) {
    if (data == nullptr || len == 0U) {
        return static_cast<uint16_t>(~fold_checksum(initial_sum));
    }
    uint32_t sum = sum_bytes_be16(data, len, initial_sum);
    return static_cast<uint16_t>(~fold_checksum(sum));
}

bool verify_ipv4_checksum(const uint8_t* packet, size_t len) {
    if (packet == nullptr || len < 20U) {
        return false;
    }
    const uint8_t version = static_cast<uint8_t>(packet[0] >> 4U);
    const size_t ihl = static_cast<size_t>(packet[0] & 0x0FU) * 4U;
    if (version != 4U || ihl < 20U || ihl > len) {
        return false;
    }
    return compute_rfc1071_checksum(packet, ihl) == 0U;
}

uint16_t compute_ipv4_transport_checksum(
    const uint8_t src_ip[4],
    const uint8_t dst_ip[4],
    uint8_t proto,
    const uint8_t* segment,
    size_t segment_len
) {
    if (src_ip == nullptr || dst_ip == nullptr || segment == nullptr || segment_len == 0U) {
        return 0U;
    }
    uint32_t sum = 0U;
    sum = sum_bytes_be16(src_ip, 4U, sum);
    sum = sum_bytes_be16(dst_ip, 4U, sum);
    sum += static_cast<uint32_t>(proto);
    sum += static_cast<uint32_t>(segment_len);
    return compute_rfc1071_checksum(segment, segment_len, sum);
}

PacketSummary inspect_ip_packet(const uint8_t* packet, size_t len) {
    PacketSummary out;
    if (packet == nullptr || len < 20U) {
        return out;
    }

    const uint8_t ver = static_cast<uint8_t>(packet[0] >> 4U);
    if (ver == 4U) {
        const size_t ihl = static_cast<size_t>(packet[0] & 0x0FU) * 4U;
        if (ihl < 20U || ihl > len) {
            return out;
        }
        const uint16_t total_len = read_be16(packet + 2);
        const size_t effective_len = (total_len >= ihl && total_len <= len) ? total_len : len;

        out.version = IpVersion::IPv4;
        out.protocol = map_proto(packet[9]);
        out.header_length = static_cast<uint16_t>(ihl);
        std::memcpy(out.src_addr.data(), packet + 12, 4U);
        std::memcpy(out.dst_addr.data(), packet + 16, 4U);

        const size_t transport_off = ihl;
        const size_t transport_len = effective_len - transport_off;
        if (out.protocol == TransportProto::TCP && transport_len >= 20U) {
            out.src_port = read_be16(packet + transport_off);
            out.dst_port = read_be16(packet + transport_off + 2U);
            const size_t tcp_hdr = static_cast<size_t>(packet[transport_off + 12U] >> 4U) * 4U;
            out.tcp_flags = packet[transport_off + 13U];
            if (tcp_hdr >= 20U && tcp_hdr <= transport_len) {
                out.payload_offset = static_cast<uint16_t>(transport_off + tcp_hdr);
                out.payload_length = static_cast<uint16_t>(transport_len - tcp_hdr);
                out.valid = true;
            }
        } else if (out.protocol == TransportProto::UDP && transport_len >= 8U) {
            out.src_port = read_be16(packet + transport_off);
            out.dst_port = read_be16(packet + transport_off + 2U);
            out.payload_offset = static_cast<uint16_t>(transport_off + 8U);
            out.payload_length = static_cast<uint16_t>(transport_len - 8U);
            out.valid = true;
        } else {
            out.payload_offset = static_cast<uint16_t>(transport_off);
            out.payload_length = static_cast<uint16_t>(transport_len);
            out.valid = true;
        }
        return out;
    }

    if (ver == 6U && len >= 40U) {
        out.version = IpVersion::IPv6;
        out.protocol = map_proto(packet[6]);
        out.header_length = 40U;
        std::memcpy(out.src_addr.data(), packet + 8, 16U);
        std::memcpy(out.dst_addr.data(), packet + 24, 16U);

        const size_t transport_off = 40U;
        const size_t transport_len = len - transport_off;
        if (out.protocol == TransportProto::TCP && transport_len >= 20U) {
            out.src_port = read_be16(packet + transport_off);
            out.dst_port = read_be16(packet + transport_off + 2U);
            const size_t tcp_hdr = static_cast<size_t>(packet[transport_off + 12U] >> 4U) * 4U;
            out.tcp_flags = packet[transport_off + 13U];
            if (tcp_hdr >= 20U && tcp_hdr <= transport_len) {
                out.payload_offset = static_cast<uint16_t>(transport_off + tcp_hdr);
                out.payload_length = static_cast<uint16_t>(transport_len - tcp_hdr);
                out.valid = true;
            }
        } else if (out.protocol == TransportProto::UDP && transport_len >= 8U) {
            out.src_port = read_be16(packet + transport_off);
            out.dst_port = read_be16(packet + transport_off + 2U);
            out.payload_offset = static_cast<uint16_t>(transport_off + 8U);
            out.payload_length = static_cast<uint16_t>(transport_len - 8U);
            out.valid = true;
        } else {
            out.payload_offset = static_cast<uint16_t>(transport_off);
            out.payload_length = static_cast<uint16_t>(transport_len);
            out.valid = true;
        }
    }

    return out;
}

SniSpan find_tls_client_hello_sni(const uint8_t* payload, size_t len) {
    SniSpan span;
    // TLS Handshake record (0x16), ClientHello (0x01)
    if (payload == nullptr || len < 43U || payload[0] != 0x16U || payload[5] != 0x01U) {
        return span;
    }

    size_t pos = 5U + 4U + 2U + 32U;  // Record(5) + HandshakeHdr(4) + Version(2) + Random(32)
    if (pos >= len) return span;

    // Session ID
    const size_t session_id_len = payload[pos];
    pos += 1U + session_id_len;
    if (pos + 2U > len) return span;

    // Cipher Suites
    const size_t cipher_len = read_be16(payload + pos);
    pos += 2U + cipher_len;
    if (pos + 1U > len) return span;

    // Compression Methods
    const size_t comp_len = payload[pos];
    pos += 1U + comp_len;
    if (pos + 2U > len) return span;

    // Extensions
    const size_t ext_total = read_be16(payload + pos);
    pos += 2U;
    const size_t ext_end = std::min(len, pos + ext_total);

    while (pos + 4U <= ext_end) {
        const uint16_t ext_type = read_be16(payload + pos);
        const uint16_t ext_len = read_be16(payload + pos + 2U);
        pos += 4U;
        if (pos + ext_len > ext_end) break;

        if (ext_type == 0x0000U && ext_len >= 5U) {
            const uint16_t list_len = read_be16(payload + pos);
            size_t sni_pos = pos + 2U;
            const size_t sni_end = std::min(pos + ext_len, sni_pos + list_len);
            if (sni_pos + 3U <= sni_end && payload[sni_pos] == 0x00U) {
                const uint16_t name_len = read_be16(payload + sni_pos + 1U);
                if (sni_pos + 3U + name_len <= sni_end && name_len > 0U) {
                    span.offset = sni_pos + 3U;
                    span.length = name_len;
                    span.found = true;
                    return span;
                }
            }
        }
        pos += ext_len;
    }

    return span;
}

std::string extract_dns_query_name(const uint8_t* dns_payload, size_t len) {
    if (dns_payload == nullptr || len < 13U) {
        return {};
    }
    const uint16_t qdcount = read_be16(dns_payload + 4U);
    if (qdcount == 0U) {
        return {};
    }

    std::string domain;
    size_t pos = 12U;
    while (pos < len) {
        const uint8_t label_len = dns_payload[pos++];
        if (label_len == 0U) {
            break;
        }
        if ((label_len & 0xC0U) != 0U || pos + label_len > len) {
            return {};
        }
        if (!domain.empty()) {
            domain.push_back('.');
        }
        domain.append(reinterpret_cast<const char*>(dns_payload + pos), label_len);
        pos += label_len;
        if (domain.size() > 253U) {
            return {};
        }
    }
    return domain;
}

uint16_t clamp_tun_mtu(uint16_t requested_mtu, bool is_ipv6) {
    const uint16_t min_mtu = is_ipv6 ? 1280U : 1200U;
    const uint16_t max_mtu = 1500U;
    return std::clamp(requested_mtu, min_mtu, max_mtu);
}

}  // namespace kpc::tun
