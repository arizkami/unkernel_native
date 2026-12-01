// unet: a user-mode NAT between the kernel's virtio-net interface and the
// Windows socket API, in the spirit of QEMU's slirp. The guest sits on
// 10.0.2.0/24 behind a virtual gateway:
//
//   10.0.2.15  the guest (eth0, configured by the kernel's ip= argument)
//   10.0.2.2   the gateway; connections to it reach the Windows host (127.0.0.1)
//   10.0.2.3   the DNS server; queries are relayed to the host's resolvers
//
// TCP connections from the guest are terminated here and re-made with
// Winsock, UDP datagrams are relayed through one host socket per guest port,
// and ICMP echo requests go out through IcmpSendEcho. Port forwards accept
// TCP connections on the host and open them to the guest.
#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace unet {

struct Forward {
    std::uint16_t host_port = 0;   // listens on 127.0.0.1 (or all interfaces when `any`)
    std::uint16_t guest_port = 0;
    bool any = false;
};

using Sink = std::function<void(const std::uint8_t* frame, std::size_t len)>;

// Starts the NAT thread. `to_guest` receives one Ethernet frame at a time,
// from the NAT thread or an ICMP worker thread.
bool start(Sink to_guest, const std::vector<Forward>& forwards, std::string* error);

// Hands one Ethernet frame sent by the guest to the NAT. Any thread; copies.
void from_guest(const std::uint8_t* frame, std::size_t len);

void stop();

extern const std::uint8_t kGuestMac[6];

// Kernel command line fragment that configures eth0 (and brings lo up).
std::string kernel_ip_arg();

// Parses "HOST:GUEST" or "any:HOST:GUEST" (TCP).
bool parse_forward(const std::string& spec, Forward* out);

}  // namespace unet
