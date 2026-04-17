# SYNtun: IP tunnel over TCP SYN flood

A proof-of-concept VPN that encapsulates IP traffic inside TCP SYN packets. To a network observer, the tunnel looks like a SYN flood — a stream of half-open TCP connections rather than an established tunnel.

The server responds with SYN-ACK packets (carrying data in the payload), which pass through the client's NAT as legitimate TCP handshake responses.

## How it works

```
Client                              Server
  |                                    |
  |---- SYN [HELLO] ------------------>|  request tunnel IP
  |<--- SYN-ACK [ASSIGN 10.99.0.2] ----|  server assigns IP
  |                                    |
  |---- SYN [IP packet data] --------->|  encapsulated traffic
  |<--- SYN-ACK [IP packet data] ------|  return traffic
  |                                    |
  |  all traffic exits via server's    |
  |  public IP (MASQUERADE NAT)        |
```

- Data is carried as TCP payload inside SYN / SYN-ACK packets
- Each side runs two threads: `tun_reader` (TUN -> SYN packets) and `tunnel_reader` (SYN packets -> TUN)
- IP packets larger than 1024 bytes are fragmented across multiple SYN packets using `msg_id` / `frag_idx` fields
- The server supports multiple simultaneous clients (up to 253), each gets a unique tunnel IP (`10.99.0.2` — `10.99.0.254`)
- The server automatically sets up NAT (MASQUERADE), IP forwarding, and iptables rules

## Build

```bash
make            # build both syntunserver and syntunclient
make list       # show all available targets
```

Requires: Linux, GCC, root privileges for running.

## Quick start
### Server

```bash
sudo ./syntunserver <bind_ip> <port>
```

The server will:
- Create a TUN interface (`syn_tun0`) with IP `10.99.0.1/24`
- Enable IP forwarding and NAT (MASQUERADE)
- Block outgoing RST packets on the tunnel port
- Set up FORWARD rules for the tunnel subnet
- Wait for client connections

### Client

```bash
sudo ./syntunclient <server_ip> <port>
```

The client will:
- Send a HELLO request to the server
- Receive an assigned tunnel IP (e.g. `10.99.0.2`)
- Create and configure a TUN interface automatically
- Start tunneling traffic

### Route traffic through the tunnel

```bash
./rules_on.sh
```

To revert:
```bash
./rules_off.sh
```
## Protocol

Each SYN packet carries a `tun_hdr` followed by payload data:
```
struct tun_hdr {
    uint32_t magic;      // 0xDEAD7755
    uint32_t msg_id;     // unique ID for reassembly
    uint16_t frag_idx;   // fragment index within message
    uint16_t data_len;   // payload length after this header
    uint8_t  flags;      // FLAG_DATA, FLAG_END, FLAG_HELLO, FLAG_ASSIGN
    uint8_t  _pad[3];
};
```

Constants: `FRAG_SIZE=1024`, `MAX_FRAGS=64`, `MAGIC=0xDEAD7755`, tunnel subnet `10.99.0.0/24`, MTU 1400.

## Limitations

- **Linux only**: uses TUN devices and raw sockets
- **Requires root**: raw sockets and TUN allocation need `CAP_NET_ADMIN` / `CAP_NET_RAW`
- **No reliability**: packets can be lost (no retransmission); works well enough for TCP traffic (which retransmits at the application layer)
