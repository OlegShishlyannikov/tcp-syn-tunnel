/*
 * syntunclient.c — VPN client over SYN flood tunnel
 * Bulid: gcc -o syntunclient syntunclient.c -lpthread
 * Run: sudo ./syntunclient <server_ip> <server_port>
 */

#include <stdarg.h>

#include "tun_common.h"

#define TUN_PEER "10.99.0.1" // Server tunnel IP address
#define TUN_MTU 1400

static char g_tun_name[IFNAMSIZ];
static int g_tun_fd = -1;
static int g_send_sock;
static int g_recv_sock;
static uint32_t g_server_ip;
static uint32_t g_my_ip;
static uint16_t g_server_port;
static uint16_t g_src_port;
static uint32_t g_tcp_seq = 1;
static uint32_t g_msg_id = 1;
static char g_tun_local[INET_ADDRSTRLEN];
static volatile int g_tun_ready = 0;

static pthread_mutex_t g_send_mu = PTHREAD_MUTEX_INITIALIZER;

static void send_hello();
static void tunnel_send(const uint8_t *pkt, int pkt_len);
static void *tun_reader(void *arg);
static void *tunnel_reader(void *arg);

static void send_hello() {
  struct tun_hdr th = {
      .magic = htonl(MAGIC),
      .msg_id = htonl(g_msg_id++),
      .frag_idx = 0,
      .data_len = 0,
      .flags = FLAG_HELLO | FLAG_DATA | FLAG_END,
  };

  raw_send_syn(g_send_sock, g_my_ip, g_server_ip, g_src_port, g_server_port, g_tcp_seq++, 0, &th, NULL, 0);
}

static void tunnel_send(const uint8_t *pkt, int pkt_len) {
  uint32_t mid = g_msg_id++;
  int offset = 0;
  uint16_t fidx = 0;

  pthread_mutex_lock(&g_send_mu);

  while (offset < pkt_len) {
    int chunk = pkt_len - offset;
    if (chunk > FRAG_SIZE) {
      chunk = FRAG_SIZE;
    }

    int is_last = (offset + chunk >= pkt_len);

    struct tun_hdr th = {
        .magic = htonl(MAGIC),
        .msg_id = htonl(mid),
        .frag_idx = htons(fidx),
        .data_len = htons(chunk),
        .flags = FLAG_DATA | (is_last ? FLAG_END : 0),
    };

    raw_send_syn(g_send_sock, g_my_ip, g_server_ip, g_src_port, g_server_port, g_tcp_seq++, 0, &th, pkt + offset,
                 chunk);

    offset += chunk;
    fidx++;
  }

  pthread_mutex_unlock(&g_send_mu);
}

static void *tun_reader(void *arg) {
  (void)arg;
  uint8_t buf[MAX_PKT];

  while (!g_tun_ready) {
    usleep(50000);
  }

  tlog("tun reader is running (%s)", g_tun_name);
  while (1) {
    int n = read(g_tun_fd, buf, sizeof(buf));
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }

      perror("read tun");
      break;
    }

    if (n < (int)sizeof(struct iphdr)) {
      continue;
    }

    tunnel_send(buf, n);
  }

  return NULL;
}

static void *tunnel_reader(void *arg) {
  (void)arg;
  uint8_t raw[65536];
  uint8_t pkt_buf[MAX_PKT];
  struct assembler asmb;
  asm_init(&asmb);

  tlog("tunnel reader is running, listening SYN-ACK from %s:%u", inet_ntoa(*(struct in_addr *)&g_server_ip),
       g_server_port);

  while (1) {
    int n = recv(g_recv_sock, raw, sizeof(raw), 0);

    if (n < 0) {
      continue;
    }

    struct iphdr *ip = (struct iphdr *)raw;
    if (ip->protocol != IPPROTO_TCP) {
      continue;
    }

    if (ip->saddr != g_server_ip) {
      continue;
    }

    int ip_hlen = ip->ihl * 4;
    struct tcphdr *tcp = (struct tcphdr *)(raw + ip_hlen);

    if (!tcp->syn || !tcp->ack) {
      continue;
    }

    if (ntohs(tcp->dest) != g_src_port) {
      continue;
    }

    int total_hdr = ip_hlen + tcp->doff * 4;
    int left = n - total_hdr;
    if (left < (int)sizeof(struct tun_hdr)) {
      continue;
    }

    struct tun_hdr *th = (struct tun_hdr *)(raw + total_hdr);
    if (ntohl(th->magic) != MAGIC) {
      continue;
    }

    uint8_t *data = (uint8_t *)(th + 1);

    /* ASSIGN — сервер назначил нам IP */
    if (th->flags & FLAG_ASSIGN) {
      if (ntohs(th->data_len) >= 4 && !g_tun_ready) {
        uint32_t assigned_ip;
        memcpy(&assigned_ip, data, 4);
        inet_ntop(AF_INET, &assigned_ip, g_tun_local, sizeof(g_tun_local));
        tlog("Got tunnel IP address: %s", g_tun_local);

        /* Настраиваем TUN */
        if (tun_setup(g_tun_name, g_tun_local, TUN_PEER, TUN_MTU) < 0) {
          tlog("tun setup error");
          continue;
        }

        tlog("TUN: %s is up, local=%s peer=%s mtu=%d", g_tun_name, g_tun_local, TUN_PEER, TUN_MTU);
        g_tun_ready = 1;
      }

      continue;
    }

    if (!g_tun_ready) {
      continue;
    }

    struct pkt_slot *slot = asm_feed(&asmb, th, data);
    if (!slot) {
      continue;
    }

    int plen = asm_flatten(slot, pkt_buf, sizeof(pkt_buf));
    if (plen < (int)sizeof(struct iphdr)) {
      slot->n_frags = 0;
      continue;
    }

    struct iphdr *inner = (struct iphdr *)pkt_buf;
    inner->check = 0;
    inner->check = ip_cksum(inner, inner->ihl * 4);

    int w = write(g_tun_fd, pkt_buf, plen);
    if (w < 0) {
      perror("write tun");
    }

    slot->n_frags = 0;
  }

  return NULL;
}

int main(int argc, char *argv[]) {
  if (argc < 3) {
    fprintf(stderr, "Usage: sudo ./syntunclient <server_ip> <port>\n");
    return 1;
  }

  g_server_ip = inet_addr(argv[1]);
  g_server_port = atoi(argv[2]);

  /* Get our IP */
  {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in dst = {
        .sin_family = AF_INET,
        .sin_addr = {g_server_ip},
        .sin_port = htons(80),
    };

    connect(s, (struct sockaddr *)&dst, sizeof(dst));
    struct sockaddr_in src;
    socklen_t slen = sizeof(src);
    getsockname(s, (struct sockaddr *)&src, &slen);
    g_my_ip = src.sin_addr.s_addr;
    close(s);
  }

  srand(time(NULL) ^ getpid());
  g_src_port = 1024 + rand() % (65535 - 1024);

  tlog("--- SYNtun VPN client ---");
  tlog("Server: %s:%u", argv[1], g_server_port);

  {
    char my_ip_str[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &g_my_ip, my_ip_str, sizeof(my_ip_str));
    tlog("My IP: %s, port: %u", my_ip_str, g_src_port);
  }

  /* iptables */
  char cmd[256];
  snprintf(cmd, sizeof(cmd), "iptables -A OUTPUT -p tcp --tcp-flags RST RST --dport %d -j DROP", g_server_port);
  system(cmd);

  g_tun_fd = tun_alloc("syn_tun%d", g_tun_name, sizeof(g_tun_name));
  if (g_tun_fd < 0) {
    return 1;
  }

  tlog("TUN: %s created, waiting for IP address from server ...", g_tun_name);

  /* Raw socks */
  g_send_sock = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
  if (g_send_sock < 0) {
    perror("send socket");
    return 1;
  }

  int one = 1;
  setsockopt(g_send_sock, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one));

  g_recv_sock = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
  if (g_recv_sock < 0) {
    perror("recv socket");
    return 1;
  }

  pthread_t t1, t2;
  pthread_create(&t1, NULL, tun_reader, NULL);
  pthread_create(&t2, NULL, tunnel_reader, NULL);

  tlog("Sending HELLO ...");

  while (!g_tun_ready) {
    send_hello();
    usleep(500000);
  }

  tlog("--- SYNtun is running ---");
  pthread_join(t1, NULL);
  pthread_join(t2, NULL);
  return 0;
}
