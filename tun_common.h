/*
 * tun_common.h — общий код для TUN туннеля поверх SYN flood
 * Данные передаются как payload внутри TCP SYN пакетов.
 * Перед данными идёт tun_hdr с magic/msg_id/frag_idx для сборки.
 */

#pragma once

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_tun.h>
#include <net/if.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define MAGIC 0xDEAD7755
#define FRAG_SIZE 1024 /* кол-во байт на один SYN пакет */
#define MAX_PKT 65536
#define MAX_FRAGS 64 /* максимум фрагментов на один IP пакет */

#define FLAG_DATA 0x01
#define FLAG_END 0x02
#define FLAG_HELLO 0x10
#define FLAG_ASSIGN 0x20

/*
 * Заголовок внутри SYN payload:
 *   magic    - идентификатор нашего "протокола"
 *   msg_id   - уникальный ID IP пакета
 *   frag_idx - номер фрагмента внутри пакета
 *   data_len - длина данных после заголовка
 *   flags    - FLAG_DATA / FLAG_END
 */
struct tun_hdr {
  uint32_t magic;
  uint32_t msg_id;
  uint16_t frag_idx;
  uint16_t data_len;
  uint8_t flags;
  uint8_t _pad[3];
} __attribute__((packed));

#define ASM_SLOTS 16

struct pkt_slot {
  uint32_t msg_id;
  uint8_t data[MAX_FRAGS][FRAG_SIZE];
  uint16_t frag_len[MAX_FRAGS];
  uint8_t received[MAX_FRAGS];
  int n_frags;
  int complete;
  uint16_t end_idx;
  struct timeval last;
};

struct assembler {
  struct pkt_slot slots[ASM_SLOTS];
};

static inline void asm_init(struct assembler *a) { memset(a, 0, sizeof(*a)); }

static inline struct pkt_slot *asm_slot(struct assembler *a, uint32_t msg_id) {
  for (int i = 0; i < ASM_SLOTS; i++) {
    if (a->slots[i].msg_id == msg_id && a->slots[i].n_frags > 0) {
      return &a->slots[i];
    }
  }

  int oldest = 0;
  struct timeval now;
  gettimeofday(&now, NULL);
  double oldest_age = 0;

  for (int i = 0; i < ASM_SLOTS; i++) {
    if (a->slots[i].n_frags == 0) {
      oldest = i;
      break;
    }

    double age = (now.tv_sec - a->slots[i].last.tv_sec) + (now.tv_usec - a->slots[i].last.tv_usec) * 1e-6;
    if (age > oldest_age) {
      oldest_age = age;
      oldest = i;
    }
  }

  memset(&a->slots[oldest], 0, sizeof(a->slots[oldest]));
  a->slots[oldest].msg_id = msg_id;
  return &a->slots[oldest];
}

static inline struct pkt_slot *asm_feed(struct assembler *a, struct tun_hdr *th, const uint8_t *data) {
  uint32_t msg_id = ntohl(th->msg_id);
  uint16_t frag_idx = ntohs(th->frag_idx);
  uint16_t dlen = ntohs(th->data_len);

  struct pkt_slot *s = asm_slot(a, msg_id);
  gettimeofday(&s->last, NULL);

  if (frag_idx >= MAX_FRAGS) {
    return NULL;
  }

  if ((th->flags & FLAG_DATA) && dlen > 0 && !s->received[frag_idx]) {
    memcpy(s->data[frag_idx], data, dlen);
    s->frag_len[frag_idx] = dlen;
    s->received[frag_idx] = 1;
    s->n_frags++;
  }

  if (th->flags & FLAG_END) {
    s->complete = 1;
    s->end_idx = frag_idx;
  }

  if (s->complete) {
    for (int i = 0; i <= s->end_idx; i++) {
      if (!s->received[i]) {
        return NULL;
      }
    }

    return s;
  }

  return NULL;
}

static inline int asm_flatten(struct pkt_slot *s, uint8_t *out, int out_max) {
  int total = 0;
  for (int i = 0; i <= s->end_idx && total < out_max; i++) {
    int copy = s->frag_len[i];

    if (total + copy > out_max) {
      copy = out_max - total;
    }

    memcpy(out + total, s->data[i], copy);
    total += copy;
  }

  return total;
}

/* ── TUN интерфейс ──────────────────────────────────────── */
static inline int tun_alloc(const char *dev, char *out_name, int name_len) {
  int fd = open("/dev/net/tun", O_RDWR);

  if (fd < 0) {
    perror("open /dev/net/tun");
    return -1;
  }

  struct ifreq ifr;
  memset(&ifr, 0, sizeof(ifr));
  ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
  strncpy(ifr.ifr_name, dev, IFNAMSIZ - 1);

  if (ioctl(fd, TUNSETIFF, &ifr) < 0) {
    perror("ioctl TUNSETIFF");
    close(fd);
    return -1;
  }

  if (out_name) {
    snprintf(out_name, name_len, "%s", ifr.ifr_name);
  }

  return fd;
}

static inline int tun_setup(const char *dev, const char *local_ip, const char *peer_ip, int mtu) {
  char cmd[256];
  snprintf(cmd, sizeof(cmd), "ip link set %s up mtu %d", dev, mtu);

  if (system(cmd)) {
    return -1;
  }

  snprintf(cmd, sizeof(cmd), "ip addr add %s peer %s dev %s", local_ip, peer_ip, dev);
  if (system(cmd)) {
    return -1;
  }

  return 0;
}

static inline uint16_t ip_cksum(const void *data, int len) {
  uint32_t sum = 0;
  const uint16_t *p = (const uint16_t *)data;

  while (len > 1) {
    sum += *p++;
    len -= 2;
  }

  if (len) {
    sum += *(const uint8_t *)p;
  }

  while (sum >> 16) {
    sum = (sum & 0xffff) + (sum >> 16);
  }

  return ~sum;
}

struct pseudo_hdr {
  uint32_t src, dst;
  uint8_t z, proto;
  uint16_t len;
} __attribute__((packed));

static inline uint16_t tcp_cksum(struct iphdr *ip, struct tcphdr *tcp, const void *pl, int plen) {
  uint8_t tmp[8192];
  int tlen = sizeof(*tcp) + plen;
  struct pseudo_hdr ph = {ip->saddr, ip->daddr, 0, IPPROTO_TCP, htons(tlen)};
  memcpy(tmp, &ph, sizeof(ph));
  memcpy(tmp + sizeof(ph), tcp, sizeof(*tcp));

  if (plen > 0) {
    memcpy(tmp + sizeof(ph) + sizeof(*tcp), pl, plen);
  }

  return ip_cksum(tmp, sizeof(ph) + tlen);
}

static inline void raw_send_syn(int sock, uint32_t src_ip, uint32_t dst_ip, uint16_t src_port, uint16_t dst_port,
                                uint32_t tcp_seq, int send_ack, struct tun_hdr *th, const uint8_t *data,
                                uint16_t dlen) {
  uint8_t pkt[4096] = {0};
  int pl_len = sizeof(*th) + dlen;
  int pkt_len = sizeof(struct iphdr) + sizeof(struct tcphdr) + pl_len;

  struct iphdr *ip = (struct iphdr *)pkt;
  struct tcphdr *tcp = (struct tcphdr *)(pkt + sizeof(*ip));
  uint8_t *pl = (uint8_t *)tcp + sizeof(*tcp);

  ip->ihl = 5;
  ip->version = 4;
  ip->ttl = 64;
  ip->protocol = IPPROTO_TCP;
  ip->saddr = src_ip;
  ip->daddr = dst_ip;
  ip->tot_len = htons(pkt_len);
  ip->check = ip_cksum(ip, sizeof(*ip));

  tcp->source = htons(src_port);
  tcp->dest = htons(dst_port);
  tcp->seq = htonl(tcp_seq);
  tcp->doff = 5;
  tcp->syn = 1;
  tcp->ack = send_ack ? 1 : 0;
  tcp->window = htons(65535);

  memcpy(pl, th, sizeof(*th));

  if (dlen) {
    memcpy(pl + sizeof(*th), data, dlen);
  }

  tcp->check = tcp_cksum(ip, tcp, pl, pl_len);

  struct sockaddr_in dst4 = {
      .sin_family = AF_INET,
      .sin_addr = {dst_ip},
  };

  sendto(sock, pkt, pkt_len, 0, (struct sockaddr *)&dst4, sizeof(dst4));
}

static pthread_mutex_t g_log_mu = PTHREAD_MUTEX_INITIALIZER;

static inline void tlog(const char *fmt, ...) {
  struct timeval tv;
  gettimeofday(&tv, NULL);
  struct tm *t = localtime(&tv.tv_sec);
  pthread_mutex_lock(&g_log_mu);
  fprintf(stderr, "[%02d:%02d:%02d.%03ld] ", t->tm_hour, t->tm_min, t->tm_sec, (long)(tv.tv_usec / 1000));
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc('\n', stderr);
  pthread_mutex_unlock(&g_log_mu);
}
