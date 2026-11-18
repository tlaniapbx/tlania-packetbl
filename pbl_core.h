/*
 * pbl_core.h - packet parsing and list decisions of packetbl.
 *
 * Everything here is free of netlink, DNS and global state so that it can be
 * linked into the daemon and into the test harness in tests/.
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 */
#ifndef PBL_CORE_H
#define PBL_CORE_H

#include <stddef.h>
#include <stdint.h>
#include <pthread.h>

#define PBL_TH_SYN 0x02

/* IPv4 source address (b1.b2.b3.b4 in network order) and ports. */
struct packet_info {
    uint8_t b1;
    uint8_t b2;
    uint8_t b3;
    uint8_t b4;

    int s_port;
    int d_port;
    int protocol;   /* IP protocol number (6 TCP, 17 UDP, ...) */
    int flags;      /* TCP flags, 0 for other protocols */
};

struct cidr {
    uint32_t ip;
    uint32_t network;
    uint32_t processed;        /* network, but as a bitmask */
};

struct config_entry {
    char *string;
    struct config_entry *next;
    struct packet_info ip;
    struct cidr cidr;
};

/* Packet filters taken from the configuration file. */
struct pbl_filter_opts {
    int allow_non25;    /* AllowNonPort25 */
    int allow_nonsyn;   /* AllowNonSyn */
};

/* Result of pbl_parse_packet(). Anything but PBL_PKT_CHECK is accepted
 * by the daemon without any lookup. */
enum pbl_parse_result {
    PBL_PKT_CHECK = 0,      /* IPv4 packet to look up */
    PBL_PKT_NOT_IPV4,       /* IPv6 or garbage: accepted, never looked up */
    PBL_PKT_TRUNCATED,      /* shorter than its own headers */
    PBL_PKT_FILTERED        /* excluded by AllowNonPort25/AllowNonSyn */
};

/* Result of pbl_static_verdict(). */
enum pbl_list_result {
    PBL_LIST_NONE = 0,      /* not in the static lists, ask the DNS lists */
    PBL_LIST_WHITELIST,     /* accept */
    PBL_LIST_BLACKLIST      /* drop */
};

int pbl_parse_packet(const unsigned char *payload, size_t len,
                     const struct pbl_filter_opts *opts, struct packet_info *ip);

int parse_cidr(struct config_entry *ce);
int check_packet_list(const struct packet_info *ip, const struct config_entry *list);
int pbl_static_verdict(const struct packet_info *ip,
                       const struct config_entry *whitelist,
                       const struct config_entry *blacklist);

/* "a.b.c.d:sport.dport", the address in its normal order. */
void pbl_ip_string(const struct packet_info *ip, char *buf, size_t len);
/* "d.c.b.a.zone", the DNSBL query name. Returns -1 if it does not fit. */
int pbl_dnsbl_name(const struct packet_info *ip, const char *zone, char *buf, size_t len);

/* Worker thread accounting: every worker takes a slot before it is created
 * and gives it back when it ends. max == 0 means no limit (still counted). */
struct pbl_thread_slots {
    pthread_mutex_t lock;
    int count;
    int max;
};

int pbl_slot_acquire(struct pbl_thread_slots *s);  /* 1 = got a slot, 0 = full */
void pbl_slot_release(struct pbl_thread_slots *s);
int pbl_slot_count(struct pbl_thread_slots *s);

/* Ignore SIGPIPE for the whole process: a statistics client that closes
 * its socket early makes the write fail with EPIPE instead of killing the
 * daemon. Returns 0, or -1 when sigaction fails. */
int pbl_ignore_sigpipe(void);

#endif
