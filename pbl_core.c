/*
 * Tlania PBX
 * Open Source IP Telephony and Unified Communications
 * https://github.com/tlaniapbx
 * Based on Issabel 5
 *
 * Modifications Copyright (C) 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
 * Modified for Tlania: first modification 2026-11-16, last modification 2026-11-19.
 *
 * SPDX-FileCopyrightText: Copyright 2004 Russell Miller
 * SPDX-FileCopyrightText: Copyright 2017 Alvaro Cano <alvaro.cano@zevenet.com>
 * SPDX-FileCopyrightText: Copyright 2019 Nicolas Gudino <nicolas@issabel.com>
 * SPDX-FileCopyrightText: 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
/*
 * pbl_core.c - análisis de paquetes y decisiones de listas de packetbl.
 *
 * Copyright 2004 Russell Miller
 * Copyright 2017 Alvaro Cano <alvaro.cano@zevenet.com>
 * Copyright 2019 Nicolas Gudino <nicolas@issabel.com>
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 */
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pbl_core.h"

#define IPPROTO_TCP_NUM 6
#define IPV4_MIN_HEADER 20

/*
 * Rellena "ip" a partir del paquete IPv4 en bruto entregado por NFQUEUE.
 *
 * Solo se maneja IPv4: la regla de nftables encola únicamente "meta nfproto ipv4" y
 * el demonio enlaza solo AF_INET, por lo que un paquete IPv6 aquí es inesperado y se
 * acepta sin ninguna búsqueda (PBL_PKT_NOT_IPV4). Toda lectura está acotada por
 * "len"; un paquete demasiado corto para sus propias cabeceras es PBL_PKT_TRUNCATED.
 */
int pbl_parse_packet(const unsigned char *payload, size_t len,
                     const struct pbl_filter_opts *opts, struct packet_info *ip)
{
    size_t header_size;

    if (payload == NULL || ip == NULL) {
        return PBL_PKT_TRUNCATED;
    }
    memset(ip, 0, sizeof(*ip));

    if (len < 1 || (payload[0] >> 4) != 4) {
        return PBL_PKT_NOT_IPV4;
    }

    header_size = (size_t)(payload[0] & 0x0F) * 4;
    if (header_size < IPV4_MIN_HEADER || len < header_size) {
        return PBL_PKT_TRUNCATED;
    }

    ip->protocol = payload[9];
    ip->b1 = payload[12];
    ip->b2 = payload[13];
    ip->b3 = payload[14];
    ip->b4 = payload[15];

    /* Puertos: los primeros cuatro bytes de las cabeceras TCP y UDP. */
    if (len < header_size + 4) {
        return PBL_PKT_TRUNCATED;
    }
    ip->s_port = payload[header_size] * 256 + payload[header_size + 1];
    ip->d_port = payload[header_size + 2] * 256 + payload[header_size + 3];

    /* Banderas TCP: byte 14 de la cabecera TCP. Otros protocolos no las tienen. */
    if (ip->protocol == IPPROTO_TCP_NUM) {
        if (len < header_size + 14) {
            return PBL_PKT_TRUNCATED;
        }
        ip->flags = payload[header_size + 13] & 0x3F;
    }

    if (opts != NULL) {
        if (opts->allow_non25 == 0 && ip->d_port != 25) {
            return PBL_PKT_FILTERED;
        }
        /* El filtro SYN solo tiene sentido para TCP. */
        if (opts->allow_nonsyn == 0 && ip->protocol == IPPROTO_TCP_NUM
                && (ip->flags & PBL_TH_SYN) == 0) {
            return PBL_PKT_FILTERED;
        }
    }

    return PBL_PKT_CHECK;
}

/* Un octeto decimal (1-3 dígitos, 0-255) que termina en '.', '/' o al final. */
static const char *parse_octet(const char *p, unsigned int *out)
{
    unsigned int v = 0;
    int digits = 0;

    while (*p >= '0' && *p <= '9') {
        v = v * 10 + (unsigned int)(*p - '0');
        p++;
        if (++digits > 3) {
            return NULL;
        }
    }
    if (digits == 0 || v > 255) {
        return NULL;
    }
    *out = v;
    return p;
}

/*
 * Analiza ce->string como "a.b.c.d" (un solo host, /32) o "a.b.c.d/n" con
 * n en 0..32. Devuelve 0 si tiene éxito, -1 ante una entrada mal formada.
 */
int parse_cidr(struct config_entry *ce)
{
    unsigned int oct[4];
    unsigned int bits = 32;
    const char *p;
    int i;

    if (ce == NULL || ce->string == NULL) {
        return -1;
    }

    p = ce->string;
    for (i = 0; i < 4; i++) {
        p = parse_octet(p, &oct[i]);
        if (p == NULL) {
            return -1;
        }
        if (i < 3) {
            if (*p != '.') {
                return -1;
            }
            p++;
        }
    }
    if (*p == '/') {
        p = parse_octet(p + 1, &bits);
        if (p == NULL || bits > 32) {
            return -1;
        }
    }
    if (*p != '\0') {
        return -1;
    }

    ce->ip.b1 = (uint8_t)oct[0];
    ce->ip.b2 = (uint8_t)oct[1];
    ce->ip.b3 = (uint8_t)oct[2];
    ce->ip.b4 = (uint8_t)oct[3];

    ce->cidr.network = bits;
    ce->cidr.processed = bits == 0 ? 0 : 0xffffffffU << (32 - bits);
    ce->cidr.ip = (oct[0] << 24) | (oct[1] << 16) | (oct[2] << 8) | oct[3];
    /* Enmascarar los bits de host, solo confunden la comparación. */
    ce->cidr.ip &= ce->cidr.processed;

    return 0;
}

/* 1 si "ip" está dentro de uno de los CIDR de "list", 0 en caso contrario. */
int check_packet_list(const struct packet_info *ip, const struct config_entry *list)
{
    uint32_t addr;

    if (ip == NULL) {
        return 0;
    }

    addr = ((uint32_t)ip->b1 << 24) | ((uint32_t)ip->b2 << 16)
        | ((uint32_t)ip->b3 << 8) | (uint32_t)ip->b4;

    for (; list != NULL; list = list->next) {
        if ((addr & list->cidr.processed) == list->cidr.ip) {
            return 1;
        }
    }
    return 0;
}

/* Primero las listas estáticas: la lista blanca prevalece sobre la lista negra. */
int pbl_static_verdict(const struct packet_info *ip,
                       const struct config_entry *whitelist,
                       const struct config_entry *blacklist)
{
    if (check_packet_list(ip, whitelist)) {
        return PBL_LIST_WHITELIST;
    }
    if (check_packet_list(ip, blacklist)) {
        return PBL_LIST_BLACKLIST;
    }
    return PBL_LIST_NONE;
}

void pbl_ip_string(const struct packet_info *ip, char *buf, size_t len)
{
    if (buf == NULL || len == 0) {
        return;
    }
    if (ip == NULL) {
        snprintf(buf, len, "-");
        return;
    }
    snprintf(buf, len, "%u.%u.%u.%u:%d.%d", ip->b1, ip->b2, ip->b3, ip->b4,
             ip->s_port, ip->d_port);
}

int pbl_dnsbl_name(const struct packet_info *ip, const char *zone, char *buf, size_t len)
{
    int n;

    if (ip == NULL || zone == NULL || buf == NULL || len == 0) {
        return -1;
    }
    n = snprintf(buf, len, "%u.%u.%u.%u.%s", ip->b4, ip->b3, ip->b2, ip->b1, zone);
    if (n < 0 || (size_t)n >= len) {
        return -1;
    }
    return 0;
}

int pbl_slot_acquire(struct pbl_thread_slots *s)
{
    int ok = 0;

    pthread_mutex_lock(&s->lock);
    if (s->max <= 0 || s->count < s->max) {
        s->count++;
        ok = 1;
    }
    pthread_mutex_unlock(&s->lock);
    return ok;
}

void pbl_slot_release(struct pbl_thread_slots *s)
{
    pthread_mutex_lock(&s->lock);
    if (s->count > 0) {
        s->count--;
    }
    pthread_mutex_unlock(&s->lock);
}

int pbl_slot_count(struct pbl_thread_slots *s)
{
    int n;

    pthread_mutex_lock(&s->lock);
    n = s->count;
    pthread_mutex_unlock(&s->lock);
    return n;
}

int pbl_ignore_sigpipe(void)
{
    struct sigaction sa;

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = SIG_IGN;
    sigemptyset(&sa.sa_mask);
    return sigaction(SIGPIPE, &sa, NULL);
}
