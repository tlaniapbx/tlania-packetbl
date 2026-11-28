/*
 * Tlania PBX
 * Open Source IP Telephony and Unified Communications
 * https://github.com/tlaniapbx
 * Based on Issabel 5
 *
 * Modifications Copyright (C) 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
 * Modified for Tlania: first modification 2026-11-16, last modification 2026-11-19.
 *
 * SPDX-FileCopyrightText: 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
/*
 * pbl_core.h - análisis de paquetes y decisiones de listas de packetbl.
 *
 * Todo lo de aquí está libre de netlink, DNS y estado global, de modo que puede
 * enlazarse en el demonio y en el arnés de pruebas de tests/.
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

/* Dirección de origen IPv4 (b1.b2.b3.b4 en orden de red) y puertos. */
struct packet_info {
    uint8_t b1;
    uint8_t b2;
    uint8_t b3;
    uint8_t b4;

    int s_port;
    int d_port;
    int protocol;   /* número de protocolo IP (6 TCP, 17 UDP, ...) */
    int flags;      /* banderas TCP, 0 para otros protocolos */
};

struct cidr {
    uint32_t ip;
    uint32_t network;
    uint32_t processed;        /* red, pero como máscara de bits */
};

struct config_entry {
    char *string;
    struct config_entry *next;
    struct packet_info ip;
    struct cidr cidr;
};

/* Filtros de paquetes tomados del archivo de configuración. */
struct pbl_filter_opts {
    int allow_non25;    /* AllowNonPort25 */
    int allow_nonsyn;   /* AllowNonSyn */
};

/* Resultado de pbl_parse_packet(). Todo lo que no sea PBL_PKT_CHECK lo acepta
 * el demonio sin ninguna búsqueda. */
enum pbl_parse_result {
    PBL_PKT_CHECK = 0,      /* paquete IPv4 a consultar */
    PBL_PKT_NOT_IPV4,       /* IPv6 o basura: aceptado, nunca consultado */
    PBL_PKT_TRUNCATED,      /* más corto que sus propias cabeceras */
    PBL_PKT_FILTERED        /* excluido por AllowNonPort25/AllowNonSyn */
};

/* Resultado de pbl_static_verdict(). */
enum pbl_list_result {
    PBL_LIST_NONE = 0,      /* no está en las listas estáticas, consultar las listas DNS */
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

/* "a.b.c.d:sport.dport", la dirección en su orden normal. */
void pbl_ip_string(const struct packet_info *ip, char *buf, size_t len);
/* "d.c.b.a.zone", el nombre de consulta DNSBL. Devuelve -1 si no cabe. */
int pbl_dnsbl_name(const struct packet_info *ip, const char *zone, char *buf, size_t len);

/* Contabilidad de hilos trabajadores: cada trabajador toma un espacio antes de crearse
 * y lo devuelve cuando termina. max == 0 significa sin límite (aun así se cuenta). */
struct pbl_thread_slots {
    pthread_mutex_t lock;
    int count;
    int max;
};

int pbl_slot_acquire(struct pbl_thread_slots *s);  /* 1 = obtuvo un espacio, 0 = lleno */
void pbl_slot_release(struct pbl_thread_slots *s);
int pbl_slot_count(struct pbl_thread_slots *s);

/* Ignora SIGPIPE en todo el proceso: un cliente de estadísticas que cierra
 * su socket antes de tiempo hace fallar la escritura con EPIPE en lugar de matar al
 * demonio. Devuelve 0, o -1 cuando falla sigaction. */
int pbl_ignore_sigpipe(void);

#endif
