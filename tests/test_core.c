/*
 * Copyright (C) 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
 *
 * SPDX-FileCopyrightText: 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
/*
 * Pruebas unitarias de pbl_core.c: análisis de paquetes, la protección IPv4, listas CIDR,
 * veredictos estáticos, las cadenas de dirección de los registros y las consultas DNS, y la
 * contabilidad de Threadmax, y que un cliente de estadísticas que cierra su socket
 * antes de tiempo no puede matar al demonio (SIGPIPE). Paquetes fabricados, sin netlink y
 * sin DNS.
 */
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "pbl_core.h"

static int failures;
static int checks;

#define CHECK(cond) do { \
    checks++; \
    if (!(cond)) { \
        failures++; \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
    } \
} while (0)

/* Cabecera IPv4 (20 bytes, o 24 con ihl 6) + cabecera de transporte de 20 bytes. */
static size_t make_ipv4(unsigned char *p, int proto, const unsigned char src[4],
                        int sport, int dport, int tcpflags, int ihl)
{
    size_t h = (size_t)ihl * 4;

    memset(p, 0, 128);
    p[0] = (unsigned char)(0x40 | ihl);
    p[9] = (unsigned char)proto;
    memcpy(p + 12, src, 4);
    p[16] = 192; p[17] = 0; p[18] = 2; p[19] = 1;
    p[h] = (unsigned char)(sport >> 8);
    p[h + 1] = (unsigned char)(sport & 0xff);
    p[h + 2] = (unsigned char)(dport >> 8);
    p[h + 3] = (unsigned char)(dport & 0xff);
    if (proto == 6) {
        p[h + 13] = (unsigned char)tcpflags;
        return h + 20;
    }
    return h + 8;
}

static void test_parse(void)
{
    static const unsigned char src[4] = { 203, 0, 113, 7 };
    struct pbl_filter_opts all = { 1, 1 };
    struct pbl_filter_opts strict = { 0, 0 };
    struct packet_info ip;
    unsigned char p[128];
    size_t len;

    /* UDP SIP: verificado, dirección de origen en su orden, puertos leídos */
    len = make_ipv4(p, 17, src, 5070, 5060, 0, 5);
    CHECK(pbl_parse_packet(p, len, &all, &ip) == PBL_PKT_CHECK);
    CHECK(ip.b1 == 203 && ip.b2 == 0 && ip.b3 == 113 && ip.b4 == 7);
    CHECK(ip.s_port == 5070 && ip.d_port == 5060);
    CHECK(ip.protocol == 17 && ip.flags == 0);

    /* Opciones IP (ihl 6): puertos tras 24 bytes */
    len = make_ipv4(p, 6, src, 40000, 5061, PBL_TH_SYN, 6);
    CHECK(pbl_parse_packet(p, len, &all, &ip) == PBL_PKT_CHECK);
    CHECK(ip.s_port == 40000 && ip.d_port == 5061 && (ip.flags & PBL_TH_SYN));

    /* IPv6: aceptado sin búsqueda */
    memset(p, 0, sizeof(p));
    p[0] = 0x60;
    CHECK(pbl_parse_packet(p, 40, &all, &ip) == PBL_PKT_NOT_IPV4);
    CHECK(pbl_parse_packet(p, 0, &all, &ip) == PBL_PKT_NOT_IPV4);

    /* Truncado: más corto que la cabecera IP, los puertos o las banderas TCP */
    len = make_ipv4(p, 17, src, 5070, 5060, 0, 5);
    CHECK(pbl_parse_packet(p, 19, &all, &ip) == PBL_PKT_TRUNCATED);
    CHECK(pbl_parse_packet(p, 23, &all, &ip) == PBL_PKT_TRUNCATED);
    CHECK(pbl_parse_packet(p, 24, &all, &ip) == PBL_PKT_CHECK);
    len = make_ipv4(p, 6, src, 40000, 5060, PBL_TH_SYN, 5);
    CHECK(pbl_parse_packet(p, 33, &all, &ip) == PBL_PKT_TRUNCATED);
    CHECK(pbl_parse_packet(p, 34, &all, &ip) == PBL_PKT_CHECK);
    /* ihl menor que 5 está mal formado */
    p[0] = 0x44;
    CHECK(pbl_parse_packet(p, len, &all, &ip) == PBL_PKT_TRUNCATED);
    CHECK(pbl_parse_packet(NULL, 40, &all, &ip) == PBL_PKT_TRUNCATED);

    /* AllowNonPort25 no / AllowNonSyn no */
    len = make_ipv4(p, 17, src, 5070, 5060, 0, 5);
    CHECK(pbl_parse_packet(p, len, &strict, &ip) == PBL_PKT_FILTERED);
    len = make_ipv4(p, 6, src, 40000, 25, PBL_TH_SYN, 5);
    CHECK(pbl_parse_packet(p, len, &strict, &ip) == PBL_PKT_CHECK);
    len = make_ipv4(p, 6, src, 40000, 25, 0x10 /* ACK */, 5);
    CHECK(pbl_parse_packet(p, len, &strict, &ip) == PBL_PKT_FILTERED);
    /* UDP no tiene bandera SYN: solo se aplica el filtro de puertos */
    len = make_ipv4(p, 17, src, 40000, 25, 0, 5);
    CHECK(pbl_parse_packet(p, len, &strict, &ip) == PBL_PKT_CHECK);
}

static struct config_entry *entry(const char *s)
{
    struct config_entry *ce = calloc(1, sizeof(*ce));

    ce->string = (char *)s;
    if (parse_cidr(ce) != 0) {
        free(ce);
        return NULL;
    }
    return ce;
}

static int listed(const struct config_entry *list, int a, int b, int c, int d)
{
    struct packet_info ip;

    memset(&ip, 0, sizeof(ip));
    ip.b1 = (uint8_t)a; ip.b2 = (uint8_t)b; ip.b3 = (uint8_t)c; ip.b4 = (uint8_t)d;
    return check_packet_list(&ip, list);
}

static void test_cidr(void)
{
    struct config_entry *wl, *bl, *host, *any;
    struct packet_info ip;

    wl = entry("192.168.0.0/16");
    CHECK(wl != NULL);
    wl->next = entry("10.0.0.0/8");
    CHECK(wl->next != NULL);
    CHECK(listed(wl, 192, 168, 44, 1));
    CHECK(listed(wl, 10, 255, 0, 1));
    CHECK(!listed(wl, 192, 169, 0, 1));
    CHECK(!listed(wl, 11, 0, 0, 1));

    /* Una dirección simple es un /32 */
    host = entry("4.87.4.4");
    CHECK(host != NULL);
    CHECK(host->cidr.network == 32);
    CHECK(listed(host, 4, 87, 4, 4));
    CHECK(!listed(host, 4, 87, 4, 5));

    /* /0 coincide con todo (sin desplazamiento indefinido de 32 bits) */
    any = entry("0.0.0.0/0");
    CHECK(any != NULL);
    CHECK(any->cidr.processed == 0);
    CHECK(listed(any, 8, 8, 8, 8));

    /* Las entradas mal formadas se rechazan */
    CHECK(entry("256.1.1.1") == NULL);
    CHECK(entry("1.2.3") == NULL);
    CHECK(entry("1.2.3.4/33") == NULL);
    CHECK(entry("1.2.3.4/") == NULL);
    CHECK(entry("1.2.3.4x") == NULL);
    CHECK(entry("1..3.4") == NULL);
    CHECK(entry("1234.2.3.4") == NULL);

    /* Veredicto estático: la lista blanca prevalece sobre la lista negra */
    bl = entry("192.168.1.0/24");
    memset(&ip, 0, sizeof(ip));
    ip.b1 = 192; ip.b2 = 168; ip.b3 = 1; ip.b4 = 9;
    CHECK(pbl_static_verdict(&ip, wl, bl) == PBL_LIST_WHITELIST);
    CHECK(pbl_static_verdict(&ip, NULL, bl) == PBL_LIST_BLACKLIST);
    ip.b1 = 8;
    CHECK(pbl_static_verdict(&ip, wl, bl) == PBL_LIST_NONE);
    CHECK(pbl_static_verdict(NULL, wl, bl) == PBL_LIST_NONE);

    free(wl->next);
    free(wl);
    free(bl);
    free(host);
    free(any);
}

static void test_strings(void)
{
    struct packet_info ip;
    char buf[64];
    char tiny[8];

    memset(&ip, 0, sizeof(ip));
    ip.b1 = 203; ip.b2 = 0; ip.b3 = 113; ip.b4 = 7;
    ip.s_port = 5070; ip.d_port = 5060;

    /* Los registros muestran la dirección en su orden normal */
    pbl_ip_string(&ip, buf, sizeof(buf));
    CHECK(strcmp(buf, "203.0.113.7:5070.5060") == 0);
    pbl_ip_string(NULL, buf, sizeof(buf));
    CHECK(strcmp(buf, "-") == 0);

    /* Las listas DNS se consultan con la dirección invertida */
    CHECK(pbl_dnsbl_name(&ip, "rbl.example.net", buf, sizeof(buf)) == 0);
    CHECK(strcmp(buf, "7.113.0.203.rbl.example.net") == 0);
    CHECK(pbl_dnsbl_name(&ip, "rbl.example.net", tiny, sizeof(tiny)) == -1);
}

static void test_slots(void)
{
    struct pbl_thread_slots s = { PTHREAD_MUTEX_INITIALIZER, 0, 3 };
    struct pbl_thread_slots unlimited = { PTHREAD_MUTEX_INITIALIZER, 0, 0 };
    int i;

    /* Threadmax 3: tres trabajadores, el cuarto se rechaza */
    CHECK(pbl_slot_acquire(&s) == 1);
    CHECK(pbl_slot_acquire(&s) == 1);
    CHECK(pbl_slot_acquire(&s) == 1);
    CHECK(pbl_slot_acquire(&s) == 0);
    CHECK(pbl_slot_count(&s) == 3);
    pbl_slot_release(&s);
    CHECK(pbl_slot_count(&s) == 2);
    CHECK(pbl_slot_acquire(&s) == 1);
    CHECK(pbl_slot_acquire(&s) == 0);

    /* Threadmax 0: sin límite, pero siempre se cuenta */
    for (i = 0; i < 1000; i++) {
        CHECK(pbl_slot_acquire(&unlimited) == 1);
    }
    CHECK(pbl_slot_count(&unlimited) == 1000);
    for (i = 0; i < 1001; i++) {
        pbl_slot_release(&unlimited);
    }
    CHECK(pbl_slot_count(&unlimited) == 0);
}

#define RACE_THREADS 8
#define RACE_TRIES 2000

static struct pbl_thread_slots race = { PTHREAD_MUTEX_INITIALIZER, 0, 50 };

static void *race_worker(void *arg)
{
    int *got = arg;
    int i;

    for (i = 0; i < RACE_TRIES; i++) {
        *got += pbl_slot_acquire(&race);
    }
    return NULL;
}

/* Los trabajadores concurrentes nunca toman más de Threadmax espacios. */
static void test_slots_concurrent(void)
{
    pthread_t t[RACE_THREADS];
    int got[RACE_THREADS] = { 0 };
    int i, total = 0;

    for (i = 0; i < RACE_THREADS; i++) {
        pthread_create(&t[i], NULL, race_worker, &got[i]);
    }
    for (i = 0; i < RACE_THREADS; i++) {
        pthread_join(t[i], NULL);
        total += got[i];
    }
    CHECK(total == 50);
    CHECK(pbl_slot_count(&race) == 50);
}

/* Un hijo escribe en un socket cuyo lector ya no existe, como lo hace el hilo de estadísticas
 * cuando un cliente se desconecta antes de tiempo: con pbl_ignore_sigpipe() recibe
 * EPIPE y sigue vivo; sin él SIGPIPE lo mata. */
static int child_writes_to_closed_socket(int ignore)
{
    int sv[2];
    int status;
    pid_t pid;

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return -1;
    pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        signal(SIGPIPE, SIG_DFL);
        if (ignore && pbl_ignore_sigpipe() != 0) _exit(3);
        close(sv[1]);
        if (write(sv[0], "x", 1) < 0 && errno == EPIPE) _exit(0);
        _exit(2);
    }
    close(sv[0]);
    close(sv[1]);
    if (waitpid(pid, &status, 0) != pid) return -1;
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return WEXITSTATUS(status);
}

static void test_sigpipe(void)
{
    CHECK(child_writes_to_closed_socket(1) == 0);
    /* la verificación misma detecta el modo de fallo contra el que protege */
    CHECK(child_writes_to_closed_socket(0) == 128 + SIGPIPE);
}

int main(void)
{
    test_parse();
    test_cidr();
    test_strings();
    test_slots();
    test_slots_concurrent();
    test_sigpipe();

    if (failures) {
        fprintf(stderr, "test_core: %d of %d checks failed\n", failures, checks);
        return 1;
    }
    printf("test_core: %d checks passed\n", checks);
    return 0;
}
