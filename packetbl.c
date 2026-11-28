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
    Copyright 2004 Russell Miller
    Copyright 2017 Alvaro Cano <alvaro.cano@zevenet.com>
    Copyright 2019 Nicolas Gudino <nicolas@issabel.com>

    This program is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 2 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with this program; if not, write to the Free Software
    Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
*/

#include "packetbl.h"
#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <ctype.h>
#include <syslog.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <unistd.h>
#include <getopt.h>
#include <time.h>
#include <errno.h>
#include <pthread.h>
#include <stdarg.h>
#include <signal.h>
#include <linux/netfilter.h>
#include <libnetfilter_queue/libnetfilter_queue.h>

#include <dotconf.h>

#include "pbl_core.h"
#include "directresolv.h"

#ifdef USE_SOCKSTAT
#include <sys/un.h>
#endif

#ifndef BUFFERSIZE
#define BUFFERSIZE 65536
#endif
#ifdef USE_CACHE
#  ifndef USE_CACHE_DEF_LEN
#    define USE_CACHE_DEF_LEN 8192
#  endif
#  ifndef USE_CACHE_DEF_TTL
#    define USE_CACHE_DEF_TTL 3600
#  endif
#endif

/* Bytes de cada paquete en cola copiados al espacio de usuario: suficientes para una cabecera IPv4
 * con opciones (60) más los primeros 14 bytes de TCP o UDP. */
#define PBL_COPY_RANGE 256

#define MAXBUF      4096
#define IPSTR_LEN   64
#define DNSNAME_LEN 512

/* argumento del hilo trabajador */
struct thr_arg {
    struct nfq_q_handle *queue_handle;
    struct packet_info ip;
    uint32_t id;
};

struct config_entry *blacklistbl = NULL;
struct config_entry *whitelistbl = NULL;
struct config_entry *blacklist = NULL;
struct config_entry *whitelist = NULL;

/* Parámetros de ejecución */
static int arg_debug = 0;
static int arg_quiet = 0;
static int arg_foreground = 0;
static char *packetbl_configfile = NULL;
static char *packetbl_pidfile = NULL;

struct bl_context {
    int permissions;
    const char *current_end_token;
};

static pthread_mutex_t lock_queue = PTHREAD_MUTEX_INITIALIZER;
#ifdef USE_CACHE
static pthread_mutex_t lock_cache = PTHREAD_MUTEX_INITIALIZER;
#endif

/* Hilos trabajadores vivos; Threadmax se aplica sobre este valor. */
static struct pbl_thread_slots thread_slots = { PTHREAD_MUTEX_INITIALIZER, 0, 0 };
static pthread_attr_t thr_attr;

static double cur_time(void)
{
    return time(NULL) * 1000000.0;
}

enum permissions {
    O_ROOT = 1,
    O_HOSTSECTION = 2,
    O_LAST = 4
};

static DOTCONF_CB(host_section_open);
static DOTCONF_CB(common_section_close);
static DOTCONF_CB(common_option);
static DOTCONF_CB(toggle_option);
static DOTCONF_CB(facility_option);

static const char *end_host = "</host>";

struct config {
    int allow_non25;
    int allow_nonsyn;
    int default_accept;
    int dryrun;
    int log_facility;
    int log_level;
    int queueno;
    int quiet;
    int debug;
    int queue_size;
    int threads_max;
};
static struct config conf = { 0, 0, 1, 0, LOG_DAEMON, 5, 0, 1, 0, 0, 0 };

/* Los contadores los actualiza cada hilo trabajador: siempre de forma atómica. */
struct pbl_stat_info {
    uint32_t cacheaccept;
    uint32_t cachereject;
    uint32_t whitelistblhits;
    uint32_t blacklistblhits;
    uint32_t whitelisthits;
    uint32_t blacklisthits;
    uint32_t fallthroughhits;
    uint32_t totalpackets;
};
static struct pbl_stat_info statistics = { 0, 0, 0, 0, 0, 0, 0, 0 };
#define STAT_INC(field) __atomic_add_fetch(&statistics.field, 1, __ATOMIC_RELAXED)
#define STAT_GET(field) __atomic_load_n(&statistics.field, __ATOMIC_RELAXED)

#ifdef USE_CACHE
struct packet_cache_t {
    uint32_t ipaddr;
    time_t expires;
    int action;
};
static struct packet_cache_t *packet_cache = NULL;
static uint32_t packet_cache_len = USE_CACHE_DEF_LEN;
static uint16_t packet_cache_ttl = USE_CACHE_DEF_TTL;
#endif

void logmsg(const int debug, const int priority, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));
int check_packet_dnsbl(const struct packet_info *ip, const struct config_entry *list);
void parse_config(void);
void print_help(void);
void parse_arguments(int argc, char **argv);
#ifdef USE_SOCKSTAT
void pbl_init_sockstat(void);
#endif
static void pbl_set_verdict(struct nfq_q_handle *h, uint32_t id, unsigned int verdict);
static int callback_threads(struct nfq_q_handle *qh, struct nfgenmsg *nfmsg,
                            struct nfq_data *nfa, void *data);

static const configoption_t options[] = {
    {"<host>", ARG_NONE, host_section_open, NULL, O_ROOT},
    {"</host>", ARG_NONE, common_section_close, NULL, O_ROOT},
    {"blacklistbl", ARG_STR, common_option, NULL, O_HOSTSECTION},
    {"whitelistbl", ARG_STR, common_option, NULL, O_HOSTSECTION},
    {"whitelist", ARG_STR, common_option, NULL, O_HOSTSECTION},
    {"blacklist", ARG_STR, common_option, NULL, O_HOSTSECTION},
    {"fallthroughaccept", ARG_TOGGLE, toggle_option, NULL, O_ROOT},
    {"allownonport25", ARG_TOGGLE, toggle_option, NULL, O_ROOT},
    {"allownonsyn", ARG_TOGGLE, toggle_option, NULL, O_ROOT},
    {"dryrun", ARG_TOGGLE, toggle_option, NULL, O_ROOT},
    {"quiet", ARG_TOGGLE, toggle_option, NULL, O_ROOT},
#ifdef USE_CACHE
    {"cachettl", ARG_INT, toggle_option, NULL, O_ROOT},
    {"cachesize", ARG_INT, toggle_option, NULL, O_ROOT},
#endif
    {"logfacility", ARG_STR, facility_option, NULL, O_ROOT},
    {"loglevel", ARG_INT, toggle_option, NULL, O_ROOT},
    {"queueno", ARG_INT, toggle_option, NULL, O_ROOT},
    {"queuesize", ARG_INT, toggle_option, NULL, O_ROOT},
    {"threadmax", ARG_INT, toggle_option, NULL, O_ROOT},
    LAST_CONTEXT_OPTION
};

/* Aquí solo llamadas seguras para señales asíncronas. */
static void sig_term_handler(int signum)
{
    (void)signum;
    if (packetbl_pidfile != NULL) {
        unlink(packetbl_pidfile);
    }
    _exit(EXIT_SUCCESS);
}

static void catch_sigterm(void)
{
    struct sigaction sa;

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = sig_term_handler;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    /* Un cliente de estadísticas que cierra su socket antes de tiempo no debe matarnos */
    pbl_ignore_sigpipe();
}

/*
 * Registra en syslog y, con un nivel de depuración superior a "debug", en stdout.
 */
void logmsg(const int debug, const int priority, const char *fmt, ...)
{
    char buf[MAXBUF + 1];
    va_list ap;

    buf[MAXBUF] = '\0';
    va_start(ap, fmt);
    vsnprintf(buf, MAXBUF, fmt, ap);
    va_end(ap);
    if (debug >= 0 && conf.debug > debug) {
        printf("%s\n", buf);
    }

    if (conf.log_level >= priority) {
        syslog(priority, "%s", buf);
    }
}

static void write_pidfile(pid_t pid)
{
    FILE *pidf;

    if (packetbl_pidfile == NULL) {
        return;
    }
    pidf = fopen(packetbl_pidfile, "w");
    if (!pidf) {
        logmsg(0, LOG_ERR, "Can't write PID %d to %s", (int)pid, packetbl_pidfile);
        return;
    }
    fprintf(pidf, "%d\n", (int)pid);
    fclose(pidf);
}

/*
 * Convertirse en demonio: cierra stdin/stdout/stderr, inicia una nueva sesión y hace fork.
 * El padre escribe el PID del hijo en el archivo PID (-p) y termina.
 */
static void daemonize(void)
{
    pid_t pid;

    if (chdir("/") != 0) {
        logmsg(0, LOG_ERR, "chdir(/) failed: %s", strerror(errno));
    }

    close(STDIN_FILENO);
    close(STDOUT_FILENO);
    close(STDERR_FILENO);

    setsid();

    pid = fork();

    if (pid > 0) {
        write_pidfile(pid);
        exit(EXIT_SUCCESS);
    }
    if (pid < 0) {
        logmsg(0, LOG_ERR, "Fork failed while daemonizing: %s", strerror(errno));
        exit(EXIT_FAILURE);
    }
}

#ifdef USE_CACHE
/* Hash de la dirección; como máximo 21675, reducido módulo el tamaño de la caché. */
static uint32_t packet_cache_hash(const struct packet_info *ip)
{
    uint32_t hash;

    hash = (uint32_t)ip->b1 << 6;
    hash += (uint32_t)ip->b2 << 4;
    hash += (uint32_t)ip->b3 << 2;
    hash += ip->b4;
    return hash;
}

static void packet_cache_clear(void)
{
    uint32_t i;

    if (packet_cache == NULL) return;

    for (i = 0; i < packet_cache_len; i++) {
        packet_cache[i].ipaddr = 0;
        packet_cache[i].action = NF_ACCEPT;
        packet_cache[i].expires = 0;
    }
}

static uint32_t packet_info_to_ip(const struct packet_info *ip)
{
    return ((uint32_t)ip->b1 << 24) | ((uint32_t)ip->b2 << 16)
        | ((uint32_t)ip->b3 << 8) | (uint32_t)ip->b4;
}
#endif

/*
 * Decide NF_ACCEPT o NF_DROP para una dirección de origen IPv4: caché, lista blanca
 * estática, lista negra estática, listas blancas DNS, listas negras DNS, caso por defecto.
 */
static int packet_check_ip(const struct packet_info *ip)
{
    int retval;
    char ipstr[IPSTR_LEN];
#ifdef USE_CACHE
    uint32_t ipaddr_check = packet_info_to_ip(ip);
    uint32_t cache_hash = 0;
    time_t currtime = time(NULL);
    int cached = -1;

    if (packet_cache != NULL && packet_cache_len > 0) {
        cache_hash = packet_cache_hash(ip) % packet_cache_len;
        pthread_mutex_lock(&lock_cache);
        if (packet_cache[cache_hash].ipaddr == ipaddr_check
                && packet_cache[cache_hash].expires > currtime) {
            cached = packet_cache[cache_hash].action;
        }
        pthread_mutex_unlock(&lock_cache);
    }

    if (cached != -1) {
        pbl_ip_string(ip, ipstr, sizeof(ipstr));
        if (cached == NF_DROP) {
            STAT_INC(cachereject);
        } else {
            STAT_INC(cacheaccept);
        }
        if (!conf.quiet) {
            logmsg(0, LOG_INFO, "[Found in cache (%s)] [%s]",
                   cached == NF_DROP ? "reject" : "accept", ipstr);
        }
        return cached;
    }
#endif

    pbl_ip_string(ip, ipstr, sizeof(ipstr));

    switch (pbl_static_verdict(ip, whitelist, blacklist)) {
    case PBL_LIST_WHITELIST:
        if (!conf.quiet) {
            logmsg(0, LOG_NOTICE, "[accept whitelist] [%s]", ipstr);
        }
        STAT_INC(whitelisthits);
        retval = NF_ACCEPT;
        break;
    case PBL_LIST_BLACKLIST:
        if (!conf.quiet) {
            logmsg(0, LOG_NOTICE, "[reject blacklist] [%s]", ipstr);
        }
        STAT_INC(blacklisthits);
        retval = NF_DROP;
        break;
    default:
        if (check_packet_dnsbl(ip, whitelistbl) == 1) {
            if (!conf.quiet) {
                logmsg(0, LOG_NOTICE, "[accept dnsbl] [%s]", ipstr);
            }
            STAT_INC(whitelistblhits);
            retval = NF_ACCEPT;
        } else if (check_packet_dnsbl(ip, blacklistbl) == 1) {
            if (!conf.quiet) {
                logmsg(0, LOG_NOTICE, "[reject dnsbl] [%s]", ipstr);
            }
            STAT_INC(blacklistblhits);
            retval = NF_DROP;
        } else {
            retval = conf.default_accept == 1 ? NF_ACCEPT : NF_DROP;
            if (!conf.quiet) {
                logmsg(0, LOG_INFO, "[%s fallthrough] [%s]",
                       retval == NF_ACCEPT ? "accept" : "reject", ipstr);
            }
            STAT_INC(fallthroughhits);
        }
        break;
    }

#ifdef USE_CACHE
    if (packet_cache != NULL && packet_cache_len > 0) {
        pthread_mutex_lock(&lock_cache);
        packet_cache[cache_hash].ipaddr = ipaddr_check;
        packet_cache[cache_hash].action = retval;
        packet_cache[cache_hash].expires = currtime + packet_cache_ttl;
        pthread_mutex_unlock(&lock_cache);
    }
#endif

    return retval;
}

/* Hilo trabajador: busca un paquete y da su veredicto. */
static void *pbl_worker(void *arguments)
{
    struct thr_arg *arg = arguments;
    struct packet_info ip = arg->ip;
    struct nfq_q_handle *qh = arg->queue_handle;
    uint32_t id = arg->id;
    int ret;

    free(arg);

    logmsg(3, LOG_DEBUG, "Thread opened [%d]", pbl_slot_count(&thread_slots));

    ret = packet_check_ip(&ip);
    if (ret != NF_DROP) {
        ret = NF_ACCEPT;
    }
    logmsg(2, LOG_DEBUG, "Got packet from %u.%u.%u.%u: %d",
           ip.b1, ip.b2, ip.b3, ip.b4, ret);
    pbl_set_verdict(qh, id, (unsigned int)ret);

    pbl_slot_release(&thread_slots);
    logmsg(3, LOG_DEBUG, "Thread closed [%d]", pbl_slot_count(&thread_slots));

    return NULL;
}

/* Como máximo un mensaje de "límite de hilos" por segundo bajo una inundación. */
static void log_thread_limit(void)
{
    static time_t last;
    time_t now = time(NULL);

    if (now != __atomic_load_n(&last, __ATOMIC_RELAXED)) {
        __atomic_store_n(&last, now, __ATOMIC_RELAXED);
        logmsg(0, LOG_WARNING, "Thread limit (Threadmax %d) reached. Accepting packets.",
               conf.threads_max);
    }
}

/*
 * Callback de NFQUEUE, se ejecuta en el hilo principal: analiza el paquete y lo entrega a
 * un nuevo hilo trabajador. Todo camino da un veredicto al paquete.
 */
static int callback_threads(struct nfq_q_handle *qh, struct nfgenmsg *nfmsg,
                            struct nfq_data *nfa, void *data)
{
    struct nfqnl_msg_packet_hdr *ph;
    struct thr_arg *argp;
    struct packet_info ip;
    struct pbl_filter_opts opts;
    unsigned char *payload = NULL;
    pthread_t tid;
    uint32_t id;
    int plen, ret;

    (void)nfmsg;
    (void)data;

    ph = nfq_get_msg_packet_hdr(nfa);
    if (ph == NULL) {
        logmsg(0, LOG_ERR, "Queued message without packet header");
        return 0;
    }
    id = ntohl(ph->packet_id);

    plen = nfq_get_payload(nfa, &payload);
    if (plen < 0) {
        pbl_set_verdict(qh, id, NF_ACCEPT);
        logmsg(0, LOG_ERR, "Error reading packet. Accepting packet.");
        return 0;
    }

    opts.allow_non25 = conf.allow_non25;
    opts.allow_nonsyn = conf.allow_nonsyn;
    ret = pbl_parse_packet(payload, (size_t)plen, &opts, &ip);
    if (ret != PBL_PKT_CHECK) {
        pbl_set_verdict(qh, id, NF_ACCEPT);
        logmsg(1, LOG_DEBUG, "Packet not checked (%s). Accepting packet.",
               ret == PBL_PKT_NOT_IPV4 ? "not IPv4" :
               ret == PBL_PKT_TRUNCATED ? "truncated" : "filtered");
        return 0;
    }

    if (!pbl_slot_acquire(&thread_slots)) {
        pbl_set_verdict(qh, id, NF_ACCEPT);
        log_thread_limit();
        return 0;
    }

    argp = malloc(sizeof(*argp));
    if (argp == NULL) {
        pbl_slot_release(&thread_slots);
        pbl_set_verdict(qh, id, NF_ACCEPT);
        logmsg(0, LOG_ERR, "thr_arg malloc");
        return 0;
    }
    argp->queue_handle = qh;
    argp->id = id;
    argp->ip = ip;

    ret = pthread_create(&tid, &thr_attr, pbl_worker, argp);
    if (ret != 0) {
        free(argp);
        pbl_slot_release(&thread_slots);
        pbl_set_verdict(qh, id, NF_ACCEPT);
        logmsg(0, LOG_ERR, "Error creating thread (%d alive): %s",
               pbl_slot_count(&thread_slots), strerror(ret));
    }
    return 0;
}

/*
 * Da un veredicto. Los veredictos se envían desde muchos hilos por el único socket
 * netlink, por lo que se serializan. DryRun convierte todo veredicto en NF_ACCEPT.
 */
static void pbl_set_verdict(struct nfq_q_handle *h, uint32_t id, unsigned int verdict)
{
    pthread_mutex_lock(&lock_queue);
    if (conf.dryrun == 1) {
        verdict = NF_ACCEPT;
    }
    if (nfq_set_verdict(h, id, verdict, 0, NULL) < 0) {
        logmsg(1, LOG_ERR, "nfq_set_verdict failed for packet %u", id);
    }
    pthread_mutex_unlock(&lock_queue);
}

static void nfqueue_hint(void)
{
    struct stat fbuf;

    if (stat("/proc/net/netfilter/nfnetlink_queue", &fbuf) != 0 && errno == ENOENT) {
        fprintf(stderr, "Please make sure you have\ncompiled a kernel with the Netfilter QUEUE target built in, or loaded the appropriate module (nfnetlink_queue).\n");
        logmsg(-1, LOG_ERR, "nfnetlink_queue is not available (modprobe nfnetlink_queue)");
    }
}

int main(int argc, char **argv)
{
    static char buf[BUFFERSIZE] __attribute__((aligned));
    struct nfq_q_handle *handle = NULL;
    struct nfq_handle *h;
    int fd;
    int rv;
    uint32_t flags = NFQA_CFG_F_FAIL_OPEN;
    uint32_t mask = NFQA_CFG_F_FAIL_OPEN;

    conf.debug = 0;
    conf.threads_max = 0;

    catch_sigterm();

    /* Analizar los argumentos de ejecución. */
    parse_arguments(argc, argv);

    /* Analizar nuestros datos de configuración. */
    parse_config();

    if (conf.dryrun == 1 && conf.log_level < 5) {
        conf.log_level = 5;
    }

    openlog("packetbl", LOG_PID, conf.log_facility);

    if (arg_debug) {
        conf.debug = arg_debug;
    }

    if (arg_quiet == 1) {
        conf.quiet = 1;
    }

    thread_slots.max = conf.threads_max;

    logmsg(0, LOG_DEBUG, "Debug level %d", conf.debug);
    logmsg(0, LOG_DEBUG, "Linking to queue %d", conf.queueno);

    if (conf.debug == 0 && !arg_foreground) {
        daemonize();
    } else {
        write_pidfile(getpid());
    }

#ifdef USE_SOCKSTAT
    pbl_init_sockstat();
#endif

#ifdef USE_CACHE
    if (packet_cache_len > 0) {
        packet_cache = malloc(sizeof(*packet_cache) * packet_cache_len);
        if (packet_cache == NULL) {
            logmsg(0, LOG_ERR, "Cannot allocate the cache, running without it");
        }
    } else {
        packet_cache = NULL;
    }

    packet_cache_clear();
#endif

    pthread_attr_init(&thr_attr);
    pthread_attr_setdetachstate(&thr_attr, PTHREAD_CREATE_DETACHED);

    logmsg(2, LOG_DEBUG, "Creating nfq handle...");
    if ((h = nfq_open()) == NULL) {
        logmsg(1, LOG_ERR, "Couldn't create nfq handle: %s", strerror(errno));
        nfqueue_hint();
        exit(EXIT_FAILURE);
    }
    /* nfq_(un)bind_pf no hacen nada en Linux >= 3.8; se conservan para kernels más antiguos. */
    logmsg(2, LOG_DEBUG, "unbinding nfq handle...");
    if (nfq_unbind_pf(h, AF_INET) < 0) {
        logmsg(1, LOG_ERR, "Couldn't unbind nf_queue handler for AF_INET");
        exit(EXIT_FAILURE);
    }
    logmsg(2, LOG_DEBUG, "binding nfq handle...");
    if (nfq_bind_pf(h, AF_INET) < 0) {
        logmsg(1, LOG_ERR, "Couldn't bind nf_queue handler for AF_INET");
        nfqueue_hint();
        exit(EXIT_FAILURE);
    }
    logmsg(2, LOG_DEBUG, "creating queue...");
    if ((handle = nfq_create_queue(h, (uint16_t)conf.queueno, &callback_threads, NULL)) == NULL) {
        logmsg(1, LOG_ERR, "nfq_create_queue failed: %s", strerror(errno));
        nfqueue_hint();
        exit(EXIT_FAILURE);
    }

    /* Falla en abierto: el kernel acepta paquetes cuando la cola está llena. */
    logmsg(2, LOG_DEBUG, "Configuring fail-open flag...");
    if (nfq_set_queue_flags(handle, mask, flags) == -1) {
        logmsg(1, LOG_WARNING, "nfq_set_queue_flags(FAIL_OPEN) failed");
    }

    if (nfq_set_mode(handle, NFQNL_COPY_PACKET, PBL_COPY_RANGE) == -1) {
        logmsg(1, LOG_ERR, "nfq_set_mode error: %s", strerror(errno));
        exit(EXIT_FAILURE);
    }

    if (conf.queue_size) {
        if (nfq_set_queue_maxlen(handle, (uint32_t)conf.queue_size)) {
            logmsg(1, LOG_ERR, "nfq_set_queue_maxlen");
            exit(EXIT_FAILURE);
        }
    }

    logmsg(1, LOG_INFO, "packetbl started successfully");

    /* Bucle principal de procesamiento de paquetes: termina solo con una señal. El callback se ejecuta
     * aquí y da veredictos mediante pbl_set_verdict(). */
    fd = nfq_fd(h);
    logmsg(2, LOG_DEBUG, "Entering main loop.");
    while (1) {
        rv = (int)recv(fd, buf, sizeof(buf), 0);
        if (rv > 0) {
            STAT_INC(totalpackets);
            nfq_handle_packet(h, buf, rv);
            continue;
        }
        if (rv < 0 && errno == ENOBUFS) {
            /* El kernel descartó mensajes (falla en abierto: aceptados). */
            logmsg(1, LOG_WARNING, "NFQUEUE receive buffer overrun");
            continue;
        }
        if (rv < 0 && errno == EINTR) {
            continue;
        }
        logmsg(0, LOG_ERR, "recv on the queue failed: %s", rv < 0 ? strerror(errno) : "closed");
        sleep(1);
    }
}

/*
 * Analiza el archivo de configuración. Aborta el programa cuando no se puede leer,
 * por lo que solo se llama durante el arranque.
 */
void parse_config(void)
{
    configfile_t *configfilehandle;
    struct bl_context context;

    memset(&context, 0, sizeof(context));

    configfilehandle = dotconf_create(packetbl_configfile != NULL ? packetbl_configfile : CONFIGFILE,
                                      options, (void *)&context, CASE_INSENSITIVE);
    if (!configfilehandle) {
        fprintf(stderr, "Error opening config file\n");
        exit(EXIT_FAILURE);
    }

    if (dotconf_command_loop(configfilehandle) == 0) {
        fprintf(stderr, "Error reading configuration file\n");
        exit(EXIT_FAILURE);
    }

    dotconf_cleanup(configfilehandle);
}

void print_help(void)
{
    printf("Usage: packetbl [OPTION]...\n"
           "  -h\t\t- Show this help\n"
           "  -f <FILE>\t- Choose a config file\n"
           "  -q\t\t- Run the binary in quiet mode, packetbl does not log the verdict\n"
           "  -p <FILE>\t- Set a PID file\n"
           "  -F\t\t- Stay in the foreground (systemd Type=simple)\n"
           "  -V\t\t- Show packetbl version\n"
           "  -d <level>\t- Run packetbl with a debug level (stays in the foreground)\n");
}

/*
 * Analiza la línea de comandos. Los errores abortan el programa.
 */
void parse_arguments(int argc, char **argv)
{
    int ch;

    while ((ch = getopt(argc, argv, "hf:qp:FVd:")) != -1) {
        switch (ch) {
        case 'h':
            print_help();
            exit(EXIT_SUCCESS);
        case 'q':
            arg_quiet = 1;
            break;
        case 'V':
            printf("%s\n", PACKAGE_VERSION);
            exit(EXIT_SUCCESS);
        case 'F':
            arg_foreground = 1;
            break;
        case 'f':
            packetbl_configfile = optarg;
            if (access(packetbl_configfile, F_OK) == -1) {
                printf("The configuration file %s doesn't exist\n", packetbl_configfile);
                exit(EXIT_FAILURE);
            }
            break;
        case 'p':
            packetbl_pidfile = optarg;
            if (access(packetbl_pidfile, F_OK) != -1) {
                printf("The pid file %s already exist\n", packetbl_pidfile);
                exit(EXIT_FAILURE);
            }
            break;
        case 'd':
            arg_debug = atoi(optarg);
            break;
        case '?':
        default:
            print_help();
            exit(EXIT_FAILURE);
        }
    }
}

static DOTCONF_CB(common_section_close)
{
    struct bl_context *context = (struct bl_context *)ctx;

    (void)cmd;
    return context->current_end_token;
}

static DOTCONF_CB(toggle_option)
{
    (void)ctx;

    if (strcasecmp(cmd->name, "fallthroughaccept") == 0) {
        conf.default_accept = cmd->data.value;
        return NULL;
    }
    if (strcasecmp(cmd->name, "allownonport25") == 0) {
        conf.allow_non25 = cmd->data.value;
        return NULL;
    }
    if (strcasecmp(cmd->name, "dryrun") == 0) {
        conf.dryrun = cmd->data.value;
        return NULL;
    }
    if (strcasecmp(cmd->name, "allownonsyn") == 0) {
        conf.allow_nonsyn = cmd->data.value;
        return NULL;
    }
    if (strcasecmp(cmd->name, "queueno") == 0) {
        if (cmd->data.value < 0 || cmd->data.value > 65535) {
            logmsg(-1, LOG_ERR, "Error parsing config: queueno must be 0-65535");
            exit(EXIT_FAILURE);
        }
        conf.queueno = cmd->data.value;
        return NULL;
    }
    if (strcasecmp(cmd->name, "queuesize") == 0) {
        if (cmd->data.value < 0) {
            logmsg(-1, LOG_ERR, "Error parsing config: queuesize cannot be a negative value");
            exit(EXIT_FAILURE);
        }
        conf.queue_size = cmd->data.value;
        return NULL;
    }
    if (strcasecmp(cmd->name, "quiet") == 0) {
        conf.quiet = cmd->data.value;
        return NULL;
    }
    if (strcasecmp(cmd->name, "loglevel") == 0) {
        if (cmd->data.value < 0) {
            logmsg(-1, LOG_ERR, "Error parsing config: loglevel cannot be a negative value");
            exit(EXIT_FAILURE);
        }
        if (cmd->data.value > 7) {
            logmsg(-1, LOG_ERR, "Error parsing config: loglevel cannot be greater than 7");
            exit(EXIT_FAILURE);
        }
        conf.log_level = cmd->data.value;
        return NULL;
    }
    if (strcasecmp(cmd->name, "threadmax") == 0) {
        if (cmd->data.value < 0) {
            logmsg(-1, LOG_ERR, "Error parsing config: threadmax cannot be a negative value");
            exit(EXIT_FAILURE);
        }
        conf.threads_max = cmd->data.value;
        return NULL;
    }

    if (strcasecmp(cmd->name, "cachettl") == 0) {
#ifdef USE_CACHE
        if (cmd->data.value < 0 || cmd->data.value > 65535) {
            logmsg(0, LOG_ERR, "Error parsing config: cachettl must be 0-65535");
            exit(EXIT_FAILURE);
        }
        packet_cache_ttl = (uint16_t)cmd->data.value;
#else
        logmsg(0, LOG_ERR, "Ignoring cache parameter, it is compiled without cache option");
#endif
        return NULL;
    }
    if (strcasecmp(cmd->name, "cachesize") == 0) {
#ifdef USE_CACHE
        if (cmd->data.value < 0) {
            logmsg(0, LOG_ERR, "Error parsing config: cachesize cannot be a negative value");
            exit(EXIT_FAILURE);
        }
        packet_cache_len = (uint32_t)cmd->data.value;
#else
        logmsg(0, LOG_ERR, "Ignoring cache parameter, it is compiled without cache option");
#endif
        return NULL;
    }

    return NULL;
}

static DOTCONF_CB(facility_option)
{
    static const struct { const char *name; int facility; } facilities[] = {
        {"auth", LOG_AUTH}, {"authpriv", LOG_AUTHPRIV}, {"cron", LOG_CRON},
        {"daemon", LOG_DAEMON}, {"kern", LOG_KERN}, {"lpr", LOG_LPR},
        {"mail", LOG_MAIL}, {"news", LOG_NEWS}, {"syslog", LOG_SYSLOG},
        {"user", LOG_USER}, {"uucp", LOG_UUCP}, {"local0", LOG_LOCAL0},
        {"local1", LOG_LOCAL1}, {"local2", LOG_LOCAL2}, {"local3", LOG_LOCAL3},
        {"local4", LOG_LOCAL4}, {"local5", LOG_LOCAL5}, {"local6", LOG_LOCAL6},
        {"local7", LOG_LOCAL7},
    };
    size_t i;

    (void)ctx;
    for (i = 0; i < sizeof(facilities) / sizeof(facilities[0]); i++) {
        if (strcasecmp(cmd->data.str, facilities[i].name) == 0) {
            conf.log_facility = facilities[i].facility;
            return NULL;
        }
    }
    logmsg(0, LOG_ERR, "Log facility %s is invalid", cmd->data.str);
    exit(EXIT_FAILURE);
}

static void list_append(struct config_entry **head, struct config_entry *ce)
{
    struct config_entry *tmp;

    if (*head == NULL) {
        *head = ce;
        return;
    }
    for (tmp = *head; tmp->next != NULL; tmp = tmp->next)
        ;
    tmp->next = ce;
}

static DOTCONF_CB(common_option)
{
    struct config_entry *ce;

    (void)ctx;

    ce = calloc(1, sizeof(struct config_entry));
    if (ce == NULL) {
        return NULL;
    }
    ce->string = strdup(cmd->data.str);
    if (ce->string == NULL) {
        free(ce);
        return NULL;
    }

    if (strcasecmp(cmd->name, "blacklistbl") == 0) {
        list_append(&blacklistbl, ce);
    } else if (strcasecmp(cmd->name, "whitelistbl") == 0) {
        list_append(&whitelistbl, ce);
    } else if (strcasecmp(cmd->name, "whitelist") == 0 || strcasecmp(cmd->name, "blacklist") == 0) {
        if (parse_cidr(ce) == -1) {
            fprintf(stderr, "Error parsing CIDR in %s, ignoring\n", ce->string);
            free(ce->string);
            free(ce);
            return NULL;
        }
        list_append(strcasecmp(cmd->name, "whitelist") == 0 ? &whitelist : &blacklist, ce);
    } else {
        free(ce->string);
        free(ce);
    }

    return NULL;
}

static DOTCONF_CB(host_section_open)
{
    struct bl_context *context = (struct bl_context *)ctx;
    const char *old_end_token = context->current_end_token;
    int old_override = context->permissions;
    const char *err = NULL;

    context->permissions |= O_HOSTSECTION;
    context->current_end_token = end_host;

    while (!cmd->configfile->eof) {
        err = dotconf_command_loop_until_error(cmd->configfile);
        if (!err) {
            err = "</host> is missing";
            break;
        }

        if (err == context->current_end_token)
            break;

        dotconf_warning(cmd->configfile, DCLOG_ERR, 0, err);
    }

    context->current_end_token = old_end_token;
    context->permissions = old_override;

    if (err != end_host)
        return err;

    return NULL;
}

/*
 * 1 si "ip" está listada en una de las listas DNS de "list", 0 en caso contrario
 * (también cuando falla la propia consulta).
 */
int check_packet_dnsbl(const struct packet_info *ip, const struct config_entry *list)
{
    ldns_resolver *res_def = NULL;
    char lookupbuf[DNSNAME_LEN];
    double start_req = 0;
    int found = 0;

    if (ip == NULL || list == NULL) {
        return 0;
    }

    if (conf.debug > 0) {
        start_req = cur_time();
    }

    if (configure_direct_nameserver(&res_def, NULL) != 0 || res_def == NULL) {
        logmsg(0, LOG_ERR, "Create default nameservers failed");
        return 0;
    }

    for (; list != NULL && !found; list = list->next) {
        if (pbl_dnsbl_name(ip, list->string, lookupbuf, sizeof(lookupbuf)) != 0) {
            logmsg(0, LOG_ERR, "DNS list name too long: %s", list->string);
            continue;
        }
        logmsg(-1, LOG_DEBUG, "Sending to default DNS: %s", lookupbuf);
        if (dns_query(res_def, lookupbuf)) {
            found = 1;
            logmsg(-1, LOG_NOTICE, "The IP %u.%u.%u.%u was found in the domain %s",
                   ip->b1, ip->b2, ip->b3, ip->b4, list->string);
        }
    }

    if (conf.debug > 1) {
        logmsg(1, LOG_DEBUG, "finish thread, thread time (%.3f sec)",
               (cur_time() - start_req) / 1000000.0);
    }

    ldns_resolver_deep_free(res_def);
    return found;
}

#ifdef USE_SOCKSTAT
/*
 * Hilo de estadísticas: sirve un informe de texto en el socket UNIX SOCKSTAT_PATH
 * (/run/packetbl/packetbl.sock por defecto, directorio creado por la unidad).
 */
static void *pbl_sockstat_thread(void *tdata)
{
    struct sockaddr_un sockinfo;
    FILE *sockfp = NULL;
    char buf[64] = {0};
    time_t current_time;
    int master_sockfd, sockfd;
    mode_t old_umask;

    (void)tdata;

    /* Eliminar cualquier socket residual que haya quedado. */
    unlink(SOCKSTAT_PATH);

    master_sockfd = socket(PF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (master_sockfd < 0) {
        logmsg(-1, LOG_ERR, "Error creating socket: %s", strerror(errno));
        return NULL;
    }

    memset(&sockinfo, 0, sizeof(sockinfo));
    sockinfo.sun_family = AF_UNIX;
    if (strlen(SOCKSTAT_PATH) >= sizeof(sockinfo.sun_path)) {
        logmsg(-1, LOG_ERR, "Socket path too long: %s", SOCKSTAT_PATH);
        close(master_sockfd);
        return NULL;
    }
    strcpy(sockinfo.sun_path, SOCKSTAT_PATH);

    /* Solo root (y su grupo) puede leer las estadísticas. */
    old_umask = umask(0117);
    if (bind(master_sockfd, (struct sockaddr *)&sockinfo, sizeof(sockinfo)) < 0) {
        umask(old_umask);
        logmsg(-1, LOG_ERR, "Error binding to socket %s: %s", SOCKSTAT_PATH, strerror(errno));
        close(master_sockfd);
        return NULL;
    }
    umask(old_umask);

    if (listen(master_sockfd, 3) < 0) {
        logmsg(-1, LOG_ERR, "Error listening on socket: %s", strerror(errno));
        close(master_sockfd);
        unlink(SOCKSTAT_PATH);
        return NULL;
    }

    current_time = time(NULL);
    ctime_r(&current_time, buf);

    while (1) {
        sockfd = accept(master_sockfd, NULL, NULL);
        if (sockfd < 0) continue;

        sockfp = fdopen(sockfd, "w");
        if (sockfp == NULL) {
            close(sockfd);
            continue;
        }

        fprintf(sockfp, "Running since: %s", buf);
        fprintf(sockfp, "Statistics:\n");
        fprintf(sockfp, "  Cache hits (accept): %u\n", STAT_GET(cacheaccept));
        fprintf(sockfp, "  Cache hits (reject): %u\n", STAT_GET(cachereject));
        fprintf(sockfp, "  DNS Whitelist hits: %u\n", STAT_GET(whitelistblhits));
        fprintf(sockfp, "  DNS Blacklist hits: %u\n", STAT_GET(blacklistblhits));
        fprintf(sockfp, "  Whitelist hits: %u\n", STAT_GET(whitelisthits));
        fprintf(sockfp, "  Blacklist hits: %u\n", STAT_GET(blacklisthits));
        fprintf(sockfp, "  Fall through hits: %u\n", STAT_GET(fallthroughhits));
        fprintf(sockfp, "  Total packets: %u\n", STAT_GET(totalpackets));
        fprintf(sockfp, "  Worker threads: %d\n", pbl_slot_count(&thread_slots));
        fclose(sockfp);
    }

    return NULL;
}

void pbl_init_sockstat(void)
{
    pthread_t pthread_data;
    int pthread_ret;

    pthread_ret = pthread_create(&pthread_data, NULL, pbl_sockstat_thread, NULL);
    if (pthread_ret != 0) {
        logmsg(-1, LOG_ERR, "pthread_create failed: %s", strerror(pthread_ret));
        return;
    }
    pthread_detach(pthread_data);
}
#endif
