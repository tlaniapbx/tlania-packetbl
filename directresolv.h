
#ifndef DIRECTRESOLV_H
#define DIRECTRESOLV_H

#include <ldns/ldns.h>

/*
 * Crea un resolver a partir de un archivo estilo resolv.conf (NULL: /etc/resolv.conf).
 * Devuelve -1 ante un fallo, 0 si tiene éxito.
 */
static int configure_direct_nameserver(ldns_resolver **res, const char *filename)
{
    ldns_status s;

    s = ldns_resolver_new_frm_file(res, filename);
    if (s != LDNS_STATUS_OK) {
        *res = NULL;
        return -1;
    }

    return 0;
}

/*
 * Consulta el registro A de "domain_str".
 * Devuelve 1 cuando el nombre se resuelve (la dirección está listada), 0 en caso contrario,
 * incluidos los tiempos de espera agotados y los errores de DNS.
 */
static int dns_query(ldns_resolver *res, const char *domain_str)
{
    ldns_rdf *domain;
    ldns_rr_list *result = NULL;
    ldns_pkt *p;
    int resolved = 0;

    domain = ldns_dname_new_frm_str(domain_str);
    if (!domain) {
        return 0;
    }

    /* Las listas IPv4 responden con registros A. */
    p = ldns_resolver_query(res, domain, LDNS_RR_TYPE_A, LDNS_RR_CLASS_IN, LDNS_RD);
    if (p != NULL) {
        result = ldns_pkt_rr_list_by_type(p, LDNS_RR_TYPE_A, LDNS_SECTION_ANSWER);
        if (result) {
            resolved = 1;
            ldns_rr_list_deep_free(result);
        }
        ldns_pkt_free(p);
    }
    ldns_rdf_deep_free(domain);

    return resolved;
}

#endif
