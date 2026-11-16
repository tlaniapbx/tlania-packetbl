
#ifndef DIRECTRESOLV_H
#define DIRECTRESOLV_H

#include <ldns/ldns.h>

/*
 * Create a resolver from a resolv.conf-style file (NULL: /etc/resolv.conf).
 * Returns -1 on failure, 0 on success.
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
 * Query the A record of "domain_str".
 * Returns 1 when the name resolves (the address is listed), 0 otherwise,
 * including on timeouts and DNS errors.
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

    /* IPv4 lists answer with A records. */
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
