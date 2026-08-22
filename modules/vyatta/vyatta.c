/**
 * @file vyatta.c  PCP module for vyatta dataplane
 *
 * Copyright (c) 2019, AT&T Intellectual Property. All rights reserved.
 */
#define _GNU_SOURCE
#include <net/if.h>
#include <stdlib.h>
#include <string.h>
#include <re.h>
#include <repcpd.h>
#include "vyatta.h"

/* PCP configuration */
struct pcp_config {
	bool nonce_check;		/* validate the nonce */
	bool from_client;		/* accept from clients */
	bool from_tp;			/* accept from third party */
	struct list tp_interfaces;	/* third-party interfaces */
	struct list prefixes;		/* internal prefixes */
};

/* Third-party interface */
struct tp_interface {
	struct le le;			/* list element */
	char interface[IFNAMSIZ];	/* interface name */
};

/* Internal prefix */
struct prefix {
	struct le le;			/* list element */
	struct sa addr;			/* AF and address */
	struct sa mask;			/* mask */
	uint8_t len;			/* length */
	char interface[IFNAMSIZ];	/* feature interface name */
	bool announce;			/* accept announce requests */
	bool map;			/* accept map requests */
};


/* Mapping table to check nonce */
static struct mapping_table *table;

/* Our PCP configuration */
static struct pcp_config config;


/* Configuration handlers */
static void prefix_destructor(void *arg)
{
	struct prefix *p = arg;

	list_unlink(&p->le);
}

static int prefix_handler(const struct pl *pl, void *arg)
{
	struct prefix *p;
	char *str = NULL;
	uint32_t mask;
	struct le *le;
	char *sep;
	int len;
	int err;
	int i;

	(void)arg;

	debug("prefix: %r\n", pl);

	p = mem_zalloc(sizeof(*p), prefix_destructor);
	if (!p)
		return ENOMEM;

	err = pl_strdup(&str, pl);
	if (err)
		goto out;

	/* Prefix */
	sep = strtok(str, "/");
	if (!sep) {
		err = EINVAL;
		goto out;
	}

	err = sa_set_str(&p->addr, sep, 0);
	if (err)
		goto out;

	/* Length */
	sep = strtok(NULL, ",");
	if (!sep) {
		err = EINVAL;
		goto out;
	}

	/* Only handle IPv4 at present */
	len = atoi(sep);
	if (len < 0 || len > 32 || sa_af(&p->addr) != AF_INET) {
		err = EINVAL;
		goto out;
	}

	/* Noddy loop to construct mask from length */
	mask = 0;
	for (i = 0; i < len; i++)
		mask = (mask << 1) | 1;
	mask <<= (32 - i);

	sa_set_in(&p->mask, mask, 0);

	/* Feature interface - required */
	sep = strtok(NULL, ",");
	if (!sep) {
		err = EINVAL;
		goto out;
	}

	snprintf(p->interface, sizeof(p->interface), "%s", sep);

	/* opcode support - optional */
	sep = strtok(NULL, ",");
	while (sep) {
		if (0 == strcmp(sep, "announce"))
			p->announce = true;
		else if (0 == strcmp(sep, "map"))
			p->map = true;
		sep = strtok(NULL, ",");
	}

	debug("internal prefix: %j/%j %s%s%s\n",
	      &p->addr, &p->mask, p->interface,
	      p->announce ? " announce" : "",
	      p->map ? " map" : "");

	/* Insert with longest prefix first */
	for (le = list_head(&config.prefixes); le; le = le->next) {
		struct prefix *p1 = le->data;

		if (p->len <= p1->len)
			break;
	}
	if (le)
		list_insert_before(&config.prefixes, le, &p->le, p);
	else
		list_append(&config.prefixes, &p->le, p);
	err = 0;

out:
	mem_deref(str);
	if (err) {
		error("cannot parse prefix %r: %m\n", pl, err);
		mem_deref(p);
	}
	return err;
}

static void tp_destructor(void *arg)
{
	struct tp_interface *tp = arg;

	list_unlink(&tp->le);
}

static int thirdparty_if_handler(const struct pl *pl, void *arg)
{
	struct tp_interface *tp;

	(void)arg;

	debug("thirdparty: %r\n", pl);

	tp = mem_zalloc(sizeof(*tp), tp_destructor);
	if (!tp)
		return ENOMEM;
	pl_strcpy(pl, tp->interface, sizeof(tp->interface));
	list_append(&config.tp_interfaces, &tp->le, tp);
	return 0;
}

static int load_config(const struct conf *conf)
{
	int err;

	config.nonce_check = true;
	list_init(&config.tp_interfaces);
	list_init(&config.prefixes);

	err = conf_get_bool(conf, "nonce_check", &config.nonce_check);
	if (err && ENOENT != err)
		return err;

	err = conf_apply(conf, "prefix", prefix_handler, 0);
	if (err)
		return err;

	err = conf_get_bool(conf, "client", &config.from_client);
	if (err && ENOENT != err)
		return err;

	err = conf_get_bool(conf, "thirdparty", &config.from_tp);
	if (err && ENOENT != err)
		return err;

	err = conf_apply(conf, "thirdparty_interface", thirdparty_if_handler, 0);
	if (err != ENOENT)
		return err;

	return 0;
}

static bool match_tp_interface(struct le *le, void *arg)
{
	struct tp_interface *tp = le->data;
	const char *ifname = arg;

	return (0 == strcmp(tp->interface, ifname));
}

static bool match_prefix(struct le *le, void *arg)
{
	struct prefix *p = le->data;
	struct sa *iaddr = arg;
	uint32_t prefix;
	uint32_t addr;
	uint32_t mask;

	prefix = sa_in(&p->addr);
	mask = sa_in(&p->mask);
	addr = sa_in(iaddr);

	return ((prefix & mask) == (addr & mask));
}

static bool announce_handler(struct udp_sock *us, const struct sa *src,
			     struct mbuf *mb, struct pcp_msg *msg)
{
	struct prefix *pfx;
	int err;

	if (msg->hdr.opcode != PCP_ANNOUNCE)
		return false;

	/* Validate internal address against allowed */
	pfx = NULL;
	if (list_head(&config.prefixes)) {
		struct le *le;

		le = list_apply(&config.prefixes, true, match_prefix,
		                /* discard const */(void *)src);
		if (le)
			pfx = le->data;
	}
	if (!pfx || !pfx->announce) {
		debug("announce: unsupported client %J ignored\n", src);
		return true;
	}

	if (msg->hdr.lifetime != 0) {
		debug("announce: request from %J has non-zero lifetime\n", src);

		pcp_ereply(us, src, mb, PCP_MALFORMED_REQUEST);
		return true;
	}

	err = pcp_reply(us, src, mb, msg->hdr.opcode, PCP_SUCCESS,
			0, repcpd_epoch_time(), NULL);
	if (err)
		error("announce: failed to reply to %J: %m\n", src, err);
	else
		debug("announce: replied to request from %J\n", src);

	return true;
}

static bool map_handler(struct udp_sock *us, const struct sa *src,
			struct mbuf *mb, struct pcp_msg *msg)
{
	enum pcp_result result = PCP_NO_RESOURCES;
	struct pcp_map *map = &msg->pld.map;
	struct in6_pktinfo *pktinfo6;
	char ipstr[INET6_ADDRSTRLEN];
	char in_ifname[IF_NAMESIZE];
	struct in_pktinfo *pktinfo;
	struct mapping *mapping;
	struct pcp_option *opt;
	struct prefix *pfx;
	struct sa *iaddr;
	bool ext_suggest;
	bool pref_fail;
	int err;

	if (msg->hdr.opcode != PCP_MAP)
		return false;

	/* Note the input interface for third party check */
	in_ifname[0] = '\0';
	pktinfo = udp_get_recv_pktinfo(us, AF_INET);
	if (pktinfo) {
		(void)if_indextoname(pktinfo->ipi_ifindex, in_ifname);
		debug("map: rxif %d(%s), dst %s, src %J\n",
		       pktinfo->ipi_ifindex, in_ifname,
		       inet_ntoa(pktinfo->ipi_addr), src);
	}
	pktinfo6 = udp_get_recv_pktinfo(us, AF_INET6);
	if (pktinfo6) {
		(void)if_indextoname(pktinfo6->ipi6_ifindex, in_ifname);
		debug("map: rxif %d(%s), dst %s, src %J\n",
		       pktinfo6->ipi6_ifindex, in_ifname,
		       inet_ntop(AF_INET6, &pktinfo6->ipi6_addr, ipstr,
				 sizeof(ipstr)),
		       src);
	}

	if (!map->int_port) {
		debug("map: wildcard/dmz not supported\n");
		result = PCP_UNSUPP_PROTOCOL;
		goto error;
	}
	else if (!map->proto) {
		result = PCP_MALFORMED_REQUEST;
		goto error;
	}
	else if (map->proto != IPPROTO_TCP && map->proto != IPPROTO_UDP &&
		 map->proto != IPPROTO_UDPLITE && map->proto != IPPROTO_DCCP) {
		result = PCP_UNSUPP_PROTOCOL;
		goto error;
	}

	/* We don't support filters */
	opt = pcp_msg_option(msg, PCP_OPTION_FILTER);
	if (opt) {
		if (msg->hdr.lifetime)
			result = PCP_EXCESSIVE_REMOTE_PEERS;
		else
			result = PCP_MALFORMED_OPTION;
		goto error;
	}

	/* Make sure lifetime is sane */
	if (msg->hdr.lifetime)
		msg->hdr.lifetime = pcp_lifetime_calculate(msg->hdr.lifetime);

	opt = pcp_msg_option(msg, PCP_OPTION_THIRD_PARTY);
	if (opt) {
		if (!config.from_tp) {
			debug("map: %J third party not allowed\n", src);
			result = PCP_UNSUPP_OPTION;
			goto error;
		}

		if (list_head(&config.tp_interfaces)) {
			/* Validate input interface against allowed */
			if (!list_apply(&config.tp_interfaces, true,
					match_tp_interface, in_ifname)) {
				debug("map: %J third party request on "
				      "unexpected interface %s\n",
				      src, in_ifname);
				result = PCP_UNSUPP_OPTION;
				goto error;
			}
		}

		iaddr = &opt->u.third_party;
	} else {
		if (!config.from_client) {
			debug("map: %J client request not allowed\n", src);
			result = PCP_NOT_AUTHORIZED;
			goto error;
		}
		iaddr = &msg->hdr.cli_addr;
	}
	sa_set_port(iaddr, map->int_port);

	/* Validate internal address against allowed */
	pfx = NULL;
	if (list_head(&config.prefixes)) {
		struct le *le;

		le = list_apply(&config.prefixes, true, match_prefix, iaddr);
		if (le)
			pfx = le->data;
	}
	if (!pfx || !pfx->map) {
		debug("map: %J unsupported internal address %J\n", src, iaddr);
		result = PCP_NOT_AUTHORIZED;
		goto error;
	}

	opt = pcp_msg_option(msg, PCP_OPTION_DESCRIPTION);
	debug("map %s: %u(%s) src=%J int=%J ext=%J %u %s\n",
		msg->hdr.lifetime ? "update" : "delete",
		map->proto, pcp_proto_name(map->proto),
		&msg->hdr.cli_addr, iaddr, &map->ext_addr,
		msg->hdr.lifetime,
		opt ? opt->u.description : "NULL");

	mapping = mapping_find(table, map->proto, iaddr);
	if (mapping) {
		/* Simple Threat Model, verify nonce */
		if (config.nonce_check &&
		    !pcp_nonce_cmp(msg, mapping->map.nonce)) {
			debug("map: %s(%u) %J NONCE mismatch\n",
			      pcp_proto_name(map->proto), map->proto, iaddr);
			result = PCP_NOT_AUTHORIZED;
			goto error;
		}
	}

	/* We require suggested external to match if prefer failure */
	ext_suggest = (sa_port(&map->ext_addr) != 0 ||
		       !sa_is_any(&map->ext_addr));
	pref_fail = (pcp_msg_option(msg, PCP_OPTION_PREFER_FAILURE) != NULL);
	result = dataplane_cgnat_map(pfx->interface, map->proto, iaddr,
				     &map->ext_addr, &msg->hdr.lifetime,
				     ext_suggest && pref_fail);
	if (result != PCP_SUCCESS && ext_suggest) {
		/* suggested external failed, reject or retry with wildcard */
		if (pref_fail) {
			result = PCP_CANNOT_PROVIDE_EXTERNAL;
			goto error;
		}
		sa_set_str(&map->ext_addr, "0.0.0.0", 0);
		result = dataplane_cgnat_map(pfx->interface, map->proto, iaddr,
					     &map->ext_addr,
					     &msg->hdr.lifetime, false);
	}
	if (result != PCP_SUCCESS)
		goto error;

	debug("map response: %u(%s) %J %J %u\n",
		map->proto, pcp_proto_name(map->proto),
		&msg->hdr.cli_addr, &map->ext_addr,
		msg->hdr.lifetime);

	if (msg->hdr.lifetime) {
		if (mapping) {
			mapping_refresh(mapping, msg->hdr.lifetime);
		} else if (config.nonce_check) {
			/* Store mappings so can check nonce on updates */
			err = mapping_create(&mapping, table, PCP_MAP,
					     map->proto, iaddr, pfx->interface,
					     &map->ext_addr, NULL,
					     msg->hdr.lifetime, map->nonce,
					     opt ? opt->u.description : NULL);
			if (err) {
				warning("mapping create failed: %m\n", err);
				/* continue anyway as dataplane has it */
			}
		}
	} else {
		mapping = mem_deref(mapping);
	}

	/* reply SUCCESS */
	err = pcp_reply(us, src, mb, msg->hdr.opcode, PCP_SUCCESS,
			msg->hdr.lifetime, repcpd_epoch_time(), map);
	if (err) {
		error("map: failed to send reply to %J: %m\n", src, err);
		goto error;
	}

	return true;

 error:
	debug("map: replying error %s to %J\n", pcp_result_name(result), src);
	pcp_ereply(us, src, mb, result);

	return true;
}


static struct repcpd_pcp announce = {
	.reqh = announce_handler,
};

static struct repcpd_pcp map = {
	.reqh = map_handler,
};


static int module_close(void)
{
	debug("vyatta: module closing..\n");

	dataplane_close();
	repcpd_unregister_handler(&announce);
	repcpd_unregister_handler(&map);
	table = mem_deref(table);
	backend_close();

	return 0;
}


static int module_init(void)
{
	int err;

	log_enable_stderr(false);
	repcpd_register_handler(&announce);
	repcpd_register_handler(&map);
	backend_init();
	dataplane_init();
	err = mapping_table_alloc(&table, "REPCPD-MAP");
	if (err)
		goto out;
	err = load_config(_conf());
	if (err)
		goto out;

	debug("vyatta: module loaded\n");

out:
	if (err)
		module_close();
	return err;
}


const struct mod_export exports = {
	.name  = "vyatta",
	.type  = "pcp",
	.init  = module_init,
	.close = module_close,
};
