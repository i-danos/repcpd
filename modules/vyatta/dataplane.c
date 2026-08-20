/**
 * @file dataplane.c  Program PCP requests to dataplane
 *
 * Copyright (c) 2019, AT&T Intellectual Property. All rights reserved.
 */
#include <czmq.h>
#include <json-c/json.h>
#include <re.h>
#include <repcpd.h>
#include <vplaned.h>
#include "vyatta.h"

#define ZMQ_TIMEOUT_MS 1000	/* Time to wait for vplaned/dataplane reply */

/* ZMQ socket to program dataplane */
static zsock_t *dataplane_sock;

static bool dataplane_open(void)
{
	struct vplaned_dataplane *dp = NULL;
	const char *url = NULL;
	zsock_t *vplaned_sock;
	bool ret = false;
	int err;

	if (dataplane_sock)
		/* Already open */
		return true;

	vplaned_sock = vplaned_connect();
	if (!vplaned_sock) {
		error("vplaned: cannot connect\n");
		return false;
	}

	err = vplaned_request_dataplane(vplaned_sock);
	if (err < 0) {
		error("vplaned: cannot request dataplane: %m\n", -err);
		goto out;
	}

	err = vplaned_dp_get_first(vplaned_sock, ZMQ_TIMEOUT_MS, true, &dp);
	if (err < 0 || !dp) {
		error("vplaned: cannot read dataplane url: %m\n", -err);
		goto out;
	}

	url = vplaned_dp_console(dp);
	/* ZMQ will keep retrying if IPC file not accessible */
	if ((strncmp(url, "ipc://", 6) == 0) &&
	    (access(url + 6, W_OK|R_OK) < 0)) {
		error("dataplane: cannot access url '%s': %m\n", url, errno);
		goto out;
	}

	dataplane_sock = zsock_new(ZMQ_REQ);
	if (!dataplane_sock) {
		error("dataplane: cannot open socket: %m\n", errno);
		goto out;
	}

	if (zsock_connect(dataplane_sock, url, NULL) < 0) {
		error("dataplane: cannot connect to '%s': %m\n", url, errno);
		goto out;
	}

	info("connected to dataplane '%s'\n", url);
	ret = true;

 out:
	vplaned_dp_destroy(&dp);
	vplaned_disconnect(&vplaned_sock);
	if (!ret)
		zsock_destroy(&dataplane_sock);
	return ret;
}

static char *send_recv(const char *cmd)
{
	char *reply = NULL;
	zmsg_t *resp;
	zframe_t *fr;

	if (zstr_send(dataplane_sock, cmd) < 0) {
		error("dataplane: cannot send '%s': %m\n", cmd, errno);
		return NULL;
	}

	/* Wait for and parse dataplane reply */
	zsock_set_rcvtimeo(dataplane_sock, ZMQ_TIMEOUT_MS);
	resp = zmsg_recv(dataplane_sock);
	if (!resp) {
		error("dataplane: timeout waiting for reply\n");
		return NULL;
	}

	if (!zframe_streq(zmsg_first(resp), "OK")) {
		error("dataplane: invalid reply\n");
		goto out;
	}

	fr = zmsg_next(resp);
	if (fr)
		reply = zframe_strdup(fr);
	if (!reply) {
		error("dataplane: cannot extract reply\n");
		goto out;
	}

 out:
	zmsg_destroy(&resp);
	return reply;
}

static bool parse_cgnat_map_reply(struct json_object *top_obj,
				  const char **error, uint32_t *lifetime,
				  const char **ifname, uint16_t *proto,
				  const char **subs_addr, uint16_t *subs_port,
				  const char **pub_addr, uint16_t *pub_port)
{
	struct json_object *map_obj;
	struct json_object *obj;
	int result;

	if (!json_object_object_get_ex(top_obj, "map", &map_obj))
		return false;

	if (!json_object_object_get_ex(map_obj, "intf", &obj))
		return false;
	*ifname = json_object_get_string(obj);
	if (!(*ifname))
		return false;

	if (!json_object_object_get_ex(map_obj, "proto", &obj))
		return false;
	errno = 0;
	*proto = json_object_get_int(obj);
	if (errno)
		return false;

	if (!json_object_object_get_ex(map_obj, "subs_addr", &obj))
		return false;
	*subs_addr = json_object_get_string(obj);
	if (!(*subs_addr))
		return false;

	if (!json_object_object_get_ex(map_obj, "subs_port", &obj))
		return false;
	errno = 0;
	*subs_port = json_object_get_int(obj);
	if (errno)
		return false;

	if (!json_object_object_get_ex(map_obj, "pub_addr", &obj))
		return false;
	*pub_addr = json_object_get_string(obj);
	if (!(*pub_addr))
		return false;

	if (!json_object_object_get_ex(map_obj, "pub_port", &obj))
		return false;
	errno = 0;
	*pub_port = json_object_get_int(obj);
	if (errno)
		return false;

	if (!json_object_object_get_ex(map_obj, "timeout", &obj))
		return false;
	errno = 0;
	*lifetime = json_object_get_int64(obj);
	if (errno)
		return false;

	if (!json_object_object_get_ex(map_obj, "result", &obj))
		return false;
	errno = 0;
	result = json_object_get_int(obj);
	if (errno)
		return false;

	*error = NULL;
	if (result < 0) {
		if (!json_object_object_get_ex(map_obj, "error", &obj))
			return false;
		*error = json_object_get_string(obj);
		if (!(*error))
			return false;
	}

	return true;
}

enum pcp_result dataplane_cgnat_map(const char *ifname, uint16_t proto,
				    const struct sa *saddr, struct sa *paddr,
				    uint32_t *lifetime, bool ext_match)
{
	enum pcp_result result = PCP_NO_RESOURCES;
	struct json_object *top_obj = NULL;
	char saddr_str[INET6_ADDRSTRLEN];
	char paddr_str[INET6_ADDRSTRLEN];
	const char *r_ifname;
	const char *r_error;
	const char *r_saddr;
	const char *r_paddr;
	uint32_t r_lifetime;
	uint16_t r_proto;
	uint16_t r_sport;
	uint16_t r_pport;
	char cmd[BUFSIZ];
	bool dp_error;
	char *reply;
	int err;

	sa_ntop(saddr, saddr_str, sizeof(saddr_str));
	sa_ntop(paddr, paddr_str, sizeof(paddr_str));

	/* Open connection to dataplane (if not already open) */
	if (!dataplane_open())
		return result;

	/* Construct and send dataplane cgnat map request */
	dp_error = true;
	snprintf(cmd, sizeof(cmd),
		 "cgn-op map intf %s timeout %u proto %u "
		 "subs-addr %s subs-port %u pub-addr %s pub-port %u",
		 ifname, *lifetime, proto, saddr_str, sa_port(saddr),
		 paddr_str, sa_port(paddr));
	debug("dataplane cgnat map request: %s\n", cmd);
	reply = send_recv(cmd);
	if (!reply)
		goto out;
	debug("dataplane cgnat map reply: %s\n", reply);

	/* Parse dataplane reply */
	top_obj = json_tokener_parse(reply);
	if (!top_obj)
		goto out;
	if (!parse_cgnat_map_reply(top_obj, &r_error, &r_lifetime,
				   &r_ifname, &r_proto, &r_saddr,
				   &r_sport, &r_paddr, &r_pport)) {
		error("dataplane: cannot parse cgnat map reply: %s\n", reply);
		goto out;
	}

	/* Got something reasonable back */
	dp_error = false;

	/* Check the reply matches what we sent */
	if (strcmp(ifname, r_ifname) || proto != r_proto ||
	    strcmp(saddr_str, r_saddr) || sa_port(saddr) != r_sport) {
		error("dataplane: cgnat map reply mismatch: %s -> %s\n",
		      cmd, reply);
		goto out;
	}

	/* TBD: check for specific error codes for mapping to PCP errors */
	if (!r_error) {
		/* Check if external matches suggested */
		if (ext_match &&
		    ((sa_port(paddr) != 0 && sa_port(paddr) != r_pport) ||
		     (!sa_is_any(paddr) && strcmp(paddr_str, r_paddr) != 0))) {
			result = PCP_CANNOT_PROVIDE_EXTERNAL;
			goto out;
		}

		/* Fill in results */
		err = sa_set_str(paddr, r_paddr, r_pport);
		if (err < 0) {
			error("dataplane: cannot set address %s-%u: %m",
			       r_paddr, r_pport, err);
			goto out;
		}
		*lifetime = r_lifetime;
		result = PCP_SUCCESS;
	}

 out:
	if (top_obj)
		json_object_put(top_obj);
	if (reply)
		free(reply);
	if (dp_error)
		dataplane_close();
	return result;
}

void dataplane_close(void)
{
	zsock_destroy(&dataplane_sock);
}

void dataplane_init(void)
{
	/* Ensure ZMQ does not take over SIGINT and SIGTERM */
	zsys_handler_set(NULL);
}
