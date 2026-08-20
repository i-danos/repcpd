/**
 * @file backend.c  Dummy PCP backend for vyatta dataplane
 * The daemon requires a backend to be present, so we register a dummy one.
 *
 * Copyright (c) 2019, AT&T Intellectual Property. All rights reserved.
 */
#include <re.h>
#include <repcpd.h>
#include "vyatta.h"

static int backend_new(const char *name)
{
	(void)name;
	return 0;
}

static void backend_flush(const char *name)
{
	(void)name;
}

static int backend_append(const char *name, int proto,
			  const struct sa *ext_addr,
			  const char *ext_ifname,
			  const struct sa *int_addr,
			  const char *descr)
{
	(void)name;
	(void)proto;
	(void)ext_addr;
	(void)ext_ifname;
	(void)int_addr;
	(void)descr;
	return 0;
}

static void backend_delete(const char *name, int proto,
			   const struct sa *ext_addr,
			   const char *ext_ifname,
			   const struct sa *int_addr,
			   const char *descr)
{
	(void)name;
	(void)proto;
	(void)ext_addr;
	(void)ext_ifname;
	(void)int_addr;
	(void)descr;
}

static struct backend be = {
	.new = backend_new,
	.flush = backend_flush,
	.append = backend_append,
	.delete = backend_delete,
};

void backend_close(void)
{
	backend_unregister(&be);
}

void backend_init(void)
{
	backend_register(&be);
}
