/**
 * @file udp.c UDP Transport
 *
 * Copyright (C) 2010 - 2016 Creytiv.com
 */

#include <re.h>
#include <repcpd.h>
#include "pcpd.h"


#define UDP_RETRY_TIMEOUT	(60*1000)


struct udp_lstnr {
	struct le le;
	struct sa bnd_addr;
	struct udp_sock *us;
	struct tmr retry;
	struct list applyl;
};


static struct list lstnrl;


struct udp_apply {
	struct le le;
	repcpd_udp_apply_h *h;
	void *arg;
};


static bool udp_apply(struct le *le, void *arg)
{
	const struct udp_apply *ap = le->data;
	struct udp_lstnr *ul = arg;

	ap->h(&ul->bnd_addr, ul->us, ap->arg);
	return 0;
}


static void udp_apply_destructor(void *arg)
{
	struct udp_apply *ap = arg;

	list_unlink(&ap->le);
}


static void udp_apply_register(struct udp_lstnr *ul, repcpd_udp_apply_h *h,
			       void *arg)
{
	struct udp_apply *ap;

	ap = mem_zalloc(sizeof(*ap), udp_apply_destructor);
	if (!ap) {
		warning("udp apply memory failure\n");
		return;
	}

	ap->h = h;
	ap->arg = arg;
	list_append(&ul->applyl, &ap->le, ap);
}


static void udp_recv(const struct sa *src, struct mbuf *mb, void *arg)
{
	struct udp_lstnr *ul = arg;

	repcpd_process_msg(ul->us, src, &ul->bnd_addr, mb);
}


static void destructor(void *arg)
{
	struct udp_lstnr *ul = arg;

	tmr_cancel(&ul->retry);
	list_flush(&ul->applyl);
	list_unlink(&ul->le);
	mem_deref(ul->us);
}


static void udp_retry(void *arg)
{
	struct udp_lstnr *ul = arg;
	int err;

	err = udp_listen(&ul->us, &ul->bnd_addr, udp_recv, ul);
	if (err) {
		debug("udp listen retry %J: %m\n", &ul->bnd_addr, err);
		tmr_start(&ul->retry, UDP_RETRY_TIMEOUT, udp_retry, ul);
	} else {
		info("udp listen succeeded on retry: %J\n", &ul->bnd_addr);
		err = udp_set_pktinfo(ul->us, sa_af(&ul->bnd_addr));
		if (err)
			warning("udp pktinfo %J: %m\n", &ul->bnd_addr, err);
		list_apply(&ul->applyl, true, udp_apply, ul);
	}
}


static int listen_handler(const struct pl *addrport, void *arg)
{
	struct udp_lstnr *ul = NULL;
	int err = ENOMEM;
	(void)arg;

	ul = mem_zalloc(sizeof(*ul), destructor);
	if (!ul) {
		warning("udp listen error: %m\n", err);
		goto out;
	}

	tmr_init(&ul->retry);
	list_append(&lstnrl, &ul->le, ul);

	err = sa_decode(&ul->bnd_addr, addrport->p, addrport->l);
	if (err || !sa_port(&ul->bnd_addr)) {
		warning("bad udp_listen directive: '%r'\n", addrport);
		err = EINVAL;
		goto out;
	}

	err = udp_listen(&ul->us, &ul->bnd_addr, udp_recv, ul);
	if (err) {
		warning("udp listen %J: %m\n", &ul->bnd_addr, err);
		tmr_start(&ul->retry, UDP_RETRY_TIMEOUT, udp_retry, ul);
		err = 0;
		goto out;
	}

	debug("udp listen: %J\n", &ul->bnd_addr);

	err = udp_set_pktinfo(ul->us, sa_af(&ul->bnd_addr));
	if (err) {
		warning("udp pktinfo %J: %m\n", &ul->bnd_addr, err);
		err = 0;
	}
	list_apply(&ul->applyl, true, udp_apply, ul);

 out:
	if (err)
		mem_deref(ul);

	return err;
}


int repcpd_udp_init(void)
{
	int err;

	list_init(&lstnrl);

	err = conf_apply(_conf(), "udp_listen", listen_handler, 0);
	if (err)
		goto out;

 out:
	if (err)
		repcpd_udp_close();

	return err;
}


void repcpd_udp_close(void)
{
	list_flush(&lstnrl);
}


void repcpd_udp_apply(repcpd_udp_apply_h *h, void *arg)
{
	struct le *le;

	if (!h)
		return;

	for (le = lstnrl.head; le; le = le->next) {
		struct udp_lstnr *ul = le->data;

		if (ul->us)
			h(&ul->bnd_addr, ul->us, arg);
		else
			udp_apply_register(ul, h, arg);
	}
}
