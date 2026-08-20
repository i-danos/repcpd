/**
 * @file vyatta.h  PCP module for vyatta dataplane
 *
 * Copyright (c) 2019, AT&T Intellectual Property. All rights reserved.
 */

#include <re.h>

void backend_close(void);
void backend_init(void);

void dataplane_close(void);
void dataplane_init(void);
enum pcp_result dataplane_cgnat_map(const char *ifname, uint16_t proto,
                                    const struct sa *saddr, struct sa *paddr,
				    uint32_t *lifetime, bool ext_match);
