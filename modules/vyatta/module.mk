#
# module.mk
#
# Copyright (c) 2019, AT&T Intellectual Property. All rights reserved.
#

MOD		:= vyatta
$(MOD)_SRCS	+= backend.c dataplane.c vyatta.c
$(MOD)_LFLAGS	+= $(shell pkg-config --libs --static libvplaned)

include mk/mod.mk
