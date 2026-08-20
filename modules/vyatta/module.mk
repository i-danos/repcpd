#
# module.mk
#
# Copyright (c) 2019, AT&T Intellectual Property. All rights reserved.
#

MOD		:= vyatta
$(MOD)_SRCS	+= backend.c dataplane.c vyatta.c
# Debian's norm.pc (a transitive dependency of libvplaned's static link
# flags) has a malformed "Libs.private: libprotokit.a" entry -- a bare
# filename instead of a proper -l flag, so the linker looks for it
# relative to CWD instead of searching -L directories. Substitute in a
# working -L/-l pair for it rather than patching the system .pc file.
$(MOD)_LFLAGS	+= $(subst libprotokit.a,-L/usr/lib/x86_64-linux-gnu -lprotokit,$(shell pkg-config --libs --static libvplaned))

include mk/mod.mk
