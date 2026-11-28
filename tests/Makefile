# Copyright (C) 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
#
# SPDX-FileCopyrightText: 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
# SPDX-License-Identifier: GPL-3.0-or-later
# Pruebas de packetbl: "make check" desde el directorio superior (o desde aquí); tests/check_deb.sh
# revisa el .deb construido y corre en la CI, no aquí.
# test_core solo necesita un compilador de C y pthreads (sin netlink, sin DNS).
CC	?= cc
CFLAGS	?= -O2 -g -Wall -Wextra
TOP	= ..

check: test_core
	./test_core
	sh ./check_nft.sh
	sh ./check_scripts.sh

test_core: test_core.c $(TOP)/pbl_core.c $(TOP)/pbl_core.h
	$(CC) $(CFLAGS) -pthread -I$(TOP) test_core.c $(TOP)/pbl_core.c -o $@

clean:
	-rm -f test_core

.PHONY: check clean
