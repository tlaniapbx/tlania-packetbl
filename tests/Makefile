# Tests of packetbl: "make check" from the top directory (or here).
# test_core needs only a C compiler and pthreads (no netlink, no DNS).
CC	?= cc
CFLAGS	?= -O2 -g -Wall -Wextra
TOP	= ..

check: test_core
	./test_core
	sh ./check_nft.sh
	sh ./check_spec.sh
	sh ./check_scripts.sh

test_core: test_core.c $(TOP)/pbl_core.c $(TOP)/pbl_core.h
	$(CC) $(CFLAGS) -pthread -I$(TOP) test_core.c $(TOP)/pbl_core.c -o $@

clean:
	-rm -f test_core

.PHONY: check clean
