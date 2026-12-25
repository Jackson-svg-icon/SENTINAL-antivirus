# Host unit tests for the freestanding SPTM ownership engine (no QEMU needed).
# Build/run from this directory:  make test
CC ?= gcc
CFLAGS ?= -std=c11 -Wall -Wextra -O2 -DSPTM_HOST_TEST -I../common

all: test_sptm

test_sptm: test_sptm.c ../common/sptm.c ../common/sptm.h
	$(CC) $(CFLAGS) test_sptm.c ../common/sptm.c -o $@

test: test_sptm
	./test_sptm

clean:
	rm -f test_sptm test_sptm.exe

.PHONY: all test clean
