# Formal Verification Calculator — Linux x86-64 Makefile

CC       := gcc
CFLAGS   := -std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror -pedantic -O2 -ffp-contract=off \
            -fstack-protector-strong -D_FORTIFY_SOURCE=3 -fPIE
LDFLAGS  := -pie -Wl,-z,relro,-z,now
LDLIBS   := -lm

C_SRCS   := main.c http.c session.c calc.c codegen.c bignum.c consts.c units.c keys.c
ASM_SRCS := sha256_x86_64.S bignum_x86_64.S
SRCS     := $(C_SRCS) $(ASM_SRCS)
TARGET   := fvcalc

.PHONY: all build selftest test verify verify-r10 setup run stop status clean

all: $(TARGET)

build: $(TARGET)

$(TARGET): $(SRCS) bignum.h calc.h consts.h units.h session.h keys.h http.h
	$(CC) $(CFLAGS) $(LDFLAGS) $(SRCS) $(LDLIBS) -o $(TARGET)

selftest: $(TARGET)
	./$(TARGET) --selftest

test: selftest

verify: $(TARGET)
	bash tests/run_round11_tests.sh

verify-r10: $(TARGET)
	bash tests/run_round10_tests.sh

setup:
	./scripts/setup.sh

run: $(TARGET)
	./scripts/start.sh

stop:
	./scripts/stop.sh

status:
	./scripts/status.sh

clean:
	rm -f $(TARGET) fvcalc_san *.o
	rm -rf run/
