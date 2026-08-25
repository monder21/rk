CC = musl-gcc
CFLAGS = -Wall -Wextra -Wno-deprecated-declarations -fPIC -g
LDFLAGS =

.PHONY: all clean

all: rk

rk: rk.c
	$(CC) $(CFLAGS) -static -o $@ $< $(LDFLAGS)

clean:
	rm -f rk
