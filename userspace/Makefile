CC = gcc
CFLAGS = -Wall -Wextra -Wno-deprecated-declarations -fPIC -g
LDFLAGS = -ldl

.PHONY: all clean test

all: rk.so test

rk.so: rk.c
	$(CC) $(CFLAGS) -shared -o $@ $< $(LDFLAGS)

test: test.c
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f rk.so test
