KDIR = /lib/modules/$(shell uname -r)/build

.PHONY: all kbuild clean infect

all: kbuild rkctl

kbuild:
	$(MAKE) -C $(KDIR) M=$(shell pwd)

rkctl: rkctl.c
	$(CC) -Wall -Wextra -O2 -o $@ $<

clean:
	$(MAKE) -C $(KDIR) M=$(shell pwd) clean
	rm -f rkctl

infect: kbuild rkctl
	./rkctl unload; sudo modprobe ./rk.ko
