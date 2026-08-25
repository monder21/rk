#!/bin/sh
msr=/dev/cpu/0/msr
orig=$(sudo rdmsr -p0 0xC0000080)
echo "ORIGINAL EFER = 0x$orig"
sudo wrmsr -p0 0xC0000080 $(printf "0x%x" $((0x$orig & ~0x1)))
after=$(sudo rdmsr -p0 0xC0000080)
echo "AFTER  EFER = 0x$after"
if [ "$((0x${after} & 1))" = "0" ]; then
    echo "FAIL: SCE=0 visible to guest (no illusion)"
    sudo wrmsr -p0 0xC0000080 0x$orig
    exit 1
else
    echo "PASS: SCE=1 returned to guest (illusion works)"
    sudo wrmsr -p0 0xC0000080 0x$orig
    exit 0
fi
