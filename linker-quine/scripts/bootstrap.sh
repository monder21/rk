#!/bin/sh
# gcc has way better codegen than clang
CXX=g++
LD=musl-gcc
AS=as

if [ "$#" -ne 1 ] ; then
    echo "Usage: script/bootstrap.sh <outdir>"
    exit 1
fi

OUTDIR="$1"
mkdir -p $OUTDIR

# First build kernel module
make -C src/rk

# -fno-builtin: Stops gcc from emitting a reference to proper strlen in libc::strlen
# -fno-stack-protector: Stops gcc from emitting references to __stack_chk_fail
# -fno-jump-tables: Jump tables means relocations in data sections which are annoying to regenerate
# -fno-exceptions/-fno-asynchronous-unwind-tables: Don't generate eh_frame section which confuse this script
CXXFLAGS="-Os -std=c++20 -fno-builtin -fno-exceptions -fno-asynchronous-unwind-tables -fno-stack-protector -fno-jump-tables -Wall -Wextra -Wpedantic"
# max-page-size=1 causes the address space layout (i.e. PT_LOAD layout) to be the same as the in-file layout
# (i.e.: there are no gaps in the addresses that aren't present in the file).
# This is currently required by scripts/infect.py
LDFLAGS="-z max-page-size=0x1"

$AS -c src/start.S -o $OUTDIR/start.o
$CXX -c src/quine.cpp -o $OUTDIR/quine.b.o $CXXFLAGS

# The .note.gnu.property section is only annoying, because it can sneak in between .rodata/.data
objcopy --remove-section .note.gnu.property $OUTDIR/quine.b.o

# Figure out how many PC32 relocations there are, so the layout of .data is fixed 
relocs="$(readelf -r $OUTDIR/quine.b.o | grep "PC32" | grep '^[0-9a-f]*' -o | grep '[1-9a-f][0-9a-f]*' -o | sed 's/^/0x/g' | sed 's/$/,/g')"
nrelocs=$(echo "$relocs" | wc -l)
cat >$OUTDIR/meta.cpp <<EOL
#include "../src/meta.h"
__attribute__((section(".data"))) uint16_t rip_relative_array[$nrelocs] = {};
__attribute__((section(".data"))) quine_meta quine = {};
EOL

# Layout is fixed, we can now properly query the location of the sections and recompile the final quine
$CXX -c $OUTDIR/meta.cpp -o $OUTDIR/meta.o $CXXFLAGS -Isrc
$LD -static -nostdlib $OUTDIR/quine.b.o $OUTDIR/meta.o $OUTDIR/start.o -o $OUTDIR/quine $LDFLAGS

text_start="0x$(readelf -SW $OUTDIR/quine | grep "\s\.text.*" -o | awk '{print $3}')"
data_start="0x$(readelf -SW $OUTDIR/quine | grep "\s\.data.*" -o | awk '{print $3}')"
rodata_start="0x$(readelf -SW $OUTDIR/quine | grep "\s\.rodata.*" -o | awk '{print $3}')"
# obj instead of exec, so quine_meta, rip_relative_array, _start is not included
text_size="0x$(readelf -SW $OUTDIR/quine.b.o | grep "\s\.text.*" -o | awk '{print $5}')"
data_size="0x$(readelf -SW $OUTDIR/quine.b.o | grep "\s\.data.*" -o | awk '{print $5}')"
rodata_size="0x$(readelf -SW $OUTDIR/quine | grep "\s\.rodata.*" -o | awk '{print $5}')"

quine="0x$(readelf -s $OUTDIR/quine | grep "\squine$" | awk '{print $2}')"
rip_relative_arr="0x$(readelf -s $OUTDIR/quine | grep "\srip_relative_array$" | awk '{print $2}')"
quine_main="0x$(readelf -s $OUTDIR/quine | grep "\squine_main$" | awk '{print $2}')"

cat >$OUTDIR/meta.cpp <<EOL
#include "meta.h"
__attribute__((section(".data"))) uint16_t rip_relative_array[] = {$relocs};
__attribute__((section(".data"))) quine_meta quine = {
    .text_start = $text_start - $quine,
    .text_size = $text_size,
    .data_start = $data_start - $quine,
    .data_size = $data_size,
    .rodata_start = $rodata_start - $quine,
    .rodata_size = $rodata_size,
    .rip_relative_start = $rip_relative_arr - $quine,
    .rip_relative_size = sizeof(rip_relative_array),
    .quine_main_off = $quine_main - $text_start,
};
EOL
$CXX -c $OUTDIR/meta.cpp -o $OUTDIR/meta.o $CXXFLAGS -Isrc
$LD -static -nostdlib $OUTDIR/quine.b.o $OUTDIR/meta.o $OUTDIR/start.o -o $OUTDIR/quine $LDFLAGS
