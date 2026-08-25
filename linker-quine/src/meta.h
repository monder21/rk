#include <span>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

// Data that is needed to regenerate the object file, but that cannot be recovered by just
// inspecting the executable
// All addresses are relative to the location of this quine_meta
struct quine_meta {
    // Address/size of the quine's .text section.
    ssize_t text_start;
    size_t text_size;

    // Address/size of the quine's .data section, *without* quine meta and rip-relative
    // displacement array
    ssize_t data_start;
    size_t data_size;

    // Address/size of the quine's .rodata section
    ssize_t rodata_start;
    size_t rodata_size;

    // Address/size of an array that contains the locations of all rip-relative
    // displacements, which have to be recovered to R_X86_64_PC32 relocations
    // Each element is an 8-byte offset from text_start
    ssize_t rip_relative_start;
    size_t rip_relative_size;

    // Offset of quine_ctor from .text
    size_t quine_main_off;

    __attribute__((always_inline)) size_t get_text_addr() const
    {
        return (size_t)this + text_start;
    }
    __attribute__((always_inline)) size_t get_data_addr() const
    {
        return (size_t)this + data_start;
    }
    __attribute__((always_inline)) size_t get_rodata_addr() const
    {
        return (size_t)this + rodata_start;
    }
    __attribute__((always_inline)) std::span<uint16_t> get_rip_relative_arr() const
    {
        return {(uint16_t*)((size_t)this + rip_relative_start),
                rip_relative_size / sizeof(uint16_t)};
    }
};
