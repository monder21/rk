import gdb
import re
import capstone

from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection

DEBUG = False
# Use the RDMSR method for querying a virtual function address instead of parsing the IDT
# NOTE: Both methods work just fine, but RDMSR has a few drawbacks:
#   1. It is not always instant
#   2. It produces unnecessary log output which cannot be turned off
#   3. It requires execution to be in kernel mode
USE_RDMSR = False

if USE_RDMSR:
    KASLR_FUNC_NAME = 'entry_SYSCALL_64'
else:
    KASLR_FUNC_NAME = 'asm_exc_divide_error'

kaslr_func_addr = -1
kaslr_base = -1
vmlinux_file = None
vmlinux = None

u64t = gdb.lookup_type('unsigned long long')
assert u64t.sizeof == 8, "unsigned long long not 64-bits"


def log(string):
    gdb.write(f"{string}\n")


def debug_log(string):
    if DEBUG:
        gdb.write(f"{string}\n")


def is_kernel_rip(rip):
    # https://www.kernel.org/doc/html/latest/arch/x86/x86_64/mm.html
    return rip >= 0xffff800000000000


def find_kaslr_func_addr():
    global kaslr_func_addr
    if kaslr_func_addr >= 0:
        return kaslr_func_addr

    if USE_RDMSR:
        # TODO: Is inferior always stopped here??
        out = gdb.execute("show scheduler-locking", to_string=True)
        cur_sched_locking = re.search(r'\"(.*)\"', out).group(1)
        gdb.execute("set scheduler-locking on")

        inferior = gdb.selected_inferior()
        if inferior is None:
            gdb.write("No inferior active\n")
            return -1
        cur_thread = gdb.selected_thread()
        if cur_thread is None:
            gdb.write("No thread active\n")
            return -1

        rdmsr = bytes([0x0f, 0x32])
        msr_lstar = 0xc0000082
        rip = int(gdb.parse_and_eval("$rip").cast(u64t))
        rax = int(gdb.parse_and_eval("$rax").cast(u64t))
        rcx = int(gdb.parse_and_eval("$rcx").cast(u64t))
        rdx = int(gdb.parse_and_eval("$rdx").cast(u64t))
        ripmem = bytes(inferior.read_memory(rip, len(rdmsr)))

        if not is_kernel_rip(rip):
            gdb.write("Error: Execution is currently not in "
                      "ring 0/kernel mode, cannot read msr\n")
            gdb.execute(f"set scheduler-locking {cur_sched_locking}")
            return -1

        debug_log("Executing RDMSR...")
        gdb.execute(f"set $rcx = 0x{msr_lstar:x}", to_string=True)
        inferior.write_memory(rip, rdmsr)
        gdb.execute("si", to_string=True)
        kaslr_func_addr = int(gdb.parse_and_eval(
            "($rdx << 32) + $rax").cast(u64t))

        debug_log("Rolling back execution...")
        gdb.execute(f"set $rax = 0x{rax:x}", to_string=True)
        gdb.execute(f"set $rcx = 0x{rcx:x}", to_string=True)
        gdb.execute(f"set $rdx = 0x{rdx:x}", to_string=True)
        inferior.write_memory(rip, ripmem)
        gdb.execute(f"set scheduler-locking {cur_sched_locking}")

        # Surely there is a better way to step back (setting rip seems to not work :()
        gdb.execute(f"tbr *0x{rip:x}", to_string=True)
        gdb.execute(f"jump *0x{rip:x}", to_string=True)
    else:
        # IDT method
        regs = gdb.execute("monitor info registers", to_string=True)
        idt = int(re.search(r'IDT= +([0-9a-f]*)', regs).group(1), 16)
        debug_log(f"IDT: {idt:x}")
        # Offset is at 0..16, 48..64 and 64..96 of the IDT entry (=Gate Descriptor)
        # The first gate descriptor is for the divide error
        # https://wiki.osdev.org/Interrupt_Descriptor_Table
        off_1 = int(gdb.parse_and_eval(f"(*(unsigned short*)(0x{idt:x} + 0))"))
        off_2 = int(gdb.parse_and_eval(f"(*(unsigned short*)(0x{idt:x} + 6))"))
        off_3 = int(gdb.parse_and_eval(f"(*(unsigned int*)(0x{idt:x} + 8))"))
        kaslr_func_addr = off_1 << 0 | off_2 << 16 | off_3 << 32

    return kaslr_func_addr


def load_vmlinux(file):
    global vmlinux, vmlinux_file

    if file is None and vmlinux is None:
        debug_log("ERROR: file and vmlinux None")
        return None

    if vmlinux_file is None:
        vmlinux_file = open(file, 'rb')
        if vmlinux_file is None:
            return None
        vmlinux = ELFFile(vmlinux_file)

    return vmlinux


def find_vmlinux_symbol(sym):
    debug_log(f"Searching for vmlinux symbol '{sym}'...")
    for sec in vmlinux.iter_sections():
        if isinstance(sec, SymbolTableSection):
            for sym in sec.iter_symbols():
                if sym.name == KASLR_FUNC_NAME:
                    addr = sym['st_value']
                    debug_log(f"No KASLR: '{sym.name}'at 0x{addr:x}")
                    return addr
    return -1


def find_kaslr_base(file):
    global kaslr_base
    if kaslr_base >= 0:
        return kaslr_base

    vmlinux = load_vmlinux(file)
    if vmlinux == None:
        log("ERROR: Couldn't load vmlinux")
        return -1

    kaslr_func_addr = find_kaslr_func_addr()
    if kaslr_func_addr < 0:
        log(f"ERROR: Couldn't find kaslr address for {KASLR_FUNC_NAME}")
        return -1
    debug_log(f"KASLR: '{KASLR_FUNC_NAME}' at 0x{kaslr_func_addr:x}")

    nokaslr_func_addr = find_vmlinux_symbol(KASLR_FUNC_NAME)
    if nokaslr_func_addr < 0:
        log(f"ERROR: Couldn't find '{KASLR_FUNC_NAME}' inside vmlinux")
        return -1
    kaslr_base = kaslr_func_addr - nokaslr_func_addr
    return kaslr_base


class ForensicPrefix(gdb.Command):
    def __init__(self):
        super(ForensicPrefix, self).__init__("forensic",
                                             gdb.COMMAND_SUPPORT, gdb.COMPLETE_NONE, True)


ForensicPrefix()


class ForensicReset(gdb.Command):
    "Resets all internal state"

    def __init__(self):
        super(ForensicReset, self).__init__(
            "forensic reset", gdb.COMMAND_SUPPORT, gdb.COMPLETE_NONE)

    def invoke(self, arg, from_tty):
        global vmlinux, vmlinux_file, kaslr_base, kaslr_func_addr
        vmlinux = None
        vmlinux_file = None
        kaslr_base = -1
        kaslr_func_addr = -1


ForensicReset()


class ForensicVirtAddr(gdb.Command):
    "Prints the virtual address of 'entry_SYSCALL_64'"

    def __init__(self):
        super(ForensicVirtAddr, self).__init__(
            "forensic virt-addr", gdb.COMMAND_SUPPORT, gdb.COMPLETE_NONE)

    def invoke(self, arg, from_tty):
        kaslr_func_addr = find_kaslr_func_addr()
        if kaslr_func_addr >= 0:
            log(f"{KASLR_FUNC_NAME} at 0x{kaslr_func_addr:x}")


ForensicVirtAddr()


class ForensicKaslrBase(gdb.Command):
    "Prints kaslr base"

    def __init__(self):
        super(ForensicKaslrBase, self).__init__(
            "forensic kaslr-base", gdb.COMMAND_SUPPORT, gdb.COMPLETE_FILENAME)

    def invoke(self, arg, from_tty):
        kaslr_base = find_kaslr_base(arg)
        if kaslr_base >= 0:
            log(f"KASLR Base: 0x{kaslr_base:x}")


ForensicKaslrBase()


class ForensicLoadSymbols(gdb.Command):
    "Loads vmlinux symbols"

    def __init__(self):
        super(ForensicLoadSymbols, self).__init__(
            "forensic load-symbols", gdb.COMMAND_SUPPORT, gdb.COMPLETE_FILENAME)

    def invoke(self, arg, from_tty):
        kaslr_base = find_kaslr_base(arg)
        if kaslr_base >= 0:
            debug_log(f"KASLR Base: 0x{kaslr_base:x}")
            debug_log(f"Loading symbols from {arg}")
            gdb.execute(f"symbol-file -o 0x{kaslr_base:x} {arg}")


ForensicLoadSymbols()


def get_init_sections(vmlinux):
    # kernel frees .init memory after boot, reading unloaded memory
    # would produce garbage / false positives, skip symbols in those sections
    init_secs = set()
    for idx, s in enumerate(vmlinux.iter_sections()):
        if s.name.startswith('.init'):
            init_secs.add(idx)
    return init_secs


def get_ftrace_patchsites(vmlinux, kaslr_base):
    # .init.data contains a list of all ftrace patchsites,
    # starting from __start_mcount_loc
    # Since the init section is unloaded after init,
    # we cannot read from memory and need to read from the linux elf instead
    init_data = None
    mcount_loc_start_addr = int(gdb.parse_and_eval(
        "&__start_mcount_loc")) - kaslr_base
    mcount_loc_end_addr = int(gdb.parse_and_eval(
        "&__stop_mcount_loc")) - kaslr_base
    for idx, s in enumerate(vmlinux.iter_sections()):
        if s.name == ".init.data":
            init_data = s
    if init_data is None:
        log("ERROR: Couldn't find .init.data section")
        return None

    callsites = []
    data = init_data.data()
    for addr in range(mcount_loc_start_addr, mcount_loc_end_addr, 8):
        rel = addr - init_data['sh_addr']
        site = int.from_bytes(data[rel:rel+8], 'little') + kaslr_base
        callsites.append(site)
    return callsites


class ForensicIntegrityCheck(gdb.Command):
    "Checks for ftrace patch point hooks in kernel functions"

    def __init__(self):
        super().__init__("forensic integrity-check", gdb.COMMAND_SUPPORT, gdb.COMPLETE_NONE)

    def invoke(self, arg, from_tty):
        kaslr_base = find_kaslr_base(None)
        if kaslr_base < 0:
            log("Error: run 'forensic load-symbols' first")
            return

        vmlinux = load_vmlinux(None)
        if vmlinux is None:
            log("Error: vmlinux not loaded, run 'forensic load-symbols' first")
            return

        inferior = gdb.selected_inferior()
        if inferior is None:
            log("Error: no inferior selected")
            return

        init_secs = get_init_sections(vmlinux)
        ftrace_patchsites = get_ftrace_patchsites(vmlinux, kaslr_base)

        endbr64 = b'\xf3\x0f\x1e\xfa'
        poisoned_endbr64 = b'\x66\x0f\x1f\x00'
        call_opc = 0xe8
        jmp_opc = 0xe9
        ret_opc = 0xc3

        hooked = []

        for sec in vmlinux.iter_sections():
            if not isinstance(sec, SymbolTableSection):
                continue

            for sym in sec.iter_symbols():
                addr = sym['st_value']
                if addr == 0:
                    continue

                # skip .init functions: kernel unmaps these sections after boot
                if sym['st_shndx'] in init_secs:
                    continue

                # only function symbols have a compiler-inserted ftrace patch point
                # data/notype symbols can't have ftrace hooks
                if sym['st_info']['type'] != 'STT_FUNC':
                    continue

                runtime = addr + kaslr_base

                try:
                    buf = bytes(inferior.read_memory(runtime, 10))
                except Exception:
                    continue

                # When IBT is enabled, an endbr64 (f3 0f 1e fa) may be inserted before the patch point.
                # If the function is determined to never be an indirect branch target,
                # the kernel will overwrite the endbr64 with a poisoned endbr64 (66 0f 1f 00)
                # both push ftrace nop from +0 to +4.
                patch_offset = 4 if buf[:4] in (
                    endbr64, poisoned_endbr64) else 0

                if patch_offset + 5 > len(buf):
                    continue

                insn = buf[patch_offset:patch_offset + 5]

                # Check for instructions that modify control flow
                # NOTE: ret could be anywhere in the patchsite
                if insn[0] not in (call_opc, jmp_opc) and ret_opc not in insn:
                    continue

                insn_addr = runtime + patch_offset

                # Might be a false positive (i.e. not a ftrace patchsite)
                if insn_addr not in ftrace_patchsites:
                    continue

                debug_log(f"Found hooked function: {sym.name}")

                hooked.append((insn_addr, sym.name, insn))

        if not hooked:
            log("integrity-check: no hooked functions found")
            return

        log("integrity-check: found hooked functions:")
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        for runtime, name, insn in hooked:
            asm = []
            for i in md.disasm(insn, 0x5):
                asm.append(f"{i.mnemonic} {i.op_str}")
            log(f"  {name} at 0x{runtime:016x}: {'; '.join(asm)}")


ForensicIntegrityCheck()
