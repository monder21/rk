import sys
import os
import re
import subprocess
import tempfile
import lzma

from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection
from elftools.elf.relocation import RelocationSection

# module_init()/module_exit() emit R_X86_64_64 relocation entries in .init.data/.exit.data,
# which we resolve to the underlying function symbols at load time
RELA_FIELDS = {'.rela.init.data': 'init', '.rela.exit.data': 'exit'}

def die(msg):
    print(msg, file=sys.stderr)
    sys.exit(1)


def inspect(obj):
    """Return init name, exit name, undefined symbols parsed from obj.
    """
    found = {'init': None, 'exit': None}
    und = set()
    with open(obj, 'rb') as f:
        elf = ELFFile(f)
        for sec in elf.iter_sections():
            if isinstance(sec, RelocationSection):
                field = RELA_FIELDS.get(sec.name)
                if not field or found[field]:
                    continue
                # sec['sh_link'] is index of associated symbol table
                symtab = elf.get_section(sec['sh_link'])
                for rel in sec.iter_relocations():
                    if rel['r_info_type'] != 1:  # not R_X86_64_64
                        continue
                    name = symtab.get_symbol(rel['r_info_sym']).name
                    if name:
                        found[field] = name
                        break
            elif isinstance(sec, SymbolTableSection):
                for sym in sec.iter_symbols():
                    # Undefined symbols (st_shndx == SHN_UNDEF) are the imports we need CRCs for
                    # check_version() validates each one against __versions
                    # else kernel refuses to load with "disagrees about version of symbol <name>"
                    if sym['st_shndx'] == 'SHN_UNDEF' and sym.name:
                        und.add(sym.name)
    return found['init'], found['exit'], und


def get_vermagic():
    """Get vermagic for running kernel from any installed .ko[.xz]."""
    base = "/lib/modules/{}/kernel".format(os.uname().release)
    if not os.path.isdir(base):
        return None
    for root, _, files in os.walk(base):
        for fname in files:
            if not (fname.endswith('.ko') or fname.endswith('.ko.xz')):
                continue
            p = os.path.join(root, fname)
            try:
                raw = open(p, 'rb').read()
                if fname.endswith('.xz'):
                    raw = lzma.decompress(raw)
                m = re.search(rb'vermagic=([^\x00]+)\x00', raw)
                if m:
                    return m.group(1).decode()
            except Exception:
                continue
    return None


def load_crc_map():
    """Return {symbol_name: crc} from /lib/modules/$(uname -r)/build/Module.symvers
    resolve_symbol() calls check_version() to compare the CRC from this table against module __versions entry
    """
    m = {}
    p = "/lib/modules/{}/build/Module.symvers".format(os.uname().release)
    try:
        for line in open(p):
            parts = line.split('\t')
            if len(parts) < 2:
                continue
            try:
                m[parts[1]] = int(parts[0], 16)
            except ValueError:
                pass
    except FileNotFoundError:
        pass
    return m


def gen_asm(init_name, exit_name, modname, und, crc, vermagic):
    """Generate GNU assembler source for the three metadata sections
    (.modinfo, __versions, .gnu.linkonce.this_module).
    """
    lines = []

    # .modinfo
    # vermagic is checked against running kernel
    # mismatch causes check_modstruct_version() to reject module
    lines += [
        '\t.section .modinfo, "a", @progbits',
        '\t.asciz "license=GPL"',
        '\t.asciz "depends="',
        '\t.asciz "name={}"'.format(modname),
        '\t.asciz "vermagic={}"'.format(vermagic),
        '\t.asciz "retpoline=Y"',  # suppresses "loading module not compiled with retpoline compiler" by check_modinfo_retpoline()
        '',
    ]

    # __versions
    # check_version() iterates it at load time to validate every imported symbol's CRC
    lines += ['\t.section __versions, "a", @progbits', '\t.balign 32']
    for sym in sorted(set(und) | {'module_layout'}):
        c = crc.get(sym)
        if c is None:
            continue
        lines.append('\t.quad 0x{:016x}'.format(c & 0xffffffffffffffff))
        # produces R_X86_64_64 that ld -r preserves as unresolved
        # kernel resolves it via simplify_symbols()
        lines.append('\t.asciz "{}"'.format(sym))
        pad = 56 - (len(sym) + 1)
        if pad > 0:
            lines.append('\t.space {}'.format(pad))
    lines.append('')

    # .gnu.linkonce.this_module
    # validated by elf_validity_cache_copy(): exactly one section, SHF_ALLOC set,
    # size == sizeof(struct module) = 0x500 bytes on x86_64 Linux 6.12
    #
    #   offset  size    field
    #     0x00     8    enum module_state + padding
    #     0x08    16    struct list_head (prev + next) list
    #     0x18    56    char name[MODULE_NAME_LEN] used by mod_sysfs_setup() for /sys/module/<name>/ kobject
    #     0x50   232    <gap>
    #    0x138     8    int (*init)(void) called by do_init_module()
    #    0x140   880    <gap>
    #    0x4b0     8    void (*exit)(void)
    #    0x4b8    72    <remaining>

    lines += [
        '\t.section .gnu.linkonce.this_module, "wa", @progbits',
        '\t.balign 64',
        '\t.space 0x08',
        '\t.space 0x10',
        '\t.asciz "{}"'.format(modname),
        '\t.space {}'.format(max(0, 56 - (len(modname) + 1))),
        '\t.space 0xe8',
        '\t.quad {}'.format(init_name),
        '\t.space 0x370',
        '\t.quad {}'.format(exit_name),
        '\t.space 0x48',
    ]

    return '\n'.join(lines)


def run(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        die('{} failed: {}'.format(cmd[0], r.stderr))


def main():
    """Patch bastelrk.o into a loadable .ko module.

    Usage:
        python3 bastelre.py bastelrk.o
    """
    if len(sys.argv) != 2:
        die('Usage: {} <bastelrk.o>'.format(sys.argv[0]))

    obj = os.path.abspath(sys.argv[1])
    mod = os.path.splitext(os.path.basename(obj))[0]
    out = os.path.join(os.path.dirname(obj), mod + '.ko')

    init_name, exit_name, und = inspect(obj)
    if not init_name or not exit_name:
        die('Could not find init/exit symbols')

    vermagic = get_vermagic()
    if not vermagic:
        die('Error: could not detect vermagic from kernel modules')

    asm = gen_asm(init_name, exit_name, mod, und, load_crc_map(), vermagic)

    with tempfile.TemporaryDirectory() as t:
        asp = os.path.join(t, 'm.S')
        mop = os.path.join(t, 'm.o')
        open(asp, 'w').write(asm)
        run(['as', '--64', '-o', mop, asp])
        run(['ld', '-r', obj, mop, '-o', out])

    print('Created ' + out, file=sys.stderr)


if __name__ == '__main__':
    main()
