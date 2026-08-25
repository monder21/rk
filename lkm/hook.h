#ifndef _RK_HOOK_H
#define _RK_HOOK_H
#include <asm/atomic.h>
#include <linux/ftrace.h>
#include <linux/kprobes.h>
#include <linux/panic.h>

static unsigned long (*_rkh_lookup_name)(const char* name) = NULL;
static void (*_rkh_text_poke_bp)(void* addr, const void* opc, size_t len, const void*) = NULL;
static struct mutex* _rkh_ftrace_lock = NULL;

// NOTE: The whole syscall hooking define system
// is *very* inspired by linux/syscalls.h

// Definition for a function scratchpad, i.e. a function which is patched at runtime
#define _RKH_FUN_SCRATCHPAD(name, ret, ...)                                                \
    static noinline ret name(__VA_ARGS__)                                                  \
    {                                                                                      \
        panic("scratchpad function not correctly overwritten!");                           \
    }                                                                                      \
    /* Black box function pointer so GCC doesn't try to optimize calls to this function */ \
    __attribute__((__unused__)) static ret (*volatile name##_pfn)(__VA_ARGS__) = name;

// Arg expansion.
// TODO: More than 6 arguments for normal function hooking
#define _RKH_ARG0(i, s, m, ...) m##0()
#define _RKH_ARG1(i, s, m, t, n, ...) m(i, t, n)
#define _RKH_ARG2(i, s, m, t, n, ...) m(i, t, n) s() _RKH_ARG1(i + 1, s, m, __VA_ARGS__)
#define _RKH_ARG3(i, s, m, t, n, ...) m(i, t, n) s() _RKH_ARG2(i + 1, s, m, __VA_ARGS__)
#define _RKH_ARG4(i, s, m, t, n, ...) m(i, t, n) s() _RKH_ARG3(i + 1, s, m, __VA_ARGS__)
#define _RKH_ARG5(i, s, m, t, n, ...) m(i, t, n) s() _RKH_ARG4(i + 1, s, m, __VA_ARGS__)
#define _RKH_ARG6(i, s, m, t, n, ...) m(i, t, n) s() _RKH_ARG5(i + 1, s, m, __VA_ARGS__)
#define _RKH_ARG7(i, s, m, t, n, ...) m(i, t, n) s() _RKH_ARG6(i + 1, s, m, __VA_ARGS__)
#define _RKH_ARG8(i, s, m, t, n, ...) m(i, t, n) s() _RKH_ARG7(i + 1, s, m, __VA_ARGS__)
#define _RKH_ARG(n, sep, macro, ...) _RKH_ARG##n(0, sep, macro, __VA_ARGS__)

// Comma separator
#define _RKH_COMMA() ,
// Space separator
#define _RKH_SPACE()
// Arg expansion for function declaration
#define _RKH_ARG_DECL(i, t, a) t a
#define _RKH_ARG_DECL0() void
// Arg expansion for calls
#define _RKH_ARG_NAME(i, t, a) a
#define _RKH_ARG_NAME0()
// Arg expansion for getting from pt_regs
#define _RKH_ARG_GET(i, t, a) t a = *(t*)_rkh_get_sys_arg(regs, i);
#define _RKH_ARG_GET0()
// Arg expansion for setting up pt_regs
#define _RKH_ARG_SET(i, t, a) *(t*)_rkh_get_sys_arg(&regs, i) = a;
#define _RKH_ARG_SET0()

// --- Syscall hooking helper macros ---
#define RKH_SYS_CB_DEFINE0(name, ...) _RKH_SYS_CB_DEFINEN(0, name, __VA_ARGS__)
#define RKH_SYS_CB_DEFINE1(name, ...) _RKH_SYS_CB_DEFINEN(1, name, __VA_ARGS__)
#define RKH_SYS_CB_DEFINE2(name, ...) _RKH_SYS_CB_DEFINEN(2, name, __VA_ARGS__)
#define RKH_SYS_CB_DEFINE3(name, ...) _RKH_SYS_CB_DEFINEN(3, name, __VA_ARGS__)
#define RKH_SYS_CB_DEFINE4(name, ...) _RKH_SYS_CB_DEFINEN(4, name, __VA_ARGS__)
#define RKH_SYS_CB_DEFINE5(name, ...) _RKH_SYS_CB_DEFINEN(5, name, __VA_ARGS__)
#define RKH_SYS_CB_DEFINE6(name, ...) _RKH_SYS_CB_DEFINEN(6, name, __VA_ARGS__)

// Hook control flow (with __x64_sys_getdents64 as an example):
// 1. During the getdents64 syscall __x64_sys_getdents64 is called.
// 2. Due to the ftrace nop of __x64_sys_getdents64 being overwritten by a jmp,
//    control flow is redirected to _rkh_getdents64_prologue.
// 3. _rkh_getdents64_prologue
//    - increases entry count,
//    - extracts the actual arguments from struct pt_regs (skipped for normal function hooks)
//    - calls _rkh_getdents64_hook_cb (The actual user code)
// 4. Optional: calling the original __x64_sys_getdents64
//      1. _rkh_getdents64_call_orig is called, which
//        - Sets up a struct pt_regs from the given arguments
//        - Indirectly calls _rkh_getdents64_jmp_orig (so this call acts as a black box,
//          else GCC will use the not-yet-overwritten contents of that function for optimization
//          assumptions)
//      (For normal function hooks step 4.1 is skipped, and _rkh_getdents64_jmp_orig is called
//      (in)directly instead)
//      2. During setup the ftrace nop of _rkh_getdents64_jmp_orig is replaced by a jmp to
//         __x64_sys_getdents64+9 (i.e. after endbr64 and the jmp to _rkh_getdents64_prologue).
//         This needs to be a direct jmp (and thus dynamically written at runtime),
//         since there is no endbr64 after the jmp to _rkh_getdents64_prologue and IBT forbids
//         indirect branches to anything other than endbr64.
// 5. After the user callback has finished, _rkh_getdents64_prologue increases the exit count and
//    returns execution to the caller of __x64_sys_getdents64.
#define _RKH_SYS_CB_DEFINEN(n, name, ...)                                                     \
    static atomic64_t _rkh_##name##_entry_count = ATOMIC64_INIT(0);                           \
    static atomic64_t _rkh_##name##_exit_count = ATOMIC64_INIT(0);                            \
    static long _rkh_##name##_hook_cb(_RKH_ARG(n, _RKH_COMMA, _RKH_ARG_DECL, __VA_ARGS__),    \
                                      bool* _early_out);                                      \
    _RKH_FUN_SCRATCHPAD(_rkh_##name##_jmp_orig, long, struct pt_regs* regs)                   \
    static long _rkh_##name##_prologue(struct pt_regs* regs)                                  \
    {                                                                                         \
        atomic64_inc(&_rkh_##name##_entry_count);                                             \
        _RKH_ARG(n, _RKH_SPACE, _RKH_ARG_GET, __VA_ARGS__)                                    \
        bool early_out = false;                                                               \
        long ret = _rkh_##name##_hook_cb(_RKH_ARG(n, _RKH_COMMA, _RKH_ARG_NAME, __VA_ARGS__), \
                                         &early_out);                                         \
        atomic64_inc(&_rkh_##name##_exit_count);                                              \
        if (early_out) /* NOTE: This must be a tail call, however there is no way to          \
                          guarantee that with debian 13's gcc, so we have to pray */          \
            return _rkh_##name##_jmp_orig_pfn(regs);                                          \
        return ret;                                                                           \
    }                                                                                         \
    static long _rkh_##name##_call_orig(_RKH_ARG(n, _RKH_COMMA, _RKH_ARG_DECL, __VA_ARGS__))  \
    {                                                                                         \
        struct pt_regs regs = {};                                                             \
        _RKH_ARG(n, _RKH_SPACE, _RKH_ARG_SET, __VA_ARGS__)                                    \
        return _rkh_##name##_jmp_orig_pfn(&regs);                                             \
    }                                                                                         \
    static long _rkh_##name##_hook_cb(_RKH_ARG(n, _RKH_COMMA, _RKH_ARG_DECL, __VA_ARGS__),    \
                                      bool* _early_out)

#define RKH_SYS_CALL_ORIG(name, ...) _rkh_##name##_call_orig(__VA_ARGS__);

// Completely exits out of the callback and calls the original function with original args.
// Useful for hooking blocking calls
#define RKH_SYS_SKIP_HOOK(name) \
    {                           \
        *_early_out = true;     \
        return 0;               \
    }

#define RKH_SYS_CB(name)                                      \
    {.prologue_fn = (void*)_rkh_##name##_prologue,            \
     .jmp_orig_scratchpad_fn = (void*)_rkh_##name##_jmp_orig, \
     .entry_count = &_rkh_##name##_entry_count,               \
     .exit_count = &_rkh_##name##_exit_count}

#define RKH_SYS_TARGET(name) "__x64_sys_" name

// --- Regular function hooking helper macros ---
#define RKH_FUN_CB_DEFINE0(name, ret, ...) _RKH_FUN_CB_DEFINEN(0, name, ret, __VA_ARGS__)
#define RKH_FUN_CB_DEFINE1(name, ret, ...) _RKH_FUN_CB_DEFINEN(1, name, ret, __VA_ARGS__)
#define RKH_FUN_CB_DEFINE2(name, ret, ...) _RKH_FUN_CB_DEFINEN(2, name, ret, __VA_ARGS__)
#define RKH_FUN_CB_DEFINE3(name, ret, ...) _RKH_FUN_CB_DEFINEN(3, name, ret, __VA_ARGS__)
#define RKH_FUN_CB_DEFINE4(name, ret, ...) _RKH_FUN_CB_DEFINEN(4, name, ret, __VA_ARGS__)
#define RKH_FUN_CB_DEFINE5(name, ret, ...) _RKH_FUN_CB_DEFINEN(5, name, ret, __VA_ARGS__)
#define RKH_FUN_CB_DEFINE6(name, ret, ...) _RKH_FUN_CB_DEFINEN(6, name, ret, __VA_ARGS__)
#define RKH_FUN_CB_DEFINE7(name, ret, ...) _RKH_FUN_CB_DEFINEN(7, name, ret, __VA_ARGS__)
#define RKH_FUN_CB_DEFINE8(name, ret, ...) _RKH_FUN_CB_DEFINEN(8, name, ret, __VA_ARGS__)

// Helper macros to check for void. (Since void retval = ... is not valid C)
// NOTE: _RKH_EXTRACT/_RKH_EXTRACT_IMPL cannot be merged into one macro,
//       else the the necessary shift in arguments won't ever happen
//       (The argument 'a' will just become ', if' and therefore 'b' will always be 'else')
// Some more explanations for this macro hack:
//  - https://stackoverflow.com/questions/41204454/expand-a-macro-based-on-its-parameter-value
//  - https://stackoverflow.com/questions/62115200/conditional-preprocessor-macro-expansion-in-c
#define _RKH_COMMA_void ,
#define _RKH_EXTRACT(...) _RKH_EXTRACT_IMPL(__VA_ARGS__)
#define _RKH_EXTRACT_IMPL(a, b, ...) b
#define _RKH_IF_VOID(x, if, else) _RKH_EXTRACT(_RKH_COMMA_##x if, else)
#define _RKH_DISCARD_IF_VOID(ret, func) _RKH_IF_VOID(ret, func, ret retval = func)
// Since void* trips up the void detection
typedef void* void_ptr;

#define _RKH_FUN_CB_DEFINEN(n, name, ret, ...)                                                    \
    static atomic64_t _rkh_##name##_entry_count = ATOMIC64_INIT(0);                               \
    static atomic64_t _rkh_##name##_exit_count = ATOMIC64_INIT(0);                                \
    static ret _rkh_##name##_hook_cb(_RKH_ARG(n, _RKH_COMMA, _RKH_ARG_DECL, __VA_ARGS__),         \
                                     bool* _early_out);                                           \
    _RKH_FUN_SCRATCHPAD(_rkh_##name##_jmp_orig, ret,                                              \
                        _RKH_ARG(n, _RKH_COMMA, _RKH_ARG_DECL, __VA_ARGS__))                      \
    static ret _rkh_##name##_prologue(_RKH_ARG(n, _RKH_COMMA, _RKH_ARG_DECL, __VA_ARGS__))        \
    {                                                                                             \
        atomic64_inc(&_rkh_##name##_entry_count);                                                 \
        bool early_out = false;                                                                   \
        _RKH_DISCARD_IF_VOID(                                                                     \
            ret, _rkh_##name##_hook_cb(_RKH_ARG(n, _RKH_COMMA, _RKH_ARG_NAME, __VA_ARGS__),       \
                                       &early_out));                                              \
        atomic64_inc(&_rkh_##name##_exit_count);                                                  \
        if (early_out) { /* NOTE: Also needs to be a tail call, see comment in sys hook define */ \
            return _rkh_##name##_jmp_orig_pfn(                                                    \
                _RKH_ARG(n, _RKH_COMMA, _RKH_ARG_NAME, __VA_ARGS__));                             \
        }                                                                                         \
        _RKH_IF_VOID(ret, return, return retval);                                                 \
    }                                                                                             \
    static ret _rkh_##name##_hook_cb(_RKH_ARG(n, _RKH_COMMA, _RKH_ARG_DECL, __VA_ARGS__),         \
                                     bool* _early_out)

#define RKH_FUN_CALL_ORIG(name, ...) _rkh_##name##_jmp_orig_pfn(__VA_ARGS__);
#define RKH_FUN_SKIP_HOOK(name, ret) \
    {                                \
        *_early_out = true;          \
        return ret;                  \
    }
#define RKH_FUN_CB(name)                                      \
    {.prologue_fn = (void*)_rkh_##name##_prologue,            \
     .jmp_orig_scratchpad_fn = (void*)_rkh_##name##_jmp_orig, \
     .entry_count = &_rkh_##name##_entry_count,               \
     .exit_count = &_rkh_##name##_exit_count}

struct rk_cb_funs {
    // Function that should be called on function entry
    void (*prologue_fn)(void);
    // Scratchpad that is called when wanting to jmp the original function
    void (*jmp_orig_scratchpad_fn)(void);

    atomic64_t* entry_count;
    atomic64_t* exit_count;
};

struct rk_hook {
    const char* target;
    void* addr;
    struct rk_cb_funs cb;
};

static void* _rkh_get_sys_arg(struct pt_regs* regs, size_t i)
{
    switch (i) {
    case 0: return &regs->di;
    case 1: return &regs->si;
    case 2: return &regs->dx;
    case 3: return &regs->r10;
    case 4: return &regs->r8;
    case 5: return &regs->r9;
    default: pr_err("syscall ABI doesn't support stack arguments"); return 0;
    }
}

static void* rkh_lookup(const char* name)
{
    if (!_rkh_lookup_name)
        return NULL;

    void* fn = (void*)_rkh_lookup_name(name);
    if (fn == NULL)
        pr_err("Couldn't lookup '%s'", name);
    return fn;
}

static void _rkh_write_nop(void* addr)
{
    if (!_rkh_text_poke_bp)
        return;

    const u8 insn[] = {BYTES_NOP5};
    _rkh_text_poke_bp(addr, insn, JMP32_INSN_SIZE, NULL);
}

static void _rkh_write_jmp(void* jmp_src, const void* jmp_dst)
{
    if (jmp_src == NULL || jmp_dst == NULL)
        return;

    int64_t diff = jmp_dst - jmp_src;
    if (diff != (int64_t)(int32_t)diff) {
        pr_err("Couldn't write jmp (jmp dst %llx not within range of src %llx: %llx)", (u64)jmp_dst,
               (u64)jmp_src, diff);
        return;
    }

    void* insn = text_gen_insn(JMP32_INSN_OPCODE, jmp_src, jmp_dst);
    _rkh_text_poke_bp(jmp_src, insn, JMP32_INSN_SIZE, NULL);
}

static void* _rkh_get_ftrace_nop_addr(void* addr)
{
    // Poisoned endbr, see: gen_endbr_poison
    uint8_t nop5[] = {BYTES_NOP5};
    uint8_t call_opc = 0xe8;
    uint8_t jmp_opc = 0xe9;

    uint8_t buf[5];
    if (copy_from_kernel_nofault(buf, addr, sizeof(buf)))
        goto err_fault;

    // ftrace nop without endbr64 (Will be CALL/JMP if already overriden by ftrace/us)
    if (buf[0] == call_opc || buf[0] == jmp_opc || memcmp(buf, nop5, sizeof(nop5)) == 0)
        return addr;

#ifdef HAS_KERNEL_IBT
    // No ftrace nop at +0x0, a (poisoned) endbr64 must be at +0x0 instead
    uint8_t endbr64_poison[] = {0x66, 0x0f, 0x1f, 0x00};
    uint8_t endbr64[] = {0xf3, 0x0f, 0x1e, 0xfa};
    if (memcmp(buf, endbr64, sizeof(endbr64)) != 0 &&
        memcmp(buf, endbr64_poison, sizeof(endbr64_poison)) != 0)
        goto err_not_found;

    // Check at +0x4
    if (copy_from_kernel_nofault(buf, addr + 0x4, sizeof(buf)))
        goto err_fault;

    // ftrace nop with endbr64 (Will be CALL/JMP if already overriden by ftrace/us)
    if (buf[0] == call_opc || buf[0] == jmp_opc || memcmp(buf, nop5, sizeof(nop5)) == 0)
        return addr + 0x4;
#endif

    // Not found
err_not_found:
    pr_err("No ftrace nop found for %llx", (u64)addr);
    return NULL;

err_fault:
    pr_err("Couldn't check for ftrace nop for %llx", (u64)addr);
    return NULL;
}

static void* _rkh_get_patch_addr(struct rk_hook* hook)
{
    void* addr = hook->addr ? hook->addr : rkh_lookup(hook->target);
    if (addr == NULL)
        return NULL;
    return _rkh_get_ftrace_nop_addr(addr);
}

static void rkh_register_hook(struct rk_hook* hook)
{
    mutex_lock(_rkh_ftrace_lock);

    hook->addr = _rkh_get_patch_addr(hook);
    if (hook->addr == NULL) {
        pr_err("Couldn't hook %s: Function not found", hook->target);
        goto ret;
    }
    pr_info("Hook %s patch: %llx prologue: %llx jmp: %llx", hook->target, (u64)hook->addr,
            (u64)hook->cb.prologue_fn, (u64)hook->cb.jmp_orig_scratchpad_fn);

    atomic64_set(hook->cb.entry_count, 0);
    atomic64_set(hook->cb.exit_count, 0);

    // Convert the jmp_orig scratchpad to a stub jumping to the hooked function (*after* the hook
    // prologue, i.e. endbr64, jmp32)
    _rkh_write_jmp(_rkh_get_ftrace_nop_addr(hook->cb.jmp_orig_scratchpad_fn),
                   hook->addr + JMP32_INSN_SIZE);

    // Redirect the hooked function to the hook prologue.
    _rkh_write_jmp(hook->addr, hook->cb.prologue_fn);
ret:
    mutex_unlock(_rkh_ftrace_lock);
}

static void rkh_wait_idle(struct rk_hook* hook)
{
    if (!hook->addr)
        return;
    s64 entry_count = atomic64_read(hook->cb.entry_count);
    pr_info("Hook %s wait idle, entry: %lld, exit: %lld", hook->target, entry_count,
            atomic64_read(hook->cb.exit_count));
    while (atomic64_read(hook->cb.exit_count) < entry_count) {
        cpu_relax();
    }

    if (atomic64_read(hook->cb.entry_count) != entry_count)
        pr_err("Hook wait idle failed, entry recorded after exit spinlock");
}

static void rkh_unregister_hook_no_wait(struct rk_hook* hook)
{
    mutex_lock(_rkh_ftrace_lock);
    // This should be completely MT-safe since the write is atomic and
    // the overwritten asm is only called once per function call
    // (=> before and after are both consistent)
    pr_info("Unregistering hook for %s", hook->target);
    if (hook->addr)
        _rkh_write_nop(hook->addr);
    hook->addr = NULL;
    // Don't nop out the jmp_orig scratchpad
    // since another core/thread may still be inside the callback
    mutex_unlock(_rkh_ftrace_lock);
}

static void rkh_unregister_hook(struct rk_hook* hook)
{
    rkh_unregister_hook_no_wait(hook);
    // Wait until all callbacks have completed, so we can unload safely
    rkh_wait_idle(hook);
}

static int rkh_init(void)
{
    struct kprobe kallsyms_probe = {};
    kallsyms_probe.symbol_name = "kallsyms_lookup_name";
    kallsyms_probe.offset = 0;
    int ret = register_kprobe(&kallsyms_probe);
    if (ret != 0) {
        pr_err("Couldn't load kallsyms_lookup_name");
        return 1;
    }

    _rkh_lookup_name = (void*)kallsyms_probe.addr;
    pr_info("Found kallsyms_lookup_name at %llx", (u64)kallsyms_probe.addr);

    // Got the address, don't need the probe anymore
    unregister_kprobe(&kallsyms_probe);

    // Give ourselves access to useful functions that aren't exported
    _rkh_text_poke_bp = rkh_lookup("text_poke_bp");
    _rkh_ftrace_lock = rkh_lookup("ftrace_lock");
    if (!_rkh_text_poke_bp || !_rkh_ftrace_lock)
        return 1;

    return 0;
}

#endif // _RK_HOOK_H
