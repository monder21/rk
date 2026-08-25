.globl _start
_start:
    xor %rbp, %rbp    # The bottom-most rbp should be zero
    mov (%rsp), %rdi  # Load argc
    lea 8(%rsp), %rsi # Load argv
    call quine_main   # ret = quine_main(argc, argv)
    mov %eax, %edi    # sys_exit(<ret>)
    mov $60, %eax
    syscall
