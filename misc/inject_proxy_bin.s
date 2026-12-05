%include "srcs/syscall_macros.s"

%define SYS_MMAP      9
%define PROT_READ     0x1
%define PROT_EXEC     0x4
%define MAP_PRIVATE   0x2

bits 64

section .text
    push rbp
    push rbx

    mov rbp, rdi
    mov rbx, rsi

    open_rel self_exe

    mov r8, rax
    mov rax, SYS_MMAP
    mov rdi, 0
    mov rsi, rbx
    mov rdx, PROT_EXEC | PROT_READ
    mov r10, MAP_PRIVATE
    mov r9, rbp
    syscall

    pop rbx
    pop rbp

    ret

section .data
    self_exe: db "/proc/self/exe", 0
