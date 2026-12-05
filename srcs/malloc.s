bits 64

%define SYS_MMAP      9
%define SYS_MUNMAP    11
%define PROT_READ     0x1
%define PROT_WRITE    0x2  
%define MAP_PRIVATE   0x2
%define MAP_ANONYMOUS 0x20

section .text
    global malloc
	global free
; rdi: size
malloc:

    push rdi
    push rsi

    mov rsi, rdi        ; len of mmap
    mov rax, SYS_MMAP
    mov rdi, 0          ; addr (NULL)
    mov rdx, PROT_READ | PROT_WRITE   ; prot flags
    mov r10, MAP_PRIVATE | MAP_ANONYMOUS  ; flags
    mov r8, -1          ; fd
    mov r9, 0           ; offset
    syscall
    pop rsi
    pop rdi
    ret

; rdi: addr
; rsi: size
free:
	mov rax, SYS_MUNMAP
	syscall
	ret
