%define SYS_READ  0
%define SYS_WRITE 1
%define SYS_OPEN  2
%define SYS_CLOSE 3
%define SYS_LSEEK 8
%define SYS_EXIT  60

%define STDOUT    1

%define O_RDONLY  0

%macro read 3
    mov rax, SYS_READ
    mov rdi, %1
    mov rsi, %2
    mov rdx, %3
    syscall
%endmacro

%macro write 2
    mov rax, SYS_WRITE
    mov rdi, STDOUT
    mov rsi, %1
    mov rdx, %2
    syscall
%endmacro

%macro open 1
    mov rax, SYS_OPEN
    mov rdi, %1
    mov rsi, O_RDONLY
    mov rdx, 0          ; mode
    syscall
%endmacro

%macro open_rel 1
    mov rax, SYS_OPEN
    lea rdi, [rel %1]
    mov rsi, O_RDONLY
    mov rdx, 0          ; mode
    syscall
%endmacro

%macro close 1
    mov rax, SYS_CLOSE
    mov rdi, %1
    syscall
%endmacro

%macro lseek 2
    mov rax, SYS_LSEEK
    mov rdi, %1 ; fd
    mov rsi, 0  ; offset
    mov rdx, %2 ; action (SEEK_END, SEEK_SET, etc.)
    syscall
%endmacro

%macro exit 1
    mov rax, SYS_EXIT
    mov rdi, %1
    syscall
%endmacro

