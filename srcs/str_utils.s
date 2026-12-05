section .text
    global strlen
    global strcpy
    global strcmp
    global strchri
    global bzero

; rdi: string address
strlen:
    mov rax, -1
    loop_strlen:
        inc rax
        cmp byte [rdi + rax], 0
        jne loop_strlen
    ret

; rdi: dest
; rsi: src
strcpy:
    mov rcx, -1
    loop_strcpy:
        inc rcx
        movzx rdx, byte [rsi + rcx]
        mov byte [rdi + rcx], dl
        cmp byte [rsi + rcx], 0
        jne loop_strcpy

    mov rax, rdi
    ret

; rdi: s1
; rsi: s2
strcmp:
    mov rcx, -1
    loop_strcmp:
        inc rcx
        mov dl, byte [rdi + rcx]
        cmp dl, byte [rsi + rcx]
        jne end_
        cmp dl, 0
        je end_
        jmp loop_strcmp

    end_:
        movzx rax, dl
        movzx rdx, byte [rsi + rcx]
        sub rax, rdx
        ret

; rdi: string
; rsi: character
strchri:
    mov rcx, 0
    loop_strchri:
        cmp byte [rdi + rcx], sil
        je found
        cmp byte [rdi + rcx], 0
        je not_found
        inc rcx
        jmp loop_strchri
        
    found:
        mov rax, rcx
        ret

    not_found:
        mov rax, -1
        ret

; rdi: address
; rsi: count
bzero:
    mov rcx, 0
    loop_bzero:
        cmp rcx, rsi
        jge end_bzero
        mov byte [rdi + rcx], 0
        inc rcx
        jmp loop_bzero

    end_bzero:
        ret