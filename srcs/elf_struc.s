%define PAGE_SIZE 0x1000

%define EI_NIDENT 16

%define PT_LOAD 1

%define PF_X (1 << 0)

struc s_Elf64_Ehdr
    .e_ident: resb EI_NIDENT
    .e_type: resw 1
    .e_machine: resw 1
    .e_version: resd 1
    .e_entry: resq 1
    .e_phoff: resq 1
    .e_shoff: resq 1
    .e_flags: resd 1
    .e_ehsize: resw 1
    .e_phentsize: resw 1
    .e_phnum: resw 1
    .e_shentsize: resw 1
    .e_shnum: resw 1
    .e_shstrndx: resw 1
endstruc

struc s_Elf64_Phdr
    .p_type: resd 1
    .p_flags: resd 1
    .p_offset: resq 1
    .p_vaddr: resq 1
    .p_paddr: resq 1
    .p_filesz: resq 1
    .p_memsz: resq 1
    .p_align: resq 1
endstruc

struc s_Elf64_Shdr
    .sh_name: resd 1
    .sh_type: resd 1
    .sh_flags: resq 1
    .sh_addr: resq 1
    .sh_offset: resq 1
    .sh_size: resq 1
    .sh_link: resd 1
    .sh_info: resd 1
    .sh_addralign: resq 1
    .sh_entsize: resq 1
endstruc

struc s_file_buffer
    .buffer: resq 1  ; 8-byte pointer
    .size: resq 1
endstruc

struc s_elf_info
    .ehdr: resq 1 ; s_Elf64_Ehdr*
    .phdrs: resq 1  ; s_Elf64_Phdr*

    .file_buffer: resb s_file_buffer_size

    .align_padding_len: resd 1
endstruc

struc s_getdent
    .d_ino: resq 1 ; id
    .d_off: resq 1 ; offset to next
    .d_reclen: resw 1 ; size of entry
    .d_type: resb 1; file_type
    .d_name: resb 1 ; file_name
endstruc
