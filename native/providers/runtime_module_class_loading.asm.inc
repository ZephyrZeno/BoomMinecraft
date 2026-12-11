; Append to the current Source-owned builtin definition TU.
; (Context32*, actual Core*, initiating loader1, canonical NameID) -> Class/0.
; Independent original JRT profile: no JAR Manifest/package callbacks, no JVM.
; Immutable RMDF80/1 binds exact CDB Row64 and an existing registered PD slot.
EXTERN boom_runtime_module_class_pool:BYTE
.code
PUBLIC boom_runtime_module_class_find
boom_runtime_module_class_find PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 push rbp
 .pushreg rbp
 push r12
 .pushreg r12
 push r13
 .pushreg r13
 push r14
 .pushreg r14
 push r15
 .pushreg r15
 sub rsp,168
 .allocstack 168
 .endprolog
 mov rbx,rcx
 mov QWORD PTR [rsp+48],rdx
 mov DWORD PTR [rsp+32],r9d
 test rbx,rbx
 jz rmd_zero
 cmp DWORD PTR [rbx],0
 jne rmd_zero
 cmp QWORD PTR [rbx+16],0
 jne rmd_zero
 cmp r8d,1
 jne rmd_gap
 lea r12,boom_runtime_module_class_pool
 cmp DWORD PTR [r12],046444D52h
 jne rmd_bad
 cmp DWORD PTR [r12+4],1
 jne rmd_bad
 cmp DWORD PTR [r12+8],80
 jne rmd_bad
 mov eax,DWORD PTR [r12+12]
 dec eax
 cmp eax,0FFFFFh
 ja rmd_bad
 mov eax,DWORD PTR [r12+20]
 dec eax
 cmp eax,010FFFFFh
 ja rmd_bad
 cmp QWORD PTR [r12+24],0
 je rmd_bad
 cmp QWORD PTR [r12+64],0
 jne rmd_bad
 cmp QWORD PTR [r12+72],0
 jne rmd_bad
 mov ecx,32
rmd_pool_pointers:
 mov rax,QWORD PTR [r12+rcx]
 test rax,rax
 jz rmd_bad
 test al,7
 jnz rmd_bad
 add ecx,8
 cmp ecx,64
 jb rmd_pool_pointers
 mov rsi,QWORD PTR [r12+32]
 mov rdx,rsi
 call cdb_pool_valid
 test eax,eax
 jz rmd_bad
 mov rax,QWORD PTR [rsp+48]
 cmp rax,QWORD PTR [rsi+48]
 jne rmd_bad
 mov eax,DWORD PTR [r12+16]
 cmp eax,DWORD PTR [rsi+16]
 jne rmd_bad
 mov eax,DWORD PTR [r12+12]
 cmp eax,DWORD PTR [rsi+12]
 ja rmd_bad
 mov rax,QWORD PTR [r12+24]
 cmp rax,QWORD PTR [rsi+24]
 jne rmd_bad
 mov rax,QWORD PTR [r12+56]
 cmp rax,QWORD PTR [rsi+96]
 jne rmd_bad
 mov rcx,rbx
 mov r8,QWORD PTR [rsi+72]
 call cdbmeta_pool_valid
 test eax,eax
 jz rmd_bad
 mov rax,QWORD PTR [rsi+48]
 mov ecx,DWORD PTR [rsp+32]
 cmp ecx,DWORD PTR [rax+12]
 jae rmd_bad
 ; Only the canonical loader-qualified source directory chooses a Class.
 xor r10d,r10d
 mov r11d,DWORD PTR [r12+12]
rmd_lookup:
 cmp r10d,r11d
 jae rmd_gap
 mov r8d,r11d
 sub r8d,r10d
 shr r8d,1
 add r8d,r10d
 mov eax,r8d
 shl rax,5
 add rax,QWORD PTR [r12+40]
 cmp DWORD PTR [rax+4],ecx
 je rmd_found
 jb rmd_lookup_right
 mov r11d,r8d
 jmp rmd_lookup
rmd_lookup_right:
 lea r10d,[r8+1]
 jmp rmd_lookup
rmd_found:
 mov rdi,rax
 cmp DWORD PTR [rdi+8],1
 jne rmd_bad
 cmp DWORD PTR [rdi+28],0
 jne rmd_bad
 mov r8d,DWORD PTR [rdi]
 cmp r8d,DWORD PTR [rsi+16]
 jae rmd_bad
 mov rdx,rsi
 call cdb_row_lookup
 test rax,rax
 jz rmd_bad
 cmp rax,QWORD PTR [rdi+16]
 jne rmd_bad
 mov r13,rax
 mov eax,DWORD PTR [rdi+4]
 cmp DWORD PTR [r13+4],eax
 jne rmd_bad
 cmp DWORD PTR [r13+8],1
 jne rmd_bad
 mov eax,DWORD PTR [rdi+12]
 test eax,eax
 jz rmd_bad
 cmp eax,128
 jae rmd_bad
 cmp DWORD PTR [r13+12],eax
 jne rmd_bad
 cmp DWORD PTR [r13+16],1
 jne rmd_gap
 mov eax,DWORD PTR [rdi]
 cmp DWORD PTR [r13+36],eax
 jne rmd_bad
 cmp DWORD PTR [r13+44],0
 jne rmd_bad
 cmp QWORD PTR [r13+48],0
 jne rmd_bad
 cmp QWORD PTR [r13+56],0
 jne rmd_bad
 ; Validate the complete source byte range, not a prefix or hash-only match.
 mov r10,QWORD PTR [rsi+32]
 mov eax,DWORD PTR [r13+32]
 cmp eax,DWORD PTR [r10+12]
 jae rmd_bad
 imul rax,40
 add rax,QWORD PTR [r10+40]
 mov r14,rax
 mov eax,DWORD PTR [rdi]
 cmp DWORD PTR [r14],eax
 jne rmd_bad
 cmp DWORD PTR [r14+4],1
 jne rmd_bad
 cmp DWORD PTR [r14+8],10
 jb rmd_bad
 cmp DWORD PTR [r14+8],07FFFFFFFh
 ja rmd_bad
 cmp DWORD PTR [r14+12],1
 jne rmd_bad
 cmp QWORD PTR [r14+32],0
 jne rmd_bad
 mov rax,QWORD PTR [r14+24]
 test al,7
 jnz rmd_bad
 mov r11d,DWORD PTR [r14+8]
 mov rdx,rax
 add rdx,r11
 jc rmd_bad
 cmp rdx,QWORD PTR [r10+56]
 ja rmd_bad
 add rax,QWORD PTR [r10+48]
 jc rmd_bad
 mov r10,rax
 cmp DWORD PTR [r10],0BEBAFECAh
 jne rmd_bad
 cmp WORD PTR [r10+6],04100h
 jne rmd_bad
 mov rax,0CBF29CE484222325h
 mov r9,0100000001B3h
 xor ecx,ecx
rmd_bytes:
 movzx edx,BYTE PTR [r10+rcx]
 xor rax,rdx
 imul rax,r9
 inc rcx
 cmp rcx,r11
 jb rmd_bytes
 cmp rax,QWORD PTR [r14+16]
 jne rmd_bad
 ; The loader is the real original singleton, not the numeric key alone.
 mov rax,QWORD PTR [rsi+56]
 mov rdx,QWORD PTR [rax+56]
 mov rbp,QWORD PTR [rdx+8]
 test rbp,rbp
 jz rmd_gap
 mov rax,QWORD PTR [rsi+96]
 mov rcx,QWORD PTR [rax]
 test rcx,rcx
 jz rmd_gap
 mov rdx,rbp
 call boom_heap_contains
 test eax,eax
 jz rmd_bad
 mov rdx,QWORD PTR [rsi+56]
 mov r8,QWORD PTR [rdx+112]
 mov rdx,QWORD PTR [rdx+40]
 mov rcx,rbp
 mov r9,rbx
 call boom_runtime_instanceof
 cmp DWORD PTR [rbx],0
 jne rmd_zero
 cmp QWORD PTR [rbx+16],0
 jne rmd_zero
 test eax,eax
 jz rmd_bad
 mov rcx,rbx
 mov rdx,rbp
 mov r8,QWORD PTR [rsi+72]
 call cdbmeta_known_loader
 cmp DWORD PTR [rbx],0
 jne rmd_zero
 cmp QWORD PTR [rbx+16],0
 jne rmd_zero
 cmp eax,1
 jne rmd_gap
 mov eax,DWORD PTR [rdi+24]
 cmp eax,DWORD PTR [r12+20]
 jae rmd_bad
 mov r10,QWORD PTR [r12+48]
 mov r14,QWORD PTR [r10+rax*8]
 test r14,r14
 jz rmd_gap
 mov rax,QWORD PTR [rsi+96]
 mov rcx,QWORD PTR [rax]
 mov rdx,r14
 call boom_heap_contains
 test eax,eax
 jz rmd_bad
 mov rax,QWORD PTR [rsi+56]
 mov edx,DWORD PTR [rdi+12]
 cmp edx,DWORD PTR [rax+88]
 jae rmd_bad
 mov rax,QWORD PTR [rax+64]
 mov r15,QWORD PTR [rax+rdx*8]
 test r15,r15
 jz rmd_gap
 mov rcx,rbx
 mov rdx,QWORD PTR [rsi+48]
 mov r8d,1
 mov r9d,DWORD PTR [rsp+32]
 call boom_class_loading_probe
 cmp DWORD PTR [rbx],0
 jne rmd_zero
 cmp QWORD PTR [rbx+16],0
 jne rmd_zero
 test rax,rax
 jnz rmd_verify_return
 mov rcx,rbx
 mov rdx,rsi
 mov r8,r13
 mov r9,rbp
 call cdb_bind_loader_module
 cmp DWORD PTR [rbx],0
 jne rmd_zero
 cmp QWORD PTR [rbx+16],0
 jne rmd_zero
 test eax,eax
 jnz rmd_gap
 ; First profile accepts bootstrap direct dependencies only. No JRT recursion.
 mov eax,DWORD PTR [r13+24]
 mov edx,DWORD PTR [r13+28]
 test edx,edx
 jz rmd_bad
 add rax,rdx
 cmp rax,01000000h
 ja rmd_bad
 mov edx,DWORD PTR [rsi+20]
 cmp rax,rdx
 ja rmd_bad
 mov DWORD PTR [rsp+36],0
rmd_parents:
 mov eax,DWORD PTR [rsp+36]
 cmp eax,DWORD PTR [r13+28]
 jae rmd_define
 add eax,DWORD PTR [r13+24]
 mov r10,QWORD PTR [rsi+88]
 mov r8d,DWORD PTR [r10+rax*4]
 cmp r8d,DWORD PTR [rsi+16]
 jae rmd_bad
 cmp r8d,DWORD PTR [r13]
 je rmd_bad
 mov rdx,rsi
 call cdb_row_lookup
 test rax,rax
 jz rmd_gap
 cmp DWORD PTR [rax+8],0
 jne rmd_gap
 cmp DWORD PTR [rax+12],0
 jne rmd_gap
 mov r8d,DWORD PTR [rax]
 mov rcx,rbx
 mov rdx,rsi
 xor r9d,r9d
 call boom_class_define_bootstrap_acquire
 cmp DWORD PTR [rbx],0
 jne rmd_zero
 cmp QWORD PTR [rbx+16],0
 jne rmd_zero
 test rax,rax
 jz rmd_gap
 inc DWORD PTR [rsp+36]
 jmp rmd_parents
rmd_define:
 mov rcx,rbx
 mov rdx,rsi
 mov r8,r13
 mov r9,rbp
 call cdb_dependencies_and_module
 cmp DWORD PTR [rbx],0
 jne rmd_zero
 cmp QWORD PTR [rbx+16],0
 jne rmd_zero
 test eax,eax
 jnz rmd_gap
 ; Internal shared transaction arguments, NOT a fabricated Java-native call.
 lea r10,[rsp+56]
 xor eax,eax
 mov ecx,7
rmd_tx_args:
 mov QWORD PTR [r10],rax
 add r10,8
 dec ecx
 jnz rmd_tx_args
 mov QWORD PTR [rsp+56],rbp
 mov QWORD PTR [rsp+96],r14
 mov rcx,rbx
 mov rdx,rsi
 mov r8,r13
 lea r9,[rsp+56]
 call cdb_define_transaction
 cmp DWORD PTR [rbx],0
 jne rmd_zero
 cmp QWORD PTR [rbx+16],0
 jne rmd_zero
 test rax,rax
 jz rmd_gap
rmd_verify_return:
 mov QWORD PTR [rsp+40],rax
 mov rdx,rax
 mov rax,QWORD PTR [rsi+96]
 mov rcx,QWORD PTR [rax]
 call boom_heap_contains
 test eax,eax
 jz rmd_bad
 mov rax,QWORD PTR [rsp+40]
 mov r10,QWORD PTR [rsi+56]
 mov ecx,DWORD PTR [rdi]
 mov rdx,QWORD PTR [r10+16]
 cmp rax,QWORD PTR [rdx+rcx*8]
 jne rmd_bad
 mov ecx,DWORD PTR [r10+96]
 lea rdx,[rcx+8]
 cmp rdx,QWORD PTR [rax-16]
 ja rmd_bad
 cmp QWORD PTR [rax+rcx],rbp
 jne rmd_bad
 mov ecx,DWORD PTR [r10+100]
 lea rdx,[rcx+8]
 cmp rdx,QWORD PTR [rax-16]
 ja rmd_bad
 cmp QWORD PTR [rax+rcx],r15
 jne rmd_bad
 mov rcx,rbx
 lea rdx,[rsp+40]
 mov r8,QWORD PTR [rsi+64]
 xor r9d,r9d
 call boom_class_protection_domain_service
 cmp DWORD PTR [rbx],0
 jne rmd_zero
 cmp QWORD PTR [rbx+16],0
 jne rmd_zero
 cmp rax,r14
 jne rmd_bad
 mov rax,QWORD PTR [rsp+40]
 jmp rmd_done
rmd_bad:
 mov edx,7
 jmp rmd_error
rmd_gap:
 mov edx,20
rmd_error:
 cmp DWORD PTR [rbx],0
 jne rmd_zero
 cmp QWORD PTR [rbx+16],0
 jne rmd_zero
 mov DWORD PTR [rbx],edx
rmd_zero:
 xor eax,eax
rmd_done:
 add rsp,168
 pop r15
 pop r14
 pop r13
 pop r12
 pop rbp
 pop rdi
 pop rsi
 pop rbx
 ret
boom_runtime_module_class_find ENDP
