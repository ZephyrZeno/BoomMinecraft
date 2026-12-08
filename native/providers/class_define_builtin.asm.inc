; Source-bound original ClassLoader.defineClass1 VM operation.
; Runtime execution is x64 ASM. Source projection/binding is build tooling.
; native: (Context32*, argv64[7], Pool192*, operation0) -> Class mirror/0.
; bootstrap_root: (Context32*, Pool192*, Source root CID, operation0) -> mirror/0.
; No target clinit; no existing Class PD or complete-coverage bit is changed.
EXTERN boom_heap_contains:PROC
EXTERN boom_object_check:PROC
EXTERN boom_runtime_instanceof:PROC
EXTERN boom_class_bytes_match:PROC
EXTERN boom_class_loading_find:PROC
EXTERN boom_java_class_load:PROC
EXTERN boom_java_class_bind_loader:PROC
EXTERN boom_java_class_bind_module:PROC
EXTERN boom_class_protection_domain_service:PROC
EXTERN boom_class_definition_reserve:PROC
EXTERN boom_class_definition_commit:PROC
EXTERN boom_class_definition_abort:PROC
.code
; @CLASS_DEFINE_QUERY_VALIDATORS@

; RDX Pool192. Metadata pointers have Source-owned readable immutable spans.
; Preserve RCX/RDX/R8/R9. Returns EAX1/0; no heap/Java/ledger work.
cdb_pool_valid PROC PRIVATE
 test rdx,rdx
 jz cdb_p_bad
 test dl,7
 jnz cdb_p_bad
 cmp DWORD PTR [rdx],044464243h
 jne cdb_p_bad
 cmp DWORD PTR [rdx+4],1
 jne cdb_p_bad
 cmp DWORD PTR [rdx+8],192
 jne cdb_p_bad
 mov eax,DWORD PTR [rdx+12]
 dec eax
 cmp eax,0FFFFFh
 ja cdb_p_bad
 mov eax,DWORD PTR [rdx+16]
 dec eax
 cmp eax,0FFFFFh
 ja cdb_p_bad
 inc eax
 cmp DWORD PTR [rdx+12],eax
 ja cdb_p_bad
 cmp DWORD PTR [rdx+20],01000000h
 ja cdb_p_bad
 cmp QWORD PTR [rdx+24],0
 je cdb_p_bad
 cmp DWORD PTR [rdx+116],0
 jne cdb_p_bad
 mov r10d,32
cdb_p_pointers:
 mov r11,QWORD PTR [rdx+r10]
 test r11,r11
 jz cdb_p_bad
 test r11b,7
 jnz cdb_p_bad
 add r10d,8
 cmp r10d,104
 jb cdb_p_pointers
 cmp QWORD PTR [rdx+104],0
 je cdb_p_bad
 mov r10d,120
cdb_p_reserved:
 cmp QWORD PTR [rdx+r10],0
 jne cdb_p_bad
 add r10d,8
 cmp r10d,192
 jb cdb_p_reserved
 mov r10,QWORD PTR [rdx+48]
 cmp DWORD PTR [r10],04A434C4Ch
 jne cdb_p_bad
 cmp DWORD PTR [r10+4],1
 jne cdb_p_bad
 cmp DWORD PTR [r10+8],eax
 jne cdb_p_bad
 cmp DWORD PTR [r10+16],3
 jne cdb_p_bad
 mov r11,QWORD PTR [rdx+24]
 cmp QWORD PTR [r10+24],r11
 jne cdb_p_bad
 mov r11,QWORD PTR [rdx+56]
 cmp QWORD PTR [r10+32],r11
 jne cdb_p_bad
 cmp DWORD PTR [r11],04A434C53h
 jne cdb_p_bad
 cmp DWORD PTR [r11+4],1
 jne cdb_p_bad
 cmp DWORD PTR [r11+12],eax
 jne cdb_p_bad
 mov r10,QWORD PTR [rdx+96]
 cmp QWORD PTR [r11+48],r10
 jne cdb_p_bad
 mov r11,QWORD PTR [rdx+32]
 cmp DWORD PTR [r11],054594243h
 jne cdb_p_bad
 cmp DWORD PTR [r11+4],1
 jne cdb_p_bad
 cmp DWORD PTR [r11+8],128
 jne cdb_p_bad
 cmp DWORD PTR [r11+16],eax
 jne cdb_p_bad
 cmp QWORD PTR [r11+32],r10
 jne cdb_p_bad
 mov r10,QWORD PTR [rdx+24]
 cmp QWORD PTR [r11+24],r10
 jne cdb_p_bad
 mov r11,QWORD PTR [rdx+40]
 cmp DWORD PTR [r11],04A434446h
 jne cdb_p_bad
 cmp DWORD PTR [r11+4],1
 jne cdb_p_bad
 cmp DWORD PTR [r11+8],64
 jne cdb_p_bad
 cmp QWORD PTR [r11+40],r10
 jne cdb_p_bad
 mov r10,QWORD PTR [rdx+48]
 cmp QWORD PTR [r11+16],r10
 jne cdb_p_bad
 mov r11,QWORD PTR [rdx+72]
 cmp QWORD PTR [r11+16],r10
 jne cdb_p_bad
 mov r10,QWORD PTR [rdx+56]
 cmp QWORD PTR [r11+24],r10
 jne cdb_p_bad
 mov r10,QWORD PTR [rdx+64]
 cmp DWORD PTR [r10],044504C43h
 jne cdb_p_bad
 cmp DWORD PTR [r10+4],1
 jne cdb_p_bad
 cmp DWORD PTR [r10+8],64
 jne cdb_p_bad
 mov r11,QWORD PTR [rdx+56]
 cmp QWORD PTR [r10+16],r11
 jne cdb_p_bad
 mov eax,1
 ret
cdb_p_bad:
 xor eax,eax
 ret
cdb_pool_valid ENDP

; RCX Context,RDX optional original String,R8 Pool192,R9 Source Row64.
; Returns0 exact name/null,1 failure; no definition or lookup publication.
cdb_name_matches PROC PRIVATE FRAME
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
 sub rsp,56
 .allocstack 56
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov r12,r8
 mov rdi,r9
 test rsi,rsi
 jz cdb_n_ok
 mov r13,QWORD PTR [r12+72]
 mov rax,QWORD PTR [r12+96]
 mov rcx,QWORD PTR [rax]
 mov rdx,rsi
 call boom_heap_contains
 test eax,eax
 jz cdb_n_bad
 mov rcx,rsi
 mov rdx,QWORD PTR [r13+40]
 mov r8,rbx
 call boom_object_check
 cmp DWORD PTR [rbx],0
 jne cdb_n_fail
 cmp QWORD PTR [rbx+16],0
 jne cdb_n_fail
 test rax,rax
 jz cdb_n_bad
 mov eax,DWORD PTR [r13+72]
 cmp rax,QWORD PTR [rsi-16]
 jae cdb_n_bad
 movzx ebp,BYTE PTR [rsi+rax]
 cmp ebp,1
 ja cdb_n_bad
 mov eax,DWORD PTR [r13+68]
 lea rdx,[rax+8]
 cmp rdx,QWORD PTR [rsi-16]
 ja cdb_n_bad
 mov r14,QWORD PTR [rsi+rax]
 mov rax,QWORD PTR [r12+96]
 mov rcx,QWORD PTR [rax]
 mov rdx,r14
 call boom_heap_contains
 test eax,eax
 jz cdb_n_bad
 cmp QWORD PTR [r14-8],264
 jne cdb_n_bad
 cmp DWORD PTR [r14-20],0
 jne cdb_n_bad
 mov r15,QWORD PTR [r14-16]
 test ebp,ebp
 jz cdb_n_length
 test r15b,1
 jnz cdb_n_bad
 shr r15,1
cdb_n_length:
 mov eax,DWORD PTR [rdi+4]
 cmp eax,DWORD PTR [r13+12]
 jae cdb_n_bad
 shl rax,4
 add rax,QWORD PTR [r13+48]
 ; The hash is not identity; full normalized units are compared below.
 mov ecx,DWORD PTR [rax+4]
 cmp r15,rcx
 jne cdb_n_gap
 ; D64 unit_count is a DWORD; compare without reading adjacent offsets.
 mov edx,DWORD PTR [rax]
 add rdx,rcx
 mov r10d,DWORD PTR [r13+64]
 cmp rdx,r10
 ja cdb_n_bad
 cmp DWORD PTR [rax+12],0
 jne cdb_n_bad
 mov eax,DWORD PTR [rax]
 lea rsi,[rax+rax]
 add rsi,QWORD PTR [r13+56]
 xor ecx,ecx
cdb_n_compare:
 cmp rcx,r15
 jae cdb_n_ok
 test ebp,ebp
 jnz cdb_n_wide
 movzx eax,BYTE PTR [r14+rcx]
 jmp cdb_n_unit
cdb_n_wide:
 movzx eax,WORD PTR [r14+rcx*2]
cdb_n_unit:
 cmp eax,46
 jne cdb_n_normalized
 mov eax,47
cdb_n_normalized:
 cmp ax,WORD PTR [rsi+rcx*2]
 jne cdb_n_gap
 inc rcx
 jmp cdb_n_compare
cdb_n_bad:
 mov edx,7
 jmp cdb_n_error
cdb_n_gap:
 mov edx,20
cdb_n_error:
 cmp DWORD PTR [rbx],0
 jne cdb_n_fail
 cmp QWORD PTR [rbx+16],0
 jne cdb_n_fail
 mov DWORD PTR [rbx],edx
cdb_n_fail:
 mov eax,1
 jmp cdb_n_done
cdb_n_ok:
 xor eax,eax
cdb_n_done:
 add rsp,56
 pop r15
 pop r14
 pop r13
 pop r12
 pop rbp
 pop rdi
 pop rsi
 pop rbx
 ret
cdb_name_matches ENDP

; (Context,Pool192,Row64,validated actual builtin loader). Like the existing
; G defining-loader binder, publish only real loader/Module identities through
; the original JCLS binders. Original Java getUnnamedModule is called lock-free.
cdb_bind_loader_module PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 push r12
 .pushreg r12
 push r13
 .pushreg r13
 sub rsp,48
 .allocstack 48
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov rdi,r8
 mov r12,r9
 mov rcx,QWORD PTR [rsi+56]
 mov edx,DWORD PTR [rdi+8]
 mov r8,r12
 mov r9,rbx
 call boom_java_class_bind_loader
 cmp DWORD PTR [rbx],0
 jne cdb_l_fail
 cmp QWORD PTR [rbx+16],0
 jne cdb_l_fail
 test eax,eax
 jz cdb_l_gap
 cmp DWORD PTR [rdi+8],2
 jne cdb_l_ok
 mov r13,QWORD PTR [rsi+72]
 mov r13,QWORD PTR [r13+32]
 mov eax,DWORD PTR [rdi+12]
 cmp eax,DWORD PTR [r13+92]
 jne cdb_l_ok
 cmp QWORD PTR [r13+104],0
 je cdb_l_bad
 mov QWORD PTR [rsp+32],r12
 mov rcx,rbx
 lea rdx,[rsp+32]
 call QWORD PTR [r13+104]
 cmp DWORD PTR [rbx],0
 jne cdb_l_fail
 cmp QWORD PTR [rbx+16],0
 jne cdb_l_fail
 test rax,rax
 jz cdb_l_gap
 mov rcx,QWORD PTR [rsi+56]
 mov edx,DWORD PTR [rdi+12]
 mov r8,rax
 mov r9,rbx
 call boom_java_class_bind_module
 cmp DWORD PTR [rbx],0
 jne cdb_l_fail
 cmp QWORD PTR [rbx+16],0
 jne cdb_l_fail
 test eax,eax
 jz cdb_l_gap
cdb_l_ok:
 xor eax,eax
 jmp cdb_l_done
cdb_l_gap:
 cmp DWORD PTR [rbx],0
 jne cdb_l_fail
 cmp QWORD PTR [rbx+16],0
 jne cdb_l_fail
 mov DWORD PTR [rbx],20
 jmp cdb_l_fail
cdb_l_bad:
 cmp DWORD PTR [rbx],0
 jne cdb_l_fail
 cmp QWORD PTR [rbx+16],0
 jne cdb_l_fail
 mov DWORD PTR [rbx],7
cdb_l_fail:
 mov eax,1
cdb_l_done:
 add rsp,48
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
cdb_bind_loader_module ENDP

; (Context,Pool192,Row64,actual loader or0). Requires actual defining entries
; for every Source direct superclass/interface, never just an existing mirror.
cdb_dependencies_and_module PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 push r12
 .pushreg r12
 push r13
 .pushreg r13
 push r14
 .pushreg r14
 push r15
 .pushreg r15
 sub rsp,48
 .allocstack 48
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov rdi,r8
 mov QWORD PTR [rsp+32],r9
 mov r12,QWORD PTR [rsi+56]
 mov eax,DWORD PTR [rdi]
 cmp eax,DWORD PTR [r12+12]
 jae cdb_d_bad
 imul rax,48
 add rax,QWORD PTR [r12+24]
 mov ecx,DWORD PTR [rdi+8]
 cmp ecx,DWORD PTR [rax+16]
 jne cdb_d_bad
 mov edx,DWORD PTR [rdi+12]
 cmp edx,DWORD PTR [rax+20]
 jne cdb_d_bad
 mov ecx,DWORD PTR [rdi+20]
 cmp ecx,DWORD PTR [rax+12]
 jne cdb_d_bad
 test DWORD PTR [rax+24],2
 jnz cdb_d_bad
 mov r10,QWORD PTR [rax]
 test r10,r10
 jz cdb_d_bad
 cmp DWORD PTR [r10],054595045h
 jne cdb_d_bad
 cmp DWORD PTR [r10+4],1
 jne cdb_d_bad
 cmp DWORD PTR [r10+8],1
 je cdb_d_type_ok
 cmp DWORD PTR [r10+8],2
 jne cdb_d_bad
cdb_d_type_ok:
 cmp edx,DWORD PTR [r12+88]
 jae cdb_d_bad
 mov rax,QWORD PTR [r12+64]
 mov r13,QWORD PTR [rax+rdx*8]
 test r13,r13
 jz cdb_d_gap
 mov rax,QWORD PTR [rsi+96]
 mov rcx,QWORD PTR [rax]
 mov rdx,r13
 call boom_heap_contains
 test eax,eax
 jz cdb_d_bad
 mov eax,DWORD PTR [rdi+8]
 cmp eax,DWORD PTR [r12+84]
 jae cdb_d_bad
 mov rdx,QWORD PTR [r12+56]
 mov rdx,QWORD PTR [rdx+rax*8]
 cmp rdx,QWORD PTR [rsp+32]
 jne cdb_d_bad
 ; Source producer closes direct-dependency list against original Class/TYPE.
 mov r14d,DWORD PTR [rdi+24]
 mov r15d,DWORD PTR [rdi+28]
 mov eax,r14d
 mov edx,r15d
 add rax,rdx
 mov edx,DWORD PTR [rsi+20]
 cmp rax,rdx
 ja cdb_d_bad
 xor r13d,r13d
cdb_d_loop:
 cmp r13d,r15d
 jae cdb_d_ok
 mov rax,QWORD PTR [rsi+88]
 mov ecx,r14d
 add ecx,r13d
 mov edx,DWORD PTR [rax+rcx*4]
 cmp edx,DWORD PTR [rsi+16]
 jae cdb_d_bad
 cmp edx,DWORD PTR [rdi]
 je cdb_d_bad
 mov DWORD PTR [rsp+40],edx
 shl rdx,4
 mov rax,QWORD PTR [rsi+48]
 add rdx,QWORD PTR [rax+40]
 cmp DWORD PTR [rdx+8],1
 jne cdb_d_gap
 cmp DWORD PTR [rdx+12],0
 jne cdb_d_bad
 mov r8d,DWORD PTR [rdx+4]
 mov r9d,DWORD PTR [rdx]
 mov rdx,rax
 mov rcx,rbx
 call boom_class_loading_find
 cmp DWORD PTR [rbx],0
 jne cdb_d_fail
 cmp QWORD PTR [rbx+16],0
 jne cdb_d_fail
 test rax,rax
 jz cdb_d_gap
 mov ecx,DWORD PTR [rsp+40]
 mov rdx,QWORD PTR [r12+16]
 cmp rax,QWORD PTR [rdx+rcx*8]
 jne cdb_d_bad
 inc r13d
 jmp cdb_d_loop
cdb_d_bad:
 mov edx,7
 jmp cdb_d_error
cdb_d_gap:
 mov edx,20
cdb_d_error:
 cmp DWORD PTR [rbx],0
 jne cdb_d_fail
 cmp QWORD PTR [rbx+16],0
 jne cdb_d_fail
 mov DWORD PTR [rbx],edx
cdb_d_fail:
 mov eax,1
 jmp cdb_d_done
cdb_d_ok:
 xor eax,eax
cdb_d_done:
 add rsp,48
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
cdb_dependencies_and_module ENDP

; CID directory lookup. The Source producer sorts Row64 by CID; D32 retains
; its separate index in the matcher (which is sorted by loader/length/hash).
cdb_row_lookup PROC PRIVATE
 xor r10d,r10d
 mov r9d,DWORD PTR [rdx+12]
cdb_rl_loop:
 cmp r10d,r9d
 jae cdb_rl_missing
 mov r11d,r9d
 sub r11d,r10d
 shr r11d,1
 add r11d,r10d
 mov eax,r11d
 shl rax,6
 add rax,QWORD PTR [rdx+80]
 cmp DWORD PTR [rax],r8d
 je cdb_rl_done
 jb cdb_rl_right
 mov r9d,r11d
 jmp cdb_rl_loop
cdb_rl_right:
 lea r10d,[r11d+1]
 jmp cdb_rl_loop
cdb_rl_missing:
 xor eax,eax
cdb_rl_done:
 ret
cdb_row_lookup ENDP

; All eligibility/dependency/module checks precede this shared transaction.
; (Context,Pool192,Row64,native argv7 or0 for the trusted bootstrap root).
cdb_define_transaction PROC PRIVATE FRAME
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
 sub rsp,200
 .allocstack 200
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov r12,r8
 mov rdi,r9
 xor ebp,ebp
 xor r15d,r15d
 test rdi,rdi
 jz cdb_t_loader_ready
 mov r15,QWORD PTR [rdi]
cdb_t_loader_ready:
 lea r10,[rsp+32]
 xor eax,eax
 mov ecx,12
cdb_t_zero_request:
 mov QWORD PTR [r10],rax
 add r10,8
 dec ecx
 jnz cdb_t_zero_request
 mov eax,DWORD PTR [r12]
 mov DWORD PTR [rsp+32],eax
 mov eax,DWORD PTR [r12+8]
 mov DWORD PTR [rsp+36],eax
 mov eax,DWORD PTR [r12+4]
 mov DWORD PTR [rsp+40],eax
 mov rax,QWORD PTR [rsi+96]
 mov rax,QWORD PTR [rax]
 mov QWORD PTR [rsp+56],rax
 mov rax,QWORD PTR [rsi+24]
 mov QWORD PTR [rsp+64],rax
 mov rax,QWORD PTR [rsi+48]
 mov rax,QWORD PTR [rax+64]
 mov rax,QWORD PTR [rax+16]
 mov QWORD PTR [rsp+72],rax
 lea rax,[rsp+32]
 mov QWORD PTR [rsp+88],rax
 mov rcx,rbx
 mov rdx,QWORD PTR [rsi+40]
 lea r8,[rsp+32]
 call boom_class_definition_reserve
 test eax,eax
 jnz cdb_t_gap
 mov ebp,1
 ; No definition SRW is held across any of these runtime/Java calls.
 mov rcx,rbx
 mov rdx,QWORD PTR [rsi+56]
 mov r8d,DWORD PTR [r12]
 call boom_java_class_load
 cmp DWORD PTR [rbx],0
 jne cdb_t_fail
 cmp QWORD PTR [rbx+16],0
 jne cdb_t_fail
 test rax,rax
 jz cdb_t_gap
 mov r14,rax
 mov QWORD PTR [rsp+48],rax
 mov QWORD PTR [rsp+144],rax
 ; A cached mirror is not definition evidence. Check its actual fields against
 ; this operation's real definer and the current actual module root as well.
 mov r13,QWORD PTR [rsi+56]
 mov eax,DWORD PTR [r13+96]
 lea rdx,[rax+8]
 cmp rdx,QWORD PTR [r14-16]
 ja cdb_t_bad
 cmp QWORD PTR [r14+rax],r15
 jne cdb_t_gap
 mov eax,DWORD PTR [r12+12]
 mov rdx,QWORD PTR [r13+64]
 mov rdx,QWORD PTR [rdx+rax*8]
 mov eax,DWORD PTR [r13+100]
 lea rcx,[rax+8]
 cmp rcx,QWORD PTR [r14-16]
 ja cdb_t_bad
 cmp QWORD PTR [r14+rax],rdx
 jne cdb_t_gap
 mov rcx,rbx
 lea rdx,[rsp+144]
 mov r8,QWORD PTR [rsi+64]
 xor r9d,r9d
 call boom_class_protection_domain_service
 cmp DWORD PTR [rbx],0
 jne cdb_t_fail
 cmp QWORD PTR [rbx+16],0
 jne cdb_t_fail
 test rdi,rdi
 jz cdb_t_boot_PD
 test r15,r15
 jz cdb_t_native_boot_PD
 test rax,rax
 jz cdb_t_gap
 cmp rax,QWORD PTR [rdi+40]
 jne cdb_t_gap
 mov QWORD PTR [rsp+128],r15
 mov QWORD PTR [rsp+136],r14
 mov rcx,rbx
 lea rdx,[rsp+128]
 call QWORD PTR [rsi+104]
 cmp DWORD PTR [rbx],0
 jne cdb_t_fail
 cmp QWORD PTR [rbx+16],0
 jne cdb_t_fail
 jmp cdb_t_commit
cdb_t_native_boot_PD:
 ; Match the original explicit PD, including NULL; no NULL addClass receiver.
 cmp rax,QWORD PTR [rdi+40]
 jne cdb_t_gap
 jmp cdb_t_commit
cdb_t_boot_PD:
 test rax,rax
 jnz cdb_t_gap
 ; Bootstrap has no Java loader receiver. Its Class stays in the Source-bound
 ; registered JCLS bank; no null-receiver addClass or metadata seed is used.
cdb_t_commit:
 mov rcx,rbx
 mov rdx,QWORD PTR [rsi+40]
 lea r8,[rsp+32]
 call boom_class_definition_commit
 test eax,eax
 jnz cdb_t_gap
 xor ebp,ebp
 mov rax,r14
 jmp cdb_t_done
cdb_t_bad:
 mov edx,7
 jmp cdb_t_error
cdb_t_gap:
 ; Strict duplicates/busy remain explicitly unprovided until the actual Java
 ; LinkageError/wait adapter is installed. Never return a Class as success.
 mov edx,20
cdb_t_error:
 cmp DWORD PTR [rbx],0
 jne cdb_t_fail
 cmp QWORD PTR [rbx+16],0
 jne cdb_t_fail
 mov DWORD PTR [rbx],edx
cdb_t_fail:
 test ebp,ebp
 jz cdb_t_zero
 mov rcx,rbx
 mov rdx,QWORD PTR [rsi+40]
 lea r8,[rsp+32]
 call boom_class_definition_abort
cdb_t_zero:
 xor eax,eax
cdb_t_done:
 add rsp,200
 pop r15
 pop r14
 pop r13
 pop r12
 pop rbp
 pop rdi
 pop rsi
 pop rbx
 ret
cdb_define_transaction ENDP

PUBLIC boom_class_define_builtin
boom_class_define_builtin PROC FRAME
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
 sub rsp,328
 .allocstack 328
 .endprolog
 mov rbx,rcx
 mov rdi,rdx
 mov rsi,r8
 xor ebp,ebp
 mov DWORD PTR [rsp+224],0
 test rbx,rbx
 jz cdb_zero
 cmp DWORD PTR [rbx],0
 jne cdb_zero
 cmp QWORD PTR [rbx+16],0
 jne cdb_zero
 test r9d,r9d
 jnz cdb_bad
 test rdi,rdi
 jz cdb_bad
 test dil,7
 jnz cdb_bad
 mov rdx,rsi
 call cdb_pool_valid
 test eax,eax
 jz cdb_bad
 mov rcx,rbx
 mov r8,QWORD PTR [rsi+72]
 call cdbmeta_pool_valid
 test eax,eax
 jz cdb_bad
 mov rax,QWORD PTR [rsi+96]
 mov r14,QWORD PTR [rax]
 test r14,r14
 jz cdb_gap
 mov rdx,QWORD PTR [rdi]
 test rdx,rdx
 jz cdb_native_bootstrap_loader
 mov rcx,r14
 call boom_heap_contains
 test eax,eax
 jz cdb_bad
 mov rdx,QWORD PTR [rsi+56]
 mov r8,QWORD PTR [rdx+112]
 mov rdx,QWORD PTR [rdx+40]
 mov rcx,QWORD PTR [rdi]
 mov r9,rbx
 call boom_runtime_instanceof
 cmp DWORD PTR [rbx],0
 jne cdb_zero
 cmp QWORD PTR [rbx+16],0
 jne cdb_zero
 test eax,eax
 jz cdb_bad
 mov rcx,rbx
 mov rdx,QWORD PTR [rdi]
 mov r8,QWORD PTR [rsi+72]
 call cdbmeta_known_loader
 cmp eax,-1
 je cdb_zero
 test eax,eax
 jz cdb_gap
 mov r13d,eax
 jmp cdb_native_loader_ready
cdb_native_bootstrap_loader:
 ; NULL is the real bootstrap definer; no ClassLoaders Java state is required.
 mov rax,QWORD PTR [rsi+56]
 cmp DWORD PTR [rax+84],0
 je cdb_bad
 mov rax,QWORD PTR [rax+56]
 cmp QWORD PTR [rax],0
 jne cdb_bad
 xor r13d,r13d
cdb_native_loader_ready:
 ; The matcher consumes exactly the original byte[] slice and actual definer.
 mov rax,QWORD PTR [rdi+16]
 mov QWORD PTR [rsp+32],rax
 mov eax,DWORD PTR [rdi+24]
 mov DWORD PTR [rsp+40],eax
 mov eax,DWORD PTR [rdi+32]
 mov DWORD PTR [rsp+44],eax
 mov DWORD PTR [rsp+48],r13d
 mov DWORD PTR [rsp+52],0
 mov QWORD PTR [rsp+56],0
 mov rcx,rbx
 lea rdx,[rsp+32]
 mov r8,QWORD PTR [rsi+32]
 xor r9d,r9d
 call boom_class_bytes_match
 cmp DWORD PTR [rbx],0
 jne cdb_zero
 cmp QWORD PTR [rbx+16],0
 jne cdb_zero
 test rax,rax
 jz cdb_gap
 mov r15,rax
 mov r8d,DWORD PTR [rax]
 mov rdx,rsi
 call cdb_row_lookup
 test rax,rax
 jz cdb_gap
 mov r12,rax
 cmp DWORD PTR [r12+8],r13d
 jne cdb_bad
 cmp DWORD PTR [r12+16],0
 je cdb_gap
 cmp DWORD PTR [r12+16],4
 je cdb_native_bootstrap_policy
 cmp DWORD PTR [r12+16],1
 jne cdb_bad
 test r13d,r13d
 jz cdb_bad
 jmp cdb_native_policy_ready
cdb_native_bootstrap_policy:
 test r13d,r13d
 jnz cdb_bad
cdb_native_policy_ready:
 mov eax,DWORD PTR [r12+32]
 imul rax,rax,40
 mov r10,QWORD PTR [rsi+32]
 add rax,QWORD PTR [r10+40]
 cmp rax,r15
 jne cdb_bad
 cmp DWORD PTR [r12+44],0
 jne cdb_bad
 cmp QWORD PTR [r12+48],0
 jne cdb_bad
 cmp QWORD PTR [r12+56],0
 jne cdb_bad
 mov rcx,rbx
 mov rdx,QWORD PTR [rdi+8]
 mov r8,rsi
 mov r9,r12
 call cdb_name_matches
 test eax,eax
 jnz cdb_zero
 mov rcx,rbx
 mov rdx,rsi
 mov r8,r12
 mov r9,QWORD PTR [rdi]
 call cdb_bind_loader_module
 test eax,eax
 jnz cdb_zero
 mov rcx,rbx
 mov rdx,rsi
 mov r8,r12
 mov r9,QWORD PTR [rdi]
 call cdb_dependencies_and_module
 test eax,eax
 jnz cdb_zero
 mov rcx,rbx
 mov rdx,rsi
 mov r8,r12
 mov r9,rdi
 call cdb_define_transaction
 jmp cdb_done
cdb_bad:
 mov edx,7
 jmp cdb_error
cdb_gap:
 mov edx,20
cdb_error:
 cmp DWORD PTR [rbx],0
 jne cdb_fail
 cmp QWORD PTR [rbx+16],0
 jne cdb_fail
 mov DWORD PTR [rbx],edx
cdb_fail:
 test ebp,ebp
 jz cdb_zero
 mov rcx,rbx
 mov rdx,QWORD PTR [rsi+40]
 lea r8,[rsp+64]
 call boom_class_definition_abort
cdb_zero:
 xor eax,eax
cdb_done:
 add rsp,328
 pop r15
 pop r14
 pop r13
 pop r12
 pop rbp
 pop rdi
 pop rsi
 pop rbx
 ret
boom_class_define_builtin ENDP

PUBLIC boom_class_define_bootstrap_root
boom_class_define_bootstrap_root PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 push r12
 .pushreg r12
 push r13
 .pushreg r13
 push r14
 .pushreg r14
 push r15
 .pushreg r15
 sub rsp,48
 .allocstack 48
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov r13d,r8d
 test rbx,rbx
 jz cdb_b_zero
 cmp DWORD PTR [rbx],0
 jne cdb_b_zero
 cmp QWORD PTR [rbx+16],0
 jne cdb_b_zero
 test r9d,r9d
 jnz cdb_b_bad
 call cdb_pool_valid
 test eax,eax
 jz cdb_b_bad
 cmp r13d,DWORD PTR [rsi+112]
 jne cdb_b_gap
 cmp r13d,-1
 je cdb_b_gap
 mov r8,QWORD PTR [rsi+72]
 call cdbmeta_pool_valid
 test eax,eax
 jz cdb_b_bad
 mov rdx,rsi
 mov r8d,r13d
 call cdb_row_lookup
 test rax,rax
 jz cdb_b_gap
 mov r12,rax
 cmp DWORD PTR [r12+8],0
 jne cdb_b_bad
 cmp DWORD PTR [r12+16],0
 jne cdb_b_bad
 cmp DWORD PTR [r12+20],-1
 jne cdb_b_bad
 cmp DWORD PTR [r12+28],0
 jne cdb_b_bad
 mov eax,DWORD PTR [r12+32]
 mov r10,QWORD PTR [rsi+32]
 cmp eax,DWORD PTR [r10+12]
 jae cdb_b_bad
 imul rax,rax,40
 add rax,QWORD PTR [r10+40]
 cmp DWORD PTR [rax],r13d
 jne cdb_b_bad
 cmp DWORD PTR [rax+4],0
 jne cdb_b_bad
 cmp DWORD PTR [rax+12],1
 jne cdb_b_bad
 cmp QWORD PTR [rax+32],0
 jne cdb_b_bad
 mov rcx,rbx
 mov rdx,rsi
 mov r8,r12
 xor r9d,r9d
 call cdb_dependencies_and_module
 test eax,eax
 jnz cdb_b_zero
 mov rcx,rbx
 mov rdx,rsi
 mov r8,r12
 xor r9d,r9d
 call cdb_define_transaction
 jmp cdb_b_done
cdb_b_bad:
 mov edx,7
 jmp cdb_b_error
cdb_b_gap:
 mov edx,20
cdb_b_error:
 cmp DWORD PTR [rbx],0
 jne cdb_b_zero
 cmp QWORD PTR [rbx+16],0
 jne cdb_b_zero
 mov DWORD PTR [rbx],edx
cdb_b_zero:
 xor eax,eax
cdb_b_done:
 add rsp,48
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_class_define_bootstrap_root ENDP
