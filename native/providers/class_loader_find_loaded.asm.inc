; Original instance ClassLoader.findLoadedClass0 scalar query, no loading.
; RCX Context32*,RDX argv{receiver,name},R8 AdapterPool128*,R9D operation0.
; NameRow16 index is the Source canonical name ID, never a G row or TYPE ID.
; Trusted/live metadata and explicit/quiescent nonmoving heap, as in JCLS/G.
EXTERN boom_heap_contains:PROC
EXTERN boom_object_check:PROC
EXTERN boom_runtime_instanceof:PROC
EXTERN boom_class_loading_find:PROC
PUBLIC boom_class_loader_find_loaded
.code

; Preserve arguments. EAX1 valid /0 bad immutable metadata.
clfl_pool_valid PROC PRIVATE
 test r8,r8
 jz clfl_p_bad
 test r8b,7
 jnz clfl_p_bad
 cmp DWORD PTR [r8],04A434C46h
 jne clfl_p_bad
 cmp DWORD PTR [r8+4],1
 jne clfl_p_bad
 cmp DWORD PTR [r8+8],128
 jne clfl_p_bad
 cmp DWORD PTR [r8+96],65535
 jne clfl_p_bad
 cmp DWORD PTR [r8+100],0
 jne clfl_p_bad
 cmp QWORD PTR [r8+104],0
 jne clfl_p_bad
 cmp QWORD PTR [r8+112],0
 jne clfl_p_bad
 cmp QWORD PTR [r8+120],0
 jne clfl_p_bad
 cmp QWORD PTR [r8+88],0
 je clfl_p_bad
 mov eax,DWORD PTR [r8+12]
 dec eax
 cmp eax,0FFFFFh
 ja clfl_p_bad
 mov eax,DWORD PTR [r8+64]
 dec eax
 cmp eax,00FFFFFFFh
 ja clfl_p_bad
 mov r10d,16
clfl_p_pointers:
 mov r11,QWORD PTR [r8+r10]
 test r11,r11
 jz clfl_p_bad
 test r11b,7
 jnz clfl_p_bad
 add r10d,8
 cmp r10d,64
 jb clfl_p_pointers
 mov r10,QWORD PTR [r8+80]
 test r10,r10
 jz clfl_p_bad
 test r10b,7
 jnz clfl_p_bad
 cmp DWORD PTR [r10],04A43464Eh
 jne clfl_p_bad
 cmp DWORD PTR [r10+4],1
 jne clfl_p_bad
 mov eax,DWORD PTR [r8+68]
 test al,7
 jnz clfl_p_bad
 cmp eax,DWORD PTR [r10+64]
 jne clfl_p_bad
 mov eax,DWORD PTR [r8+72]
 cmp eax,DWORD PTR [r10+68]
 jne clfl_p_bad
 mov eax,DWORD PTR [r8+76]
 cmp eax,DWORD PTR [r10+72]
 jne clfl_p_bad
 mov r11,QWORD PTR [r8+24]
 cmp QWORD PTR [r10+16],r11
 jne clfl_p_bad
 cmp DWORD PTR [r11],04A434C53h
 jne clfl_p_bad
 cmp DWORD PTR [r11+4],1
 jne clfl_p_bad
 cmp DWORD PTR [r11+84],3
 jne clfl_p_bad
 cmp QWORD PTR [r11+16],0
 je clfl_p_bad
 cmp QWORD PTR [r11+40],0
 je clfl_p_bad
 cmp QWORD PTR [r11+48],0
 je clfl_p_bad
 cmp QWORD PTR [r11+56],0
 je clfl_p_bad
 cmp QWORD PTR [r11+112],0
 je clfl_p_bad
 mov eax,DWORD PTR [r10+8]
 cmp eax,DWORD PTR [r11+12]
 jne clfl_p_bad
 mov eax,DWORD PTR [r8+76]
 cmp eax,DWORD PTR [r11+12]
 jae clfl_p_bad
 mov rax,QWORD PTR [r10+24]
 test rax,rax
 jz clfl_p_bad
 cmp DWORD PTR [rax],04A534C50h
 jne clfl_p_bad
 cmp DWORD PTR [rax+4],1
 jne clfl_p_bad
 mov rax,QWORD PTR [rax+40]
 cmp rax,QWORD PTR [r8+40]
 jne clfl_p_bad
 cmp DWORD PTR [rax],04F424A43h
 jne clfl_p_bad
 cmp DWORD PTR [rax+4],2
 jne clfl_p_bad
 mov eax,DWORD PTR [r8+72]
 mov r10,QWORD PTR [r8+40]
 cmp rax,QWORD PTR [r10+8]
 jae clfl_p_bad
 mov eax,DWORD PTR [r8+68]
 add rax,8
 cmp rax,QWORD PTR [r10+8]
 ja clfl_p_bad
 mov r10,QWORD PTR [r8+16]
 cmp DWORD PTR [r10],04A434C4Ch
 jne clfl_p_bad
 cmp DWORD PTR [r10+4],1
 jne clfl_p_bad
 cmp QWORD PTR [r10+32],r11
 jne clfl_p_bad
 mov eax,DWORD PTR [r10+8]
 cmp eax,DWORD PTR [r11+12]
 jne clfl_p_bad
 mov eax,DWORD PTR [r10+12]
 cmp eax,DWORD PTR [r8+12]
 jne clfl_p_bad
 cmp DWORD PTR [r10+16],3
 jne clfl_p_bad
 mov rax,QWORD PTR [r10+24]
 cmp rax,QWORD PTR [r8+88]
 jne clfl_p_bad
 mov r10,QWORD PTR [r8+32]
 cmp DWORD PTR [r10],0474C434Ah
 jne clfl_p_bad
 cmp DWORD PTR [r10+4],1
 jne clfl_p_bad
 mov rax,QWORD PTR [r8+80]
 cmp QWORD PTR [r10+8],rax
 jne clfl_p_bad
 cmp QWORD PTR [r10+40],r11
 jne clfl_p_bad
 mov eax,DWORD PTR [r10+84]
 cmp eax,DWORD PTR [r11+12]
 jne clfl_p_bad
 cmp QWORD PTR [r10+16],0
 je clfl_p_bad
 cmp QWORD PTR [r10+24],0
 je clfl_p_bad
 cmp QWORD PTR [r10+32],0
 je clfl_p_bad
 cmp DWORD PTR [r10+100],0
 jne clfl_p_bad
 cmp QWORD PTR [r10+112],0
 jne clfl_p_bad
 cmp QWORD PTR [r10+120],0
 jne clfl_p_bad
 mov eax,1
 ret
clfl_p_bad:
 xor eax,eax
 ret
clfl_pool_valid ENDP

; RCX Context,RDX nonnull typed receiver,R8 AdapterPool -> EAX1/2 or FFFFFFFFh.
; Original static publication identity, no parent search and no initialization.
clfl_known_loader PROC PRIVATE
 mov r10,QWORD PTR [r8+32]
 mov r11,QWORD PTR [r10+16]
 cmp DWORD PTR [r11],0434C4153h
 jne clfl_k_bad
 cmp DWORD PTR [r11+4],2
 jne clfl_k_bad
 cmp DWORD PTR [r11+8],2
 jne clfl_k_gap
 mov r11,QWORD PTR [r10+24]
 cmp QWORD PTR [r11],rdx
 je clfl_k_platform
 mov r11,QWORD PTR [r10+32]
 cmp QWORD PTR [r11],rdx
 jne clfl_k_gap
 mov eax,2
 jmp clfl_k_root
clfl_k_platform:
 mov eax,1
clfl_k_root:
 mov r11,QWORD PTR [r8+24]
 mov r11,QWORD PTR [r11+56]
 mov r9,QWORD PTR [r11+rax*8]
 test r9,r9
 jz clfl_k_done
 cmp r9,rdx
 jne clfl_k_gap
clfl_k_done:
 ret
clfl_k_bad:
 mov r9d,7
 jmp clfl_k_error
clfl_k_gap:
 mov r9d,20
clfl_k_error:
 cmp DWORD PTR [rcx],0
 jne clfl_k_zero
 cmp QWORD PTR [rcx+16],0
 jne clfl_k_zero
 mov DWORD PTR [rcx],r9d
clfl_k_zero:
 mov eax,-1
 ret
clfl_known_loader ENDP

; RCX Context,RDX kind; first Context writer only.
clfl_error PROC PRIVATE
 test rcx,rcx
 jz clfl_e_done
 cmp DWORD PTR [rcx],0
 jne clfl_e_done
 cmp QWORD PTR [rcx+16],0
 jne clfl_e_done
 mov DWORD PTR [rcx],edx
clfl_e_done:
 ret
clfl_error ENDP

boom_class_loader_find_loaded PROC FRAME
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
 sub rsp,88
 .allocstack 88
 .endprolog
 mov rbx,rcx
 mov r12,rdx
 mov rsi,r8
 test rbx,rbx
 jz clfl_zero
 cmp DWORD PTR [rbx],0
 jne clfl_zero
 cmp QWORD PTR [rbx+16],0
 jne clfl_zero
 test r9d,r9d
 jnz clfl_bad
 test r12,r12
 jz clfl_bad
 cmp QWORD PTR [r12],0
 je clfl_null_receiver
 ; JNI short-circuits null name before using the loader/dictionary metadata.
 mov r14,QWORD PTR [r12+8]
 test r14,r14
 jz clfl_zero
 call clfl_pool_valid
 test eax,eax
 jz clfl_bad
 mov rdi,QWORD PTR [rsi+24]
 mov rax,QWORD PTR [rdi+48]
 mov r13,QWORD PTR [rax]
 test r13,r13
 jz clfl_gap
 mov rcx,r13
 mov rdx,r14
 call boom_heap_contains
 test eax,eax
 jz clfl_bad
 mov rcx,r14
 mov rdx,QWORD PTR [rsi+40]
 mov r8,rbx
 call boom_object_check
 cmp DWORD PTR [rbx],0
 jne clfl_zero
 cmp QWORD PTR [rbx+16],0
 jne clfl_zero
 test rax,rax
 jz clfl_bad
 mov eax,DWORD PTR [rsi+72]
 cmp rax,QWORD PTR [r14-16]
 jae clfl_bad
 movzx ebp,BYTE PTR [r14+rax]
 cmp ebp,1
 ja clfl_bad
 mov eax,DWORD PTR [rsi+68]
 lea rdx,[rax+8]
 cmp rdx,QWORD PTR [r14-16]
 ja clfl_bad
 mov r14,QWORD PTR [r14+rax]
 mov rcx,r13
 mov rdx,r14
 call boom_heap_contains
 test eax,eax
 jz clfl_bad
 cmp QWORD PTR [r14-8],264
 jne clfl_bad
 cmp DWORD PTR [r14-20],0
 jne clfl_bad
 mov r15,QWORD PTR [r14-16]
 test ebp,ebp
 jz clfl_units_ready
 test r15b,1
 jnz clfl_bad
 shr r15,1
clfl_units_ready:
 mov DWORD PTR [rsp+36],ebp
 test r15,r15
 jz clfl_hash
 test ebp,ebp
 jnz clfl_array_wide
 movzx eax,BYTE PTR [r14]
 jmp clfl_array_first
clfl_array_wide:
 movzx eax,WORD PTR [r14]
clfl_array_first:
 cmp eax,91
 je clfl_gap
clfl_hash:
 ; JVM symbol names cannot exceed65535 modified-UTF8 bytes. Each UTF16 unit
 ; encodes in1..3 bytes; U+0000 encodes as C0 80, surrogates as3 bytes each.
 cmp r15,65535
 ja clfl_zero
 xor eax,eax
 xor ecx,ecx
 xor r9d,r9d
clfl_hash_loop:
 cmp rcx,r15
 jae clfl_hash_done
 test ebp,ebp
 jnz clfl_hash_wide
 movzx r10d,BYTE PTR [r14+rcx]
 jmp clfl_hash_unit
clfl_hash_wide:
 movzx r10d,WORD PTR [r14+rcx*2]
clfl_hash_unit:
 mov edx,1
 test r10d,r10d
 jz clfl_hash_two
 cmp r10d,127
 jbe clfl_hash_size
 cmp r10d,2047
 jbe clfl_hash_two
 mov edx,3
 jmp clfl_hash_size
clfl_hash_two:
 mov edx,2
clfl_hash_size:
 add r9d,edx
 cmp r9d,DWORD PTR [rsi+96]
 ja clfl_zero
 cmp r10d,46
 jne clfl_hash_normalized
 mov r10d,47
clfl_hash_normalized:
 imul eax,eax,31
 add eax,r10d
 inc ecx
 jmp clfl_hash_loop
clfl_hash_done:
 mov DWORD PTR [rsp+40],eax
 ; Nonnull instance receiver remains a real heap ClassLoader object.
 mov rcx,r13
 mov rdx,QWORD PTR [r12]
 call boom_heap_contains
 test eax,eax
 jz clfl_bad
 mov rcx,QWORD PTR [r12]
 mov rdx,QWORD PTR [rdi+40]
 mov r8,QWORD PTR [rdi+112]
 mov r9,rbx
 call boom_runtime_instanceof
 cmp DWORD PTR [rbx],0
 jne clfl_zero
 cmp QWORD PTR [rbx+16],0
 jne clfl_zero
 test eax,eax
 jz clfl_bad
 mov rcx,rbx
 mov rdx,QWORD PTR [r12]
 mov r8,rsi
 call clfl_known_loader
 cmp DWORD PTR [rbx],0
 jne clfl_zero
 cmp QWORD PTR [rbx+16],0
 jne clfl_zero
 cmp eax,-1
 je clfl_gap
 mov DWORD PTR [rsp+32],eax
 ; The whole Source directory maps internal names to canonical IDs only.
 ; It performs no parent/defining-domain fallback and establishes no loading.
 xor ebp,ebp
 mov r10,QWORD PTR [rsi+48]
clfl_name_loop:
 cmp ebp,DWORD PTR [rsi+12]
 jae clfl_name_unknown
 mov eax,ebp
 shl rax,4
 lea r11,[r10+rax]
 mov eax,DWORD PTR [rsp+40]
 cmp DWORD PTR [r11+8],eax
 jne clfl_name_next
 cmp DWORD PTR [r11+4],r15d
 jne clfl_name_next
 cmp DWORD PTR [r11+12],0
 jne clfl_bad
 mov eax,DWORD PTR [r11]
 add rax,r15
 mov edx,DWORD PTR [rsi+64]
 cmp rax,rdx
 ja clfl_bad
 mov ecx,DWORD PTR [r11]
 shl rcx,1
 add rcx,QWORD PTR [rsi+56]
 xor edx,edx
clfl_name_compare:
 cmp rdx,r15
 jae clfl_name_found
 cmp DWORD PTR [rsp+36],0
 jne clfl_name_wide
 movzx r8d,BYTE PTR [r14+rdx]
 jmp clfl_name_unit
clfl_name_wide:
 movzx r8d,WORD PTR [r14+rdx*2]
clfl_name_unit:
 cmp r8d,46
 jne clfl_name_normalized
 mov r8d,47
clfl_name_normalized:
 cmp WORD PTR [rcx+rdx*2],r8w
 jne clfl_name_next
 inc edx
 jmp clfl_name_compare
clfl_name_next:
 inc ebp
 jmp clfl_name_loop
clfl_name_unknown:
 mov ebp,-1
clfl_name_found:
 mov rcx,rbx
 mov rdx,QWORD PTR [rsi+16]
 mov r8d,DWORD PTR [rsp+32]
 mov r9d,ebp
 call boom_class_loading_find
 cmp DWORD PTR [rbx],0
 jne clfl_zero
 cmp QWORD PTR [rbx+16],0
 jne clfl_zero
 jmp clfl_done
clfl_null_receiver:
 mov rcx,rbx
 mov edx,4
 call clfl_error
 jmp clfl_zero
clfl_bad:
 mov rcx,rbx
 mov edx,7
 call clfl_error
 jmp clfl_zero
clfl_gap:
 mov rcx,rbx
 mov edx,20
 call clfl_error
clfl_zero:
 xor eax,eax
clfl_done:
 add rsp,88
 pop r15
 pop r14
 pop r13
 pop r12
 pop rbp
 pop rdi
 pop rsi
 pop rbx
 ret
boom_class_loader_find_loaded ENDP
