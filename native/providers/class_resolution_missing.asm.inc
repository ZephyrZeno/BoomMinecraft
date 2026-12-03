; RLCM192/1: Source-qualified fixed-classpath resolution failure -> real Throwable.
; RCX=Context32*, RDX=immutable pool*, R8D=Row48 index, R9D=initiating loader key.
; RAX=0. A successful bridge publishes kind16 with a real NCDFE and CNFE cause.
; Unqualified/missing binding is kind20, never a catalog-derived negative result.
; Trusted live metadata and the existing nonmoving, explicit/quiescent GC only:
; no collection, module unload, heap destruction or rebinding across these calls.
; No Java field offsets, source IDs, EXVM pointer writes, or permanent oop roots.
option casemap:none
EXTERN boom_class_ensure32:PROC
EXTERN boom_object_new:PROC
EXTERN boom_java_property_copy:PROC
EXTERN boom_exception_set32:PROC
PUBLIC boom_class_resolution_missing
.code
boom_class_resolution_missing PROC FRAME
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
 sub rsp,128
 .allocstack 128
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 test rbx,rbx
 jz rlcm_done
 ; First error, including a high-only pending QWORD, is never changed.
 cmp DWORD PTR [rbx],0
 jne rlcm_done
 cmp QWORD PTR [rbx+16],0
 jne rlcm_done
 test rsi,rsi
 jz rlcm_bad
 cmp DWORD PTR [rsi],04D434C52h
 jne rlcm_bad
 cmp DWORD PTR [rsi+4],1
 jne rlcm_bad
 cmp DWORD PTR [rsi+8],192
 jne rlcm_bad
 cmp DWORD PTR [rsi+12],0100000h
 ja rlcm_bad
 cmp r8d,DWORD PTR [rsi+12]
 jae rlcm_bad
 cmp QWORD PTR [rsi+16],0
 je rlcm_unsupported
 cmp QWORD PTR [rsi+152],0
 jne rlcm_bad
 cmp QWORD PTR [rsi+160],0
 jne rlcm_bad
 cmp QWORD PTR [rsi+168],0
 jne rlcm_bad
 cmp QWORD PTR [rsi+176],0
 jne rlcm_bad
 cmp QWORD PTR [rsi+184],0
 jne rlcm_bad
 cmp DWORD PTR [rsi+140],1
 ja rlcm_bad
 jne rlcm_unsupported
 cmp r9d,2
 ja rlcm_unsupported
 mov rdi,QWORD PTR [rsi+120]
 test rdi,rdi
 jz rlcm_bad
 mov eax,r8d
 imul rax,48
 add rdi,rax
 cmp DWORD PTR [rdi+20],1
 ja rlcm_bad
 jne rlcm_unsupported
 cmp DWORD PTR [rdi+16],r9d
 jne rlcm_unsupported
 mov rax,QWORD PTR [rsi+16]
 cmp QWORD PTR [rdi+24],rax
 jne rlcm_unsupported
 cmp QWORD PTR [rdi+40],0
 jne rlcm_bad
 ; The Source producer, not these nonzero digests, proves the negative.
 ; Both referenced SHA256 records are immutable provenance, not permissions
 ; that an arbitrary caller may mint by setting a flag or a hash pointer.
 mov rax,QWORD PTR [rsi+144]
 test rax,rax
 jz rlcm_unsupported
 mov rdx,QWORD PTR [rax]
 or rdx,QWORD PTR [rax+8]
 or rdx,QWORD PTR [rax+16]
 or rdx,QWORD PTR [rax+24]
 jz rlcm_unsupported
 mov rax,QWORD PTR [rdi+32]
 test rax,rax
 jz rlcm_unsupported
 mov rdx,QWORD PTR [rax]
 or rdx,QWORD PTR [rax+8]
 or rdx,QWORD PTR [rax+16]
 or rdx,QWORD PTR [rax+24]
 jz rlcm_unsupported
 mov r12,QWORD PTR [rsi+128]
 test r12,r12
 jz rlcm_bad
 mov eax,DWORD PTR [rdi+4]
 test eax,eax
 jz rlcm_bad
 cmp eax,65535
 ja rlcm_bad
 cmp eax,DWORD PTR [rdi+12]
 jne rlcm_bad
 mov edx,DWORD PTR [rdi]
 add rax,rdx
 mov edx,DWORD PTR [rsi+136]
 cmp rax,rdx
 ja rlcm_bad
 mov eax,DWORD PTR [rdi+8]
 mov edx,DWORD PTR [rdi+12]
 add rax,rdx
 mov edx,DWORD PTR [rsi+136]
 cmp rax,rdx
 ja rlcm_bad
 ; Heap and String factory must belong to the same live allocation domain.
 mov rax,QWORD PTR [rsi+24]
 test rax,rax
 jz rlcm_unsupported
 mov r13,QWORD PTR [rax]
 test r13,r13
 jz rlcm_unsupported
 mov rdx,QWORD PTR [rsi+32]
 test rdx,rdx
 jz rlcm_unsupported
 cmp DWORD PTR [rdx+4],2
 jne rlcm_bad
 cmp QWORD PTR [rdx+16],rax
 jne rlcm_bad
 cmp QWORD PTR [rdx+104],0
 je rlcm_unsupported
 ; Remaining callback/type/layout pointers are Source-bound, live metadata.
 mov ecx,40
rlcm_pointer_loop:
 cmp QWORD PTR [rsi+rcx],0
 je rlcm_unsupported
 add ecx,8
 cmp ecx,112
 jbe rlcm_pointer_loop
 mov rax,QWORD PTR [rbx+4]
 mov QWORD PTR [rsp+48],rax
 mov eax,DWORD PTR [rbx+12]
 mov DWORD PTR [rsp+56],eax
 mov rax,QWORD PTR [rbx+24]
 mov QWORD PTR [rsp+64],rax
 ; Initialization and original Java methods may fail. Never replace their
 ; first diagnostic/pending or restore their error origin to the missing site.
 mov rcx,QWORD PTR [rsi+40]
 mov rdx,rbx
 call boom_class_ensure32
 cmp DWORD PTR [rbx],0
 jne rlcm_done
 cmp QWORD PTR [rbx+16],0
 jne rlcm_done
 test eax,eax
 jnz rlcm_bad
 mov rcx,QWORD PTR [rsi+48]
 mov rdx,rbx
 call boom_class_ensure32
 cmp DWORD PTR [rbx],0
 jne rlcm_done
 cmp QWORD PTR [rbx+16],0
 jne rlcm_done
 test eax,eax
 jnz rlcm_bad
 mov rcx,QWORD PTR [rsi+72]
 mov rdx,rbx
 call boom_class_ensure32
 cmp DWORD PTR [rbx],0
 jne rlcm_done
 cmp QWORD PTR [rbx+16],0
 jne rlcm_done
 test eax,eax
 jnz rlcm_bad
 ; CNFE message is the original dotted binary name for this fixed profile.
 mov r8d,DWORD PTR [rdi+8]
 lea r8,[r12+r8*2]
 mov r9d,DWORD PTR [rdi+12]
 mov rcx,rbx
 mov rdx,QWORD PTR [rsi+32]
 call boom_java_property_copy
 cmp DWORD PTR [rbx],0
 jne rlcm_done
 cmp QWORD PTR [rbx+16],0
 jne rlcm_done
 test rax,rax
 jz rlcm_bad
 mov r14,rax
 mov rcx,r13
 mov rdx,QWORD PTR [rsi+56]
 mov r8,rbx
 call boom_object_new
 cmp DWORD PTR [rbx],0
 jne rlcm_done
 cmp QWORD PTR [rbx+16],0
 jne rlcm_done
 test rax,rax
 jz rlcm_bad
 mov QWORD PTR [rsp+72],rax
 mov QWORD PTR [rsp+32],rax
 mov QWORD PTR [rsp+40],r14
 mov rcx,rbx
 lea rdx,[rsp+32]
 call QWORD PTR [rsi+64]
 cmp DWORD PTR [rbx],0
 jne rlcm_done
 cmp QWORD PTR [rbx+16],0
 jne rlcm_done
 ; NCDFE message is the exact internal slash name, not a formatted placeholder.
 mov r8d,DWORD PTR [rdi]
 lea r8,[r12+r8*2]
 mov r9d,DWORD PTR [rdi+4]
 mov rcx,rbx
 mov rdx,QWORD PTR [rsi+32]
 call boom_java_property_copy
 cmp DWORD PTR [rbx],0
 jne rlcm_done
 cmp QWORD PTR [rbx+16],0
 jne rlcm_done
 test rax,rax
 jz rlcm_bad
 mov r14,rax
 mov rcx,r13
 mov rdx,QWORD PTR [rsi+80]
 mov r8,rbx
 call boom_object_new
 cmp DWORD PTR [rbx],0
 jne rlcm_done
 cmp QWORD PTR [rbx+16],0
 jne rlcm_done
 test rax,rax
 jz rlcm_bad
 mov r15,rax
 mov QWORD PTR [rsp+32],rax
 mov QWORD PTR [rsp+40],r14
 mov rcx,rbx
 lea rdx,[rsp+32]
 call QWORD PTR [rsi+88]
 cmp DWORD PTR [rbx],0
 jne rlcm_done
 cmp QWORD PTR [rbx+16],0
 jne rlcm_done
 mov QWORD PTR [rsp+32],r15
 mov rax,QWORD PTR [rsp+72]
 mov QWORD PTR [rsp+40],rax
 mov rcx,rbx
 lea rdx,[rsp+32]
 ; Normal synchronized entry, never the unguarded Java body or field store.
 call QWORD PTR [rsi+96]
 cmp DWORD PTR [rbx],0
 jne rlcm_done
 cmp QWORD PTR [rbx+16],0
 jne rlcm_done
 cmp rax,r15
 jne rlcm_bad
 mov rax,QWORD PTR [rsp+64]
 cmp QWORD PTR [rbx+24],rax
 jne rlcm_bad
 mov rcx,rbx
 mov rdx,r15
 mov r8,QWORD PTR [rsi+104]
 mov r9,QWORD PTR [rsi+112]
 call boom_exception_set32
 cmp eax,16
 jne rlcm_done
 cmp DWORD PTR [rbx],16
 jne rlcm_done
 cmp QWORD PTR [rbx+16],r15
 jne rlcm_done
 ; Only our successfully published NCDFE receives the original use-site origin.
 mov rax,QWORD PTR [rsp+48]
 mov QWORD PTR [rbx+4],rax
 mov eax,DWORD PTR [rsp+56]
 mov DWORD PTR [rbx+12],eax
 mov rax,QWORD PTR [rsp+64]
 mov QWORD PTR [rbx+24],rax
 jmp rlcm_done
rlcm_unsupported:
 mov DWORD PTR [rbx],20
 jmp rlcm_done
rlcm_bad:
 ; All branches here follow a clean full Context guard; pending is untouched.
 mov DWORD PTR [rbx],7
rlcm_done:
 xor eax,eax
 add rsp,128
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_class_resolution_missing ENDP
