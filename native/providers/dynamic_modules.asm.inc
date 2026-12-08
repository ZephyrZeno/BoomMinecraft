; Dynamic named Module extension, appended to the source-qualified JMOD provider.
; Static graph IDs/keys remain unchanged. IDs JMD_COUNT..127 are runtime-owned.
; Module oops live ONLY in the extended canonical JCLS roots, never raw buffers.
; 64 packages/module, 256 UTF16 name units, 512/package; explicit cap failures.
; Define stages all strings/validation before taking the same Module graph lock.
; Commit binds the original Module oop, then publishes immutable names/packages
; and graph rows last. No Java Module/ClassLoader object is allocated or forged.
JDY_SLOTS EQU (128-JMD_COUNT)
JDY_PACKAGE_BYTES EQU 1032
JDY_SCRATCH_BYTES EQU 91200
.data?
ALIGN 8
PUBLIC boom_dynamic_module_records
boom_dynamic_module_records BYTE JDY_SLOTS*32 DUP(?)
jdy_names WORD JDY_SLOTS*256 DUP(?)
jdy_packages BYTE JDY_SLOTS*64*16 DUP(?)
jdy_package_names WORD JDY_SLOTS*64*512 DUP(?)
jdy_symbols BYTE JDY_SLOTS*16384 DUP(?)
.const
jdy_module_prefix WORD 77,111,100,117,108,101,32
jdy_module_prefix_end LABEL WORD
jdy_duplicate_suffix WORD 32,105,115,32,97,108,114,101,97,100,121,32,100,101,102,105,110,101,100
jdy_duplicate_suffix_end LABEL WORD
jdy_package_prefix WORD 80,97,99,107,97,103,101,32
jdy_package_prefix_end LABEL WORD
jdy_for_module WORD 32,102,111,114,32,109,111,100,117,108,101,32
jdy_for_module_end LABEL WORD
jdy_in_module WORD 32,105,115,32,97,108,114,101,97,100,121,32,105,110,32,109,111,100,117,108,101,32
jdy_in_module_end LABEL WORD
jdy_invalid_prefix WORD 73,110,118,97,108,105,100,32,112,97,99,107,97,103,101,32,110,97,109,101,58,32
jdy_invalid_prefix_end LABEL WORD
jdy_invalid_suffix WORD 32,102,111,114,32,109,111,100,117,108,101,58,32
jdy_invalid_suffix_end LABEL WORD
jdy_java_base WORD 106,97,118,97,46,98,97,115,101
.code
; Equal bounded UTF16 sequences. RCX/RDX pointers, R8D/R9D lengths.
jdy_equal PROC PRIVATE
 xor eax,eax
 cmp r8d,r9d
 jne jdy_equal_done
 xor r10d,r10d
jdy_equal_loop:
 cmp r10d,r8d
 jae jdy_equal_yes
 mov r11w,WORD PTR [rcx+r10*2]
 cmp r11w,WORD PTR [rdx+r10*2]
 jne jdy_equal_done
 inc r10d
 jmp jdy_equal_loop
jdy_equal_yes:
 mov eax,1
jdy_equal_done:
 ret
jdy_equal ENDP
; RCX scratch, RDX UTF16, R8D units -> append to bounded error buffer.
jdy_append PROC PRIVATE
 mov r10,rcx
 mov eax,DWORD PTR [r10+20]
 mov ecx,eax
 add ecx,r8d
 cmp ecx,4096
 ja jdy_append_gap
 xor r11d,r11d
jdy_append_loop:
 cmp r11d,r8d
 jae jdy_append_done
 mov cx,WORD PTR [rdx+r11*2]
 mov WORD PTR [r10+rax*2+83008],cx
 inc eax
 inc r11d
 jmp jdy_append_loop
jdy_append_done:
 mov DWORD PTR [r10+20],eax
 ret
jdy_append_gap:
 mov DWORD PTR [rbx],20
 ret
jdy_append ENDP
; Context RBX/base pool RSI, RCX validated Module -> dynamic graph ID/-1.
jdy_lookup PROC PRIVATE FRAME
 push rdi
 .pushreg rdi
 push r12
 .pushreg r12
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rdi,rcx
 lea rcx,[rsi+8]
 call AcquireSRWLockShared
 xor r12d,r12d
jdy_lookup_loop:
 cmp r12d,JDY_SLOTS
 jae jdy_lookup_no
 mov eax,r12d
 shl rax,5
 lea rdx,boom_dynamic_module_records
 cmp DWORD PTR [rdx+rax],1
 jne jdy_lookup_next
 mov rax,QWORD PTR [rsi+16]
 mov rax,QWORD PTR [rax+64]
 lea edx,[r12+JMD_COUNT]
 cmp QWORD PTR [rax+rdx*8],rdi
 je jdy_lookup_found
jdy_lookup_next:
 inc r12d
 jmp jdy_lookup_loop
jdy_lookup_no:
 mov r12d,-1
 jmp jdy_lookup_unlock
jdy_lookup_found:
 add r12d,JMD_COUNT
jdy_lookup_unlock:
 lea rcx,[rsi+8]
 call ReleaseSRWLockShared
 mov eax,r12d
 add rsp,40
 pop r12
 pop rdi
 ret
jdy_lookup ENDP
; Context RBX/base RSI, RCX package String, EDX dynamic ID -> global package ID.
jdy_package PROC PRIVATE FRAME
 push rdi
 .pushreg rdi
 push r12
 .pushreg r12
 push r13
 .pushreg r13
 push r14
 .pushreg r14
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rdi,rcx
 mov r12d,edx
 sub r12d,JMD_COUNT
 cmp r12d,JDY_SLOTS
 jae jdy_package_bad
 lea rcx,[rsi+8]
 call AcquireSRWLockShared
 mov eax,r12d
 shl rax,5
 lea rdx,boom_dynamic_module_records
 cmp DWORD PTR [rdx+rax],1
 jne jdy_package_none
 mov r13d,DWORD PTR [rdx+rax+12]
 shl r12d,6
 xor r14d,r14d
jdy_package_loop:
 cmp r14d,r13d
 jae jdy_package_none
 lea eax,[r12+r14]
 shl rax,4
 lea rdx,jdy_packages
 add rax,rdx
 mov rdx,QWORD PTR [rax]
 mov r8d,DWORD PTR [rax+8]
 mov rcx,rdi
 mov r9d,1
 call jmd_match
 cmp DWORD PTR [rbx],0
 jne jdy_package_none
 test eax,eax
 jnz jdy_package_found
 inc r14d
 jmp jdy_package_loop
jdy_package_found:
 lea r12d,[r12+r14+JMD_PACKAGE_COUNT]
 jmp jdy_package_unlock
jdy_package_none:
 mov r12d,-1
jdy_package_unlock:
 lea rcx,[rsi+8]
 call ReleaseSRWLockShared
 mov eax,r12d
 jmp jdy_package_done
jdy_package_bad:
 mov DWORD PTR [rbx],7
 mov eax,-1
jdy_package_done:
 add rsp,40
 pop r14
 pop r13
 pop r12
 pop rdi
 ret
jdy_package ENDP
; (Context RCX,argv RDX,base JMOD pool R8) -> EAX status,RDX scratch.
; -1 success/context error; 0..14 existing Java error; -2 typed error in scratch.
; Caller owns returned HeapAlloc buffer and existing owned_buffers decrement.
PUBLIC boom_dynamic_modules_define
boom_dynamic_modules_define PROC FRAME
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
 sub rsp,96
 .allocstack 96
 .endprolog
 mov rbx,rcx
 mov r12,rdx
 mov rsi,r8
 xor edi,edi
 mov DWORD PTR [rsp+40],-1
 mov DWORD PTR [rsp+72],0
 mov DWORD PTR [rsp+48],-1
 test rbx,rbx
 jz jdy_define_return
 cmp DWORD PTR [rbx],0
 jne jdy_define_return
 cmp QWORD PTR [rbx+16],0
 jne jdy_define_return
 test r12,r12
 jz jdy_define_bad
 lea rax,boom_provider_module_definitions_pool
 cmp rsi,rax
 jne jdy_define_bad
 mov r13,QWORD PTR [r12]
 test r13,r13
 jz jdy_define_bad
 mov rax,QWORD PTR [rsi+16]
 cmp DWORD PTR [rax+88],128
 jne jdy_define_bad
 mov rcx,QWORD PTR [r13+JMD_MODULE_LOADER]
 call jmd_loader
 cmp DWORD PTR [rbx],0
 jne jdy_define_return
 cmp eax,2
 ja jdy_define_gap
 mov DWORD PTR [rsp+52],eax
 cmp QWORD PTR [r12+8],1
 ja jdy_define_bad
 call GetProcessHeap
 test rax,rax
 jz jdy_define_oom
 mov QWORD PTR [rsp+80],rax
 mov rcx,rax
 mov edx,8
 mov r8d,JDY_SCRATCH_BYTES
 call HeapAlloc
 test rax,rax
 jz jdy_define_oom
 mov rdi,rax
 mov rax,QWORD PTR [rsp+80]
 mov QWORD PTR [rdi],rax
 lock inc QWORD PTR [boom_module_definitions_owned_buffers]
 mov rcx,QWORD PTR [r13+JMD_MODULE_NAME]
 lea rdx,[rdi+64]
 mov r8d,256
 xor r9d,r9d
 call jmd_copy
 cmp DWORD PTR [rbx],0
 jne jdy_define_finish
 test eax,eax
 jz jdy_define_empty_name
 mov DWORD PTR [rsp+56],eax
 lea rcx,[rdi+64]
 lea rdx,jdy_java_base
 mov r8d,eax
 mov r9d,9
 call jdy_equal
 test eax,eax
 jnz jdy_define_base_reject
 mov DWORD PTR [rsp+64],-1
 mov DWORD PTR [rsp+68],-1
 mov rcx,QWORD PTR [r12+16]
 test rcx,rcx
 jz jdy_define_location
 lea rdx,[rdi+576]
 mov r8d,4096
 xor r9d,r9d
 call jmd_copy
 mov DWORD PTR [rsp+64],eax
 cmp DWORD PTR [rbx],0
 jne jdy_define_finish
jdy_define_location:
 mov rcx,QWORD PTR [r12+24]
 test rcx,rcx
 jz jdy_define_package_array
 lea rdx,[rdi+8768]
 mov r8d,4096
 xor r9d,r9d
 call jmd_copy
 mov DWORD PTR [rsp+68],eax
 cmp DWORD PTR [rbx],0
 jne jdy_define_finish
jdy_define_package_array:
 mov DWORD PTR [rsp+60],0
 xor r14d,r14d
 mov r15,QWORD PTR [r12+32]
 test r15,r15
 jz jdy_define_lock
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,r15
 call boom_heap_contains
 test eax,eax
 jz jdy_define_bad
 mov rcx,r15
 lea rdx,boom_runtime_type_map
 mov r8,rbx
 call boom_runtime_row
 test rax,rax
 jz jdy_define_finish
 cmp DWORD PTR [rax+20],2
 jne jdy_define_bad
 cmp DWORD PTR [r15-20],64
 ja jdy_define_gap
jdy_define_package_next:
 cmp r14d,DWORD PTR [r15-20]
 jae jdy_define_lock
 mov rcx,QWORD PTR [r15+r14*8]
 test rcx,rcx
 jz jdy_define_bad_package
 mov eax,DWORD PTR [rsp+60]
 imul eax,JDY_PACKAGE_BYTES
 lea rdx,[rdi+rax+16968]
 mov r8d,512
 mov r9d,1
 call jmd_copy
 cmp DWORD PTR [rbx],0
 jne jdy_define_finish
 test eax,eax
 jz jdy_define_bad_package
 mov r10d,DWORD PTR [rsp+60]
 imul r10d,JDY_PACKAGE_BYTES
 lea r10,[rdi+r10+16960]
 mov DWORD PTR [r10],eax
 xor ecx,ecx
jdy_define_package_syntax:
 cmp ecx,eax
 jae jdy_define_package_java
 movzx edx,WORD PTR [r10+rcx*2+8]
 test edx,edx
 jz jdy_define_invalid_package
 cmp edx,59
 je jdy_define_invalid_package
 cmp edx,91
 je jdy_define_invalid_package
 cmp edx,47
 jne jdy_define_package_syntax_next
 test ecx,ecx
 jz jdy_define_invalid_package
 lea r8d,[rcx+1]
 cmp r8d,eax
 jae jdy_define_invalid_package
 cmp WORD PTR [r10+rcx*2+10],47
 je jdy_define_invalid_package
jdy_define_package_syntax_next:
 inc ecx
 jmp jdy_define_package_syntax
jdy_define_package_java:
 ; The existing source loader profile deliberately refuses app java/*.
 cmp DWORD PTR [rsp+52],2
 jne jdy_define_package_deduplicate
 cmp eax,4
 jb jdy_define_package_deduplicate
 mov rdx,006100760061006Ah
 cmp QWORD PTR [r10+8],rdx
 jne jdy_define_package_deduplicate
 cmp eax,4
 je jdy_define_prohibited
 cmp WORD PTR [r10+16],47
 je jdy_define_prohibited
jdy_define_package_deduplicate:
 mov DWORD PTR [rsp+44],0
jdy_define_package_duplicate_loop:
 mov eax,DWORD PTR [rsp+44]
 cmp eax,DWORD PTR [rsp+60]
 jae jdy_define_package_unique
 imul eax,JDY_PACKAGE_BYTES
 lea rcx,[rdi+rax+16968]
 mov r8d,DWORD PTR [rdi+rax+16960]
 mov eax,DWORD PTR [rsp+60]
 imul eax,JDY_PACKAGE_BYTES
 lea rdx,[rdi+rax+16968]
 mov r9d,DWORD PTR [rdi+rax+16960]
 call jdy_equal
 test eax,eax
 jnz jdy_define_package_advance
 inc DWORD PTR [rsp+44]
 jmp jdy_define_package_duplicate_loop
jdy_define_package_unique:
 inc DWORD PTR [rsp+60]
jdy_define_package_advance:
 inc r14d
 jmp jdy_define_package_next
jdy_define_lock:
 lea rcx,[rsi+8]
 call AcquireSRWLockExclusive
 mov DWORD PTR [rsp+72],1
 xor r14d,r14d
jdy_define_slot_loop:
 cmp r14d,JDY_SLOTS
 jae jdy_define_check_static_packages
 mov eax,r14d
 shl rax,5
 lea r15,boom_dynamic_module_records
 add r15,rax
 cmp DWORD PTR [r15],0
 je jdy_define_free_slot
 mov eax,DWORD PTR [rsp+52]
 cmp eax,DWORD PTR [r15+4]
 jne jdy_define_slot_next
 lea rcx,[rdi+64]
 mov rdx,QWORD PTR [r15+16]
 mov r8d,DWORD PTR [rsp+56]
 mov r9d,DWORD PTR [r15+8]
 call jdy_equal
 test eax,eax
 jnz jdy_define_duplicate
 jmp jdy_define_slot_next
jdy_define_free_slot:
 cmp DWORD PTR [rsp+48],-1
 jne jdy_define_slot_next
 mov DWORD PTR [rsp+48],r14d
jdy_define_slot_next:
 inc r14d
 jmp jdy_define_slot_loop
jdy_define_check_static_packages:
 ; Validate ownership in each already-defined static module of this loader.
 xor r14d,r14d
jdy_define_static_module:
 cmp r14d,JMD_COUNT
 jae jdy_define_check_dynamic_packages
 mov eax,r14d
 shl rax,6
 add rax,QWORD PTR [rsi+24]
 cmp DWORD PTR [rax],1
 jne jdy_define_static_next
 mov eax,r14d
 shl rax,5
 add rax,QWORD PTR [rsi+32]
 mov ecx,DWORD PTR [rsp+52]
 cmp ecx,DWORD PTR [rax+12]
 jne jdy_define_static_next
 mov ecx,DWORD PTR [rax+16]
 mov DWORD PTR [rsp+84],ecx
 add ecx,DWORD PTR [rax+20]
 mov DWORD PTR [rsp+88],ecx
jdy_define_static_package:
 mov eax,DWORD PTR [rsp+84]
 cmp eax,DWORD PTR [rsp+88]
 jae jdy_define_static_next
 shl rax,4
 add rax,QWORD PTR [rsi+40]
 mov r15,rax
 mov DWORD PTR [rsp+44],0
jdy_define_static_compare:
 mov eax,DWORD PTR [rsp+44]
 cmp eax,DWORD PTR [rsp+60]
 jae jdy_define_static_package_next
 imul eax,JDY_PACKAGE_BYTES
 lea rcx,[rdi+rax+16968]
 mov r8d,DWORD PTR [rdi+rax+16960]
 mov rdx,QWORD PTR [r15]
 mov r9d,DWORD PTR [r15+8]
 call jdy_equal
 test eax,eax
 jnz jdy_define_package_conflict_static
 inc DWORD PTR [rsp+44]
 jmp jdy_define_static_compare
jdy_define_static_package_next:
 inc DWORD PTR [rsp+84]
 jmp jdy_define_static_package
jdy_define_static_next:
 inc r14d
 jmp jdy_define_static_module
jdy_define_check_dynamic_packages:
 xor r14d,r14d
jdy_define_dynamic_module:
 cmp r14d,JDY_SLOTS
 jae jdy_define_commit
 mov eax,r14d
 shl rax,5
 lea r15,boom_dynamic_module_records
 add r15,rax
 cmp DWORD PTR [r15],1
 jne jdy_define_dynamic_next
 mov eax,DWORD PTR [rsp+52]
 cmp eax,DWORD PTR [r15+4]
 jne jdy_define_dynamic_next
 mov DWORD PTR [rsp+84],0
jdy_define_dynamic_package:
 mov eax,DWORD PTR [rsp+84]
 cmp eax,DWORD PTR [r15+12]
 jae jdy_define_dynamic_next
 mov ecx,r14d
 shl ecx,6
 add eax,ecx
 shl rax,4
 lea rdx,jdy_packages
 add rax,rdx
 mov QWORD PTR [rsp+32],rax
 mov DWORD PTR [rsp+44],0
jdy_define_dynamic_compare:
 mov eax,DWORD PTR [rsp+44]
 cmp eax,DWORD PTR [rsp+60]
 jae jdy_define_dynamic_package_next
 imul eax,JDY_PACKAGE_BYTES
 lea rcx,[rdi+rax+16968]
 mov r8d,DWORD PTR [rdi+rax+16960]
 mov rax,QWORD PTR [rsp+32]
 mov rdx,QWORD PTR [rax]
 mov r9d,DWORD PTR [rax+8]
 call jdy_equal
 test eax,eax
 jnz jdy_define_package_conflict_dynamic
 inc DWORD PTR [rsp+44]
 jmp jdy_define_dynamic_compare
jdy_define_dynamic_package_next:
 inc DWORD PTR [rsp+84]
 jmp jdy_define_dynamic_package
jdy_define_dynamic_next:
 inc r14d
 jmp jdy_define_dynamic_module
jdy_define_commit:
 mov r14d,DWORD PTR [rsp+48]
 cmp r14d,JDY_SLOTS
 jae jdy_define_gap
 lea r15d,[r14+JMD_COUNT]
 mov rcx,QWORD PTR [rsi+16]
 mov rax,QWORD PTR [rcx+64]
 cmp QWORD PTR [rax+r15*8],0
 jne jdy_define_bad
 mov rax,QWORD PTR [rcx+128]
 mov edx,DWORD PTR [rsp+52]
 mov DWORD PTR [rax+r15*4],edx
 mov edx,r15d
 mov r8,r13
 mov r9,rbx
 call boom_java_class_bind_module
 cmp DWORD PTR [rbx],0
 jne jdy_define_bind_failed
 cmp QWORD PTR [rbx+16],0
 jne jdy_define_bind_failed
 test eax,eax
 jz jdy_define_bind_failed
 ; Every remaining write is to bounded private BSS; no fallible calls remain.
 mov eax,r14d
 shl rax,9
 lea rdx,jdy_names
 add rdx,rax
 mov QWORD PTR [rsp+32],rdx
 lea rcx,[rdi+64]
 mov r8d,DWORD PTR [rsp+56]
 call jdy_copy_words
 xor r13d,r13d
jdy_define_commit_packages:
 cmp r13d,DWORD PTR [rsp+60]
 jae jdy_define_commit_row
 mov eax,r14d
 shl eax,6
 add eax,r13d
 mov r10d,eax
 shl rax,10
 lea rdx,jdy_package_names
 add rdx,rax
 mov eax,r13d
 imul eax,JDY_PACKAGE_BYTES
 lea rcx,[rdi+rax+16968]
 mov r8d,DWORD PTR [rdi+rax+16960]
 mov r11d,r10d
 shl r10,4
 lea rax,jdy_packages
 add rax,r10
 mov QWORD PTR [rax],rdx
 mov DWORD PTR [rax+8],r8d
 mov DWORD PTR [rax+12],r15d
 call jdy_copy_words
 inc r13d
 jmp jdy_define_commit_packages
jdy_define_commit_row:
 mov eax,r14d
 shl rax,14
 lea rdx,jdy_symbols
 add rdx,rax
 mov QWORD PTR [rsp+80],rdx
 lea rcx,[rdi+576]
 mov r8d,DWORD PTR [rsp+64]
 test r8d,r8d
 js jdy_define_commit_location
 call jdy_copy_words
jdy_define_commit_location:
 mov rdx,QWORD PTR [rsp+80]
 add rdx,8192
 lea rcx,[rdi+8768]
 mov r8d,DWORD PTR [rsp+68]
 test r8d,r8d
 js jdy_define_commit_graph
 call jdy_copy_words
jdy_define_commit_graph:
 mov eax,r15d
 shl rax,6
 add rax,QWORD PTR [rsi+24]
 mov edx,DWORD PTR [r12+8]
 mov DWORD PTR [rax+4],edx
 mov edx,DWORD PTR [rsp+64]
 mov DWORD PTR [rax+16],edx
 mov edx,DWORD PTR [rsp+68]
 mov DWORD PTR [rax+20],edx
 mov rdx,QWORD PTR [rsp+80]
 mov QWORD PTR [rax+48],rdx
 mov QWORD PTR [rax+32],1
 mov DWORD PTR [rax],1
 mov eax,r14d
 shl rax,5
 lea rdx,boom_dynamic_module_records
 add rax,rdx
 mov edx,DWORD PTR [rsp+52]
 mov DWORD PTR [rax+4],edx
 mov edx,DWORD PTR [rsp+56]
 mov DWORD PTR [rax+8],edx
 mov edx,DWORD PTR [rsp+60]
 mov DWORD PTR [rax+12],edx
 mov rdx,QWORD PTR [rsp+32]
 mov QWORD PTR [rax+16],rdx
 mov DWORD PTR [rax],1
 jmp jdy_define_finish
jdy_define_bind_failed:
 mov rcx,QWORD PTR [rsi+16]
 mov rax,QWORD PTR [rcx+64]
 cmp QWORD PTR [rax+r15*8],0
 jne jdy_define_bad
 mov rax,QWORD PTR [rcx+128]
 mov DWORD PTR [rax+r15*4],-1
 jmp jdy_define_finish
jdy_define_duplicate:
 mov DWORD PTR [rdi+16],2
 mov DWORD PTR [rdi+20],0
 mov rcx,rdi
 lea rdx,jdy_module_prefix
 mov r8d,(jdy_module_prefix_end-jdy_module_prefix)/2
 call jdy_append
 mov rcx,rdi
 lea rdx,[rdi+64]
 mov r8d,DWORD PTR [rsp+56]
 call jdy_append
 mov rcx,rdi
 lea rdx,jdy_duplicate_suffix
 mov r8d,(jdy_duplicate_suffix_end-jdy_duplicate_suffix)/2
 call jdy_append
 mov DWORD PTR [rsp+40],-2
 jmp jdy_define_finish
jdy_define_package_conflict_static:
 mov eax,r14d
 shl rax,5
 add rax,QWORD PTR [rsi+32]
 mov r14,QWORD PTR [rax]
 mov r15d,DWORD PTR [rax+8]
 jmp jdy_define_package_conflict
jdy_define_package_conflict_dynamic:
 mov r14,QWORD PTR [r15+16]
 mov r15d,DWORD PTR [r15+8]
jdy_define_package_conflict:
 mov DWORD PTR [rdi+16],2
 mov DWORD PTR [rdi+20],0
 mov rcx,rdi
 lea rdx,jdy_package_prefix
 mov r8d,(jdy_package_prefix_end-jdy_package_prefix)/2
 call jdy_append
 mov eax,DWORD PTR [rsp+44]
 imul eax,JDY_PACKAGE_BYTES
 lea rdx,[rdi+rax+16968]
 mov r8d,DWORD PTR [rdi+rax+16960]
 mov rcx,rdi
 call jdy_append
 mov rcx,rdi
 lea rdx,jdy_for_module
 mov r8d,(jdy_for_module_end-jdy_for_module)/2
 call jdy_append
 mov rcx,rdi
 lea rdx,[rdi+64]
 mov r8d,DWORD PTR [rsp+56]
 call jdy_append
 mov rcx,rdi
 lea rdx,jdy_in_module
 mov r8d,(jdy_in_module_end-jdy_in_module)/2
 call jdy_append
 mov rcx,rdi
 mov rdx,r14
 mov r8d,r15d
 call jdy_append
 mov DWORD PTR [rsp+40],-2
 jmp jdy_define_finish
jdy_define_invalid_package:
 mov DWORD PTR [rdi+16],1
 mov DWORD PTR [rdi+20],0
 mov rcx,rdi
 lea rdx,jdy_invalid_prefix
 mov r8d,(jdy_invalid_prefix_end-jdy_invalid_prefix)/2
 call jdy_append
 mov eax,DWORD PTR [rsp+60]
 imul eax,JDY_PACKAGE_BYTES
 lea rdx,[rdi+rax+16968]
 mov r8d,DWORD PTR [rdi+rax+16960]
 mov rcx,rdi
 call jdy_append
 mov rcx,rdi
 lea rdx,jdy_invalid_suffix
 mov r8d,(jdy_invalid_suffix_end-jdy_invalid_suffix)/2
 call jdy_append
 mov rcx,rdi
 lea rdx,[rdi+64]
 mov r8d,DWORD PTR [rsp+56]
 call jdy_append
 mov DWORD PTR [rsp+40],-2
 jmp jdy_define_finish
jdy_define_bad_package:
 mov DWORD PTR [rsp+40],5
 jmp jdy_define_finish
jdy_define_empty_name:
 mov DWORD PTR [rsp+40],3
 jmp jdy_define_finish
jdy_define_base_reject:
 mov DWORD PTR [rsp+40],4
 jmp jdy_define_finish
jdy_define_prohibited:
 ; Preserve an explicit unsupported error-message boundary, never admit java/*.
 jmp jdy_define_gap
jdy_define_oom:
 mov DWORD PTR [rbx],3
 jmp jdy_define_finish
jdy_define_bad:
 test rbx,rbx
 jz jdy_define_return
 mov DWORD PTR [rbx],7
 jmp jdy_define_finish
jdy_define_gap:
 mov DWORD PTR [rbx],20
jdy_define_finish:
 cmp DWORD PTR [rsp+72],0
 je jdy_define_return
 lea rcx,[rsi+8]
 call ReleaseSRWLockExclusive
jdy_define_return:
 mov eax,DWORD PTR [rsp+40]
 mov rdx,rdi
 add rsp,96
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_dynamic_modules_define ENDP
; Infallible bounded copies after commit validation. RCX src,RDX dst,R8D units.
jdy_copy_words PROC PRIVATE
 xor r9d,r9d
jdy_copy_words_loop:
 cmp r9d,r8d
 jae jdy_copy_words_done
 mov r10w,WORD PTR [rcx+r9*2]
 mov WORD PTR [rdx+r9*2],r10w
 inc r9d
 jmp jdy_copy_words_loop
jdy_copy_words_done:
 ret
jdy_copy_words ENDP
