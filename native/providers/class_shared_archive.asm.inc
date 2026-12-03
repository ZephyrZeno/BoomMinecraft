; Exact original-JAR acquisition for an internal named dictionary miss.
; The source-qualified data, original package checks and strict definition are
; separate stages. Empty/unqualified requests remain explicit Context20.
option casemap:none
EXTERN GetCurrentThreadId:PROC
EXTERN boom_class_loading_probe:PROC
EXTERN boom_class_loading_publish:PROC
EXTERN boom_heap_contains:PROC
EXTERN boom_java_property_copy:PROC
EXTERN boom_java_platform_properties_pool:BYTE
EXTERN boom_array_new:PROC
EXTERN boom_array_store:PROC
EXTERN boom_class_shared_archive_pool:BYTE

.data?
ALIGN 8
PUBLIC boom_class_shared_archive_root_bank
boom_class_shared_archive_root_bank QWORD 1024 DUP(?)
; Owner thread/depth, then exact one-lifetime heap/cookie/epoch binding.
ALIGN 8
csar_control DWORD 2 DUP(?)
 QWORD 3 DUP(?)
ALIGN 8
PUBLIC boom_class_shared_archive_status
boom_class_shared_archive_status QWORD 8 DUP(?)

.code
csar_error PROC PRIVATE
 test rcx,rcx
 jz csar_error_done
 cmp DWORD PTR [rcx],0
 jne csar_error_done
 cmp QWORD PTR [rcx+16],0
 jne csar_error_done
 mov DWORD PTR [rcx],edx
csar_error_done:
 xor eax,eax
 ret
csar_error ENDP

; Immutable Source metadata. RDX Core, RSI archive pool. Preserve arguments.
csar_pool_valid PROC PRIVATE
 cmp DWORD PTR [rsi],04143534Ah
 jne csar_pool_bad
 cmp DWORD PTR [rsi+4],1
 jne csar_pool_bad
 cmp DWORD PTR [rsi+8],128
 jne csar_pool_bad
 cmp DWORD PTR [rsi+28],1
 jne csar_pool_bad
 mov eax,DWORD PTR [rsi+12]
 dec eax
 cmp eax,0FFFFFh
 ja csar_pool_bad
 mov eax,DWORD PTR [rsi+16]
 dec eax
 cmp eax,69
 ja csar_pool_bad
 cmp DWORD PTR [rsi+20],01000000h
 ja csar_pool_bad
 cmp DWORD PTR [rsi+24],0800000h
 ja csar_pool_bad
 mov eax,40
csar_pool_pointers:
 cmp QWORD PTR [rsi+rax],0
 je csar_pool_bad
 add eax,8
 cmp eax,128
 jb csar_pool_pointers
 mov r10,QWORD PTR [rsi+40]
 cmp DWORD PTR [r10],044464243h
 jne csar_pool_bad
 cmp DWORD PTR [r10+4],1
 jne csar_pool_bad
 cmp DWORD PTR [r10+8],192
 jne csar_pool_bad
 cmp QWORD PTR [r10+48],rdx
 jne csar_pool_bad
 mov r11,QWORD PTR [rsi+32]
 test r11,r11
 jz csar_pool_bad
 cmp QWORD PTR [r10+24],r11
 jne csar_pool_bad
 cmp QWORD PTR [rdx+24],r11
 jne csar_pool_bad
 mov r10,QWORD PTR [rsi+48]
 cmp QWORD PTR [r10+16],rdx
 jne csar_pool_bad
 mov eax,1
 ret
csar_pool_bad:
 xor eax,eax
 ret
csar_pool_valid ENDP

; RDX archive pool, R8D exact loader, R9D fully compared NameID -> Row80/0.
csar_row_lookup PROC PRIVATE
 xor eax,eax
 mov r10d,DWORD PTR [rdx+12]
 mov r11,QWORD PTR [rdx+56]
csar_row_loop:
 test r10d,r10d
 jz csar_row_done
 cmp DWORD PTR [r11],r8d
 jne csar_row_next
 cmp DWORD PTR [r11+4],r9d
 jne csar_row_next
 mov rax,r11
 ret
csar_row_next:
 add r11,80
 dec r10d
 jmp csar_row_loop
csar_row_done:
 ret
csar_row_lookup ENDP

; Context, archive pool, source CID, actual child-defining initiating loader.
; Bootstrap dependencies use the separately Source-qualified Object/interface
; VM entries. Qualified policy2/3 interfaces recursively acquire real parents.
csar_dependency PROC PRIVATE FRAME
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
 sub rsp,112
 .allocstack 112
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov edi,r8d
 mov DWORD PTR [rsp+104],r9d
 mov r12,QWORD PTR [rsi+40]
 cmp edi,DWORD PTR [r12+16]
 jae csar_dep_bad
 mov r13,QWORD PTR [r12+80]
 mov ecx,DWORD PTR [r12+12]
csar_dep_definition:
 test ecx,ecx
 jz csar_dep_gap
 cmp DWORD PTR [r13],edi
 je csar_dep_row
 add r13,64
 dec ecx
 jmp csar_dep_definition
csar_dep_row:
 mov rcx,rbx
 mov rdx,QWORD PTR [r12+48]
 mov r8d,DWORD PTR [r13+8]
 mov r9d,DWORD PTR [r13+4]
 call boom_class_loading_probe
 cmp DWORD PTR [rbx],0
 jne csar_dep_zero
 cmp QWORD PTR [rbx+16],0
 jne csar_dep_zero
 test rax,rax
 jnz csar_dep_found
 cmp DWORD PTR [r13+8],0
 jne csar_dep_named
 cmp edi,DWORD PTR [r12+112]
 je csar_dep_bootstrap_define
 cmp DWORD PTR [r13+16],2
 je csar_dep_bootstrap_interface
 cmp DWORD PTR [r13+16],3
 jne csar_dep_gap
csar_dep_bootstrap_interface:
 mov DWORD PTR [rsp+96],0
csar_dep_bootstrap_parents:
 mov eax,DWORD PTR [rsp+96]
 cmp eax,DWORD PTR [r13+28]
 jae csar_dep_bootstrap_define
 add eax,DWORD PTR [r13+24]
 cmp eax,DWORD PTR [r12+20]
 jae csar_dep_bad
 mov r10,QWORD PTR [r12+88]
 mov r8d,DWORD PTR [r10+rax*4]
 cmp r8d,edi
 je csar_dep_bad
 mov rcx,rbx
 mov rdx,rsi
 xor r9d,r9d
 call csar_dependency
 cmp DWORD PTR [rbx],0
 jne csar_dep_zero
 cmp QWORD PTR [rbx+16],0
 jne csar_dep_zero
 test rax,rax
 jz csar_dep_gap
 inc DWORD PTR [rsp+96]
 jmp csar_dep_bootstrap_parents
csar_dep_bootstrap_define:
 mov rcx,rbx
 mov rdx,r12
 mov r8d,edi
 xor r9d,r9d
 call QWORD PTR [rsi+120]
 jmp csar_dep_guard
csar_dep_named:
 mov rdx,rsi
 mov r8d,DWORD PTR [r13+8]
 mov r9d,DWORD PTR [r13+4]
 call csar_row_lookup
 test rax,rax
 jz csar_dep_gap
 mov rcx,rbx
 mov rdx,rsi
 mov r8,rax
 call csar_acquire_row
csar_dep_guard:
 cmp DWORD PTR [rbx],0
 jne csar_dep_zero
 cmp QWORD PTR [rbx+16],0
 jne csar_dep_zero
 test rax,rax
 jnz csar_dep_found
csar_dep_bad:
 mov edx,7
 jmp csar_dep_error
csar_dep_gap:
 mov edx,20
csar_dep_error:
 mov rcx,rbx
 call csar_error
csar_dep_zero:
 xor eax,eax
 jmp csar_dep_done
csar_dep_found:
 mov QWORD PTR [rsp+96],rax
 mov eax,DWORD PTR [rsp+104]
 cmp eax,DWORD PTR [r13+8]
 je csar_dep_return_found
 ; This request actually acquired the supertype for the child's definer.
 ; Publish E2 only after canonical E1 was established by the acquisition above.
 mov DWORD PTR [rsp+32],edi
 mov ecx,DWORD PTR [r13+8]
 mov DWORD PTR [rsp+36],ecx
 mov DWORD PTR [rsp+40],eax
 mov DWORD PTR [rsp+44],2
 mov rax,QWORD PTR [rsp+96]
 mov QWORD PTR [rsp+48],rax
 mov rdx,QWORD PTR [r12+48]
 mov rax,QWORD PTR [rdx+64]
 mov rcx,QWORD PTR [rax+8]
 mov QWORD PTR [rsp+56],rcx
 mov rcx,QWORD PTR [rdx+24]
 mov QWORD PTR [rsp+64],rcx
 mov rcx,QWORD PTR [rax+16]
 mov QWORD PTR [rsp+72],rcx
 mov QWORD PTR [rsp+80],0
 mov QWORD PTR [rsp+88],0
 mov rcx,rbx
 lea r8,[rsp+32]
 call boom_class_loading_publish
 cmp DWORD PTR [rbx],0
 jne csar_dep_zero
 cmp QWORD PTR [rbx+16],0
 jne csar_dep_zero
 test eax,eax
 jnz csar_dep_gap
csar_dep_return_found:
 mov rax,QWORD PTR [rsp+96]
csar_dep_done:
 add rsp,112
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
csar_dependency ENDP

; Context, pool, qualified Row80. One registered eight-root frame per recursion.
; Original Java calls execute with no SRW lock held. The owner excludes another
; archive-acquisition thread; current runtime collection remains quiescent.
csar_acquire_row PROC PRIVATE FRAME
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
 mov rdi,r8
 xor r12d,r12d
 mov QWORD PTR [rsp+120],0
 mov rdx,QWORD PTR [rsi+40]
 mov rdx,QWORD PTR [rdx+48]
 mov r8d,DWORD PTR [rdi]
 mov r9d,DWORD PTR [rdi+4]
 call boom_class_loading_probe
 cmp DWORD PTR [rbx],0
 jne csar_acq_done
 cmp QWORD PTR [rbx+16],0
 jne csar_acq_done
 test rax,rax
 jz csar_acq_new
 mov QWORD PTR [rsp+120],rax
 jmp csar_acq_done
csar_acq_new:
 mov ebp,DWORD PTR [csar_control+4]
 cmp ebp,128
 jae csar_acq_gap
 mov eax,ebp
 shl rax,6
 lea r12,boom_class_shared_archive_root_bank
 add r12,rax
 xor edx,edx
csar_acq_zero_frame:
 cmp QWORD PTR [r12+rdx*8],0
 jne csar_acq_dirty_frame
 inc edx
 cmp edx,8
 jb csar_acq_zero_frame
 inc DWORD PTR [csar_control+4]
 mov eax,DWORD PTR [rdi+12]
 cmp eax,DWORD PTR [rsi+16]
 jae csar_acq_bad
 shl rax,6
 add rax,QWORD PTR [rsi+64]
 mov r13,rax
 mov eax,DWORD PTR [rdi+12]
 cmp DWORD PTR [r13],eax
 jne csar_acq_bad
 cmp DWORD PTR [r13+12],1
 jne csar_acq_gap
 cmp DWORD PTR [r13+36],0
 jne csar_acq_bad
 cmp QWORD PTR [r13+56],0
 jne csar_acq_bad
 mov eax,DWORD PTR [rdi]
 cmp eax,DWORD PTR [r13+4]
 jne csar_acq_bad
 cmp eax,2
 jne csar_acq_gap
 ; The admitted first profile is the exact original application JAR path.
 mov r14,QWORD PTR [rsi+40]
 mov ecx,DWORD PTR [rdi+28]
 cmp ecx,DWORD PTR [r14+12]
 jae csar_acq_bad
 shl rcx,6
 add rcx,QWORD PTR [r14+80]
 cmp rcx,QWORD PTR [rdi+64]
 jne csar_acq_bad
 mov eax,DWORD PTR [rdi+8]
 cmp DWORD PTR [rcx],eax
 jne csar_acq_bad
 mov eax,DWORD PTR [rdi+4]
 cmp DWORD PTR [rcx+4],eax
 jne csar_acq_bad
 mov eax,DWORD PTR [rdi]
 cmp DWORD PTR [rcx+8],eax
 jne csar_acq_bad
 cmp DWORD PTR [rcx+16],1
 jne csar_acq_gap
 mov eax,DWORD PTR [rdi+16]
 cmp DWORD PTR [rcx+20],eax
 jne csar_acq_bad
 mov eax,DWORD PTR [rdi+24]
 cmp DWORD PTR [rcx+28],eax
 jne csar_acq_bad
 mov eax,DWORD PTR [rdi+60]
 cmp DWORD PTR [rcx+32],eax
 jne csar_acq_bad
 cmp QWORD PTR [rdi+72],0
 jne csar_acq_bad
 mov r14,QWORD PTR [rsi+88]
 mov eax,DWORD PTR [r13+28]
 cmp eax,1190
 jae csar_acq_bad
 mov rax,QWORD PTR [r14+rax*8]
 test rax,rax
 jz csar_acq_gap
 mov QWORD PTR [r12],rax
 mov rdx,QWORD PTR [rsi+40]
 mov rdx,QWORD PTR [rdx+56]
 mov rdx,QWORD PTR [rdx+56]
 mov ecx,DWORD PTR [rdi]
 cmp QWORD PTR [rdx+rcx*8],rax
 jne csar_acq_bad
 mov eax,DWORD PTR [r13+20]
 cmp eax,1190
 jae csar_acq_bad
 mov rax,QWORD PTR [r14+rax*8]
 mov QWORD PTR [r12+48],rax
 mov eax,DWORD PTR [r13+16]
 cmp eax,1190
 jae csar_acq_bad
 mov rax,QWORD PTR [r14+rax*8]
 mov QWORD PTR [r12+56],rax
 mov eax,DWORD PTR [r13+24]
 cmp eax,1190
 jae csar_acq_bad
 cmp QWORD PTR [r14+rax*8],0
 je csar_acq_gap
 ; Unsigned profile is qualified from the entire original JAR at build time.
 mov eax,DWORD PTR [r13+8]
 cmp eax,70
 jae csar_acq_bad
 shl eax,4
 add eax,11
 cmp QWORD PTR [r14+rax*8],0
 jne csar_acq_gap
 mov r15,QWORD PTR [csar_control+8]
 xor r14d,r14d
csar_acq_heap_roots:
 mov rcx,r15
 mov rdx,QWORD PTR [r12+r14*8]
 test rdx,rdx
 jz csar_acq_gap
 call boom_heap_contains
 cmp DWORD PTR [rbx],0
 jne csar_acq_done
 cmp QWORD PTR [rbx+16],0
 jne csar_acq_done
 test eax,eax
 jz csar_acq_bad
 cmp r14d,7
 je csar_acq_dependencies
 test r14d,r14d
 mov r14d,6
 jz csar_acq_heap_roots
 mov r14d,7
 jmp csar_acq_heap_roots
csar_acq_dependencies:
 mov eax,DWORD PTR [rdi+20]
 mov edx,DWORD PTR [rdi+24]
 add rax,rdx
 mov edx,DWORD PTR [rsi+20]
 cmp rax,rdx
 ja csar_acq_bad
 xor r14d,r14d
csar_acq_dep_loop:
 cmp r14d,DWORD PTR [rdi+24]
 jae csar_acq_manifest
 mov eax,DWORD PTR [rdi+20]
 add eax,r14d
 mov rdx,QWORD PTR [rsi+72]
 mov r8d,DWORD PTR [rdx+rax*4]
 mov r9d,DWORD PTR [rdi]
 mov rcx,rbx
 mov rdx,rsi
 call csar_dependency
 cmp DWORD PTR [rbx],0
 jne csar_acq_done
 cmp QWORD PTR [rbx+16],0
 jne csar_acq_done
 test rax,rax
 jz csar_acq_bad
 inc r14d
 jmp csar_acq_dep_loop
csar_acq_manifest:
 mov rdx,QWORD PTR [r13+40]
 test rdx,rdx
 jz csar_acq_bad
 mov rax,QWORD PTR [rsi+32]
 cmp QWORD PTR [rdx+16],rax
 jne csar_acq_bad
 mov eax,DWORD PTR [r13+32]
 cmp DWORD PTR [rdx+12],eax
 jne csar_acq_bad
 mov rcx,rbx
 mov r8,r12
 call QWORD PTR [rsi+112]
 cmp DWORD PTR [rbx],0
 jne csar_acq_done
 cmp QWORD PTR [rbx+16],0
 jne csar_acq_done
 test rax,rax
 jz csar_acq_bad
 cmp QWORD PTR [r12+8],rax
 jne csar_acq_bad
 mov eax,DWORD PTR [rdi+40]
 mov edx,DWORD PTR [rdi+44]
 add rax,rdx
 mov ecx,DWORD PTR [rsi+24]
 cmp rax,rcx
 ja csar_acq_bad
 mov r8d,DWORD PTR [rdi+40]
 shl r8,1
 add r8,QWORD PTR [rsi+80]
 mov r9d,DWORD PTR [rdi+44]
 mov rcx,rbx
 lea rdx,boom_java_platform_properties_pool
 call boom_java_property_copy
 cmp DWORD PTR [rbx],0
 jne csar_acq_done
 cmp QWORD PTR [rbx+16],0
 jne csar_acq_done
 test rax,rax
 jz csar_acq_bad
 mov QWORD PTR [r12+16],rax
 mov rax,QWORD PTR [r12]
 mov QWORD PTR [rsp+48],rax
 mov rax,QWORD PTR [r12+16]
 mov QWORD PTR [rsp+56],rax
 mov rax,QWORD PTR [r12+8]
 mov QWORD PTR [rsp+64],rax
 mov rax,QWORD PTR [r12+56]
 mov QWORD PTR [rsp+72],rax
 mov rcx,rbx
 lea rdx,[rsp+48]
 call QWORD PTR [rsi+96]
 cmp DWORD PTR [rbx],0
 jne csar_acq_done
 cmp QWORD PTR [rbx+16],0
 jne csar_acq_done
 test rax,rax
 jz csar_acq_bad
 mov eax,DWORD PTR [rdi+32]
 mov edx,DWORD PTR [rdi+36]
 add rax,rdx
 mov ecx,DWORD PTR [rsi+24]
 cmp rax,rcx
 ja csar_acq_bad
 mov r8d,DWORD PTR [rdi+32]
 shl r8,1
 add r8,QWORD PTR [rsi+80]
 mov r9d,DWORD PTR [rdi+36]
 mov rcx,rbx
 lea rdx,boom_java_platform_properties_pool
 call boom_java_property_copy
 cmp DWORD PTR [rbx],0
 jne csar_acq_done
 cmp QWORD PTR [rbx+16],0
 jne csar_acq_done
 test rax,rax
 jz csar_acq_bad
 mov QWORD PTR [r12+24],rax
 mov rcx,r15
 mov edx,DWORD PTR [rdi+56]
 mov r8d,8
 mov r9,rbx
 call boom_array_new
 cmp DWORD PTR [rbx],0
 jne csar_acq_done
 cmp QWORD PTR [rbx+16],0
 jne csar_acq_done
 test rax,rax
 jz csar_acq_bad
 mov QWORD PTR [r12+32],rax
 xor r14d,r14d
csar_acq_bytes:
 cmp r14d,DWORD PTR [rdi+56]
 jae csar_acq_define
 mov rax,QWORD PTR [rdi+48]
 movzx r8d,BYTE PTR [rax+r14]
 mov rcx,QWORD PTR [r12+32]
 mov edx,r14d
 mov r9d,8
 mov QWORD PTR [rsp+32],rbx
 call boom_array_store
 cmp DWORD PTR [rbx],0
 jne csar_acq_done
 cmp QWORD PTR [rbx+16],0
 jne csar_acq_done
 inc r14d
 jmp csar_acq_bytes
csar_acq_define:
 mov rax,QWORD PTR [r12]
 mov QWORD PTR [rsp+48],rax
 mov rax,QWORD PTR [r12+24]
 mov QWORD PTR [rsp+56],rax
 mov rax,QWORD PTR [r12+32]
 mov QWORD PTR [rsp+64],rax
 mov QWORD PTR [rsp+72],0
 mov eax,DWORD PTR [rdi+56]
 mov QWORD PTR [rsp+80],rax
 mov rax,QWORD PTR [r12+48]
 mov QWORD PTR [rsp+88],rax
 mov rcx,rbx
 lea rdx,[rsp+48]
 call QWORD PTR [rsi+104]
 cmp DWORD PTR [rbx],0
 jne csar_acq_done
 cmp QWORD PTR [rbx+16],0
 jne csar_acq_done
 test rax,rax
 jz csar_acq_bad
 mov QWORD PTR [r12+40],rax
 mov rcx,rbx
 mov rdx,QWORD PTR [rsi+40]
 mov rdx,QWORD PTR [rdx+48]
 mov r8d,DWORD PTR [rdi]
 mov r9d,DWORD PTR [rdi+4]
 call boom_class_loading_probe
 cmp DWORD PTR [rbx],0
 jne csar_acq_done
 cmp QWORD PTR [rbx+16],0
 jne csar_acq_done
 cmp rax,QWORD PTR [r12+40]
 jne csar_acq_bad
 mov QWORD PTR [rsp+120],rax
 lock inc QWORD PTR [boom_class_shared_archive_status+24]
 jmp csar_acq_done
csar_acq_dirty_frame:
 xor r12d,r12d
csar_acq_bad:
 mov edx,7
 jmp csar_acq_error
csar_acq_gap:
 mov edx,20
csar_acq_error:
 mov rcx,rbx
 call csar_error
csar_acq_done:
 test r12,r12
 jz csar_acq_return
 xor eax,eax
 xor edx,edx
csar_acq_clear:
 mov QWORD PTR [r12+rdx*8],rax
 inc edx
 cmp edx,8
 jb csar_acq_clear
 lea eax,[ebp+1]
 cmp DWORD PTR [csar_control+4],eax
 jne csar_acq_depth_bad
 mov DWORD PTR [csar_control+4],ebp
 jmp csar_acq_return
csar_acq_depth_bad:
 mov rcx,rbx
 mov edx,7
 call csar_error
csar_acq_return:
 mov rax,QWORD PTR [rsp+120]
 cmp DWORD PTR [rbx],0
 jne csar_acq_failed
 cmp QWORD PTR [rbx+16],0
 je csar_acq_epilog
csar_acq_failed:
 xor eax,eax
csar_acq_epilog:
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
csar_acquire_row ENDP

PUBLIC boom_class_shared_archive_find
boom_class_shared_archive_find PROC FRAME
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
 sub rsp,64
 .allocstack 64
 .endprolog
 mov rbx,rcx
 mov r12,rdx
 lea rsi,boom_class_shared_archive_pool
 mov DWORD PTR [rsp+32],r8d
 mov DWORD PTR [rsp+36],r9d
 mov QWORD PTR [rsp+40],0
 mov DWORD PTR [rsp+48],0
 test rbx,rbx
 jz csar_find_done
 cmp DWORD PTR [rbx],0
 jne csar_find_done
 cmp QWORD PTR [rbx+16],0
 jne csar_find_done
 test r12,r12
 jz csar_find_bad
 call csar_pool_valid
 test eax,eax
 jz csar_find_bad
 mov rcx,rbx
 mov rdx,r12
 mov r8d,DWORD PTR [rsp+32]
 mov r9d,DWORD PTR [rsp+36]
 call boom_class_loading_probe
 cmp DWORD PTR [rbx],0
 jne csar_find_done
 cmp QWORD PTR [rbx+16],0
 jne csar_find_done
 test rax,rax
 jz csar_find_qualification
 mov QWORD PTR [rsp+40],rax
 lock inc QWORD PTR [boom_class_shared_archive_status+32]
 jmp csar_find_done
csar_find_qualification:
 mov rdx,rsi
 mov r8d,DWORD PTR [rsp+32]
 mov r9d,DWORD PTR [rsp+36]
 call csar_row_lookup
 test rax,rax
 jz csar_find_gap
 mov r13,rax
 call GetCurrentThreadId
 test eax,eax
 jz csar_find_bad
 mov edi,eax
 xor eax,eax
 lock cmpxchg DWORD PTR [csar_control],edi
 jz csar_find_owned
 cmp eax,edi
 jne csar_find_gap
 jmp csar_find_bound
csar_find_owned:
 mov DWORD PTR [rsp+48],1
 cmp DWORD PTR [csar_control+4],0
 jne csar_find_bad
csar_find_bound:
 mov rax,QWORD PTR [r12+64]
 mov rdx,QWORD PTR [rax+8]
 mov r8,QWORD PTR [rax+16]
 test rdx,rdx
 jz csar_find_gap
 test r8,r8
 jz csar_find_gap
 mov r9,QWORD PTR [rsi+32]
 cmp QWORD PTR [csar_control+8],0
 jne csar_find_existing_lifetime
 cmp QWORD PTR [csar_control+16],0
 jne csar_find_bad
 cmp QWORD PTR [csar_control+24],0
 jne csar_find_bad
 mov QWORD PTR [csar_control+8],rdx
 mov QWORD PTR [csar_control+16],r8
 mov QWORD PTR [csar_control+24],r9
 jmp csar_find_acquire
csar_find_existing_lifetime:
 cmp QWORD PTR [csar_control+8],rdx
 jne csar_find_bad
 cmp QWORD PTR [csar_control+16],r8
 jne csar_find_bad
 cmp QWORD PTR [csar_control+24],r9
 jne csar_find_bad
csar_find_acquire:
 lock inc QWORD PTR [boom_class_shared_archive_status+16]
 mov rcx,rbx
 mov rdx,rsi
 mov r8,r13
 call csar_acquire_row
 mov QWORD PTR [rsp+40],rax
 jmp csar_find_done
csar_find_bad:
 mov edx,7
 jmp csar_find_error
csar_find_gap:
 mov edx,20
csar_find_error:
 mov rcx,rbx
 call csar_error
csar_find_done:
 cmp DWORD PTR [rsp+48],0
 je csar_find_return
 cmp DWORD PTR [csar_control+4],0
 jne csar_find_owner_depth_bad
 mov DWORD PTR [csar_control],0
 jmp csar_find_return
csar_find_owner_depth_bad:
 mov rcx,rbx
 mov edx,7
 call csar_error
csar_find_return:
 mov rax,QWORD PTR [rsp+40]
 test rbx,rbx
 jz csar_find_epilog
 cmp DWORD PTR [rbx],0
 jne csar_find_failed
 cmp QWORD PTR [rbx+16],0
 je csar_find_epilog
csar_find_failed:
 xor eax,eax
csar_find_epilog:
 add rsp,64
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_class_shared_archive_find ENDP
