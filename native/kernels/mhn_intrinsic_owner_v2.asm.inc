; MHIO192/1 + independent 1024*Record1152 native bank; no oop cells here.
.data?
ALIGN 8
PUBLIC boom_mhn_intrinsic_owner
PUBLIC boom_mhn_intrinsic_records
boom_mhn_intrinsic_owner BYTE 192 DUP(?)
ALIGN 8
boom_mhn_intrinsic_records BYTE 1179648 DUP(?)
.code

; RBX owner. Immutable pool/header metadata only; no heap access.
mhi_pool_valid PROC PRIVATE
 xor eax,eax
 lea r10,boom_mhn_intrinsic_owner_pool
 cmp r13,r10
 jne mhi_pv_done
 cmp DWORD PTR [r13],05049484Dh
 jne mhi_pv_done
 cmp DWORD PTR [r13+4],2
 jne mhi_pv_done
 cmp DWORD PTR [r13+8],192
 jne mhi_pv_done
 mov ecx,DWORD PTR [r13+12]
 dec ecx
 cmp ecx,1023
 ja mhi_pv_done
 lea r10,boom_mhn_intrinsic_owner
 cmp QWORD PTR [r13+16],r10
 jne mhi_pv_done
 lea r10,boom_mhn_intrinsic_records
 cmp QWORD PTR [r13+24],r10
 jne mhi_pv_done
 lea r10,boom_mhn_method_owner
 cmp QWORD PTR [r13+40],r10
 jne mhi_pv_done
 lea r10,boom_mhn_method_owner_pool
 cmp QWORD PTR [r13+48],r10
 jne mhi_pv_done
 lea r10,boom_mhn_method_pool
 cmp QWORD PTR [r13+56],r10
 jne mhi_pv_done
 mov ecx,32
mhi_pv_pointers:
 cmp QWORD PTR [r13+rcx],0
 je mhi_pv_done
 add ecx,8
 cmp ecx,112
 jb mhi_pv_pointers
 cmp DWORD PTR [r13+136],1152
 jne mhi_pv_done
 cmp DWORD PTR [r13+140],1084
 jne mhi_pv_done
 cmp DWORD PTR [r13+144],6
 jne mhi_pv_done
 mov ecx,DWORD PTR [r13+148]
 dec ecx
 cmp ecx,254
 ja mhi_pv_done
 cmp DWORD PTR [r13+152],192
 jne mhi_pv_done
 cmp DWORD PTR [r13+156],0
 jne mhi_pv_done
 mov rax,QWORD PTR [r13+160]
 or rax,QWORD PTR [r13+168]
 or rax,QWORD PTR [r13+176]
 or rax,QWORD PTR [r13+184]
 jnz mhi_pv_no
 mov r10,QWORD PTR [r13+32]
 cmp DWORD PTR [r10],043505342h
 jne mhi_pv_no
 cmp DWORD PTR [r10+4],1
 jne mhi_pv_no
 cmp DWORD PTR [r10+8],128
 jne mhi_pv_no
 mov rax,QWORD PTR [r10+16]
 cmp rax,QWORD PTR [r13+120]
 jne mhi_pv_no
 test rax,rax
 jz mhi_pv_no
 mov rax,QWORD PTR [r10+24]
 cmp rax,QWORD PTR [r13+128]
 jne mhi_pv_no
 test rax,rax
 jz mhi_pv_no
 mov r11,QWORD PTR [r13+48]
 mov rax,QWORD PTR [r11+48]
 cmp rax,QWORD PTR [r13+120]
 jne mhi_pv_no
 mov rax,QWORD PTR [r11+16]
 cmp rax,QWORD PTR [r13+64]
 jne mhi_pv_no
 mov rax,QWORD PTR [r11+72]
 cmp rax,QWORD PTR [r13+88]
 jne mhi_pv_no
 mov rax,QWORD PTR [r11+80]
 cmp rax,QWORD PTR [r13+72]
 jne mhi_pv_no
 mov rax,QWORD PTR [r11+88]
 cmp rax,QWORD PTR [r13+80]
 jne mhi_pv_no
 mov r10,QWORD PTR [r13+72]
 mov r11,QWORD PTR [r13+80]
 cmp DWORD PTR [r10],04A434C53h
 jne mhi_pv_no
 cmp DWORD PTR [r10+4],1
 jne mhi_pv_no
 cmp DWORD PTR [r11],052545950h
 jne mhi_pv_no
 cmp DWORD PTR [r11+4],2
 jne mhi_pv_no
 mov eax,DWORD PTR [r10+12]
 cmp eax,DWORD PTR [r11+12]
 jne mhi_pv_no
 mov r11,QWORD PTR [r13+32]
 cmp eax,DWORD PTR [r11+12]
 jne mhi_pv_no
 cmp DWORD PTR [r13+112],eax
 jae mhi_pv_no
 cmp DWORD PTR [r13+116],eax
 jae mhi_pv_no
 mov rax,QWORD PTR [r10+48]
 cmp rax,QWORD PTR [r13+64]
 jne mhi_pv_no
 mov r10,QWORD PTR [r13+88]
 cmp DWORD PTR [r10],04F424A43h
 jne mhi_pv_no
 cmp DWORD PTR [r10+4],2
 jne mhi_pv_no
 cmp QWORD PTR [r10+8],0
 jne mhi_pv_no
 cmp QWORD PTR [r10+16],0
 jne mhi_pv_no
 mov r10,QWORD PTR [r13+96]
 cmp DWORD PTR [r10],054595045h
 jne mhi_pv_no
 cmp DWORD PTR [r10+4],1
 jne mhi_pv_no
 cmp DWORD PTR [r10+8],3
 jne mhi_pv_no
 mov r10,QWORD PTR [r10+16]
 test r10,r10
 jz mhi_pv_no
 cmp DWORD PTR [r10],054595045h
 jne mhi_pv_no
 cmp DWORD PTR [r10+4],1
 jne mhi_pv_no
 cmp DWORD PTR [r10+8],1
 jne mhi_pv_no
 test DWORD PTR [r10+12],1
 jz mhi_pv_no
 mov r10,QWORD PTR [r13+104]
 mov ecx,1
mhi_pv_handlers:
 cmp DWORD PTR [r10],ecx
 jne mhi_pv_no
 cmp ecx,2
 je mhi_pv_handler_next
 cmp ecx,3
 je mhi_pv_handler_next
 cmp ecx,6
 je mhi_pv_handler_next
 cmp QWORD PTR [r10+8],0
 jne mhi_pv_no
mhi_pv_handler_next:
 add r10,16
 inc ecx
 cmp ecx,6
 jbe mhi_pv_handlers
 mov eax,1
 ret
mhi_pv_no:
 xor eax,eax
mhi_pv_done:
 ret
mhi_pool_valid ENDP

mhi_header_valid PROC PRIVATE
 xor eax,eax
 cmp DWORD PTR [rbx],04F49484Dh
 jne mhi_hv_done
 cmp DWORD PTR [rbx+4],2
 jne mhi_hv_done
 cmp DWORD PTR [rbx+8],192
 jne mhi_hv_done
 lea r10,boom_mhn_intrinsic_owner_pool
 cmp QWORD PTR [rbx+40],r10
 jne mhi_hv_done
 lea r11,boom_mhn_intrinsic_records
 cmp QWORD PTR [rbx+32],r11
 jne mhi_hv_done
 mov ecx,DWORD PTR [r10+12]
 cmp DWORD PTR [rbx+24],ecx
 jne mhi_hv_done
 cmp DWORD PTR [rbx+28],1152
 jne mhi_hv_done
 mov rcx,QWORD PTR [r10+120]
 cmp QWORD PTR [rbx+48],rcx
 jne mhi_hv_done
 mov rcx,QWORD PTR [r10+128]
 cmp QWORD PTR [rbx+56],rcx
 jne mhi_hv_done
 cmp QWORD PTR [rbx+72],0
 je mhi_hv_done
 cmp DWORD PTR [rbx+92],0
 jne mhi_hv_done
 mov ecx,128
mhi_hv_reserved:
 cmp QWORD PTR [rbx+rcx],0
 jne mhi_hv_done
 add ecx,8
 cmp ecx,192
 jb mhi_hv_reserved
 mov eax,1
mhi_hv_done:
 ret
mhi_header_valid ENDP

PUBLIC boom_mhn_intrinsic_owner_open
boom_mhn_intrinsic_owner_open PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 push r13
 .pushreg r13
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rbx,rcx
 mov r13,rdx
 lea rax,boom_mhn_intrinsic_owner
 cmp rbx,rax
 jne mhi_open_bad_u
 call mhi_pool_valid
 test eax,eax
 jz mhi_open_bad_u
 lea rcx,[rbx+16]
 call AcquireSRWLockExclusive
 cmp DWORD PTR [rbx],0
 je mhi_open_cold
 call mhi_header_valid
 test eax,eax
 jz mhi_open_bad
 cmp DWORD PTR [rbx+12],1
 jne mhi_open_bad
 xor edi,edi
 jmp mhi_open_unlock
mhi_open_cold:
 xor ecx,ecx
mhi_open_header_zero:
 cmp ecx,16
 je mhi_open_header_next
 cmp QWORD PTR [rbx+rcx],0
 jne mhi_open_bad
mhi_open_header_next:
 add ecx,8
 cmp ecx,192
 jb mhi_open_header_zero
 lea rsi,boom_mhn_intrinsic_records
 mov ecx,147456
mhi_open_bank_zero:
 cmp QWORD PTR [rsi],0
 jne mhi_open_bad
 add rsi,8
 dec ecx
 jnz mhi_open_bank_zero
 mov rcx,QWORD PTR [r13+40]
 call boom_mhn_method_owner_enter
 test eax,eax
 jnz mhi_open_bad
 mov DWORD PTR [rbx],04F49484Dh
 mov DWORD PTR [rbx+4],2
 mov DWORD PTR [rbx+8],192
 mov eax,DWORD PTR [r13+12]
 mov DWORD PTR [rbx+24],eax
 mov DWORD PTR [rbx+28],1152
 mov rax,QWORD PTR [r13+24]
 mov QWORD PTR [rbx+32],rax
 mov QWORD PTR [rbx+40],r13
 mov rax,QWORD PTR [r13+120]
 mov QWORD PTR [rbx+48],rax
 mov rax,QWORD PTR [r13+128]
 mov QWORD PTR [rbx+56],rax
 mov QWORD PTR [rbx+72],1
 mov DWORD PTR [rbx+88],1
 mov DWORD PTR [rbx+12],1
 xor edi,edi
 jmp mhi_open_unlock
mhi_open_bad:
 mov edi,4
mhi_open_unlock:
 lea rcx,[rbx+16]
 call ReleaseSRWLockExclusive
 mov eax,edi
 jmp mhi_open_done
mhi_open_bad_u:
 mov eax,4
mhi_open_done:
 add rsp,40
 pop r13
 pop rdi
 pop rsi
 pop rbx
 ret
boom_mhn_intrinsic_owner_open ENDP

PUBLIC boom_mhn_intrinsic_owner_enter
boom_mhn_intrinsic_owner_enter PROC FRAME
 push rbx
 .pushreg rbx
 push rdi
 .pushreg rdi
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rbx,rcx
 lea rax,boom_mhn_intrinsic_owner
 cmp rbx,rax
 jne mhi_enter_bad_u
 lea rcx,[rbx+16]
 call AcquireSRWLockExclusive
 call mhi_header_valid
 test eax,eax
 jz mhi_enter_bad
 mov edi,2
 cmp DWORD PTR [rbx+12],1
 jne mhi_enter_unlock
 cmp DWORD PTR [rbx+88],1
 jne mhi_enter_bad
 mov rax,QWORD PTR [rbx+40]
 mov rax,QWORD PTR [rax+40]
 cmp DWORD PTR [rax+12],1
 jne mhi_enter_unlock
 cmp DWORD PTR [rbx+64],07FFFFFFFh
 jae mhi_enter_bad
 inc DWORD PTR [rbx+64]
 xor edi,edi
 jmp mhi_enter_unlock
mhi_enter_bad:
 mov edi,4
mhi_enter_unlock:
 lea rcx,[rbx+16]
 call ReleaseSRWLockExclusive
 mov eax,edi
 jmp mhi_enter_done
mhi_enter_bad_u:
 mov eax,4
mhi_enter_done:
 add rsp,40
 pop rdi
 pop rbx
 ret
boom_mhn_intrinsic_owner_enter ENDP

PUBLIC boom_mhn_intrinsic_owner_leave
boom_mhn_intrinsic_owner_leave PROC FRAME
 push rbx
 .pushreg rbx
 push rdi
 .pushreg rdi
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rbx,rcx
 lea rax,boom_mhn_intrinsic_owner
 cmp rbx,rax
 jne mhi_leave_bad_u
 lea rcx,[rbx+16]
 call AcquireSRWLockExclusive
 call mhi_header_valid
 test eax,eax
 jz mhi_leave_bad
 mov eax,DWORD PTR [rbx+12]
 dec eax
 cmp eax,1
 ja mhi_leave_bad
 cmp DWORD PTR [rbx+64],0
 je mhi_leave_bad
 dec DWORD PTR [rbx+64]
 xor edi,edi
 jmp mhi_leave_unlock
mhi_leave_bad:
 mov edi,4
mhi_leave_unlock:
 lea rcx,[rbx+16]
 call ReleaseSRWLockExclusive
 mov eax,edi
 jmp mhi_leave_done
mhi_leave_bad_u:
 mov eax,4
mhi_leave_done:
 add rsp,40
 pop rdi
 pop rbx
 ret
boom_mhn_intrinsic_owner_leave ENDP

; (BSGN RCX, MHIP192 RDX)->1 only for exact canonical, admitted signatures.
; Local canonical output is native IDs only, never managed references.
mhi_signature_valid PROC PRIVATE FRAME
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
 sub rsp,1216
 .allocstack 1216
 .endprolog
 mov rsi,rcx
 mov r13,rdx
 test rsi,rsi
 jz mhi_sig_no
 cmp DWORD PTR [rsi],04E475342h
 jne mhi_sig_no
 mov r12d,DWORD PTR [rsi+12]
 cmp DWORD PTR [rsi+16],6
 jne mhi_sig_legacy_min
 cmp DWORD PTR [rsi+4],2
 jne mhi_sig_no
 cmp r12d,64
 jb mhi_sig_no
 jmp mhi_sig_min_ready
mhi_sig_legacy_min:
 cmp r12d,68
 jb mhi_sig_no
mhi_sig_min_ready:
 cmp r12d,1084
 ja mhi_sig_no
 mov eax,DWORD PTR [rsi+20]
 cmp eax,DWORD PTR [r13+148]
 ja mhi_sig_no
 cmp DWORD PTR [rsi+16],6
 jne mhi_sig_arity_ready
 cmp eax,31
 ja mhi_sig_no
mhi_sig_arity_ready:
 lea ecx,[rax*4+64]
 cmp ecx,r12d
 jne mhi_sig_no
 mov DWORD PTR [rsp+32],04E495342h
 mov DWORD PTR [rsp+36],1
 mov DWORD PTR [rsp+40],64
 mov ecx,DWORD PTR [rsi+16]
 mov DWORD PTR [rsp+44],ecx
 mov DWORD PTR [rsp+48],eax
 shl rax,2
 mov QWORD PTR [rsp+80],rax
 mov eax,DWORD PTR [rsi+28]
 mov DWORD PTR [rsp+52],eax
 mov rax,QWORD PTR [r13+120]
 mov QWORD PTR [rsp+56],rax
 mov rax,QWORD PTR [r13+128]
 mov QWORD PTR [rsp+64],rax
 lea rax,[rsi+64]
 mov QWORD PTR [rsp+72],rax
 mov QWORD PTR [rsp+88],0
 mov rcx,QWORD PTR [r13+32]
 lea rdx,[rsp+32]
 lea r8,[rsp+96]
 mov r9d,1088
 cmp DWORD PTR [rsi+16],6
 jne mhi_sig_legacy_basic
 mov DWORD PTR [rsp+36],2
 call boom_mhn_basic_signature_invoke_basic
 jmp mhi_sig_basic_done
mhi_sig_legacy_basic:
 call boom_mhn_basic_signature
mhi_sig_basic_done:
 test eax,eax
 jnz mhi_sig_no
 mov rbx,rsi
 lea rdi,[rsp+96]
 mov ecx,r12d
 repe cmpsb
 jne mhi_sig_no
 cmp DWORD PTR [rbx+16],6
 je mhi_sig_basic_accepted
 mov rcx,QWORD PTR [r13+32]
 mov rdx,rbx
 call boom_mhn_intrinsic_dispatch_shape
 test eax,eax
 jnz mhi_sig_no
mhi_sig_basic_accepted:
 mov eax,1
 jmp mhi_sig_done
mhi_sig_no:
 xor eax,eax
mhi_sig_done:
 add rsp,1216
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
mhi_signature_valid ENDP

; RBX owner, R13 pool; own lock held. Validate token and managed container.
mhi_root_array_locked PROC PRIVATE FRAME
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 push r12
 .pushreg r12
 sub rsp,32
 .allocstack 32
 .endprolog
 cmp DWORD PTR [rbx+80],2
 jne mhi_array_no
 cmp DWORD PTR [rbx+100],0
 jne mhi_array_no
 cmp QWORD PTR [rbx+120],0
 jne mhi_array_no
 mov esi,DWORD PTR [rbx+96]
 cmp esi,4096
 jae mhi_array_no
 mov r10,QWORD PTR [r13+40]
 cmp DWORD PTR [r10+72],0
 je mhi_array_no
 cmp DWORD PTR [r10+80],0
 je mhi_array_no
 mov eax,DWORD PTR [r10+12]
 dec eax
 cmp eax,1
 ja mhi_array_no
 mov r11,rsi
 shl r11,7
 add r11,QWORD PTR [r10+32]
 cmp DWORD PTR [r11],1
 jne mhi_array_no
 cmp DWORD PTR [r11+4],2
 jne mhi_array_no
 mov rax,QWORD PTR [rbx+104]
 test rax,rax
 jz mhi_array_no
 cmp QWORD PTR [r11+8],rax
 jne mhi_array_no
 mov rax,QWORD PTR [r13+120]
 cmp QWORD PTR [r11+32],rax
 jne mhi_array_no
 lea eax,[rsi*2]
 cmp DWORD PTR [r11+64],eax
 jne mhi_array_no
 inc eax
 cmp DWORD PTR [r11+68],eax
 jne mhi_array_no
 shl rsi,4
 add rsi,QWORD PTR [r10+40]
 cmp QWORD PTR [rbx+112],rsi
 jne mhi_array_no
 cmp QWORD PTR [rsi+8],0
 jne mhi_array_no
 mov rdi,QWORD PTR [rsi]
 test rdi,rdi
 jz mhi_array_no
 mov rax,QWORD PTR [r13+64]
 mov r12,QWORD PTR [rax]
 test r12,r12
 jz mhi_array_no
 mov rcx,r12
 mov rdx,rdi
 call boom_heap_contains
 test eax,eax
 jz mhi_array_no
 mov rax,QWORD PTR [r13+96]
 cmp QWORD PTR [rdi-8],rax
 jne mhi_array_no
 mov ecx,DWORD PTR [rbx+24]
 shl ecx,1
 cmp DWORD PTR [rdi-20],ecx
 jne mhi_array_no
 shl rcx,3
 cmp QWORD PTR [rdi-16],rcx
 jne mhi_array_no
 mov rax,rdi
 jmp mhi_array_done
mhi_array_no:
 xor eax,eax
mhi_array_done:
 add rsp,32
 pop r12
 pop rdi
 pop rsi
 ret
mhi_root_array_locked ENDP

; (fresh normal RMN RCX, canonical holder mirror RDX), R13 pool ->1/0.
; Uses a private native Context32; no Java callback or allocation.
mhi_objects_valid PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,64
 .allocstack 64
 .endprolog
 mov rsi,rcx
 mov rdi,rdx
 mov rax,QWORD PTR [r13+64]
 mov rbx,QWORD PTR [rax]
 test rbx,rbx
 jz mhi_objects_no
 mov rcx,rbx
 mov rdx,rsi
 call boom_heap_contains
 test eax,eax
 jz mhi_objects_no
 xor eax,eax
 mov QWORD PTR [rsp+32],rax
 mov QWORD PTR [rsp+40],rax
 mov QWORD PTR [rsp+48],rax
 mov QWORD PTR [rsp+56],rax
 mov rcx,rsi
 mov rdx,QWORD PTR [r13+88]
 lea r8,[rsp+32]
 call boom_object_check
 test rax,rax
 jz mhi_objects_no
 lea rcx,[rsp+32]
 mov rdx,QWORD PTR [r13+72]
 mov r8,rdi
 call boom_java_class_typeid
 cmp DWORD PTR [rsp+32],0
 jne mhi_objects_no
 cmp eax,DWORD PTR [r13+112]
 jne mhi_objects_no
 mov eax,1
 jmp mhi_objects_done
mhi_objects_no:
 xor eax,eax
mhi_objects_done:
 add rsp,64
 pop rdi
 pop rsi
 pop rbx
 ret
mhi_objects_valid ENDP

PUBLIC boom_mhn_intrinsic_owner_ensure_roots
boom_mhn_intrinsic_owner_ensure_roots PROC FRAME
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
 mov rsi,rcx
 mov rbx,rdx
 test rsi,rsi
 jz mhi_ensure_bad_u
 cmp DWORD PTR [rsi],0
 jne mhi_ensure_pending
 cmp QWORD PTR [rsi+16],0
 jne mhi_ensure_pending
 lea rax,boom_mhn_intrinsic_owner
 cmp rbx,rax
 jne mhi_ensure_bad_u
 lea r13,boom_mhn_intrinsic_owner_pool
mhi_ensure_retry:
 lea rcx,[rbx+16]
 call AcquireSRWLockExclusive
 call mhi_header_valid
 test eax,eax
 jz mhi_ensure_bad
 cmp DWORD PTR [rbx+64],0
 je mhi_ensure_bad
 mov eax,DWORD PTR [rbx+12]
 dec eax
 cmp eax,1
 ja mhi_ensure_bad
 cmp DWORD PTR [rbx+80],2
 je mhi_ensure_ready
 cmp DWORD PTR [rbx+80],1
 je mhi_ensure_wait
 cmp DWORD PTR [rbx+80],0
 jne mhi_ensure_bad
 mov rcx,QWORD PTR [r13+40]
 lea rdx,[rbx+96]
 call boom_mhn_method_scratch_acquire
 test eax,eax
 jnz mhi_ensure_acquire_failed
 mov DWORD PTR [rbx+80],1
 lea rcx,[rbx+16]
 call ReleaseSRWLockExclusive
 mov rax,QWORD PTR [r13+64]
 mov rcx,QWORD PTR [rax]
 mov eax,DWORD PTR [rbx+24]
 shl eax,1
 mov QWORD PTR [rsp+40],rax
 lea rdx,[rsp+40]
 mov r8,QWORD PTR [r13+96]
 mov r9d,1
 mov QWORD PTR [rsp+32],rsi
 call boom_typed_multi_new
 mov r12,rax
 test rax,rax
 jz mhi_ensure_allocation_failed
 cmp DWORD PTR [rsi],0
 jne mhi_ensure_allocation_failed
 mov rcx,QWORD PTR [r13+40]
 lea rdx,[rbx+96]
 mov r8,r12
 xor r9d,r9d
 call boom_mhn_method_scratch_set
 test eax,eax
 jnz mhi_ensure_set_failed
 lea rcx,[rbx+16]
 call AcquireSRWLockExclusive
 mov DWORD PTR [rbx+80],2
 xor edi,edi
 jmp mhi_ensure_finish
mhi_ensure_allocation_failed:
 mov edi,3
 jmp mhi_ensure_release_failed_root
mhi_ensure_set_failed:
 mov edi,4
mhi_ensure_release_failed_root:
 mov rcx,QWORD PTR [r13+40]
 lea rdx,[rbx+96]
 call boom_mhn_method_scratch_release
 mov r12d,eax
 lea rcx,[rbx+16]
 call AcquireSRWLockExclusive
 test r12d,r12d
 jnz mhi_ensure_retained_failure
 mov DWORD PTR [rbx+80],0
 mov DWORD PTR [rbx+84],edi
 jmp mhi_ensure_finish
mhi_ensure_retained_failure:
 mov DWORD PTR [rbx+80],3
 mov DWORD PTR [rbx+84],4
 mov edi,4
mhi_ensure_finish:
 lea rcx,[rbx+16]
 call ReleaseSRWLockExclusive
 lea rcx,[rbx+80]
 call WakeByAddressAll
 mov eax,edi
 jmp mhi_ensure_done
mhi_ensure_wait:
 lea rcx,[rbx+16]
 call ReleaseSRWLockExclusive
 mov DWORD PTR [rsp+48],1
 lea rcx,[rbx+80]
 lea rdx,[rsp+48]
 mov r8d,4
 mov r9d,0FFFFFFFFh
 call WaitOnAddress
 test eax,eax
 jnz mhi_ensure_retry
 mov eax,4
 jmp mhi_ensure_done
mhi_ensure_ready:
 call mhi_root_array_locked
 test rax,rax
 jz mhi_ensure_bad
 xor edi,edi
 jmp mhi_ensure_unlock
mhi_ensure_acquire_failed:
 mov edi,eax
 jmp mhi_ensure_unlock
mhi_ensure_bad:
 mov edi,4
mhi_ensure_unlock:
 lea rcx,[rbx+16]
 call ReleaseSRWLockExclusive
 mov eax,edi
 jmp mhi_ensure_done
mhi_ensure_pending:
 mov eax,5
 jmp mhi_ensure_done
mhi_ensure_bad_u:
 mov eax,4
mhi_ensure_done:
 add rsp,64
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_mhn_intrinsic_owner_ensure_roots ENDP

; (record RCX,index RDX,array R8), RBX/R13 fixed. Own lock held.
mhi_record_valid_locked PROC PRIVATE FRAME
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 push r12
 .pushreg r12
 push r14
 .pushreg r14
 push r15
 .pushreg r15
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rsi,rcx
 mov r14,rdx
 mov r15,r8
 cmp DWORD PTR [rsi],2
 jne mhi_record_no
 mov eax,DWORD PTR [rsi+4]
 cmp eax,2
 je mhi_record_kind
 cmp eax,3
 je mhi_record_kind
 cmp eax,6
 jne mhi_record_no
mhi_record_kind:
 dec eax
 shl rax,4
 add rax,QWORD PTR [r13+104]
 mov rdi,rax
 mov rax,QWORD PTR [rsi+8]
 test rax,rax
 jz mhi_record_no
 cmp rax,QWORD PTR [rbx+72]
 jae mhi_record_no
 cmp DWORD PTR [rsi+20],0
 jne mhi_record_no
 mov rax,QWORD PTR [r13+120]
 cmp QWORD PTR [rsi+24],rax
 jne mhi_record_no
 mov rax,QWORD PTR [r13+128]
 cmp QWORD PTR [rsi+32],rax
 jne mhi_record_no
 mov rax,QWORD PTR [rdi+8]
 test rax,rax
 jz mhi_record_no
 cmp QWORD PTR [rsi+40],rax
 jne mhi_record_no
 mov eax,DWORD PTR [rdi+4]
 cmp DWORD PTR [rsi+48],eax
 jne mhi_record_no
 mov eax,01118h
 cmp DWORD PTR [rsi+4],6
 jne mhi_record_mods_ready
 mov eax,01110h
mhi_record_mods_ready:
 cmp DWORD PTR [rsi+52],eax
 jne mhi_record_no
 mov eax,DWORD PTR [r13+112]
 cmp DWORD PTR [rsi+56],eax
 jne mhi_record_no
 cmp DWORD PTR [rsi+60],0
 jne mhi_record_no
 mov r12d,DWORD PTR [rsi+16]
 mov eax,68
 cmp DWORD PTR [rsi+4],6
 jne mhi_record_min_ready
 mov eax,64
mhi_record_min_ready:
 cmp r12d,eax
 jb mhi_record_no
 cmp r12d,1084
 ja mhi_record_no
 cmp DWORD PTR [rsi+76],r12d
 jne mhi_record_no
 mov eax,DWORD PTR [rsi+4]
 cmp DWORD PTR [rsi+80],eax
 jne mhi_record_no
 lea rcx,[rsi+64]
 mov rdx,r13
 call mhi_signature_valid
 test eax,eax
 jz mhi_record_no
 lea ecx,[r12+64]
mhi_record_tail:
 cmp ecx,1152
 jae mhi_record_roots
 cmp DWORD PTR [rsi+rcx],0
 jne mhi_record_no
 add ecx,4
 jmp mhi_record_tail
mhi_record_roots:
 shl r14,4
 mov rcx,QWORD PTR [r15+r14]
 mov rdx,QWORD PTR [r15+r14+8]
 call mhi_objects_valid
 test eax,eax
 jz mhi_record_no
 mov eax,1
 jmp mhi_record_done
mhi_record_no:
 xor eax,eax
mhi_record_done:
 add rsp,32
 pop r15
 pop r14
 pop r12
 pop rdi
 pop rsi
 ret
mhi_record_valid_locked ENDP

PUBLIC boom_mhn_intrinsic_owner_intern
boom_mhn_intrinsic_owner_intern PROC FRAME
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
 sub rsp,64
 .allocstack 64
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 lea rax,boom_mhn_intrinsic_owner
 cmp rbx,rax
 jne mhi_intern_bad_u
 test rsi,rsi
 jz mhi_intern_bad_u
 test sil,7
 jnz mhi_intern_bad_u
 mov rax,rsi
 add rax,64
 jc mhi_intern_bad_u
 ; Commit output must not overwrite native owner/bank/pool or signature.
 cmp rsi,rbx
 jae mhi_intern_alias_header_upper
 cmp rax,rbx
 ja mhi_intern_bad_u
 jmp mhi_intern_alias_bank
mhi_intern_alias_header_upper:
 lea rdx,[rbx+192]
 cmp rsi,rdx
 jb mhi_intern_bad_u
mhi_intern_alias_bank:
 lea rdx,boom_mhn_intrinsic_records
 cmp rsi,rdx
 jae mhi_intern_alias_bank_upper
 cmp rax,rdx
 ja mhi_intern_bad_u
 jmp mhi_intern_alias_pool
mhi_intern_alias_bank_upper:
 add rdx,1179648
 cmp rsi,rdx
 jb mhi_intern_bad_u
mhi_intern_alias_pool:
 lea r13,boom_mhn_intrinsic_owner_pool
 cmp rsi,r13
 jae mhi_intern_alias_pool_upper
 cmp rax,r13
 ja mhi_intern_bad_u
 jmp mhi_intern_commit_fields
mhi_intern_alias_pool_upper:
 lea rdx,[r13+192]
 cmp rsi,rdx
 jb mhi_intern_bad_u
mhi_intern_commit_fields:
 cmp QWORD PTR [rsi+32],0
 jne mhi_intern_bad_u
 cmp QWORD PTR [rsi+40],0
 jne mhi_intern_bad_u
 mov rax,QWORD PTR [rsi+48]
 or rax,QWORD PTR [rsi+56]
 jnz mhi_intern_bad_u
 mov eax,DWORD PTR [r13+112]
 cmp DWORD PTR [rsi+28],eax
 jne mhi_intern_bad_u
 mov rcx,QWORD PTR [rsi]
 mov rdx,r13
 call mhi_signature_valid
 test eax,eax
 jz mhi_intern_shape_u
 mov r10,QWORD PTR [rsi]
 mov eax,DWORD PTR [r10+12]
 add rax,r10
 jc mhi_intern_bad_u
 lea rdx,[rsi+64]
 cmp rsi,rax
 jae mhi_intern_no_sig_alias
 cmp r10,rdx
 jb mhi_intern_bad_u
mhi_intern_no_sig_alias:
 mov eax,DWORD PTR [r10+16]
 dec eax
 shl rax,4
 add rax,QWORD PTR [r13+104]
 cmp QWORD PTR [rax+8],0
 je mhi_intern_shape_u
 mov ecx,DWORD PTR [rsi+24]
 cmp ecx,DWORD PTR [rax+4]
 jne mhi_intern_bad_u
 mov rcx,QWORD PTR [rsi+16]
 mov rdx,QWORD PTR [rsi+8]
 call mhi_objects_valid
 test eax,eax
 jz mhi_intern_bad_u
 lea rcx,[rbx+16]
 call AcquireSRWLockExclusive
 call mhi_header_valid
 test eax,eax
 jz mhi_intern_bad
 mov edi,2
 mov eax,DWORD PTR [rbx+12]
 dec eax
 cmp eax,1
 ja mhi_intern_unlock
 cmp DWORD PTR [rbx+64],0
 je mhi_intern_bad
 call mhi_root_array_locked
 test rax,rax
 jz mhi_intern_bad
 mov QWORD PTR [rsp+32],rax
 mov r14,-1
 xor r15d,r15d
mhi_intern_scan:
 imul r12,r15,1152
 add r12,QWORD PTR [rbx+32]
 cmp DWORD PTR [r12],0
 je mhi_intern_free
 mov rcx,r12
 mov rdx,r15
 mov r8,QWORD PTR [rsp+32]
 call mhi_record_valid_locked
 test eax,eax
 jz mhi_intern_bad
 mov r10,QWORD PTR [rsi]
 mov ecx,DWORD PTR [r10+12]
 cmp DWORD PTR [r12+16],ecx
 jne mhi_intern_next
 xor edx,edx
mhi_intern_key:
 mov eax,DWORD PTR [r12+rdx+64]
 cmp eax,DWORD PTR [r10+rdx]
 jne mhi_intern_next
 add edx,4
 cmp edx,ecx
 jb mhi_intern_key
 mov r10,QWORD PTR [rsp+32]
 mov rax,r15
 shl rax,4
 mov rdx,QWORD PTR [r10+rax+8]
 cmp rdx,QWORD PTR [rsi+8]
 jne mhi_intern_bad
 mov rax,QWORD PTR [r10+rax]
 mov QWORD PTR [rsi+32],rax
 mov QWORD PTR [rsi+40],r12
 xor edi,edi
 jmp mhi_intern_unlock
mhi_intern_free:
 cmp r14,-1
 jne mhi_intern_next
 mov r14,r15
mhi_intern_next:
 inc r15d
 cmp r15d,DWORD PTR [rbx+24]
 jb mhi_intern_scan
 mov edi,3
 cmp r14,-1
 je mhi_intern_unlock
 imul r12,r14,1152
 add r12,QWORD PTR [rbx+32]
 xor ecx,ecx
mhi_intern_free_zero:
 cmp QWORD PTR [r12+rcx],0
 jne mhi_intern_bad
 add ecx,8
 cmp ecx,1152
 jb mhi_intern_free_zero
 mov r10,QWORD PTR [rsp+32]
 mov rax,r14
 shl rax,4
 cmp QWORD PTR [r10+rax],0
 jne mhi_intern_bad
 cmp QWORD PTR [r10+rax+8],0
 jne mhi_intern_bad
 mov rax,QWORD PTR [rbx+72]
 test rax,rax
 jz mhi_intern_bad
 cmp rax,-1
 je mhi_intern_bad
 mov QWORD PTR [r12+8],rax
 inc QWORD PTR [rbx+72]
 mov r10,QWORD PTR [rsi]
 mov eax,DWORD PTR [r10+16]
 mov DWORD PTR [r12+4],eax
 dec eax
 shl rax,4
 add rax,QWORD PTR [r13+104]
 mov rax,QWORD PTR [rax+8]
 mov QWORD PTR [r12+40],rax
 mov eax,DWORD PTR [r10+12]
 mov DWORD PTR [r12+16],eax
 mov rax,QWORD PTR [r13+120]
 mov QWORD PTR [r12+24],rax
 mov rax,QWORD PTR [r13+128]
 mov QWORD PTR [r12+32],rax
 mov eax,DWORD PTR [rsi+24]
 mov DWORD PTR [r12+48],eax
 mov eax,01118h
 cmp DWORD PTR [r12+4],6
 jne mhi_intern_mods_ready
 mov eax,01110h
mhi_intern_mods_ready:
 mov DWORD PTR [r12+52],eax
 mov eax,DWORD PTR [r13+112]
 mov DWORD PTR [r12+56],eax
 mov QWORD PTR [rsp+48],rsi
 mov ecx,DWORD PTR [r12+16]
 mov rsi,r10
 lea rdi,[r12+64]
 rep movsb
 mov rsi,QWORD PTR [rsp+48]
 mov r10,QWORD PTR [rsp+32]
 shl r14,4
 mov rax,QWORD PTR [rsi+16]
 mov QWORD PTR [r10+r14],rax
 mov rdx,QWORD PTR [rsi+8]
 mov QWORD PTR [r10+r14+8],rdx
 mov DWORD PTR [r12],2
 inc DWORD PTR [rbx+68]
 mov QWORD PTR [rsi+32],rax
 mov QWORD PTR [rsi+40],r12
 xor edi,edi
 jmp mhi_intern_unlock
mhi_intern_bad:
 mov edi,4
mhi_intern_unlock:
 lea rcx,[rbx+16]
 call ReleaseSRWLockExclusive
 mov eax,edi
 jmp mhi_intern_done
mhi_intern_bad_u:
 mov eax,4
 jmp mhi_intern_done
mhi_intern_shape_u:
 mov eax,6
mhi_intern_done:
 add rsp,64
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_mhn_intrinsic_owner_intern ENDP

PUBLIC boom_mhn_intrinsic_owner_find
boom_mhn_intrinsic_owner_find PROC FRAME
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
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 xor edi,edi
 lea rax,boom_mhn_intrinsic_owner
 cmp rbx,rax
 jne mhi_find_done
 test rsi,rsi
 jz mhi_find_done
 lea r13,boom_mhn_intrinsic_owner_pool
 lea rcx,[rbx+16]
 call AcquireSRWLockExclusive
 call mhi_header_valid
 test eax,eax
 jz mhi_find_unlock
 cmp DWORD PTR [rbx+64],0
 je mhi_find_unlock
 mov eax,DWORD PTR [rbx+12]
 dec eax
 cmp eax,1
 ja mhi_find_unlock
 call mhi_root_array_locked
 test rax,rax
 jz mhi_find_unlock
 mov r14,rax
 xor r15d,r15d
mhi_find_scan:
 mov rax,r15
 shl rax,4
 cmp QWORD PTR [r14+rax],rsi
 jne mhi_find_next
 imul r12,r15,1152
 add r12,QWORD PTR [rbx+32]
 mov rcx,r12
 mov rdx,r15
 mov r8,r14
 call mhi_record_valid_locked
 test eax,eax
 jz mhi_find_unlock
 mov rdi,r12
 jmp mhi_find_unlock
mhi_find_next:
 inc r15d
 cmp r15d,DWORD PTR [rbx+24]
 jb mhi_find_scan
mhi_find_unlock:
 lea rcx,[rbx+16]
 call ReleaseSRWLockExclusive
mhi_find_done:
 mov rax,rdi
 add rsp,32
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_mhn_intrinsic_owner_find ENDP

PUBLIC boom_mhn_intrinsic_owner_validate_record
boom_mhn_intrinsic_owner_validate_record PROC FRAME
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
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 xor edi,edi
 lea rax,boom_mhn_intrinsic_owner
 cmp rbx,rax
 jne mhi_validate_done
 lea r13,boom_mhn_intrinsic_owner_pool
 lea rcx,[rbx+16]
 call AcquireSRWLockExclusive
 call mhi_header_valid
 test eax,eax
 jz mhi_validate_unlock
 cmp DWORD PTR [rbx+64],0
 je mhi_validate_unlock
 mov eax,DWORD PTR [rbx+12]
 dec eax
 cmp eax,1
 ja mhi_validate_unlock
 mov rax,rsi
 sub rax,QWORD PTR [rbx+32]
 jc mhi_validate_unlock
 xor edx,edx
 mov ecx,1152
 div rcx
 test rdx,rdx
 jnz mhi_validate_unlock
 mov ecx,DWORD PTR [rbx+24]
 cmp rax,rcx
 jae mhi_validate_unlock
 mov r12,rax
 call mhi_root_array_locked
 test rax,rax
 jz mhi_validate_unlock
 mov r8,rax
 mov rcx,rsi
 mov rdx,r12
 call mhi_record_valid_locked
 test eax,eax
 jz mhi_validate_unlock
 mov rdi,rsi
mhi_validate_unlock:
 lea rcx,[rbx+16]
 call ReleaseSRWLockExclusive
mhi_validate_done:
 mov rax,rdi
 add rsp,32
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_mhn_intrinsic_owner_validate_record ENDP

PUBLIC boom_mhn_intrinsic_owner_close
boom_mhn_intrinsic_owner_close PROC FRAME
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
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 lea rax,boom_mhn_intrinsic_owner
 cmp rbx,rax
 jne mhi_close_bad_u
 lea r13,boom_mhn_intrinsic_owner_pool
 lea rcx,[rbx+16]
 call AcquireSRWLockExclusive
 cmp DWORD PTR [rbx],0
 je mhi_close_cold
 call mhi_header_valid
 test eax,eax
 jz mhi_close_bad
 cmp DWORD PTR [rbx+12],3
 je mhi_close_ok
 mov DWORD PTR [rbx+12],2
 mov edi,2
 cmp DWORD PTR [rbx+64],0
 jne mhi_close_unlock
 cmp DWORD PTR [rbx+80],1
 je mhi_close_unlock
 cmp DWORD PTR [rbx+88],1
 jne mhi_close_bad
 mov rax,QWORD PTR [r13+40]
 cmp DWORD PTR [rax+72],1
 jne mhi_close_unlock
 xor r14d,r14d
 cmp DWORD PTR [rbx+80],2
 jne mhi_close_no_array
 call mhi_root_array_locked
 test rax,rax
 jz mhi_close_bad
 mov r14,rax
 jmp mhi_close_preflight_begin
mhi_close_no_array:
 cmp DWORD PTR [rbx+68],0
 jne mhi_close_bad
 cmp DWORD PTR [rbx+80],3
 je mhi_close_preflight_begin
 cmp DWORD PTR [rbx+80],0
 jne mhi_close_bad
 mov rax,QWORD PTR [rbx+96]
 or rax,QWORD PTR [rbx+104]
 or rax,QWORD PTR [rbx+112]
 or rax,QWORD PTR [rbx+120]
 jnz mhi_close_bad
mhi_close_preflight_begin:
 xor r12d,r12d
 xor r15d,r15d
 mov rsi,QWORD PTR [rbx+32]
mhi_close_preflight:
 cmp DWORD PTR [rsi],0
 je mhi_close_free
 test r14,r14
 jz mhi_close_bad
 mov rcx,rsi
 mov rdx,r12
 mov r8,r14
 call mhi_record_valid_locked
 test eax,eax
 jz mhi_close_bad
 inc r15d
 jmp mhi_close_next
mhi_close_free:
 xor ecx,ecx
mhi_close_free_zero:
 cmp QWORD PTR [rsi+rcx],0
 jne mhi_close_bad
 add ecx,8
 cmp ecx,1152
 jb mhi_close_free_zero
 test r14,r14
 jz mhi_close_next
 mov rax,r12
 shl rax,4
 mov rdx,QWORD PTR [r14+rax]
 or rdx,QWORD PTR [r14+rax+8]
 jnz mhi_close_bad
mhi_close_next:
 add rsi,1152
 inc r12d
 cmp r12d,DWORD PTR [rbx+24]
 jb mhi_close_preflight
 cmp r15d,DWORD PTR [rbx+68]
 jne mhi_close_bad
 cmp DWORD PTR [rbx+80],0
 je mhi_close_root_released
 mov rcx,QWORD PTR [r13+40]
 lea rdx,[rbx+96]
 call boom_mhn_method_scratch_release
 test eax,eax
 jnz mhi_close_bad
mhi_close_root_released:
 ; No collection or callback occurs after releasing the container root.
 test r14,r14
 jz mhi_close_zero_bank
 xor eax,eax
 mov rdi,r14
 mov ecx,DWORD PTR [rbx+24]
 shl ecx,1
 rep stosq
mhi_close_zero_bank:
 xor eax,eax
 mov rdi,QWORD PTR [rbx+32]
 imul ecx,DWORD PTR [rbx+24],144
 rep stosq
 mov DWORD PTR [rbx+68],0
 mov DWORD PTR [rbx+80],0
 mov rcx,QWORD PTR [r13+40]
 call boom_mhn_method_owner_leave
 test eax,eax
 jnz mhi_close_final_failed
 mov DWORD PTR [rbx+88],0
 mov DWORD PTR [rbx+84],0
 mov DWORD PTR [rbx+12],3
 jmp mhi_close_ok
mhi_close_final_failed:
 mov DWORD PTR [rbx+12],4
 jmp mhi_close_bad
mhi_close_cold:
 xor ecx,ecx
mhi_close_cold_header:
 cmp ecx,16
 je mhi_close_cold_next
 cmp QWORD PTR [rbx+rcx],0
 jne mhi_close_bad
mhi_close_cold_next:
 add ecx,8
 cmp ecx,192
 jb mhi_close_cold_header
 lea rsi,boom_mhn_intrinsic_records
 mov ecx,147456
mhi_close_cold_bank:
 cmp QWORD PTR [rsi],0
 jne mhi_close_bad
 add rsi,8
 dec ecx
 jnz mhi_close_cold_bank
mhi_close_ok:
 xor edi,edi
 jmp mhi_close_unlock
mhi_close_bad:
 mov edi,4
 cmp DWORD PTR [rbx],04F49484Dh
 jne mhi_close_unlock
 mov DWORD PTR [rbx+84],4
mhi_close_unlock:
 lea rcx,[rbx+16]
 call ReleaseSRWLockExclusive
 mov eax,edi
 jmp mhi_close_done
mhi_close_bad_u:
 mov eax,4
mhi_close_done:
 add rsp,32
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_mhn_intrinsic_owner_close ENDP
