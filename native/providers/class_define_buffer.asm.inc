; Original ClassLoader.defineClass2, operation0, Context32 + argv64[7].
; Pool128/1 is immutable Source data. Concrete BufferRow32 offsets are joined
; to original Class declarations, normal layouts, TYPE, UFMP and field maps.
; No raw source byte is read before a real JIMAGE or NativeOwner lease exists.
; Register the complete 512-cell root bank before enabling this service.
; Drain after all Java users, before closing either actual native owner.
EXTERN boom_heap_contains:PROC
EXTERN boom_runtime_row:PROC
EXTERN boom_array_new:PROC
EXTERN boom_jimage_owned_copy_to_bytes:PROC
EXTERN boom_native_memory_span_acquire:PROC
EXTERN boom_native_memory_span_release:PROC
EXTERN boom_class_define_builtin:PROC

.const
cdbuf_oop_offsets BYTE 0,8,16,40,48
.code

; RDX Pool128 -> EAX1/0. Trusted Source pointers, no Java/owner mutation.
cdbuf_pool_valid PROC PRIVATE
 test rdx,rdx
 jz cdbuf_p_bad
 test dl,7
 jnz cdbuf_p_bad
 cmp DWORD PTR [rdx],046425544h
 jne cdbuf_p_bad
 cmp DWORD PTR [rdx+4],1
 jne cdbuf_p_bad
 cmp DWORD PTR [rdx+8],128
 jne cdbuf_p_bad
 cmp DWORD PTR [rdx+12],2
 jne cdbuf_p_bad
 mov r10d,16
cdbuf_p_pointers:
 mov r11,QWORD PTR [rdx+r10]
 test r11,r11
 jz cdbuf_p_bad
 test r11b,7
 jnz cdbuf_p_bad
 add r10d,8
 cmp r10d,80
 jb cdbuf_p_pointers
 cmp DWORD PTR [rdx+80],64
 jne cdbuf_p_bad
 cmp DWORD PTR [rdx+84],512
 jne cdbuf_p_bad
 cmp DWORD PTR [rdx+88],128
 jne cdbuf_p_bad
 cmp DWORD PTR [rdx+92],64
 jne cdbuf_p_bad
 cmp DWORD PTR [rdx+96],264
 jne cdbuf_p_bad
 cmp DWORD PTR [rdx+100],07FFFFFFFh
 jne cdbuf_p_bad
 cmp QWORD PTR [rdx+104],0
 jne cdbuf_p_bad
 cmp QWORD PTR [rdx+112],0
 jne cdbuf_p_bad
 cmp QWORD PTR [rdx+120],0
 jne cdbuf_p_bad
 mov r10,QWORD PTR [rdx+32]
 cmp DWORD PTR [r10],044464243h
 jne cdbuf_p_bad
 cmp DWORD PTR [r10+4],1
 jne cdbuf_p_bad
 cmp DWORD PTR [r10+8],192
 jne cdbuf_p_bad
 mov r11,QWORD PTR [rdx+16]
 cmp QWORD PTR [r10+96],r11
 jne cdbuf_p_bad
 mov eax,1
 ret
cdbuf_p_bad:
 xor eax,eax
 ret
cdbuf_pool_valid ENDP

; RCX immutable BufferRow32 -> EAX1/0. No Buffer payload is read here.
cdbuf_row_valid PROC PRIVATE
 mov edx,DWORD PTR [rcx+4]
 test edx,edx
 js cdbuf_r_bad
 mov r8d,DWORD PTR [rcx+8]
 shl r8,3
 cmp r8,rdx
 ja cdbuf_r_bad
 cmp DWORD PTR [rcx+28],0
 jne cdbuf_r_bad
 mov eax,DWORD PTR [rcx+12]
 test al,7
 jnz cdbuf_r_bad
 cmp rax,r8
 jb cdbuf_r_bad
 add rax,8
 cmp rax,rdx
 ja cdbuf_r_bad
 mov r9d,16
cdbuf_r_ints:
 mov eax,DWORD PTR [rcx+r9]
 test al,3
 jnz cdbuf_r_bad
 cmp rax,r8
 jb cdbuf_r_bad
 add rax,4
 cmp rax,rdx
 ja cdbuf_r_bad
 add r9d,4
 cmp r9d,28
 jb cdbuf_r_ints
 mov eax,1
 ret
cdbuf_r_bad:
 xor eax,eax
 ret
cdbuf_row_valid ENDP

; RCX Context32, EDX kind. Preserve the first kind/pending and UID/PC/depth.
cdbuf_error PROC PRIVATE
 cmp DWORD PTR [rcx],0
 jne cdbuf_e_done
 cmp QWORD PTR [rcx+16],0
 jne cdbuf_e_done
 mov DWORD PTR [rcx],edx
cdbuf_e_done:
 xor eax,eax
 ret
cdbuf_error ENDP

; Slots128: phase0D/reserved4D, roots8Q, Context16Q, result24Q,
; source32Q, bytes40Q, reserved48/56Q, persistent borrowed Span64 at64.
; phase0 free,1 active,2 release pending,3 corrupt/quarantined.
PUBLIC boom_class_define_buffer
boom_class_define_buffer PROC FRAME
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
 sub rsp,136
 .allocstack 136
 .endprolog
 mov rbx,rcx
 mov r12,rdx
 mov r13,r8
 xor r14d,r14d
 xor r15d,r15d
 test rbx,rbx
 jz cdbuf_return_zero
 cmp DWORD PTR [rbx],0
 jne cdbuf_return_zero
 cmp QWORD PTR [rbx+16],0
 jne cdbuf_return_zero
 test r9d,r9d
 jnz cdbuf_gate_bad
 test r12,r12
 jz cdbuf_gate_bad
 test r12b,7
 jnz cdbuf_gate_bad
 mov rdx,r13
 call cdbuf_pool_valid
 test eax,eax
 jz cdbuf_gate_bad
 mov rax,QWORD PTR [r13+16]
 mov rsi,QWORD PTR [rax]
 test rsi,rsi
 jz cdbuf_gate_gap
 mov r10,QWORD PTR [r13+72]
 xor r8d,r8d
cdbuf_claim:
 xor eax,eax
 mov edx,1
 lock cmpxchg DWORD PTR [r10],edx
 jz cdbuf_claimed
 add r10,128
 inc r8d
 cmp r8d,64
 jb cdbuf_claim
 jmp cdbuf_gate_gap
cdbuf_claimed:
 mov r14,r10
 mov eax,r8d
 shl rax,6
 mov r15,QWORD PTR [r13+64]
 add r15,rax
 cmp DWORD PTR [r14+4],0
 jne cdbuf_quarantine
 mov r10d,8
cdbuf_slot_zero:
 cmp QWORD PTR [r14+r10],0
 jne cdbuf_quarantine
 add r10d,8
 cmp r10d,128
 jb cdbuf_slot_zero
 xor r10d,r10d
cdbuf_roots_zero:
 cmp QWORD PTR [r15+r10],0
 jne cdbuf_quarantine
 add r10d,8
 cmp r10d,64
 jb cdbuf_roots_zero
 mov QWORD PTR [r14+8],r15
 mov QWORD PTR [r14+16],rbx
 xor ebp,ebp
cdbuf_root_inputs:
 lea r10,cdbuf_oop_offsets
 movzx eax,BYTE PTR [r10+rbp]
 mov rdi,QWORD PTR [r12+rax]
 test rdi,rdi
 jz cdbuf_root_one
 mov rcx,rsi
 mov rdx,rdi
 call boom_heap_contains
 test eax,eax
 jz cdbuf_bad
cdbuf_root_one:
 mov QWORD PTR [r15+rbp*8],rdi
 inc ebp
 cmp ebp,5
 jb cdbuf_root_inputs
 mov rdi,QWORD PTR [r15+16]
 test rdi,rdi
 jz cdbuf_null
 mov rcx,rdi
 mov rdx,QWORD PTR [r13+24]
 mov r8,rbx
 call boom_runtime_row
 test rax,rax
 jz cdbuf_bad
 cmp DWORD PTR [rbx],0
 jne cdbuf_finish_error
 cmp QWORD PTR [rbx+16],0
 jne cdbuf_finish_error
 cmp DWORD PTR [rax+20],0
 jne cdbuf_bad
 mov edx,DWORD PTR [rax+16]
 mov rbp,QWORD PTR [r13+40]
 mov ecx,2
cdbuf_find_row:
 cmp DWORD PTR [rbp],edx
 je cdbuf_found_row
 add rbp,32
 dec ecx
 jnz cdbuf_find_row
 jmp cdbuf_gap
cdbuf_found_row:
 mov ecx,DWORD PTR [rbp+4]
 cmp QWORD PTR [rax+24],rcx
 jne cdbuf_bad
 mov ecx,DWORD PTR [rbp+8]
 cmp DWORD PTR [rax+32],ecx
 jne cdbuf_bad
 mov rcx,rbp
 call cdbuf_row_valid
 test eax,eax
 jz cdbuf_bad
 ; Read only the Source-joined Buffer scalar fields, after actual RTYP checks.
 mov eax,DWORD PTR [rbp+16]
 mov r10d,DWORD PTR [rdi+rax]
 test r10d,r10d
 js cdbuf_bounds
 mov eax,DWORD PTR [rbp+20]
 mov edx,DWORD PTR [rdi+rax]
 test edx,edx
 js cdbuf_bounds
 mov eax,DWORD PTR [rbp+24]
 mov ecx,DWORD PTR [rdi+rax]
 cmp edx,ecx
 jg cdbuf_bounds
 cmp ecx,r10d
 jg cdbuf_bounds
 ; argv off and len are signed Java ints, not trusted QWORD extensions.
 movsxd r8,DWORD PTR [r12+24]
 movsxd r9,DWORD PTR [r12+32]
 test r8,r8
 js cdbuf_bounds
 test r9,r9
 js cdbuf_bounds
 cmp r8,r10
 ja cdbuf_bounds
 sub r10,r8
 cmp r9,r10
 ja cdbuf_bounds
 mov eax,DWORD PTR [rbp+12]
 mov rdx,QWORD PTR [rdi+rax]
 test rdx,rdx
 jz cdbuf_bounds
 add rdx,r8
 jc cdbuf_bounds
 mov rax,rdx
 add rax,r9
 jc cdbuf_bounds
 mov QWORD PTR [r14+32],rdx
 mov QWORD PTR [r14+40],r9
 ; Allocation cannot run Java or automatic GC. Publish its genuine oop root
 ; before any ownership helper or strict native1 can run Java addClass.
 mov rcx,rsi
 mov edx,r9d
 mov r8d,8
 mov r9,rbx
 call boom_array_new
 mov QWORD PTR [r15+40],rax
 test rax,rax
 jz cdbuf_bad
 cmp DWORD PTR [rbx],0
 jne cdbuf_finish_error
 cmp QWORD PTR [rbx+16],0
 jne cdbuf_finish_error
 cmp QWORD PTR [r14+40],0
 je cdbuf_call_strict
 ; Current JIMAGE provider retains a real read-only mapping lease for each
 ; returned view. The helper holds Owner.SRW shared for the entire copy.
 mov r10,QWORD PTR [r13+48]
 cmp DWORD PTR [r10],050414D4Ah
 jne cdbuf_bad
 cmp DWORD PTR [r10+4],1
 jne cdbuf_bad
 cmp DWORD PTR [r10+24],1
 jne cdbuf_try_native_span
 mov rax,QWORD PTR [r10+8]
 test rax,rax
 jz cdbuf_try_native_span
 mov QWORD PTR [rsp+32],rax
 mov QWORD PTR [rsp+40],rsi
 mov rax,QWORD PTR [r14+32]
 mov QWORD PTR [rsp+48],rax
 mov rax,QWORD PTR [r15+40]
 mov QWORD PTR [rsp+56],rax
 mov QWORD PTR [rsp+64],0
 mov rax,QWORD PTR [r14+40]
 mov QWORD PTR [rsp+72],rax
 mov QWORD PTR [rsp+80],0
 mov QWORD PTR [rsp+88],0
 lea rcx,[rsp+32]
 call boom_jimage_owned_copy_to_bytes
 test eax,eax
 jz cdbuf_jimage_copied
 cmp eax,1
 je cdbuf_try_native_span
 cmp eax,4
 je cdbuf_try_native_span
 jmp cdbuf_bad
cdbuf_jimage_copied:
 mov rax,QWORD PTR [r14+40]
 cmp QWORD PTR [rsp+88],rax
 jne cdbuf_bad
 jmp cdbuf_call_strict
cdbuf_try_native_span:
 ; UOWN32 is a binding to the actual Owner128. A range is admitted only by
 ; its frozen borrow service, including generation, read permission and end.
 mov r10,QWORD PTR [r13+56]
 cmp DWORD PTR [r10],04E574F55h
 jne cdbuf_bad
 cmp DWORD PTR [r10+4],1
 jne cdbuf_bad
 cmp DWORD PTR [r10+20],32
 jne cdbuf_bad
 cmp QWORD PTR [r10+24],0
 jne cdbuf_bad
 cmp DWORD PTR [r10+16],1
 jne cdbuf_gap
 mov rax,QWORD PTR [r10+8]
 test rax,rax
 jz cdbuf_gap
 mov QWORD PTR [r14+64],rax
 mov rax,QWORD PTR [r14+32]
 mov QWORD PTR [r14+72],rax
 mov rax,QWORD PTR [r14+40]
 mov QWORD PTR [r14+80],rax
 mov DWORD PTR [r14+112],1
 lea rcx,[r14+64]
 call boom_native_memory_span_acquire
 test eax,eax
 jnz cdbuf_gap
 mov rax,QWORD PTR [r14+40]
 cmp QWORD PTR [r14+88],rax
 jb cdbuf_bad
 cmp QWORD PTR [r14+96],0
 je cdbuf_bad
 cmp QWORD PTR [r14+104],0
 je cdbuf_bad
 mov rsi,QWORD PTR [r14+32]
 mov rdi,QWORD PTR [r15+40]
 mov rcx,QWORD PTR [r14+40]
 cld
 rep movsb
 ; Drop the source read lease before the copied byte[] is passed to Java.
 lea rcx,[r14+64]
 call boom_native_memory_span_release
 test eax,eax
 jnz cdbuf_release_pending
cdbuf_call_strict:
 mov rax,QWORD PTR [r15]
 mov QWORD PTR [rsp+32],rax
 mov rax,QWORD PTR [r15+8]
 mov QWORD PTR [rsp+40],rax
 mov rax,QWORD PTR [r15+40]
 mov QWORD PTR [rsp+48],rax
 mov QWORD PTR [rsp+56],0
 mov rax,QWORD PTR [r14+40]
 mov QWORD PTR [rsp+64],rax
 mov rax,QWORD PTR [r15+24]
 mov QWORD PTR [rsp+72],rax
 mov rax,QWORD PTR [r15+32]
 mov QWORD PTR [rsp+80],rax
 mov rcx,rbx
 lea rdx,[rsp+32]
 mov r8,QWORD PTR [r13+32]
 xor r9d,r9d
 call boom_class_define_builtin
 mov QWORD PTR [r14+24],rax
 mov QWORD PTR [r15+48],rax
 cmp DWORD PTR [rbx],0
 jne cdbuf_finish_error
 cmp QWORD PTR [rbx+16],0
 jne cdbuf_finish_error
 test rax,rax
 jz cdbuf_gap
 mov rbp,rax
 jmp cdbuf_finish
cdbuf_null:
 mov edx,4
 jmp cdbuf_error_finish
cdbuf_bounds:
 mov edx,5
 jmp cdbuf_error_finish
cdbuf_bad:
 mov edx,7
 jmp cdbuf_error_finish
cdbuf_gap:
 mov edx,20
cdbuf_error_finish:
 mov rcx,rbx
 call cdbuf_error
cdbuf_finish_error:
 xor ebp,ebp
cdbuf_finish:
 cmp QWORD PTR [r14+96],0
 je cdbuf_clear
 lea rcx,[r14+64]
 call boom_native_memory_span_release
 test eax,eax
 jnz cdbuf_release_pending
cdbuf_clear:
 xor eax,eax
 xor ecx,ecx
cdbuf_clear_roots:
 mov QWORD PTR [r15+rcx],rax
 add ecx,8
 cmp ecx,64
 jb cdbuf_clear_roots
 mov ecx,8
cdbuf_clear_slot:
 mov QWORD PTR [r14+rcx],rax
 add ecx,8
 cmp ecx,128
 jb cdbuf_clear_slot
 ; Publish free only after roots and every retained native token are clear.
 mov DWORD PTR [r14],0
 mov rax,rbp
 jmp cdbuf_return
cdbuf_release_pending:
 mov rcx,rbx
 mov edx,20
 call cdbuf_error
 mov QWORD PTR [r14+16],0
 mov DWORD PTR [r14],2
 jmp cdbuf_return_zero
cdbuf_quarantine:
 ; Never erase unexpected live roots or an unaccounted native lease.
 mov DWORD PTR [r14],3
cdbuf_gate_bad:
 mov edx,7
 jmp cdbuf_gate_error
cdbuf_gate_gap:
 mov edx,20
cdbuf_gate_error:
 mov rcx,rbx
 call cdbuf_error
cdbuf_return_zero:
 xor eax,eax
cdbuf_return:
 add rsp,136
 pop r15
 pop r14
 pop r13
 pop r12
 pop rbp
 pop rdi
 pop rsi
 pop rbx
 ret
boom_class_define_buffer ENDP

; drain(Pool128*) -> 0 all free;2 active/release pending;7 malformed/corrupt.
; Controlled shutdown only, after Java users and before either owner closes.
; Failed release keeps the exact Span token, generation and oop roots alive.
PUBLIC boom_class_define_buffer_drain
boom_class_define_buffer_drain PROC FRAME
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
 mov rdx,rcx
 call cdbuf_pool_valid
 test eax,eax
 jz cdbuf_d_bad
 xor esi,esi
 xor edi,edi
 mov r12,QWORD PTR [rbx+72]
 mov r13,QWORD PTR [rbx+64]
cdbuf_d_next:
 mov eax,DWORD PTR [r12]
 test eax,eax
 jz cdbuf_d_idle
 cmp eax,1
 je cdbuf_d_busy
 cmp eax,2
 jne cdbuf_d_corrupt
 mov edx,1
 lock cmpxchg DWORD PTR [r12],edx
 jne cdbuf_d_busy
 lea rcx,[r12+64]
 call boom_native_memory_span_release
 test eax,eax
 jnz cdbuf_d_pending
 xor eax,eax
 xor ecx,ecx
cdbuf_d_roots:
 mov QWORD PTR [r13+rcx],rax
 add ecx,8
 cmp ecx,64
 jb cdbuf_d_roots
 mov ecx,8
cdbuf_d_slot:
 mov QWORD PTR [r12+rcx],rax
 add ecx,8
 cmp ecx,128
 jb cdbuf_d_slot
 mov DWORD PTR [r12],0
 jmp cdbuf_d_advance
cdbuf_d_idle:
 cmp DWORD PTR [r12+4],0
 jne cdbuf_d_corrupt
 mov ecx,8
cdbuf_d_idle_slot:
 cmp QWORD PTR [r12+rcx],0
 jne cdbuf_d_corrupt
 add ecx,8
 cmp ecx,128
 jb cdbuf_d_idle_slot
 xor ecx,ecx
cdbuf_d_idle_roots:
 cmp QWORD PTR [r13+rcx],0
 jne cdbuf_d_corrupt
 add ecx,8
 cmp ecx,64
 jb cdbuf_d_idle_roots
 jmp cdbuf_d_advance
cdbuf_d_pending:
 mov DWORD PTR [r12],2
cdbuf_d_busy:
 test esi,esi
 jnz cdbuf_d_advance
 mov esi,2
 jmp cdbuf_d_advance
cdbuf_d_corrupt:
 mov esi,7
cdbuf_d_advance:
 add r12,128
 add r13,64
 inc edi
 cmp edi,64
 jb cdbuf_d_next
 mov eax,esi
 jmp cdbuf_d_return
cdbuf_d_bad:
 mov eax,7
cdbuf_d_return:
 add rsp,32
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_class_define_buffer_drain ENDP
