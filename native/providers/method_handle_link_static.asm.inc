; Source-bound static linkToStatic seam. No implicit MethodHandle receiver.
; Site64 mode3 describes user arguments; the trailing MemberName is control.
; Published-key lookup and the existing typed static target/GC backend are reused.
MHLS_FRAME EQU 536
MHLS_REQUEST EQU 96
MHLS_CANON EQU 160
MHLS_IDS EQU 352
.code
PUBLIC boom_mhn_link_static_external
boom_mhn_link_static_external PROC FRAME
 push rbx
 .pushreg rbx
 push rbp
 .pushreg rbp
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
 sub rsp,MHLS_FRAME
 .allocstack MHLS_FRAME
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov r15,r8
 mov r13,r9
 mov DWORD PTR [rsp+52],0
 mov QWORD PTR [rsp+32],0
 test rbx,rbx
 jz mhls_return_zero
 cmp DWORD PTR [rbx],0
 jne mhls_return_zero
 cmp QWORD PTR [rbx+16],0
 jne mhls_return_zero
 test rsi,rsi
 jz mhls_bad
 test r13,r13
 jz mhls_bad
 mov r14,QWORD PTR [r13+16]
 call mhls_pool_valid
 test eax,eax
 jz mhls_bad
 mov r12,QWORD PTR [r13+32]
 cmp DWORD PTR [r12+44],255
 jne mhls_bad
 mov eax,DWORD PTR [r12+48]
 cmp DWORD PTR [r14+280],eax
 jne mhls_bad
 cmp DWORD PTR [r15+20],eax
 je mhls_return_type_valid
 mov ecx,DWORD PTR [r12+92]
 cmp DWORD PTR [r15+20],ecx
 jne mhls_unsupported
 cmp ecx,DWORD PTR [r12+12]
 jae mhls_bad
 mov r10,QWORD PTR [r12+32]
 cmp BYTE PTR [r10+rcx],10
 jne mhls_bad
mhls_return_type_valid:
 mov ecx,DWORD PTR [r12+52]
 cmp DWORD PTR [r14+308],ecx
 jne mhls_bad
 mov edx,DWORD PTR [r12+76]
 cmp eax,DWORD PTR [r12+12]
 jae mhls_bad
 cmp ecx,DWORD PTR [r12+12]
 jae mhls_bad
 cmp edx,DWORD PTR [r12+12]
 jae mhls_bad
 mov r10,QWORD PTR [r12+32]
 cmp BYTE PTR [r10+rax],1
 jne mhls_bad
 cmp BYTE PTR [r10+rcx],1
 jne mhls_bad
 cmp BYTE PTR [r10+rdx],6
 jne mhls_bad
 ; Join the complete current MHRM namespace, not its smaller signature prefix.
 mov r10,QWORD PTR [r14+24]
 test r10,r10
 jz mhls_bad
 cmp DWORD PTR [r10],052545950h
 jne mhls_bad
 cmp DWORD PTR [r10+4],2
 jne mhls_bad
 mov eax,DWORD PTR [r12+12]
 cmp DWORD PTR [r10+12],eax
 jne mhls_bad
 cmp DWORD PTR [r14+208],eax
 jne mhls_bad
 cmp DWORD PTR [r14+12],eax
 ja mhls_bad
 mov ecx,DWORD PTR [r15+24]
 shl rcx,6
 mov r10,QWORD PTR [r14+72]
 test r10,r10
 jz mhls_bad
 add rcx,r10
 cmp DWORD PTR [rcx+44],1
 jne mhls_unsupported
 mov r10,QWORD PTR [r14+16]
 test r10,r10
 jz mhls_bad
 mov rbp,QWORD PTR [r10]
 test rbp,rbp
 jz mhls_bad
 cmp DWORD PTR [rbp],048454150h
 jne mhls_bad
 cmp DWORD PTR [rbp+4],1
 jne mhls_bad
 mov r10,QWORD PTR [r14+32]
 mov rax,QWORD PTR [r14+16]
 cmp QWORD PTR [r10+48],rax
 jne mhls_bad
 ; Canonical MHCT belongs to this exact source MHRM/NMTH/epoch/namespace.
 mov r10,QWORD PTR [r13+24]
 cmp DWORD PTR [r10],05443484Dh
 jne mhls_bad
 cmp DWORD PTR [r10+4],1
 jne mhls_bad
 cmp DWORD PTR [r10+8],128
 jne mhls_bad
 cmp DWORD PTR [r10+64],32
 jne mhls_bad
 cmp DWORD PTR [r10+68],144
 jne mhls_bad
 mov rax,QWORD PTR [r12+16]
 cmp QWORD PTR [r10+16],rax
 jne mhls_bad
 mov rax,QWORD PTR [r12+24]
 cmp QWORD PTR [r10+24],rax
 jne mhls_bad
 mov rax,QWORD PTR [r14+64]
 cmp QWORD PTR [r10+32],rax
 jne mhls_bad
 cmp QWORD PTR [r10+40],r14
 jne mhls_bad
 mov rdi,QWORD PTR [r14+48]
 mov rcx,rdi
 call boom_mhn_method_owner_enter
 test eax,eax
 jnz mhls_unsupported
 mov DWORD PTR [rsp+52],1
 mov r10,QWORD PTR [rdi+48]
 cmp r10,QWORD PTR [r14+56]
 jne mhls_unsupported
 mov rax,QWORD PTR [r14+16]
 cmp QWORD PTR [r10+16],rax
 jne mhls_unsupported
 mov rax,QWORD PTR [r14+32]
 cmp QWORD PTR [r10+80],rax
 jne mhls_unsupported
 mov rax,QWORD PTR [r14+24]
 cmp QWORD PTR [r10+88],rax
 jne mhls_unsupported
 mov rax,QWORD PTR [r14+64]
 cmp QWORD PTR [r10+120],rax
 jne mhls_unsupported
 mov r11,rax
 cmp DWORD PTR [r11],04E4D5448h
 jne mhls_bad
 cmp DWORD PTR [r11+4],1
 jne mhls_bad
 cmp DWORD PTR [r11+120],144
 jne mhls_bad
 cmp DWORD PTR [r11+124],16
 jne mhls_bad
 mov rax,QWORD PTR [r14+32]
 cmp QWORD PTR [r11+16],rax
 jne mhls_unsupported
 mov rax,QWORD PTR [r14+16]
 cmp QWORD PTR [r11+24],rax
 jne mhls_unsupported
 mov rax,QWORD PTR [r14+88]
 cmp QWORD PTR [r10+96],rax
 jne mhls_unsupported
 mov rax,QWORD PTR [r14+160]
 cmp QWORD PTR [r10+64],rax
 jne mhls_unsupported
 mov rax,QWORD PTR [r14+168]
 cmp QWORD PTR [r10+72],rax
 jne mhls_unsupported
 mov eax,DWORD PTR [r14+212]
 cmp DWORD PTR [r10+104],eax
 jne mhls_unsupported
 mov eax,DWORD PTR [r14+208]
 cmp DWORD PTR [r10+112],eax
 jne mhls_unsupported
 mov rax,QWORD PTR [r13+104]
 cmp QWORD PTR [rdi+64],rax
 jne mhls_unsupported
 ; Validate the control operand without an allocation or Java callback.
 mov eax,DWORD PTR [r15+16]
 mov DWORD PTR [rsp+56],eax
 lea ecx,[rax+1]
 mov DWORD PTR [rsp+60],ecx
 mov rdi,QWORD PTR [rsi+rax*8]
 test rdi,rdi
 jz mhls_null
 mov rcx,rbp
 mov rdx,rdi
 call boom_heap_contains
 test eax,eax
 jz mhls_bad
 mov rcx,rdi
 mov rdx,QWORD PTR [r14+120]
 mov r8,rbx
 call boom_object_check
 test rax,rax
 jz mhls_finally
 mov ecx,DWORD PTR [r14+244]
 mov eax,DWORD PTR [rdi+rcx]
 test eax,0100000h
 jnz mhls_unsupported
 and eax,0F0F0000h
 cmp eax,06010000h
 jne mhls_unsupported
 ; Basic Object/int user slots preserve the exact Object or void return.
 xor ecx,ecx
 mov r10,QWORD PTR [r15+32]
mhls_copy_types:
 cmp ecx,DWORD PTR [rsp+56]
 jae mhls_append_control_type
 mov eax,DWORD PTR [r10+rcx*4]
 cmp eax,DWORD PTR [r12+48]
 je mhls_type_ok
 cmp eax,DWORD PTR [r12+76]
 jne mhls_unsupported
mhls_type_ok:
 mov DWORD PTR [rsp+rcx*4+MHLS_IDS],eax
 inc ecx
 jmp mhls_copy_types
mhls_append_control_type:
 mov eax,DWORD PTR [r12+52]
 mov DWORD PTR [rsp+rcx*4+MHLS_IDS],eax
 mov DWORD PTR [rsp+MHLS_REQUEST],04E495342h
 mov DWORD PTR [rsp+MHLS_REQUEST+4],1
 mov DWORD PTR [rsp+MHLS_REQUEST+8],64
 mov DWORD PTR [rsp+MHLS_REQUEST+12],2
 mov eax,DWORD PTR [rsp+60]
 mov DWORD PTR [rsp+MHLS_REQUEST+16],eax
 mov ecx,DWORD PTR [r15+20]
 mov DWORD PTR [rsp+MHLS_REQUEST+20],ecx
 mov rcx,QWORD PTR [r12+16]
 mov QWORD PTR [rsp+MHLS_REQUEST+24],rcx
 mov rcx,QWORD PTR [r12+24]
 mov QWORD PTR [rsp+MHLS_REQUEST+32],rcx
 lea rcx,[rsp+MHLS_IDS]
 mov QWORD PTR [rsp+MHLS_REQUEST+40],rcx
 shl rax,2
 mov QWORD PTR [rsp+MHLS_REQUEST+48],rax
 mov QWORD PTR [rsp+MHLS_REQUEST+56],0
 mov rcx,r12
 lea rdx,[rsp+MHLS_REQUEST]
 lea r8,[rsp+MHLS_CANON]
 mov r9d,192
 call boom_mhn_basic_signature
 test eax,eax
 jnz mhls_unsupported
 ; No synthesized record, fallback, or publication. The existing bridge only
 ; admits an already-published exact key; its typed backend owns argument/MN/
 ; result scratch roots, ordinary RMN/MHCT checks and original Java raw entry.
 mov rcx,rbx
 mov rdx,rsi
 lea r8,[rsp+MHLS_CANON]
 call boom_mhn_intrinsic_signature_invoke
 mov QWORD PTR [rsp+32],rax
 jmp mhls_finally
mhls_null:
 mov DWORD PTR [rbx],4
 jmp mhls_finally
mhls_bad:
 cmp DWORD PTR [rbx],0
 jne mhls_finally
 cmp QWORD PTR [rbx+16],0
 jne mhls_finally
 mov DWORD PTR [rbx],7
 jmp mhls_finally
mhls_unsupported:
 cmp DWORD PTR [rbx],0
 jne mhls_finally
 cmp QWORD PTR [rbx+16],0
 jne mhls_finally
 mov DWORD PTR [rbx],20
mhls_finally:
 cmp DWORD PTR [rsp+52],0
 je mhls_return_value
 mov rcx,QWORD PTR [r14+48]
 call boom_mhn_method_owner_leave
 test eax,eax
 jz mhls_return_value
 cmp DWORD PTR [rbx],0
 jne mhls_return_zero
 cmp QWORD PTR [rbx+16],0
 jne mhls_return_zero
 mov DWORD PTR [rbx],20
mhls_return_value:
 cmp DWORD PTR [rbx],0
 jne mhls_return_zero
 cmp QWORD PTR [rbx+16],0
 jne mhls_return_zero
 mov rax,QWORD PTR [rsp+32]
 jmp mhls_done
mhls_return_zero:
 xor eax,eax
mhls_done:
 add rsp,MHLS_FRAME
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbp
 pop rbx
 ret
boom_mhn_link_static_external ENDP
