; Signature-polymorphic intrinsic resolution is a separate RMN/cache domain.
; The normal MemberName/MethodType/RMN Java layouts remain unchanged.
.code
PUBLIC boom_mhn_invoke_basic_resolve_external
PUBLIC boom_mhn_invoke_basic_vm_info_external
boom_mhn_invoke_basic_resolve_external PROC
 xor r9d,r9d
 jmp mhbi_route
boom_mhn_invoke_basic_resolve_external ENDP
boom_mhn_invoke_basic_vm_info_external PROC
 mov r9d,1
 jmp mhbi_route
boom_mhn_invoke_basic_vm_info_external ENDP

; A read-only classifier delegates every nonintrinsic request, including
; malformed input, to the exact preceding mixed resolver without Context writes.
mhbi_route PROC PRIVATE FRAME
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
 mov rdi,r8
 mov DWORD PTR [rsp+32],r9d
 test rbx,rbx
 jz mhbi_route_legacy
 cmp DWORD PTR [rbx],0
 jne mhbi_route_legacy
 cmp QWORD PTR [rbx+16],0
 jne mhbi_route_legacy
 test rsi,rsi
 jz mhbi_route_legacy
 lea r13,boom_mhn_method_pool
 call mhbi_pool_valid
 test eax,eax
 jz mhbi_route_legacy
 mov r14,QWORD PTR [rsi]
 test r14,r14
 jz mhbi_route_legacy
 mov rcx,r12
 mov rdx,r14
 call boom_heap_contains
 test eax,eax
 jz mhbi_route_legacy
 mov rax,QWORD PTR [r13+120]
 cmp QWORD PTR [r14-8],rax
 jne mhbi_route_legacy
 mov eax,DWORD PTR [r14-24]
 and eax,0FFFFFFFDh
 cmp eax,0B00B0001h
 jne mhbi_route_legacy
 lea r11,boom_mhn_invoke_basic_pool
 mov edx,DWORD PTR [r11+56]
 mov rax,QWORD PTR [r13+32]
 cmp edx,DWORD PTR [rax+12]
 jae mhbi_route_legacy
 mov rax,QWORD PTR [rax+16]
 mov rax,QWORD PTR [rax+rdx*8]
 test rax,rax
 jz mhbi_route_legacy
 mov ecx,DWORD PTR [r13+224]
 cmp QWORD PTR [r14+rcx],rax
 jne mhbi_route_legacy
 mov ecx,DWORD PTR [r13+244]
 mov eax,DWORD PTR [r14+rcx]
 cmp DWORD PTR [rsp+32],1
 je mhbi_route_info
 and eax,0F0F0000h
 cmp eax,05010000h
 je mhbi_route_unresolved_name
 cmp eax,07010000h
 jne mhbi_route_legacy
 mov ecx,DWORD PTR [r13+236]
 cmp QWORD PTR [r14+rcx],0
 je mhbi_route_legacy
 mov ecx,DWORD PTR [r13+244]
 cmp DWORD PTR [r14+rcx],07011110h
 jne mhbi_route_legacy
mhbi_route_unresolved_name:
 mov ecx,DWORD PTR [r13+228]
 mov r15,QWORD PTR [r14+rcx]
 test r15,r15
 jz mhbi_route_legacy
 mov rcx,r12
 mov rdx,r15
 call boom_heap_contains
 test eax,eax
 jz mhbi_route_legacy
 mov rax,QWORD PTR [r13+136]
 cmp QWORD PTR [r15-8],rax
 jne mhbi_route_legacy
 mov eax,DWORD PTR [r15-24]
 and eax,0FFFFFFFDh
 cmp eax,0B00B0001h
 jne mhbi_route_legacy
 mov ecx,DWORD PTR [r13+268]
 movzx eax,BYTE PTR [r15+rcx]
 cmp eax,1
 ja mhbi_route_legacy
 mov DWORD PTR [rsp+36],eax
 mov ecx,DWORD PTR [r13+264]
 mov r15,QWORD PTR [r15+rcx]
 mov rcx,r12
 mov rdx,r15
 call boom_heap_contains
 test eax,eax
 jz mhbi_route_legacy
 mov eax,DWORD PTR [r13+316]
 cmp QWORD PTR [r15-8],rax
 jne mhbi_route_legacy
 cmp DWORD PTR [r15-20],0
 jne mhbi_route_legacy
 mov rdx,QWORD PTR [r15-16]
 cmp rdx,30
 ja mhbi_route_legacy
 mov r8d,DWORD PTR [rsp+36]
 test r8d,r8d
 jz mhbi_route_name
 test dl,1
 jnz mhbi_route_legacy
 shr rdx,1
mhbi_route_name:
 mov rcx,r15
 call mhbi_name_row
 test rax,rax
 jz mhbi_route_legacy
 jmp mhbi_route_service
mhbi_route_info:
 cmp eax,05011110h
 je mhbi_route_service
 cmp eax,07011110h
 jne mhbi_route_legacy
mhbi_route_service:
 mov rcx,rbx
 mov rdx,rsi
 lea r8,boom_mhn_method_pool
 mov r9d,DWORD PTR [rsp+32]
 call mhbi_service
 jmp mhbi_route_return
mhbi_route_legacy:
 mov rcx,rbx
 mov rdx,rsi
 mov r8,rdi
 cmp DWORD PTR [rsp+32],0
 jne mhbi_route_legacy_info
 call boom_mhn_virtual_resolve_external
 jmp mhbi_route_return
mhbi_route_legacy_info:
 call boom_mhn_virtual_vm_info_external
mhbi_route_return:
 add rsp,64
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
mhbi_route ENDP

; RCX exact Latin1/UTF16 name bytes,RDX char count,R8D coder -> Row32/NULL.
; This only reads the immutable five declaration rows. No callbacks or oops.
mhbi_name_row PROC PRIVATE
 lea r10,boom_mhn_invoke_basic_pool
 cmp edx,DWORD PTR [r10+112]
 jne mhbi_nr_no
 cmp r8d,1
 ja mhbi_nr_no
 mov r10,QWORD PTR [r10+104]
 test r10,r10
 jz mhbi_nr_no
 xor r9d,r9d
mhbi_nr_char:
 test r8d,r8d
 jnz mhbi_nr_utf16
 movzx eax,BYTE PTR [rcx+r9]
 jmp mhbi_nr_compare
mhbi_nr_utf16:
 movzx eax,WORD PTR [rcx+r9*2]
mhbi_nr_compare:
 cmp ax,WORD PTR [r10+r9*2]
 jne mhbi_nr_no
 inc r9d
 cmp r9d,edx
 jb mhbi_nr_char
 mov eax,1
 ret
mhbi_nr_no:
 xor eax,eax
 ret
mhbi_name_row ENDP

mhbi_pool_valid PROC PRIVATE
 xor eax,eax
 lea r10,boom_mhn_method_pool
 cmp r13,r10
 jne mhbi_pv_done
 cmp DWORD PTR [r13],04D48524Dh
 jne mhbi_pv_done
 cmp DWORD PTR [r13+4],1
 jne mhbi_pv_done
 cmp DWORD PTR [r13+8],512
 jne mhbi_pv_done
 mov ecx,16
mhbi_pv_ptr:
 cmp QWORD PTR [r13+rcx],0
 je mhbi_pv_done
 add ecx,8
 cmp ecx,208
 jb mhbi_pv_ptr
 cmp QWORD PTR [r13+216],0
 je mhbi_pv_done
 cmp QWORD PTR [r13+288],0
 je mhbi_pv_done
 cmp QWORD PTR [r13+296],0
 je mhbi_pv_done
 cmp DWORD PTR [r13+276],0
 jne mhbi_pv_done
 cmp QWORD PTR [r13+328],0
 je mhbi_pv_done
 mov ecx,336
mhbi_pv_reserved:
 cmp QWORD PTR [r13+rcx],0
 jne mhbi_pv_done
 add ecx,8
 cmp ecx,512
 jb mhbi_pv_reserved
 mov r10,QWORD PTR [r13+16]
 mov r12,QWORD PTR [r10]
 test r12,r12
 jz mhbi_pv_done
 cmp DWORD PTR [r12],048454150h
 jne mhbi_pv_done
 cmp DWORD PTR [r12+4],1
 jne mhbi_pv_done
 mov r10,QWORD PTR [r13+24]
 cmp DWORD PTR [r10],052545950h
 jne mhbi_pv_done
 cmp DWORD PTR [r10+4],2
 jne mhbi_pv_done
 mov ecx,DWORD PTR [r10+12]
 cmp DWORD PTR [r13+12],ecx
 ja mhbi_pv_done
 cmp DWORD PTR [r13+208],ecx
 ja mhbi_pv_done
 mov r10,QWORD PTR [r13+32]
 cmp DWORD PTR [r10],04A434C53h
 jne mhbi_pv_done
 cmp DWORD PTR [r10+4],1
 jne mhbi_pv_done
 cmp DWORD PTR [r10+12],ecx
 jne mhbi_pv_done
 mov r11,QWORD PTR [r13+16]
 cmp QWORD PTR [r10+48],r11
 jne mhbi_pv_done
 mov r10,QWORD PTR [r13+64]
 cmp DWORD PTR [r10],04E4D5448h
 jne mhbi_pv_done
 cmp DWORD PTR [r10+4],1
 jne mhbi_pv_done
 cmp DWORD PTR [r10+8],ecx
 jne mhbi_pv_done
 cmp DWORD PTR [r10+120],144
 jne mhbi_pv_done
 cmp DWORD PTR [r10+124],16
 jne mhbi_pv_done
 mov r10,QWORD PTR [r13+40]
 cmp DWORD PTR [r10],05246484Dh
 jne mhbi_pv_done
 mov ecx,DWORD PTR [r10+12]
 cmp ecx,DWORD PTR [r13+12]
 jne mhbi_pv_done
 mov eax,1
mhbi_pv_done:
 ret
mhbi_pool_valid ENDP

; RDX normal VM oop, R8 source layout; normal-domain check, not forged sandbox.
mhbi_check_object PROC PRIVATE FRAME
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rsi,rdx
 mov rdi,r8
 mov rcx,r12
 call boom_heap_contains
 test eax,eax
 jz mhbi_co_bad
 mov rcx,rsi
 mov rdx,rdi
 mov r8,rbx
 call boom_object_check
 jmp mhbi_co_done
mhbi_co_bad:
 mov DWORD PTR [rbx],7
 xor eax,eax
mhbi_co_done:
 add rsp,40
 pop rdi
 pop rsi
 ret
mhbi_check_object ENDP

; R8D original source Class ID, RDX canonical Class mirror. No callbacks.
; Actual loader/module Java fields must match the actual JCLS root identities.
mhbi_class_source_ok PROC PRIVATE
 xor eax,eax
 cmp r8d,DWORD PTR [r13+208]
 jae mhbi_cs_done
 mov r10,r8
 shl r10,6
 add r10,QWORD PTR [r13+72]
 cmp DWORD PTR [r10+44],1
 jne mhbi_cs_done
 mov r11,QWORD PTR [r13+32]
 imul r9,r8,48
 add r9,QWORD PTR [r11+24]
 mov ecx,DWORD PTR [r9+16]
 cmp ecx,DWORD PTR [r10+8]
 jne mhbi_cs_done
 cmp ecx,DWORD PTR [r11+84]
 jae mhbi_cs_done
 mov r10,QWORD PTR [r11+56]
 mov r10,QWORD PTR [r10+rcx*8]
 test ecx,ecx
 jz mhbi_cs_loader
 test r10,r10
 jz mhbi_cs_done
mhbi_cs_loader:
 mov ecx,DWORD PTR [r13+256]
 cmp QWORD PTR [rdx+rcx],r10
 jne mhbi_cs_done
 mov ecx,DWORD PTR [r9+20]
 cmp ecx,DWORD PTR [r11+88]
 jae mhbi_cs_done
 mov r10,QWORD PTR [r11+64]
 mov r10,QWORD PTR [r10+rcx*8]
 test r10,r10
 jz mhbi_cs_done
 mov ecx,DWORD PTR [r13+260]
 cmp QWORD PTR [rdx+rcx],r10
 jne mhbi_cs_done
 mov eax,1
mhbi_cs_done:
 ret
mhbi_class_source_ok ENDP

; CallerID ECX, selected holderID EDX, recognized modifiers R8D.
; 0 allowed/1 denied/2 unsupported unresolved nest/special accessor domain.
; A public member is allowed by Reflection::verify_member_access itself;
; the original Java Lookup performs its module/lookup capability checks.
mhbi_member_access PROC PRIVATE
 cmp ecx,edx
 je mhbi_ma_yes
 test r8d,1
 jnz mhbi_ma_yes
 mov r9,rcx
 shl r9,6
 add r9,QWORD PTR [r13+72]
 mov r10,rdx
 shl r10,6
 add r10,QWORD PTR [r13+72]
 test DWORD PTR [r9+52],1
 jnz mhbi_ma_yes
 test r8d,4
 jz mhbi_ma_package
 test DWORD PTR [r9+4],200h
 jnz mhbi_ma_package
 ; REF6 is static, therefore protected subclass receiver restriction is empty.
 mov eax,ecx
 xor r11d,r11d
mhbi_ma_super:
 cmp eax,edx
 je mhbi_ma_yes
 inc r11d
 cmp r11d,128
 ja mhbi_ma_unknown
 shl rax,6
 add rax,QWORD PTR [r13+72]
 cmp DWORD PTR [rax+44],1
 jne mhbi_ma_unknown
 mov eax,DWORD PTR [rax]
 cmp eax,-1
 jne mhbi_ma_super
mhbi_ma_package:
 test r8d,2
 jnz mhbi_ma_private
 mov eax,DWORD PTR [r9+12]
 cmp eax,DWORD PTR [r10+12]
 je mhbi_ma_yes
 jmp mhbi_ma_no
mhbi_ma_private:
 cmp DWORD PTR [r9+20],1
 jne mhbi_ma_unknown
 cmp DWORD PTR [r10+20],1
 jne mhbi_ma_unknown
 mov eax,DWORD PTR [r9+16]
 cmp eax,DWORD PTR [r10+16]
 je mhbi_ma_yes
mhbi_ma_no:
 mov eax,1
 ret
mhbi_ma_unknown:
 mov eax,2
 ret
mhbi_ma_yes:
 xor eax,eax
 ret
mhbi_member_access ENDP

; Exception row R8D/message row R9D. Successful callback restores the actual
; incoming PC/method/depth; a failing Java callback keeps its genuine error.
; Established native-frame quiescent-GC discipline; no automatic collection.
mhbi_throw PROC PRIVATE FRAME
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 push r12
 .pushreg r12
 sub rsp,112
 .allocstack 112
 .endprolog
 mov rsi,r8
 imul rsi,24
 add rsi,QWORD PTR [r13+192]
 mov rdi,r9
 shl rdi,4
 add rdi,QWORD PTR [r13+200]
 mov rax,QWORD PTR [rbx+4]
 mov QWORD PTR [rsp+80],rax
 mov eax,DWORD PTR [rbx+12]
 mov DWORD PTR [rsp+88],eax
 mov rcx,QWORD PTR [r13+48]
 lea rdx,[rsp+2816]
 call boom_mhn_method_scratch_acquire
 test eax,eax
 jnz mhbi_th_bad
 mov DWORD PTR [rsp+2848],1
 mov rcx,QWORD PTR [rsi]
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz mhbi_th_done
 mov rcx,rbx
 mov rdx,QWORD PTR [r13+184]
 mov r8,QWORD PTR [rdi]
 mov r9d,DWORD PTR [rdi+8]
 call boom_java_property_copy
 cmp DWORD PTR [rbx],0
 jne mhbi_th_done
 test rax,rax
 jz mhbi_th_bad
 mov QWORD PTR [rsp+48],rax
 mov rcx,QWORD PTR [r13+48]
 lea rdx,[rsp+2816]
 mov r8,rax
 xor r9d,r9d
 call boom_mhn_method_scratch_set
 test eax,eax
 jnz mhbi_th_bad
 mov rax,QWORD PTR [r13+16]
 mov rcx,QWORD PTR [rax]
 mov rdx,QWORD PTR [rsi+8]
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz mhbi_th_done
 mov QWORD PTR [rsp+40],rax
 mov rcx,QWORD PTR [r13+48]
 lea rdx,[rsp+2816]
 mov r8,rax
 mov r9,QWORD PTR [rsp+48]
 call boom_mhn_method_scratch_set
 test eax,eax
 jnz mhbi_th_bad
 mov rcx,rbx
 lea rdx,[rsp+40]
 call QWORD PTR [rsi+16]
 cmp DWORD PTR [rbx],0
 jne mhbi_th_done
 mov rax,QWORD PTR [rsp+80]
 mov QWORD PTR [rbx+4],rax
 mov eax,DWORD PTR [rsp+88]
 mov DWORD PTR [rbx+12],eax
 mov rcx,rbx
 mov rdx,QWORD PTR [rsp+40]
 mov r8,QWORD PTR [r13+24]
 mov r9,QWORD PTR [r13+176]
 call boom_exception_set32
 jmp mhbi_th_done
mhbi_th_bad:
 mov DWORD PTR [rbx],7
mhbi_th_done:
 xor eax,eax
 add rsp,112
 pop r12
 pop rdi
 pop rsi
 ret
mhbi_throw ENDP


; MHIS128 is a fixed immutable source-derived view, not a mutable handle.
mhbi_signature_pool_valid PROC PRIVATE
 xor eax,eax
 lea r10,boom_mhn_invoke_basic_pool
 cmp DWORD PTR [r10],04942484Dh
 jne mhbi_sp_done
 cmp DWORD PTR [r10+4],1
 jne mhbi_sp_done
 cmp DWORD PTR [r10+8],128
 jne mhbi_sp_done
 cmp DWORD PTR [r10+12],32
 jne mhbi_sp_done
 cmp QWORD PTR [r10+16],r13
 jne mhbi_sp_done
 lea r11,boom_mhn_intrinsic_owner
 cmp QWORD PTR [r10+24],r11
 jne mhbi_sp_done
 lea r11,boom_mhn_intrinsic_owner_pool
 cmp QWORD PTR [r10+32],r11
 jne mhbi_sp_done
 cmp DWORD PTR [r11+4],2
 jne mhbi_sp_done
 cmp DWORD PTR [r11+144],6
 jne mhbi_sp_done
 mov edx,DWORD PTR [r11+112]
 cmp DWORD PTR [r10+56],edx
 jne mhbi_sp_done
 mov r11,QWORD PTR [r11+104]
 cmp DWORD PTR [r11+80],6
 jne mhbi_sp_done
 mov edx,DWORD PTR [r11+84]
 cmp DWORD PTR [r10+60],edx
 jne mhbi_sp_done
 mov r11,QWORD PTR [r11+88]
 cmp QWORD PTR [r10+96],r11
 jne mhbi_sp_done
 lea r11,boom_mhn_invoke_basic_dispatch
 cmp QWORD PTR [r10+96],r11
 jne mhbi_sp_done
 lea r11,boom_mhn_basic_signature_pool
 cmp QWORD PTR [r10+40],r11
 jne mhbi_sp_done
 mov rdx,QWORD PTR [r11+16]
 cmp QWORD PTR [r10+80],rdx
 jne mhbi_sp_done
 mov rdx,QWORD PTR [r11+24]
 cmp QWORD PTR [r10+88],rdx
 jne mhbi_sp_done
 lea r11,boom_mhn_invoke_exact_pool
 cmp QWORD PTR [r10+48],r11
 jne mhbi_sp_done
 cmp DWORD PTR [r10+64],07011110h
 jne mhbi_sp_done
 cmp DWORD PTR [r10+68],01110h
 jne mhbi_sp_done
 cmp DWORD PTR [r10+72],31
 jne mhbi_sp_done
 cmp DWORD PTR [r10+76],6
 jne mhbi_sp_done
 cmp QWORD PTR [r10+104],0
 je mhbi_sp_done
 cmp DWORD PTR [r10+112],11
 jne mhbi_sp_done
 cmp DWORD PTR [r10+116],2
 jne mhbi_sp_done
 cmp QWORD PTR [r10+120],0
 jne mhbi_sp_done
 mov eax,1
mhbi_sp_done:
 ret
mhbi_signature_pool_valid ENDP

mhbi_service PROC PRIVATE FRAME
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
 sub rsp,2816
 .allocstack 2816
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov r13,r8
 mov DWORD PTR [rsp+360],r9d
 mov DWORD PTR [rsp+364],0
 mov DWORD PTR [rsp+356],0
 mov DWORD PTR [rsp+2656],0
 mov DWORD PTR [rsp+2704],0
 mov QWORD PTR [rsp+40],0
 test rbx,rbx
 jz mhbi_done
 cmp DWORD PTR [rbx],0
 jne mhbi_done
 cmp QWORD PTR [rbx+16],0
 jne mhbi_done
 mov rax,QWORD PTR [rbx+4]
 mov QWORD PTR [rsp+48],rax
 mov eax,DWORD PTR [rbx+12]
 mov DWORD PTR [rsp+56],eax
 test rsi,rsi
 jz mhbi_bad
 cmp DWORD PTR [rsp+360],1
 ja mhbi_bad
 call mhbi_pool_valid
 test eax,eax
 jz mhbi_bad
 call mhbi_signature_pool_valid
 test eax,eax
 jz mhbi_bad
 mov rcx,QWORD PTR [r13+48]
 call boom_mhn_method_owner_enter
 test eax,eax
 jnz mhbi_unsupported
 mov DWORD PTR [rsp+364],1
 lea rcx,boom_mhn_intrinsic_owner
 call boom_mhn_intrinsic_owner_enter
 test eax,eax
 jnz mhbi_unsupported
 mov DWORD PTR [rsp+2656],1
 mov r14,QWORD PTR [rsi]
 test r14,r14
 jz mhbi_null
 mov rdx,r14
 mov r8,QWORD PTR [r13+120]
 call mhbi_check_object
 test rax,rax
 jz mhbi_done
 mov ecx,DWORD PTR [r13+244]
 mov eax,DWORD PTR [r14+rcx]
 mov DWORD PTR [rsp+60],eax
 and eax,0F0F0000h
 cmp eax,05010000h
 je mhbi_member_flags_valid
 cmp eax,07010000h
 jne mhbi_unsupported
mhbi_member_flags_valid:
 mov rcx,QWORD PTR [r13+48]
 lea rdx,[rsp+368]
 call boom_mhn_method_scratch_acquire
 test eax,eax
 jnz mhbi_unsupported
 mov DWORD PTR [rsp+356],1
 mov rcx,QWORD PTR [r13+48]
 lea rdx,[rsp+368]
 mov r8,r14
 xor r9d,r9d
 call boom_mhn_method_scratch_set
 test eax,eax
 jnz mhbi_unsupported
 mov ecx,DWORD PTR [r13+236]
 mov rdi,QWORD PTR [r14+rcx]
 test rdi,rdi
 jnz mhbi_existing
 cmp DWORD PTR [rsp+360],0
 jne mhbi_unsupported
 mov ecx,DWORD PTR [r13+224]
 mov rax,QWORD PTR [r14+rcx]
 mov QWORD PTR [rsp+64],rax
 test rax,rax
 jz mhbi_nothing
 mov ecx,DWORD PTR [r13+228]
 mov rax,QWORD PTR [r14+rcx]
 mov QWORD PTR [rsp+72],rax
 test rax,rax
 jz mhbi_nothing
 mov ecx,DWORD PTR [r13+232]
 mov rax,QWORD PTR [r14+rcx]
 mov QWORD PTR [rsp+80],rax
 test rax,rax
 jz mhbi_nothing
 mov rcx,rbx
 mov rdx,QWORD PTR [r13+32]
 mov r8,QWORD PTR [rsp+64]
 call boom_java_class_typeid
 cmp eax,-1
 je mhbi_done
 mov DWORD PTR [rsp+88],eax
 cmp eax,DWORD PTR [r13+208]
 jae mhbi_unsupported
 mov r8d,eax
 mov rdx,QWORD PTR [rsp+64]
 call mhbi_class_source_ok
 test eax,eax
 jz mhbi_unsupported
 mov rdx,QWORD PTR [rsp+80]
 mov r8,QWORD PTR [r13+104]
 call mhbi_check_object
 test rax,rax
 jz mhbi_done
 mov ecx,DWORD PTR [r13+248]
 mov r8,QWORD PTR [rax+rcx]
 mov rcx,rbx
 mov rdx,QWORD PTR [r13+32]
 call boom_java_class_typeid
 cmp eax,-1
 je mhbi_done
 mov DWORD PTR [rsp+180],eax
 cmp eax,DWORD PTR [r13+12]
 jae mhbi_unsupported
 mov rax,QWORD PTR [rsp+80]
 mov ecx,DWORD PTR [r13+252]
 mov rdi,QWORD PTR [rax+rcx]
 mov rcx,r12
 mov rdx,rdi
 call boom_heap_contains
 test eax,eax
 jz mhbi_bad
 mov rcx,rdi
 mov rdx,QWORD PTR [r13+24]
 mov r8,rbx
 call boom_runtime_row
 test rax,rax
 jz mhbi_done
 mov ecx,DWORD PTR [r13+320]
 cmp DWORD PTR [rax+16],ecx
 jne mhbi_bad
 cmp DWORD PTR [rax+20],2
 jne mhbi_bad
 cmp DWORD PTR [rax+36],3
 jne mhbi_bad
 mov rax,QWORD PTR [rdi-16]
 test al,7
 jnz mhbi_bad
 shr rax,3
 cmp rax,31
 ja mhbi_unsupported
 cmp eax,DWORD PTR [rdi-20]
 jne mhbi_bad
 mov DWORD PTR [rsp+176],eax
 mov QWORD PTR [rsp+96],rdi
 lea rax,[rsp+400]
 mov QWORD PTR [rsp+184],rax
 xor r15d,r15d
mhbi_parameter_ids:
 cmp r15d,DWORD PTR [rsp+176]
 jae mhbi_name
 mov rax,QWORD PTR [rsp+96]
 mov r8,QWORD PTR [rax+r15*8]
 mov rcx,rbx
 mov rdx,QWORD PTR [r13+32]
 call boom_java_class_typeid
 cmp eax,-1
 je mhbi_done
 cmp eax,DWORD PTR [r13+12]
 jae mhbi_unsupported
 mov DWORD PTR [rsp+r15*4+400],eax
 inc r15d
 jmp mhbi_parameter_ids
mhbi_name:
 mov rdx,QWORD PTR [rsp+72]
 mov r8,QWORD PTR [r13+136]
 call mhbi_check_object
 test rax,rax
 jz mhbi_done
 mov ecx,DWORD PTR [r13+268]
 movzx edi,BYTE PTR [rax+rcx]
 cmp edi,1
 ja mhbi_bad
 mov ecx,DWORD PTR [r13+264]
 mov r15,QWORD PTR [rax+rcx]
 mov rcx,r12
 mov rdx,r15
 call boom_heap_contains
 test eax,eax
 jz mhbi_bad
 mov eax,DWORD PTR [r13+316]
 cmp QWORD PTR [r15-8],rax
 jne mhbi_bad
 cmp DWORD PTR [r15-20],0
 jne mhbi_bad
 mov rax,QWORD PTR [r15-16]
 cmp rax,131070
 ja mhbi_unsupported
 test edi,edi
 jz mhbi_name_count
 test al,1
 jnz mhbi_bad
 shr rax,1
mhbi_name_count:
 cmp rax,65535
 ja mhbi_unsupported
 mov QWORD PTR [rsp+160],r15
 mov DWORD PTR [rsp+168],eax
 mov DWORD PTR [rsp+172],edi
 mov rax,QWORD PTR [rsi+8]
 mov QWORD PTR [rsp+104],rax
 mov DWORD PTR [rsp+112],-1
 test rax,rax
 jz mhbi_lookup_ready
 mov rcx,rbx
 mov rdx,QWORD PTR [r13+32]
 mov r8,rax
 call boom_java_class_typeid
 cmp eax,-1
 je mhbi_done
 mov DWORD PTR [rsp+112],eax
 mov r8d,eax
 mov rdx,QWORD PTR [rsp+104]
 call mhbi_class_source_ok
 test eax,eax
 jz mhbi_unsupported
mhbi_lookup_ready:
 cmp QWORD PTR [rsp+104],0
 jne mhbi_lookup_caller_root
 cmp DWORD PTR [rsi+16],0FFFFFFFFh
 jne mhbi_unsupported
 jmp mhbi_lookup_domain_ready
mhbi_lookup_caller_root:
 mov rcx,QWORD PTR [r13+48]
 lea rdx,[rsp+368]
 mov r8,r14
 mov r9,QWORD PTR [rsp+104]
 call boom_mhn_method_scratch_set
 test eax,eax
 jnz mhbi_unsupported
mhbi_lookup_domain_ready:
 lea r10,boom_mhn_invoke_basic_pool
 mov eax,DWORD PTR [r10+56]
 cmp eax,DWORD PTR [rsp+88]
 jne mhbi_unsupported
 mov rcx,QWORD PTR [rsp+160]
 mov edx,DWORD PTR [rsp+168]
 mov r8d,DWORD PTR [rsp+172]
 call mhbi_name_row
 test rax,rax
 jz mhbi_missing
 lea r10,boom_mhn_invoke_basic_pool
 mov ecx,DWORD PTR [r10+76]
 mov DWORD PTR [rsp+224],ecx
 mov ecx,DWORD PTR [r10+60]
 mov DWORD PTR [rsp+228],ecx
 cmp QWORD PTR [r10+96],0
 je mhbi_unsupported
 cmp DWORD PTR [rsp+112],-1
 je mhbi_constraints
 mov ecx,DWORD PTR [rsp+112]
 mov edx,DWORD PTR [rsp+88]
 mov r8d,1110h
 call mhbi_member_access
 cmp eax,2
 je mhbi_unsupported
 test eax,eax
 jnz mhbi_access_denied
mhbi_constraints:
 cmp QWORD PTR [rsp+104],0
 je mhbi_signature
 test DWORD PTR [rsi+16],20h
 jnz mhbi_signature
 mov eax,DWORD PTR [rsp+112]
 shl rax,6
 add rax,QWORD PTR [r13+72]
 mov eax,DWORD PTR [rax+8]
 cmp eax,2
 ja mhbi_unsupported
 imul eax,DWORD PTR [r13+12]
 shl rax,2
 add rax,QWORD PTR [r13+216]
 mov QWORD PTR [rsp+120],rax
 mov edx,DWORD PTR [rsp+180]
 cmp edx,DWORD PTR [r13+12]
 jae mhbi_unsupported
 cmp DWORD PTR [rax+rdx*4],edx
 jne mhbi_unsupported
 xor r15d,r15d
mhbi_constraint_param:
 cmp r15d,DWORD PTR [rsp+176]
 jae mhbi_signature
 mov edx,DWORD PTR [rsp+r15*4+400]
 mov rax,QWORD PTR [rsp+120]
 cmp DWORD PTR [rax+rdx*4],edx
 jne mhbi_unsupported
 inc r15d
 jmp mhbi_constraint_param
mhbi_signature:
 ; The request retains original canonical Class IDs until the pure kernel
 ; erases references/subwords. No ordinary MethodUID or NMTH row is invented.
 lea r10,boom_mhn_invoke_basic_pool
 mov r11,QWORD PTR [r10+40]
 mov DWORD PTR [rsp+1440],04E495342h
 mov DWORD PTR [rsp+1444],2
 mov DWORD PTR [rsp+1448],64
 mov eax,DWORD PTR [rsp+224]
 mov DWORD PTR [rsp+1452],eax
 mov eax,DWORD PTR [rsp+176]
 mov DWORD PTR [rsp+1456],eax
 mov eax,DWORD PTR [rsp+180]
 mov DWORD PTR [rsp+1460],eax
 mov rax,QWORD PTR [r11+16]
 mov QWORD PTR [rsp+1464],rax
 mov rax,QWORD PTR [r11+24]
 mov QWORD PTR [rsp+1472],rax
 lea rax,[rsp+400]
 mov QWORD PTR [rsp+1480],rax
 mov eax,DWORD PTR [rsp+176]
 shl rax,2
 mov QWORD PTR [rsp+1488],rax
 mov QWORD PTR [rsp+1496],0
 mov rcx,r11
 lea rdx,[rsp+1440]
 lea r8,[rsp+1504]
 mov r9d,1084
 call boom_mhn_basic_signature_invoke_basic
 test eax,eax
 jnz mhbi_unsupported
 ; Lazy roots/class initialization precede allocating the fresh RMN.
 mov rcx,rbx
 lea rdx,boom_mhn_intrinsic_owner
 call boom_mhn_intrinsic_owner_ensure_roots
 test eax,eax
 jnz mhbi_unsupported
 cmp DWORD PTR [rbx],0
 jne mhbi_done
 mov rcx,QWORD PTR [r13+160]
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz mhbi_done
 cmp DWORD PTR [rbx],0
 jne mhbi_done
 lea rax,[rsp+1504]
 mov QWORD PTR [rsp+2592],rax
 mov rax,QWORD PTR [rsp+64]
 mov QWORD PTR [rsp+2600],rax
 mov eax,DWORD PTR [rsp+228]
 mov DWORD PTR [rsp+2616],eax
 mov eax,DWORD PTR [rsp+88]
 mov DWORD PTR [rsp+2620],eax
 mov QWORD PTR [rsp+2624],0
 mov QWORD PTR [rsp+2632],0
 mov QWORD PTR [rsp+2640],0
 mov QWORD PTR [rsp+2648],0
 mov rcx,r12
 mov rdx,QWORD PTR [r13+168]
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz mhbi_done
 mov QWORD PTR [rsp+2608],rax
 ; No Java/GC/alloc callback intervenes before strong-root publication.
 lea rcx,boom_mhn_intrinsic_owner
 lea rdx,[rsp+2592]
 call boom_mhn_intrinsic_owner_intern
 test eax,eax
 jnz mhbi_unsupported
 mov rdi,QWORD PTR [rsp+2624]
 test rdi,rdi
 jz mhbi_bad
 mov ecx,DWORD PTR [r13+224]
 mov rax,QWORD PTR [rsp+64]
 mov QWORD PTR [r14+rcx],rax
 mov ecx,DWORD PTR [r13+236]
 mov QWORD PTR [r14+rcx],rdi
 mov ecx,DWORD PTR [r13+244]
 mov DWORD PTR [r14+rcx],07011110h
 mov QWORD PTR [rsp+40],r14
 jmp mhbi_restore_success
mhbi_existing:
 cmp DWORD PTR [rsp+60],05011110h
 je mhbi_existing_view_ready
 cmp DWORD PTR [rsp+60],07011110h
 jne mhbi_unsupported
mhbi_existing_view_ready:
 mov rdx,rdi
 mov r8,QWORD PTR [r13+168]
 call mhbi_check_object
 test rax,rax
 jz mhbi_done
 lea rcx,boom_mhn_intrinsic_owner
 mov rdx,rdi
 call boom_mhn_intrinsic_owner_find
 test rax,rax
 jz mhbi_unsupported
 cmp DWORD PTR [rax+4],6
 jne mhbi_unsupported
 cmp DWORD PTR [rax+52],01110h
 jne mhbi_unsupported
 mov QWORD PTR [rsp+136],rax
 cmp DWORD PTR [rsp+360],1
 je mhbi_vm_info
 mov QWORD PTR [rsp+40],r14
 jmp mhbi_restore_success
mhbi_vm_info:
 ; Original native order: fresh Object[2], then initialize/allocate fresh Long.
 ; A preparing record explicitly roots the array across Long.ensure.
 mov QWORD PTR [rsp+320],2
 ; typed_multi_new fifth argument is Context32 at call stack +32.
 mov QWORD PTR [rsp+32],rbx
 mov rcx,r12
 lea rdx,[rsp+320]
 mov r8,QWORD PTR [r13+296]
 mov r9d,1
 call boom_typed_multi_new
 cmp DWORD PTR [rbx],0
 jne mhbi_done
 test rax,rax
 jz mhbi_bad
 mov QWORD PTR [rsp+344],rax
 mov rcx,QWORD PTR [r13+48]
 lea rdx,[rsp+368]
 mov r8,rax
 mov r9,r14
 call boom_mhn_method_scratch_set
 test eax,eax
 jnz mhbi_unsupported
 mov rcx,QWORD PTR [r13+288]
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz mhbi_done
 cmp DWORD PTR [rbx],0
 jne mhbi_done
 mov rcx,r12
 mov rdx,QWORD PTR [r13+328]
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz mhbi_done
 mov ecx,DWORD PTR [r13+324]
 mov QWORD PTR [rax+rcx],-2
 mov QWORD PTR [rsp+336],rax
 ; No Java/alloc intervenes before both objects are linked into rooted array.
 mov rax,QWORD PTR [rsp+344]
 mov rdx,QWORD PTR [rsp+336]
 mov QWORD PTR [rax],rdx
 mov QWORD PTR [rax+8],r14
 mov QWORD PTR [rsp+40],rax
 jmp mhbi_restore_success
mhbi_missing:
 cmp DWORD PTR [rsi+24],1
 je mhbi_done
 mov r8d,2
 mov r9d,3
 jmp mhbi_error
mhbi_access_denied:
 cmp DWORD PTR [rsi+24],1
 je mhbi_done
 mov r8d,3
 mov r9d,4
 jmp mhbi_error
mhbi_not_static:
 cmp DWORD PTR [rsi+24],1
 je mhbi_done
 mov r8d,4
 mov r9d,5
 jmp mhbi_error
mhbi_null:
 xor r8d,r8d
 xor r9d,r9d
 jmp mhbi_error
mhbi_nothing:
 mov r8d,1
 mov r9d,2
mhbi_error:
 call mhbi_throw
 jmp mhbi_done
mhbi_restore_success:
 mov rax,QWORD PTR [rsp+48]
 mov QWORD PTR [rbx+4],rax
 mov eax,DWORD PTR [rsp+56]
 mov DWORD PTR [rbx+12],eax
 jmp mhbi_done
mhbi_bad:
 mov DWORD PTR [rbx],7
 jmp mhbi_done
mhbi_unsupported:
 cmp DWORD PTR [rbx],0
 jne mhbi_done
 mov DWORD PTR [rbx],20
mhbi_done:
 cmp DWORD PTR [rsp+2704],0
 je mhbi_done_error_scratch
 mov rcx,QWORD PTR [r13+48]
 lea rdx,[rsp+2672]
 call boom_mhn_method_scratch_release
 test eax,eax
 jz mhbi_done_error_scratch
 cmp DWORD PTR [rbx],0
 jne mhbi_done_error_scratch
 mov DWORD PTR [rbx],20
mhbi_done_error_scratch:
 cmp DWORD PTR [rsp+356],0
 je mhbi_done_scratch
 mov rcx,QWORD PTR [r13+48]
 lea rdx,[rsp+368]
 call boom_mhn_method_scratch_release
 test eax,eax
 jz mhbi_done_scratch
 cmp DWORD PTR [rbx],0
 jne mhbi_done_scratch
 mov DWORD PTR [rbx],20
mhbi_done_scratch:
 cmp DWORD PTR [rsp+2656],0
 je mhbi_done_intrinsic
 lea rcx,boom_mhn_intrinsic_owner
 call boom_mhn_intrinsic_owner_leave
 test eax,eax
 jz mhbi_done_intrinsic
 cmp DWORD PTR [rbx],0
 jne mhbi_done_intrinsic
 mov DWORD PTR [rbx],20
mhbi_done_intrinsic:
 cmp DWORD PTR [rsp+364],0
 je mhbi_return
 mov rcx,QWORD PTR [r13+48]
 call boom_mhn_method_owner_leave
 test eax,eax
 jz mhbi_return
 cmp DWORD PTR [rbx],0
 jne mhbi_return
 mov DWORD PTR [rbx],20
mhbi_return:
 xor eax,eax
 test rbx,rbx
 jz mhbi_epilog
 cmp DWORD PTR [rbx],0
 jne mhbi_epilog
 mov rax,QWORD PTR [rsp+40]
mhbi_epilog:
 add rsp,2816
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
mhbi_service ENDP
