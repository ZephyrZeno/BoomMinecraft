; Signature-polymorphic intrinsic resolution is a separate RMN/cache domain.
; The normal MemberName/MethodType/RMN Java layouts remain unchanged.
.code
PUBLIC boom_mhn_intrinsic_resolve_external
PUBLIC boom_mhn_intrinsic_vm_info_external
boom_mhn_intrinsic_resolve_external PROC
 xor r9d,r9d
 jmp mhsi_route
boom_mhn_intrinsic_resolve_external ENDP
boom_mhn_intrinsic_vm_info_external PROC
 mov r9d,1
 jmp mhsi_route
boom_mhn_intrinsic_vm_info_external ENDP

; A read-only classifier delegates every nonintrinsic request, including
; malformed input, to the exact preceding mixed resolver without Context writes.
mhsi_route PROC PRIVATE FRAME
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
 jz mhsi_route_legacy
 cmp DWORD PTR [rbx],0
 jne mhsi_route_legacy
 cmp QWORD PTR [rbx+16],0
 jne mhsi_route_legacy
 test rsi,rsi
 jz mhsi_route_legacy
 lea r13,boom_mhn_method_pool
 call mhsi_pool_valid
 test eax,eax
 jz mhsi_route_legacy
 mov r14,QWORD PTR [rsi]
 test r14,r14
 jz mhsi_route_legacy
 mov rcx,r12
 mov rdx,r14
 call boom_heap_contains
 test eax,eax
 jz mhsi_route_legacy
 mov rax,QWORD PTR [r13+120]
 cmp QWORD PTR [r14-8],rax
 jne mhsi_route_legacy
 mov eax,DWORD PTR [r14-24]
 and eax,0FFFFFFFDh
 cmp eax,0B00B0001h
 jne mhsi_route_legacy
 lea r11,boom_mhn_intrinsic_resolver_pool
 mov edx,DWORD PTR [r11+12]
 mov rax,QWORD PTR [r13+32]
 cmp edx,DWORD PTR [rax+12]
 jae mhsi_route_legacy
 mov rax,QWORD PTR [rax+16]
 mov rax,QWORD PTR [rax+rdx*8]
 test rax,rax
 jz mhsi_route_legacy
 mov ecx,DWORD PTR [r13+224]
 cmp QWORD PTR [r14+rcx],rax
 jne mhsi_route_legacy
 mov ecx,DWORD PTR [r13+244]
 mov eax,DWORD PTR [r14+rcx]
 cmp DWORD PTR [rsp+32],1
 je mhsi_route_info
 and eax,0F0F0000h
 cmp eax,06010000h
 jne mhsi_route_legacy
 mov ecx,DWORD PTR [r13+228]
 mov r15,QWORD PTR [r14+rcx]
 test r15,r15
 jz mhsi_route_legacy
 mov rcx,r12
 mov rdx,r15
 call boom_heap_contains
 test eax,eax
 jz mhsi_route_legacy
 mov rax,QWORD PTR [r13+136]
 cmp QWORD PTR [r15-8],rax
 jne mhsi_route_legacy
 mov eax,DWORD PTR [r15-24]
 and eax,0FFFFFFFDh
 cmp eax,0B00B0001h
 jne mhsi_route_legacy
 mov ecx,DWORD PTR [r13+268]
 movzx eax,BYTE PTR [r15+rcx]
 cmp eax,1
 ja mhsi_route_legacy
 mov DWORD PTR [rsp+36],eax
 mov ecx,DWORD PTR [r13+264]
 mov r15,QWORD PTR [r15+rcx]
 mov rcx,r12
 mov rdx,r15
 call boom_heap_contains
 test eax,eax
 jz mhsi_route_legacy
 mov eax,DWORD PTR [r13+316]
 cmp QWORD PTR [r15-8],rax
 jne mhsi_route_legacy
 cmp DWORD PTR [r15-20],0
 jne mhsi_route_legacy
 mov rdx,QWORD PTR [r15-16]
 cmp rdx,30
 ja mhsi_route_legacy
 mov r8d,DWORD PTR [rsp+36]
 test r8d,r8d
 jz mhsi_route_name
 test dl,1
 jnz mhsi_route_legacy
 shr rdx,1
mhsi_route_name:
 mov rcx,r15
 call mhsi_name_row
 test rax,rax
 jz mhsi_route_legacy
 jmp mhsi_route_service
mhsi_route_info:
 cmp eax,06011118h
 jne mhsi_route_legacy
mhsi_route_service:
 mov rcx,rbx
 mov rdx,rsi
 lea r8,boom_mhn_method_pool
 mov r9d,DWORD PTR [rsp+32]
 call mhsi_service
 jmp mhsi_route_return
mhsi_route_legacy:
 mov rcx,rbx
 mov rdx,rsi
 mov r8,rdi
 cmp DWORD PTR [rsp+32],0
 jne mhsi_route_legacy_info
 call boom_mhn_mixed_resolve_external
 jmp mhsi_route_return
mhsi_route_legacy_info:
 call boom_mhn_mixed_vm_info_external
mhsi_route_return:
 add rsp,64
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
mhsi_route ENDP

; RCX exact Latin1/UTF16 name bytes,RDX char count,R8D coder -> Row32/NULL.
; This only reads the immutable five declaration rows. No callbacks or oops.
mhsi_name_row PROC PRIVATE
 lea r10,boom_mhn_intrinsic_resolver_pool
 mov r10,QWORD PTR [r10+40]
 mov r9d,5
mhsi_nr_next:
 cmp edx,DWORD PTR [r10+8]
 jne mhsi_nr_skip
 mov r11,QWORD PTR [r10+16]
 xor eax,eax
mhsi_nr_char:
 cmp eax,edx
 jae mhsi_nr_found
 test r8d,r8d
 jnz mhsi_nr_utf16
 movzx r9d,BYTE PTR [rcx+rax]
 jmp mhsi_nr_compare
mhsi_nr_utf16:
 movzx r9d,WORD PTR [rcx+rax*2]
mhsi_nr_compare:
 cmp r9w,WORD PTR [r11+rax*2]
 jne mhsi_nr_mismatch
 inc eax
 jmp mhsi_nr_char
mhsi_nr_mismatch:
 ; Row kind 1..5 is the immutable ordinal, independent of loop temporaries.
mhsi_nr_skip:
 cmp DWORD PTR [r10],5
 je mhsi_nr_none
 add r10,32
 jmp mhsi_nr_next
mhsi_nr_found:
 mov rax,r10
 ret
mhsi_nr_none:
 xor eax,eax
 ret
mhsi_name_row ENDP

mhsi_pool_valid PROC PRIVATE
 xor eax,eax
 lea r10,boom_mhn_method_pool
 cmp r13,r10
 jne mhsi_pv_done
 cmp DWORD PTR [r13],04D48524Dh
 jne mhsi_pv_done
 cmp DWORD PTR [r13+4],1
 jne mhsi_pv_done
 cmp DWORD PTR [r13+8],512
 jne mhsi_pv_done
 mov ecx,16
mhsi_pv_ptr:
 cmp QWORD PTR [r13+rcx],0
 je mhsi_pv_done
 add ecx,8
 cmp ecx,208
 jb mhsi_pv_ptr
 cmp QWORD PTR [r13+216],0
 je mhsi_pv_done
 cmp QWORD PTR [r13+288],0
 je mhsi_pv_done
 cmp QWORD PTR [r13+296],0
 je mhsi_pv_done
 cmp DWORD PTR [r13+276],0
 jne mhsi_pv_done
 cmp QWORD PTR [r13+328],0
 je mhsi_pv_done
 mov ecx,336
mhsi_pv_reserved:
 cmp QWORD PTR [r13+rcx],0
 jne mhsi_pv_done
 add ecx,8
 cmp ecx,512
 jb mhsi_pv_reserved
 mov r10,QWORD PTR [r13+16]
 mov r12,QWORD PTR [r10]
 test r12,r12
 jz mhsi_pv_done
 cmp DWORD PTR [r12],048454150h
 jne mhsi_pv_done
 cmp DWORD PTR [r12+4],1
 jne mhsi_pv_done
 mov r10,QWORD PTR [r13+24]
 cmp DWORD PTR [r10],052545950h
 jne mhsi_pv_done
 cmp DWORD PTR [r10+4],2
 jne mhsi_pv_done
 mov ecx,DWORD PTR [r10+12]
 cmp DWORD PTR [r13+12],ecx
 ja mhsi_pv_done
 cmp DWORD PTR [r13+208],ecx
 ja mhsi_pv_done
 mov r10,QWORD PTR [r13+32]
 cmp DWORD PTR [r10],04A434C53h
 jne mhsi_pv_done
 cmp DWORD PTR [r10+4],1
 jne mhsi_pv_done
 cmp DWORD PTR [r10+12],ecx
 jne mhsi_pv_done
 mov r11,QWORD PTR [r13+16]
 cmp QWORD PTR [r10+48],r11
 jne mhsi_pv_done
 mov r10,QWORD PTR [r13+64]
 cmp DWORD PTR [r10],04E4D5448h
 jne mhsi_pv_done
 cmp DWORD PTR [r10+4],1
 jne mhsi_pv_done
 cmp DWORD PTR [r10+8],ecx
 jne mhsi_pv_done
 cmp DWORD PTR [r10+120],144
 jne mhsi_pv_done
 cmp DWORD PTR [r10+124],16
 jne mhsi_pv_done
 mov r10,QWORD PTR [r13+40]
 cmp DWORD PTR [r10],05246484Dh
 jne mhsi_pv_done
 mov ecx,DWORD PTR [r10+12]
 cmp ecx,DWORD PTR [r13+12]
 jne mhsi_pv_done
 mov eax,1
mhsi_pv_done:
 ret
mhsi_pool_valid ENDP

; RDX normal VM oop, R8 source layout; normal-domain check, not forged sandbox.
mhsi_check_object PROC PRIVATE FRAME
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
 jz mhsi_co_bad
 mov rcx,rsi
 mov rdx,rdi
 mov r8,rbx
 call boom_object_check
 jmp mhsi_co_done
mhsi_co_bad:
 mov DWORD PTR [rbx],7
 xor eax,eax
mhsi_co_done:
 add rsp,40
 pop rdi
 pop rsi
 ret
mhsi_check_object ENDP

; R8D original source Class ID, RDX canonical Class mirror. No callbacks.
; Actual loader/module Java fields must match the actual JCLS root identities.
mhsi_class_source_ok PROC PRIVATE
 xor eax,eax
 cmp r8d,DWORD PTR [r13+208]
 jae mhsi_cs_done
 mov r10,r8
 shl r10,6
 add r10,QWORD PTR [r13+72]
 cmp DWORD PTR [r10+44],1
 jne mhsi_cs_done
 mov r11,QWORD PTR [r13+32]
 imul r9,r8,48
 add r9,QWORD PTR [r11+24]
 mov ecx,DWORD PTR [r9+16]
 cmp ecx,DWORD PTR [r10+8]
 jne mhsi_cs_done
 cmp ecx,DWORD PTR [r11+84]
 jae mhsi_cs_done
 mov r10,QWORD PTR [r11+56]
 mov r10,QWORD PTR [r10+rcx*8]
 test ecx,ecx
 jz mhsi_cs_loader
 test r10,r10
 jz mhsi_cs_done
mhsi_cs_loader:
 mov ecx,DWORD PTR [r13+256]
 cmp QWORD PTR [rdx+rcx],r10
 jne mhsi_cs_done
 mov ecx,DWORD PTR [r9+20]
 cmp ecx,DWORD PTR [r11+88]
 jae mhsi_cs_done
 mov r10,QWORD PTR [r11+64]
 mov r10,QWORD PTR [r10+rcx*8]
 test r10,r10
 jz mhsi_cs_done
 mov ecx,DWORD PTR [r13+260]
 cmp QWORD PTR [rdx+rcx],r10
 jne mhsi_cs_done
 mov eax,1
mhsi_cs_done:
 ret
mhsi_class_source_ok ENDP

; CallerID ECX, selected holderID EDX, recognized modifiers R8D.
; 0 allowed/1 denied/2 unsupported unresolved nest/special accessor domain.
; A public member is allowed by Reflection::verify_member_access itself;
; the original Java Lookup performs its module/lookup capability checks.
mhsi_member_access PROC PRIVATE
 cmp ecx,edx
 je mhsi_ma_yes
 test r8d,1
 jnz mhsi_ma_yes
 mov r9,rcx
 shl r9,6
 add r9,QWORD PTR [r13+72]
 mov r10,rdx
 shl r10,6
 add r10,QWORD PTR [r13+72]
 test DWORD PTR [r9+52],1
 jnz mhsi_ma_yes
 test r8d,4
 jz mhsi_ma_package
 test DWORD PTR [r9+4],200h
 jnz mhsi_ma_package
 ; REF6 is static, therefore protected subclass receiver restriction is empty.
 mov eax,ecx
 xor r11d,r11d
mhsi_ma_super:
 cmp eax,edx
 je mhsi_ma_yes
 inc r11d
 cmp r11d,128
 ja mhsi_ma_unknown
 shl rax,6
 add rax,QWORD PTR [r13+72]
 cmp DWORD PTR [rax+44],1
 jne mhsi_ma_unknown
 mov eax,DWORD PTR [rax]
 cmp eax,-1
 jne mhsi_ma_super
mhsi_ma_package:
 test r8d,2
 jnz mhsi_ma_private
 mov eax,DWORD PTR [r9+12]
 cmp eax,DWORD PTR [r10+12]
 je mhsi_ma_yes
 jmp mhsi_ma_no
mhsi_ma_private:
 cmp DWORD PTR [r9+20],1
 jne mhsi_ma_unknown
 cmp DWORD PTR [r10+20],1
 jne mhsi_ma_unknown
 mov eax,DWORD PTR [r9+16]
 cmp eax,DWORD PTR [r10+16]
 je mhsi_ma_yes
mhsi_ma_no:
 mov eax,1
 ret
mhsi_ma_unknown:
 mov eax,2
 ret
mhsi_ma_yes:
 xor eax,eax
 ret
mhsi_member_access ENDP

; Exception row R8D/message row R9D. Successful callback restores the actual
; incoming PC/method/depth; a failing Java callback keeps its genuine error.
; Established native-frame quiescent-GC discipline; no automatic collection.
mhsi_throw PROC PRIVATE FRAME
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
 mov rcx,QWORD PTR [rsi]
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz mhsi_th_done
 mov rcx,rbx
 mov rdx,QWORD PTR [r13+184]
 mov r8,QWORD PTR [rdi]
 mov r9d,DWORD PTR [rdi+8]
 call boom_java_property_copy
 cmp DWORD PTR [rbx],0
 jne mhsi_th_done
 test rax,rax
 jz mhsi_th_bad
 mov QWORD PTR [rsp+48],rax
 mov rax,QWORD PTR [r13+16]
 mov rcx,QWORD PTR [rax]
 mov rdx,QWORD PTR [rsi+8]
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz mhsi_th_done
 mov QWORD PTR [rsp+40],rax
 mov rcx,rbx
 lea rdx,[rsp+40]
 call QWORD PTR [rsi+16]
 cmp DWORD PTR [rbx],0
 jne mhsi_th_done
 mov rax,QWORD PTR [rsp+80]
 mov QWORD PTR [rbx+4],rax
 mov eax,DWORD PTR [rsp+88]
 mov DWORD PTR [rbx+12],eax
 mov rcx,rbx
 mov rdx,QWORD PTR [rsp+40]
 mov r8,QWORD PTR [r13+24]
 mov r9,QWORD PTR [r13+176]
 call boom_exception_set32
 jmp mhsi_th_done
mhsi_th_bad:
 mov DWORD PTR [rbx],7
mhsi_th_done:
 xor eax,eax
 add rsp,112
 pop r12
 pop rdi
 pop rsi
 ret
mhsi_throw ENDP


; MHIS128 is a fixed immutable source-derived view, not a mutable handle.
mhsi_signature_pool_valid PROC PRIVATE
 xor eax,eax
 lea r10,boom_mhn_intrinsic_resolver_pool
 cmp DWORD PTR [r10],05349484Dh
 jne mhsi_sp_done
 cmp DWORD PTR [r10+4],1
 jne mhsi_sp_done
 cmp DWORD PTR [r10+8],128
 jne mhsi_sp_done
 cmp DWORD PTR [r10+48],5
 jne mhsi_sp_done
 cmp DWORD PTR [r10+52],06011118h
 jne mhsi_sp_done
 cmp DWORD PTR [r10+76],255
 jne mhsi_sp_done
 lea r11,boom_mhn_method_pool
 cmp QWORD PTR [r10+16],r11
 jne mhsi_sp_done
 lea r11,boom_mhn_basic_signature_pool
 cmp QWORD PTR [r10+24],r11
 jne mhsi_sp_done
 mov r9,QWORD PTR [r11+16]
 cmp QWORD PTR [r10+56],r9
 jne mhsi_sp_done
 mov r9,QWORD PTR [r11+24]
 cmp QWORD PTR [r10+64],r9
 jne mhsi_sp_done
 mov r9d,DWORD PTR [r13+284]
 cmp DWORD PTR [r10+72],r9d
 jne mhsi_sp_done
 lea r11,boom_mhn_intrinsic_owner
 cmp QWORD PTR [r10+32],r11
 jne mhsi_sp_done
 cmp QWORD PTR [r10+40],0
 je mhsi_sp_done
 mov ecx,80
mhsi_sp_zero:
 cmp QWORD PTR [r10+rcx],0
 jne mhsi_sp_done
 add ecx,8
 cmp ecx,128
 jb mhsi_sp_zero
 mov eax,1
mhsi_sp_done:
 ret
mhsi_signature_pool_valid ENDP

mhsi_service PROC PRIVATE FRAME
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
 mov QWORD PTR [rsp+40],0
 test rbx,rbx
 jz mhsi_done
 cmp DWORD PTR [rbx],0
 jne mhsi_done
 cmp QWORD PTR [rbx+16],0
 jne mhsi_done
 mov rax,QWORD PTR [rbx+4]
 mov QWORD PTR [rsp+48],rax
 mov eax,DWORD PTR [rbx+12]
 mov DWORD PTR [rsp+56],eax
 test rsi,rsi
 jz mhsi_bad
 cmp DWORD PTR [rsp+360],1
 ja mhsi_bad
 call mhsi_pool_valid
 test eax,eax
 jz mhsi_bad
 call mhsi_signature_pool_valid
 test eax,eax
 jz mhsi_bad
 mov rcx,QWORD PTR [r13+48]
 call boom_mhn_method_owner_enter
 test eax,eax
 jnz mhsi_unsupported
 mov DWORD PTR [rsp+364],1
 lea rcx,boom_mhn_intrinsic_owner
 call boom_mhn_intrinsic_owner_enter
 test eax,eax
 jnz mhsi_unsupported
 mov DWORD PTR [rsp+2656],1
 mov r14,QWORD PTR [rsi]
 test r14,r14
 jz mhsi_null
 mov rdx,r14
 mov r8,QWORD PTR [r13+120]
 call mhsi_check_object
 test rax,rax
 jz mhsi_done
 mov ecx,DWORD PTR [r13+244]
 mov eax,DWORD PTR [r14+rcx]
 mov DWORD PTR [rsp+60],eax
 and eax,0F0F0000h
 cmp eax,06010000h
 jne mhsi_unsupported
mhsi_member_flags_valid:
 mov ecx,DWORD PTR [r13+236]
 mov rdi,QWORD PTR [r14+rcx]
 test rdi,rdi
 jnz mhsi_existing
 cmp DWORD PTR [rsp+360],0
 jne mhsi_unsupported
 mov ecx,DWORD PTR [r13+224]
 mov rax,QWORD PTR [r14+rcx]
 mov QWORD PTR [rsp+64],rax
 test rax,rax
 jz mhsi_nothing
 mov ecx,DWORD PTR [r13+228]
 mov rax,QWORD PTR [r14+rcx]
 mov QWORD PTR [rsp+72],rax
 test rax,rax
 jz mhsi_nothing
 mov ecx,DWORD PTR [r13+232]
 mov rax,QWORD PTR [r14+rcx]
 mov QWORD PTR [rsp+80],rax
 test rax,rax
 jz mhsi_nothing
 mov rcx,rbx
 mov rdx,QWORD PTR [r13+32]
 mov r8,QWORD PTR [rsp+64]
 call boom_java_class_typeid
 cmp eax,-1
 je mhsi_done
 mov DWORD PTR [rsp+88],eax
 cmp eax,DWORD PTR [r13+208]
 jae mhsi_unsupported
 mov r8d,eax
 mov rdx,QWORD PTR [rsp+64]
 call mhsi_class_source_ok
 test eax,eax
 jz mhsi_unsupported
 mov rdx,QWORD PTR [rsp+80]
 mov r8,QWORD PTR [r13+104]
 call mhsi_check_object
 test rax,rax
 jz mhsi_done
 mov ecx,DWORD PTR [r13+248]
 mov r8,QWORD PTR [rax+rcx]
 mov rcx,rbx
 mov rdx,QWORD PTR [r13+32]
 call boom_java_class_typeid
 cmp eax,-1
 je mhsi_done
 mov DWORD PTR [rsp+180],eax
 cmp eax,DWORD PTR [r13+12]
 jae mhsi_unsupported
 mov rax,QWORD PTR [rsp+80]
 mov ecx,DWORD PTR [r13+252]
 mov rdi,QWORD PTR [rax+rcx]
 mov rcx,r12
 mov rdx,rdi
 call boom_heap_contains
 test eax,eax
 jz mhsi_bad
 mov rcx,rdi
 mov rdx,QWORD PTR [r13+24]
 mov r8,rbx
 call boom_runtime_row
 test rax,rax
 jz mhsi_done
 mov ecx,DWORD PTR [r13+320]
 cmp DWORD PTR [rax+16],ecx
 jne mhsi_bad
 cmp DWORD PTR [rax+20],2
 jne mhsi_bad
 cmp DWORD PTR [rax+36],3
 jne mhsi_bad
 mov rax,QWORD PTR [rdi-16]
 test al,7
 jnz mhsi_bad
 shr rax,3
 cmp rax,255
 ja mhsi_unsupported
 cmp eax,DWORD PTR [rdi-20]
 jne mhsi_bad
 mov DWORD PTR [rsp+176],eax
 mov QWORD PTR [rsp+96],rdi
 lea rax,[rsp+400]
 mov QWORD PTR [rsp+184],rax
 xor r15d,r15d
mhsi_parameter_ids:
 cmp r15d,DWORD PTR [rsp+176]
 jae mhsi_name
 mov rax,QWORD PTR [rsp+96]
 mov r8,QWORD PTR [rax+r15*8]
 mov rcx,rbx
 mov rdx,QWORD PTR [r13+32]
 call boom_java_class_typeid
 cmp eax,-1
 je mhsi_done
 cmp eax,DWORD PTR [r13+12]
 jae mhsi_unsupported
 mov DWORD PTR [rsp+r15*4+400],eax
 inc r15d
 jmp mhsi_parameter_ids
mhsi_name:
 mov rdx,QWORD PTR [rsp+72]
 mov r8,QWORD PTR [r13+136]
 call mhsi_check_object
 test rax,rax
 jz mhsi_done
 mov ecx,DWORD PTR [r13+268]
 movzx edi,BYTE PTR [rax+rcx]
 cmp edi,1
 ja mhsi_bad
 mov ecx,DWORD PTR [r13+264]
 mov r15,QWORD PTR [rax+rcx]
 mov rcx,r12
 mov rdx,r15
 call boom_heap_contains
 test eax,eax
 jz mhsi_bad
 mov eax,DWORD PTR [r13+316]
 cmp QWORD PTR [r15-8],rax
 jne mhsi_bad
 cmp DWORD PTR [r15-20],0
 jne mhsi_bad
 mov rax,QWORD PTR [r15-16]
 cmp rax,131070
 ja mhsi_unsupported
 test edi,edi
 jz mhsi_name_count
 test al,1
 jnz mhsi_bad
 shr rax,1
mhsi_name_count:
 cmp rax,65535
 ja mhsi_unsupported
 mov QWORD PTR [rsp+160],r15
 mov DWORD PTR [rsp+168],eax
 mov DWORD PTR [rsp+172],edi
 mov rax,QWORD PTR [rsi+8]
 mov QWORD PTR [rsp+104],rax
 mov DWORD PTR [rsp+112],-1
 test rax,rax
 jz mhsi_lookup_ready
 mov rcx,rbx
 mov rdx,QWORD PTR [r13+32]
 mov r8,rax
 call boom_java_class_typeid
 cmp eax,-1
 je mhsi_done
 mov DWORD PTR [rsp+112],eax
 mov r8d,eax
 mov rdx,QWORD PTR [rsp+104]
 call mhsi_class_source_ok
 test eax,eax
 jz mhsi_unsupported
mhsi_lookup_ready:
 lea r10,boom_mhn_intrinsic_resolver_pool
 mov eax,DWORD PTR [r10+12]
 cmp eax,DWORD PTR [rsp+88]
 jne mhsi_unsupported
 mov rcx,QWORD PTR [rsp+160]
 mov edx,DWORD PTR [rsp+168]
 mov r8d,DWORD PTR [rsp+172]
 call mhsi_name_row
 test rax,rax
 jz mhsi_missing
 mov ecx,DWORD PTR [rax]
 mov DWORD PTR [rsp+224],ecx
 mov ecx,DWORD PTR [rax+4]
 mov DWORD PTR [rsp+228],ecx
 cmp QWORD PTR [rax+24],0
 je mhsi_unsupported
 cmp DWORD PTR [rsp+112],-1
 je mhsi_constraints
 mov ecx,DWORD PTR [rsp+112]
 mov edx,DWORD PTR [rsp+88]
 mov r8d,1118h
 call mhsi_member_access
 cmp eax,2
 je mhsi_unsupported
 test eax,eax
 jnz mhsi_access_denied
mhsi_constraints:
 cmp QWORD PTR [rsp+104],0
 je mhsi_signature
 test DWORD PTR [rsi+16],20h
 jnz mhsi_signature
 mov eax,DWORD PTR [rsp+112]
 shl rax,6
 add rax,QWORD PTR [r13+72]
 mov eax,DWORD PTR [rax+8]
 cmp eax,2
 ja mhsi_unsupported
 imul eax,DWORD PTR [r13+12]
 shl rax,2
 add rax,QWORD PTR [r13+216]
 mov QWORD PTR [rsp+120],rax
 mov edx,DWORD PTR [rsp+180]
 cmp edx,DWORD PTR [r13+12]
 jae mhsi_unsupported
 cmp DWORD PTR [rax+rdx*4],edx
 jne mhsi_unsupported
 xor r15d,r15d
mhsi_constraint_param:
 cmp r15d,DWORD PTR [rsp+176]
 jae mhsi_signature
 mov edx,DWORD PTR [rsp+r15*4+400]
 mov rax,QWORD PTR [rsp+120]
 cmp DWORD PTR [rax+rdx*4],edx
 jne mhsi_unsupported
 inc r15d
 jmp mhsi_constraint_param
mhsi_signature:
 ; The request retains original canonical Class IDs until the pure kernel
 ; erases references/subwords. No ordinary MethodUID or NMTH row is invented.
 lea r10,boom_mhn_intrinsic_resolver_pool
 mov r11,QWORD PTR [r10+24]
 mov DWORD PTR [rsp+1440],04E495342h
 mov DWORD PTR [rsp+1444],1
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
 call boom_mhn_basic_signature
 test eax,eax
 jnz mhsi_unsupported
 ; Lazy roots/class initialization precede allocating the fresh RMN.
 mov rcx,rbx
 lea rdx,boom_mhn_intrinsic_owner
 call boom_mhn_intrinsic_owner_ensure_roots
 test eax,eax
 jnz mhsi_unsupported
 cmp DWORD PTR [rbx],0
 jne mhsi_done
 mov rcx,QWORD PTR [r13+160]
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz mhsi_done
 cmp DWORD PTR [rbx],0
 jne mhsi_done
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
 jz mhsi_done
 mov QWORD PTR [rsp+2608],rax
 ; No Java/GC/alloc callback intervenes before strong-root publication.
 lea rcx,boom_mhn_intrinsic_owner
 lea rdx,[rsp+2592]
 call boom_mhn_intrinsic_owner_intern
 test eax,eax
 jnz mhsi_unsupported
 mov rdi,QWORD PTR [rsp+2624]
 test rdi,rdi
 jz mhsi_bad
 mov ecx,DWORD PTR [r13+224]
 mov rax,QWORD PTR [rsp+64]
 mov QWORD PTR [r14+rcx],rax
 mov ecx,DWORD PTR [r13+236]
 mov QWORD PTR [r14+rcx],rdi
 mov ecx,DWORD PTR [r13+244]
 mov DWORD PTR [r14+rcx],06011118h
 mov QWORD PTR [rsp+40],r14
 jmp mhsi_restore_success
mhsi_existing:
 cmp DWORD PTR [rsp+60],06011118h
 jne mhsi_unsupported
 mov rdx,rdi
 mov r8,QWORD PTR [r13+168]
 call mhsi_check_object
 test rax,rax
 jz mhsi_done
 lea rcx,boom_mhn_intrinsic_owner
 mov rdx,rdi
 call boom_mhn_intrinsic_owner_find
 test rax,rax
 jz mhsi_unsupported
 mov QWORD PTR [rsp+136],rax
 cmp DWORD PTR [rsp+360],1
 je mhsi_vm_info
 mov QWORD PTR [rsp+40],r14
 jmp mhsi_restore_success
mhsi_vm_info:
 ; Original native order: fresh Object[2], then initialize/allocate fresh Long.
 ; A preparing record explicitly roots the array across Long.ensure.
 mov rcx,QWORD PTR [r13+48]
 lea rdx,[rsp+368]
 call boom_mhn_method_scratch_acquire
 test eax,eax
 jnz mhsi_unsupported
 mov DWORD PTR [rsp+356],1
 mov QWORD PTR [rsp+320],2
 ; typed_multi_new fifth argument is Context32 at call stack +32.
 mov QWORD PTR [rsp+32],rbx
 mov rcx,r12
 lea rdx,[rsp+320]
 mov r8,QWORD PTR [r13+296]
 mov r9d,1
 call boom_typed_multi_new
 cmp DWORD PTR [rbx],0
 jne mhsi_done
 test rax,rax
 jz mhsi_bad
 mov QWORD PTR [rsp+344],rax
 mov rcx,QWORD PTR [r13+48]
 lea rdx,[rsp+368]
 mov r8,rax
 xor r9d,r9d
 call boom_mhn_method_scratch_set
 test eax,eax
 jnz mhsi_unsupported
 mov rcx,QWORD PTR [r13+288]
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz mhsi_done
 cmp DWORD PTR [rbx],0
 jne mhsi_done
 mov rcx,r12
 mov rdx,QWORD PTR [r13+328]
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz mhsi_done
 mov ecx,DWORD PTR [r13+324]
 mov QWORD PTR [rax+rcx],-2
 mov QWORD PTR [rsp+336],rax
 mov rcx,QWORD PTR [r13+48]
 lea rdx,[rsp+368]
 mov r8,QWORD PTR [rsp+344]
 mov r9,rax
 call boom_mhn_method_scratch_set
 test eax,eax
 jnz mhsi_unsupported
 mov rax,QWORD PTR [rsp+344]
 mov rdx,QWORD PTR [rsp+336]
 mov QWORD PTR [rax],rdx
 mov QWORD PTR [rax+8],r14
 mov QWORD PTR [rsp+40],rax
 jmp mhsi_restore_success
mhsi_missing:
 cmp DWORD PTR [rsi+24],1
 je mhsi_done
 mov r8d,2
 mov r9d,3
 jmp mhsi_error
mhsi_access_denied:
 cmp DWORD PTR [rsi+24],1
 je mhsi_done
 mov r8d,3
 mov r9d,4
 jmp mhsi_error
mhsi_not_static:
 cmp DWORD PTR [rsi+24],1
 je mhsi_done
 mov r8d,4
 mov r9d,5
 jmp mhsi_error
mhsi_null:
 xor r8d,r8d
 xor r9d,r9d
 jmp mhsi_error
mhsi_nothing:
 mov r8d,1
 mov r9d,2
mhsi_error:
 call mhsi_throw
 jmp mhsi_done
mhsi_restore_success:
 mov rax,QWORD PTR [rsp+48]
 mov QWORD PTR [rbx+4],rax
 mov eax,DWORD PTR [rsp+56]
 mov DWORD PTR [rbx+12],eax
 jmp mhsi_done
mhsi_bad:
 mov DWORD PTR [rbx],7
 jmp mhsi_done
mhsi_unsupported:
 cmp DWORD PTR [rbx],0
 jne mhsi_done
 mov DWORD PTR [rbx],20
mhsi_done:
 cmp DWORD PTR [rsp+356],0
 je mhsi_done_scratch
 mov rcx,QWORD PTR [r13+48]
 lea rdx,[rsp+368]
 call boom_mhn_method_scratch_release
 test eax,eax
 jz mhsi_done_scratch
 cmp DWORD PTR [rbx],0
 jne mhsi_done_scratch
 mov DWORD PTR [rbx],20
mhsi_done_scratch:
 cmp DWORD PTR [rsp+2656],0
 je mhsi_done_intrinsic
 lea rcx,boom_mhn_intrinsic_owner
 call boom_mhn_intrinsic_owner_leave
 test eax,eax
 jz mhsi_done_intrinsic
 cmp DWORD PTR [rbx],0
 jne mhsi_done_intrinsic
 mov DWORD PTR [rbx],20
mhsi_done_intrinsic:
 cmp DWORD PTR [rsp+364],0
 je mhsi_return
 mov rcx,QWORD PTR [r13+48]
 call boom_mhn_method_owner_leave
 test eax,eax
 jz mhsi_return
 cmp DWORD PTR [rbx],0
 jne mhsi_return
 mov DWORD PTR [rbx],20
mhsi_return:
 xor eax,eax
 test rbx,rbx
 jz mhsi_epilog
 cmp DWORD PTR [rbx],0
 jne mhsi_epilog
 mov rax,QWORD PTR [rsp+40]
mhsi_epilog:
 add rsp,2816
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
mhsi_service ENDP
