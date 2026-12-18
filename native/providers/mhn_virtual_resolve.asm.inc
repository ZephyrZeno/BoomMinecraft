; Ordinary REF5 and directly declared public REF9 symbolic resolution.
; Class selectors and interface-relative declaration slots remain distinct.
.code
PUBLIC boom_mhn_virtual_resolve_external
PUBLIC boom_mhn_virtual_vm_info_external
boom_mhn_virtual_resolve_external PROC
 xor r9d,r9d
 jmp mhvm_route
boom_mhn_virtual_resolve_external ENDP
boom_mhn_virtual_vm_info_external PROC
 mov r9d,1
 jmp mhvm_route
boom_mhn_virtual_vm_info_external ENDP
mhvm_route PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,48
 .allocstack 48
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov rdi,r8
 mov DWORD PTR [rsp+32],r9d
mhvm_route_common:
 test rbx,rbx
 jz mhvm_route_legacy
 cmp DWORD PTR [rbx],0
 jne mhvm_route_legacy
 cmp QWORD PTR [rbx+16],0
 jne mhvm_route_legacy
 test rsi,rsi
 jz mhvm_route_legacy
 mov rdx,QWORD PTR [rsi]
 test rdx,rdx
 jz mhvm_route_legacy
 mov rcx,QWORD PTR [boom_heap_ptr]
 test rcx,rcx
 jz mhvm_route_legacy
 call boom_heap_contains
 test eax,eax
 jz mhvm_route_legacy
 mov r10,QWORD PTR [rsi]
 lea r11,boom_mhn_method_pool
 mov rax,QWORD PTR [r11+120]
 cmp QWORD PTR [r10-8],rax
 jne mhvm_route_legacy
 mov eax,DWORD PTR [r10-24]
 and eax,0FFFFFFFDh
 cmp eax,0B00B0001h
 jne mhvm_route_legacy
 mov ecx,DWORD PTR [r11+244]
 mov eax,DWORD PTR [r10+rcx]
 and eax,0F0F0000h
 cmp eax,09010000h
 je mhvm_route_service
 cmp eax,05010000h
 je mhvm_route_service
 cmp eax,07010000h
 jne mhvm_route_legacy
 ; Only an already canonical direct virtual member is routed here. An
 ; unresolved REF7 findSpecial has distinct semantics and stays unprovided.
 mov ecx,DWORD PTR [r11+236]
 cmp QWORD PTR [r10+rcx],0
 je mhvm_route_legacy
mhvm_route_service:
 mov rcx,rbx
 mov rdx,rsi
 lea r8,boom_mhn_method_pool
 mov r9d,DWORD PTR [rsp+32]
 call mhvm_service
 jmp mhvm_route_return
mhvm_route_legacy:
 mov rcx,rbx
 mov rdx,rsi
 mov r8,rdi
 cmp DWORD PTR [rsp+32],0
 jne mhvm_route_legacy_info
 call boom_mhn_intrinsic_resolve_external
 jmp mhvm_route_return
mhvm_route_legacy_info:
 call boom_mhn_intrinsic_vm_info_external
mhvm_route_return:
 add rsp,48
 pop rdi
 pop rsi
 pop rbx
 ret
mhvm_route ENDP

; RBX Context, R13 exact readonly pool. R12 receives the actual heap.
mhvm_pool_valid PROC PRIVATE
 xor eax,eax
 lea r10,boom_mhn_method_pool
 cmp r13,r10
 jne mhvm_pv_done
 cmp DWORD PTR [r13],04D48524Dh
 jne mhvm_pv_done
 cmp DWORD PTR [r13+4],1
 jne mhvm_pv_done
 cmp DWORD PTR [r13+8],512
 jne mhvm_pv_done
 mov ecx,16
mhvm_pv_ptr:
 cmp QWORD PTR [r13+rcx],0
 je mhvm_pv_done
 add ecx,8
 cmp ecx,208
 jb mhvm_pv_ptr
 cmp QWORD PTR [r13+216],0
 je mhvm_pv_done
 cmp QWORD PTR [r13+288],0
 je mhvm_pv_done
 cmp QWORD PTR [r13+296],0
 je mhvm_pv_done
 cmp DWORD PTR [r13+276],0
 jne mhvm_pv_done
 cmp QWORD PTR [r13+328],0
 je mhvm_pv_done
 mov ecx,336
mhvm_pv_reserved:
 cmp QWORD PTR [r13+rcx],0
 jne mhvm_pv_done
 add ecx,8
 cmp ecx,512
 jb mhvm_pv_reserved
 mov r10,QWORD PTR [r13+16]
 mov r12,QWORD PTR [r10]
 test r12,r12
 jz mhvm_pv_done
 cmp DWORD PTR [r12],048454150h
 jne mhvm_pv_done
 cmp DWORD PTR [r12+4],1
 jne mhvm_pv_done
 mov r10,QWORD PTR [r13+24]
 cmp DWORD PTR [r10],052545950h
 jne mhvm_pv_done
 cmp DWORD PTR [r10+4],2
 jne mhvm_pv_done
 mov ecx,DWORD PTR [r10+12]
 cmp DWORD PTR [r13+12],ecx
 ja mhvm_pv_done
 cmp DWORD PTR [r13+208],ecx
 ja mhvm_pv_done
 mov r10,QWORD PTR [r13+32]
 cmp DWORD PTR [r10],04A434C53h
 jne mhvm_pv_done
 cmp DWORD PTR [r10+4],1
 jne mhvm_pv_done
 cmp DWORD PTR [r10+12],ecx
 jne mhvm_pv_done
 mov r11,QWORD PTR [r13+16]
 cmp QWORD PTR [r10+48],r11
 jne mhvm_pv_done
 mov r10,QWORD PTR [r13+64]
 cmp DWORD PTR [r10],04E4D5448h
 jne mhvm_pv_done
 cmp DWORD PTR [r10+4],1
 jne mhvm_pv_done
 cmp DWORD PTR [r10+8],ecx
 jne mhvm_pv_done
 cmp DWORD PTR [r10+120],144
 jne mhvm_pv_done
 cmp DWORD PTR [r10+124],16
 jne mhvm_pv_done
 mov r10,QWORD PTR [r13+40]
 cmp DWORD PTR [r10],05246484Dh
 jne mhvm_pv_done
 mov ecx,DWORD PTR [r10+12]
 cmp ecx,DWORD PTR [r13+12]
 jne mhvm_pv_done
 mov eax,1
mhvm_pv_done:
 ret
mhvm_pool_valid ENDP

; RDX normal VM oop, R8 source layout; normal-domain check, not forged sandbox.
mhvm_check_object PROC PRIVATE FRAME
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
 jz mhvm_co_bad
 mov rcx,rsi
 mov rdx,rdi
 mov r8,rbx
 call boom_object_check
 jmp mhvm_co_done
mhvm_co_bad:
 mov DWORD PTR [rbx],7
 xor eax,eax
mhvm_co_done:
 add rsp,40
 pop rdi
 pop rsi
 ret
mhvm_check_object ENDP

; R8D original source Class ID, RDX canonical Class mirror. No callbacks.
; Actual loader/module Java fields must match the actual JCLS root identities.
mhvm_class_source_ok PROC PRIVATE
 xor eax,eax
 cmp r8d,DWORD PTR [r13+208]
 jae mhvm_cs_done
 mov r10,r8
 shl r10,6
 add r10,QWORD PTR [r13+72]
 cmp DWORD PTR [r10+44],1
 jne mhvm_cs_done
 mov r11,QWORD PTR [r13+32]
 imul r9,r8,48
 add r9,QWORD PTR [r11+24]
 mov ecx,DWORD PTR [r9+16]
 cmp ecx,DWORD PTR [r10+8]
 jne mhvm_cs_done
 cmp ecx,DWORD PTR [r11+84]
 jae mhvm_cs_done
 mov r10,QWORD PTR [r11+56]
 mov r10,QWORD PTR [r10+rcx*8]
 test ecx,ecx
 jz mhvm_cs_loader
 test r10,r10
 jz mhvm_cs_done
mhvm_cs_loader:
 mov ecx,DWORD PTR [r13+256]
 cmp QWORD PTR [rdx+rcx],r10
 jne mhvm_cs_done
 mov ecx,DWORD PTR [r9+20]
 cmp ecx,DWORD PTR [r11+88]
 jae mhvm_cs_done
 mov r10,QWORD PTR [r11+64]
 mov r10,QWORD PTR [r10+rcx*8]
 test r10,r10
 jz mhvm_cs_done
 mov ecx,DWORD PTR [r13+260]
 cmp QWORD PTR [rdx+rcx],r10
 jne mhvm_cs_done
 mov eax,1
mhvm_cs_done:
 ret
mhvm_class_source_ok ENDP

; CallerID ECX, selected holderID EDX, recognized modifiers R8D.
; 0 allowed/1 denied/2 unsupported unresolved nest/special accessor domain.
; A public member is allowed by Reflection::verify_member_access itself;
; the original Java Lookup performs its module/lookup capability checks.
mhvm_member_access PROC PRIVATE
 cmp ecx,edx
 je mhvm_ma_yes
 test r8d,1
 jnz mhvm_ma_yes
 mov r9,rcx
 shl r9,6
 add r9,QWORD PTR [r13+72]
 mov r10,rdx
 shl r10,6
 add r10,QWORD PTR [r13+72]
 test DWORD PTR [r9+52],1
 jnz mhvm_ma_yes
 test r8d,4
 jz mhvm_ma_package
 test DWORD PTR [r9+4],200h
 jnz mhvm_ma_package
 ; REF6 is static, therefore protected subclass receiver restriction is empty.
 mov eax,ecx
 xor r11d,r11d
mhvm_ma_super:
 cmp eax,edx
 je mhvm_ma_yes
 inc r11d
 cmp r11d,128
 ja mhvm_ma_unknown
 shl rax,6
 add rax,QWORD PTR [r13+72]
 cmp DWORD PTR [rax+44],1
 jne mhvm_ma_unknown
 mov eax,DWORD PTR [rax]
 cmp eax,-1
 jne mhvm_ma_super
mhvm_ma_package:
 test r8d,2
 jnz mhvm_ma_private
 mov eax,DWORD PTR [r9+12]
 cmp eax,DWORD PTR [r10+12]
 je mhvm_ma_yes
 jmp mhvm_ma_no
mhvm_ma_private:
 cmp DWORD PTR [r9+20],1
 jne mhvm_ma_unknown
 cmp DWORD PTR [r10+20],1
 jne mhvm_ma_unknown
 mov eax,DWORD PTR [r9+16]
 cmp eax,DWORD PTR [r10+16]
 je mhvm_ma_yes
mhvm_ma_no:
 mov eax,1
 ret
mhvm_ma_unknown:
 mov eax,2
 ret
mhvm_ma_yes:
 xor eax,eax
 ret
mhvm_member_access ENDP

; Exception row R8D/message row R9D. Successful callback restores the actual
; incoming PC/method/depth; a failing Java callback keeps its genuine error.
; Established native-frame quiescent-GC discipline; no automatic collection.
mhvm_throw PROC PRIVATE FRAME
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
 jnz mhvm_th_done
 mov rcx,rbx
 mov rdx,QWORD PTR [r13+184]
 mov r8,QWORD PTR [rdi]
 mov r9d,DWORD PTR [rdi+8]
 call boom_java_property_copy
 cmp DWORD PTR [rbx],0
 jne mhvm_th_done
 test rax,rax
 jz mhvm_th_bad
 mov QWORD PTR [rsp+48],rax
 mov rax,QWORD PTR [r13+16]
 mov rcx,QWORD PTR [rax]
 mov rdx,QWORD PTR [rsi+8]
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz mhvm_th_done
 mov QWORD PTR [rsp+40],rax
 mov rcx,rbx
 lea rdx,[rsp+40]
 call QWORD PTR [rsi+16]
 cmp DWORD PTR [rbx],0
 jne mhvm_th_done
 mov rax,QWORD PTR [rsp+80]
 mov QWORD PTR [rbx+4],rax
 mov eax,DWORD PTR [rsp+88]
 mov DWORD PTR [rbx+12],eax
 mov rcx,rbx
 mov rdx,QWORD PTR [rsp+40]
 mov r8,QWORD PTR [r13+24]
 mov r9,QWORD PTR [r13+176]
 call boom_exception_set32
 jmp mhvm_th_done
mhvm_th_bad:
 mov DWORD PTR [rbx],7
mhvm_th_done:
 xor eax,eax
 add rsp,112
 pop r12
 pop rdi
 pop rsi
 ret
mhvm_throw ENDP

; UID ECX, NMTH144 RDX, requested flags R8D, private Row32 R9.
mhvm_source_row PROC PRIVATE FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 and r8d,0F000000h
 cmp r8d,09000000h
 mov r8,rdx
 mov edx,ecx
 lea rcx,boom_mhn_virtual_pool
 jne mhvm_source_class
 call boom_mhn_interface_source_query
 jmp mhvm_source_done
mhvm_source_class:
 call boom_mhn_virtual_source_query
mhvm_source_done:
 add rsp,40
 ret
mhvm_source_row ENDP
mhvm_service PROC PRIVATE FRAME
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
 sub rsp,1472
 .allocstack 1472
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov r13,r8
 mov DWORD PTR [rsp+360],r9d
 mov DWORD PTR [rsp+364],0
 mov DWORD PTR [rsp+356],0
 mov QWORD PTR [rsp+40],0
 test rbx,rbx
 jz mhvm_done
 cmp DWORD PTR [rbx],0
 jne mhvm_done
 cmp QWORD PTR [rbx+16],0
 jne mhvm_done
 mov rax,QWORD PTR [rbx+4]
 mov QWORD PTR [rsp+48],rax
 mov eax,DWORD PTR [rbx+12]
 mov DWORD PTR [rsp+56],eax
 test rsi,rsi
 jz mhvm_bad
 cmp DWORD PTR [rsp+360],1
 ja mhvm_bad
 call mhvm_pool_valid
 test eax,eax
 jz mhvm_bad
 mov rcx,QWORD PTR [r13+48]
 call boom_mhn_method_owner_enter
 test eax,eax
 jnz mhvm_unsupported
 mov DWORD PTR [rsp+364],1
 mov r14,QWORD PTR [rsi]
 test r14,r14
 jz mhvm_null
 mov rdx,r14
 mov r8,QWORD PTR [r13+120]
 call mhvm_check_object
 test rax,rax
 jz mhvm_done
 mov ecx,DWORD PTR [r13+244]
 mov eax,DWORD PTR [r14+rcx]
 mov DWORD PTR [rsp+60],eax
 and eax,0F0F0000h
 cmp eax,09010000h
 je mhvm_member_flags_valid
 cmp eax,05010000h
 je mhvm_member_flags_valid
 cmp eax,07010000h
 jne mhvm_unsupported
mhvm_member_flags_valid:
 mov ecx,DWORD PTR [r13+236]
 mov rdi,QWORD PTR [r14+rcx]
 test rdi,rdi
 jnz mhvm_existing
 cmp DWORD PTR [rsp+360],0
 jne mhvm_unsupported
 mov ecx,DWORD PTR [r13+224]
 mov rax,QWORD PTR [r14+rcx]
 mov QWORD PTR [rsp+64],rax
 test rax,rax
 jz mhvm_nothing
 mov ecx,DWORD PTR [r13+228]
 mov rax,QWORD PTR [r14+rcx]
 mov QWORD PTR [rsp+72],rax
 test rax,rax
 jz mhvm_nothing
 mov ecx,DWORD PTR [r13+232]
 mov rax,QWORD PTR [r14+rcx]
 mov QWORD PTR [rsp+80],rax
 test rax,rax
 jz mhvm_nothing
 mov rcx,rbx
 mov rdx,QWORD PTR [r13+32]
 mov r8,QWORD PTR [rsp+64]
 call boom_java_class_typeid
 cmp eax,-1
 je mhvm_done
 mov DWORD PTR [rsp+88],eax
 cmp eax,DWORD PTR [r13+208]
 jae mhvm_unsupported
 mov r8d,eax
 mov rdx,QWORD PTR [rsp+64]
 call mhvm_class_source_ok
 test eax,eax
 jz mhvm_unsupported
 mov rdx,QWORD PTR [rsp+80]
 mov r8,QWORD PTR [r13+104]
 call mhvm_check_object
 test rax,rax
 jz mhvm_done
 mov ecx,DWORD PTR [r13+248]
 mov r8,QWORD PTR [rax+rcx]
 mov rcx,rbx
 mov rdx,QWORD PTR [r13+32]
 call boom_java_class_typeid
 cmp eax,-1
 je mhvm_done
 mov DWORD PTR [rsp+180],eax
 cmp eax,DWORD PTR [r13+12]
 jae mhvm_unsupported
 mov rax,QWORD PTR [rsp+80]
 mov ecx,DWORD PTR [r13+252]
 mov rdi,QWORD PTR [rax+rcx]
 mov rcx,r12
 mov rdx,rdi
 call boom_heap_contains
 test eax,eax
 jz mhvm_bad
 mov rcx,rdi
 mov rdx,QWORD PTR [r13+24]
 mov r8,rbx
 call boom_runtime_row
 test rax,rax
 jz mhvm_done
 mov ecx,DWORD PTR [r13+320]
 cmp DWORD PTR [rax+16],ecx
 jne mhvm_bad
 cmp DWORD PTR [rax+20],2
 jne mhvm_bad
 cmp DWORD PTR [rax+36],3
 jne mhvm_bad
 mov rax,QWORD PTR [rdi-16]
 test al,7
 jnz mhvm_bad
 shr rax,3
 cmp rax,255
 ja mhvm_unsupported
 cmp eax,DWORD PTR [rdi-20]
 jne mhvm_bad
 mov DWORD PTR [rsp+176],eax
 mov QWORD PTR [rsp+96],rdi
 lea rax,[rsp+400]
 mov QWORD PTR [rsp+184],rax
 xor r15d,r15d
mhvm_parameter_ids:
 cmp r15d,DWORD PTR [rsp+176]
 jae mhvm_name
 mov rax,QWORD PTR [rsp+96]
 mov r8,QWORD PTR [rax+r15*8]
 mov rcx,rbx
 mov rdx,QWORD PTR [r13+32]
 call boom_java_class_typeid
 cmp eax,-1
 je mhvm_done
 cmp eax,DWORD PTR [r13+12]
 jae mhvm_unsupported
 mov DWORD PTR [rsp+r15*4+400],eax
 inc r15d
 jmp mhvm_parameter_ids
mhvm_name:
 mov rdx,QWORD PTR [rsp+72]
 mov r8,QWORD PTR [r13+136]
 call mhvm_check_object
 test rax,rax
 jz mhvm_done
 mov ecx,DWORD PTR [r13+268]
 movzx edi,BYTE PTR [rax+rcx]
 cmp edi,1
 ja mhvm_bad
 mov ecx,DWORD PTR [r13+264]
 mov r15,QWORD PTR [rax+rcx]
 mov rcx,r12
 mov rdx,r15
 call boom_heap_contains
 test eax,eax
 jz mhvm_bad
 mov eax,DWORD PTR [r13+316]
 cmp QWORD PTR [r15-8],rax
 jne mhvm_bad
 cmp DWORD PTR [r15-20],0
 jne mhvm_bad
 mov rax,QWORD PTR [r15-16]
 cmp rax,131070
 ja mhvm_unsupported
 test edi,edi
 jz mhvm_name_count
 test al,1
 jnz mhvm_bad
 shr rax,1
mhvm_name_count:
 cmp rax,65535
 ja mhvm_unsupported
 mov QWORD PTR [rsp+160],r15
 mov DWORD PTR [rsp+168],eax
 mov DWORD PTR [rsp+172],edi
 mov rax,QWORD PTR [rsi+8]
 mov QWORD PTR [rsp+104],rax
 mov DWORD PTR [rsp+112],-1
 test rax,rax
 jz mhvm_lookup_ready
 mov rcx,rbx
 mov rdx,QWORD PTR [r13+32]
 mov r8,rax
 call boom_java_class_typeid
 cmp eax,-1
 je mhvm_done
 mov DWORD PTR [rsp+112],eax
 mov r8d,eax
 mov rdx,QWORD PTR [rsp+104]
 call mhvm_class_source_ok
 test eax,eax
 jz mhvm_unsupported
mhvm_lookup_ready:
 mov QWORD PTR [rsp+192],0
 mov QWORD PTR [rsp+200],0
 mov QWORD PTR [rsp+208],0
 mov QWORD PTR [rsp+216],0
 mov rcx,r13
 lea rdx,[rsp+160]
 mov r8d,DWORD PTR [rsp+88]
 lea r9,[rsp+224]
 call mhmm_lookup
 cmp eax,1
 je mhvm_missing
 cmp eax,2
 je mhvm_unsupported
 test eax,eax
 jnz mhvm_bad
 cmp DWORD PTR [rsp+112],-1
 je mhvm_constraints
 mov ecx,DWORD PTR [rsp+112]
 mov edx,DWORD PTR [rsp+236]
 mov r8d,DWORD PTR [rsp+244]
 call mhvm_member_access
 cmp eax,2
 je mhvm_unsupported
 test eax,eax
 jnz mhvm_access_denied
mhvm_constraints:
 cmp QWORD PTR [rsp+104],0
 je mhvm_instance_check
 test DWORD PTR [rsi+16],20h
 jnz mhvm_instance_check
 mov eax,DWORD PTR [rsp+112]
 shl rax,6
 add rax,QWORD PTR [r13+72]
 mov eax,DWORD PTR [rax+8]
 cmp eax,2
 ja mhvm_unsupported
 imul eax,DWORD PTR [r13+12]
 shl rax,2
 add rax,QWORD PTR [r13+216]
 mov QWORD PTR [rsp+120],rax
 ; Compare each signature identity in both known source loader namespaces.
 mov rdi,QWORD PTR [rsp+224]
 mov edx,DWORD PTR [rdi+52]
 mov rax,QWORD PTR [rsp+120]
 cmp edx,DWORD PTR [r13+12]
 jae mhvm_unsupported
 mov eax,DWORD PTR [rax+rdx*4]
 cmp eax,edx
 jne mhvm_unsupported
 xor r15d,r15d
mhvm_constraint_param:
 cmp r15d,DWORD PTR [rsp+176]
 jae mhvm_instance_check
 mov rax,QWORD PTR [rdi+16]
 mov edx,DWORD PTR [rax+r15*4]
 cmp edx,DWORD PTR [r13+12]
 jae mhvm_unsupported
 mov rax,QWORD PTR [rsp+120]
 mov eax,DWORD PTR [rax+rdx*4]
 cmp eax,edx
 jne mhvm_unsupported
 inc r15d
 jmp mhvm_constraint_param
mhvm_instance_check:
 test DWORD PTR [rsp+244],8
 jnz mhvm_not_instance
 ; Access, loader constraints and staticness have been checked in that order.
 ; Interface inheritance and Object methods require separate resolution.
 cmp BYTE PTR [rsp+63],9
 jne mhvm_identity
 mov eax,DWORD PTR [rsp+88]
 cmp eax,DWORD PTR [rsp+236]
 jne mhvm_unsupported
mhvm_identity:
 mov ecx,DWORD PTR [rsp+232]
 mov rdx,QWORD PTR [rsp+224]
 mov r8d,DWORD PTR [rsp+60]
 lea r9,[rsp+1440]
 call mhvm_source_row
 test rax,rax
 jz mhvm_unsupported
 mov QWORD PTR [rsp+1432],rax
 mov edx,DWORD PTR [rax+12]
 mov DWORD PTR [rsp+244],edx
 mov rdx,QWORD PTR [rax+16]
 mov QWORD PTR [rsp+1424],rdx
 ; The target holder mirror is loaded (not initialized) before RMN allocation.
 mov rcx,rbx
 mov rdx,QWORD PTR [r13+32]
 mov r8d,DWORD PTR [rsp+236]
 call boom_java_class_load
 cmp DWORD PTR [rbx],0
 jne mhvm_done
 test rax,rax
 jz mhvm_bad
 mov QWORD PTR [rsp+128],rax
 mov rdx,rax
 mov r8d,DWORD PTR [rsp+236]
 call mhvm_class_source_ok
 test eax,eax
 jz mhvm_unsupported
 ; All callbacks occur before creating the fresh RMN candidate.
 mov rcx,QWORD PTR [r13+160]
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz mhvm_done
 cmp DWORD PTR [rbx],0
 jne mhvm_done
 mov eax,DWORD PTR [rsp+232]
 mov DWORD PTR [rsp+256],eax
 mov eax,DWORD PTR [rsp+236]
 mov DWORD PTR [rsp+260],eax
 mov eax,DWORD PTR [rsp+240]
 mov DWORD PTR [rsp+264],eax
 mov eax,DWORD PTR [rsp+244]
 mov DWORD PTR [rsp+268],eax
 mov rax,QWORD PTR [rsp+224]
 mov QWORD PTR [rsp+272],rax
 mov QWORD PTR [rsp+280],0
 mov rax,QWORD PTR [rsp+128]
 mov QWORD PTR [rsp+288],rax
 mov rax,QWORD PTR [r13+56]
 mov rax,QWORD PTR [rax+48]
 mov QWORD PTR [rsp+304],rax
 mov QWORD PTR [rsp+312],0
 mov rcx,r12
 mov rdx,QWORD PTR [r13+168]
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz mhvm_done
 mov QWORD PTR [rsp+296],rax
 ; No Java callback occurs between object_new and this strong-root commit.
 mov rcx,QWORD PTR [r13+48]
 lea rdx,[rsp+256]
 lea r8,boom_mhn_virtual_pool
 call boom_mhn_virtual_owner_intern
 test eax,eax
 jnz mhvm_unsupported
 mov rdi,QWORD PTR [rsp+312]
 test rdi,rdi
 jz mhvm_bad
 mov ecx,DWORD PTR [r13+224]
 mov rax,QWORD PTR [rsp+128]
 mov QWORD PTR [r14+rcx],rax
 mov ecx,DWORD PTR [r13+236]
 mov QWORD PTR [r14+rcx],rdi
 mov ecx,DWORD PTR [r13+244]
 mov eax,DWORD PTR [rsp+268]
 mov DWORD PTR [r14+rcx],eax
 ; name/type/resolution remain exactly the original Java values.
 mov QWORD PTR [rsp+40],r14
 jmp mhvm_restore_success
mhvm_existing:
 mov rdx,rdi
 mov r8,QWORD PTR [r13+168]
 call mhvm_check_object
 test rax,rax
 jz mhvm_done
 mov rcx,QWORD PTR [r13+48]
 mov rdx,rdi
 call boom_mhn_method_owner_find
 test rax,rax
 jz mhvm_unsupported
 mov QWORD PTR [rsp+136],rax
 mov ecx,DWORD PTR [rax+16]
 mov rdx,QWORD PTR [rax+40]
 mov r8d,DWORD PTR [rsp+60]
 lea r9,[rsp+1440]
 call mhvm_source_row
 test rax,rax
 jz mhvm_unsupported
 mov QWORD PTR [rsp+1432],rax
 mov edx,DWORD PTR [rax+12]
 mov ecx,DWORD PTR [rsp+60]
 and ecx,0F0FFFFFFh
 mov r8d,edx
 and r8d,0F0FFFFFFh
 cmp r8d,ecx
 jne mhvm_unsupported
 mov rcx,QWORD PTR [rsp+136]
 cmp DWORD PTR [rcx+28],edx
 jne mhvm_unsupported
 mov rdx,QWORD PTR [rax+16]
 mov QWORD PTR [rsp+1424],rdx
 cmp DWORD PTR [rsp+360],1
 je mhvm_vm_info
 mov QWORD PTR [rsp+40],r14
 jmp mhvm_restore_success
mhvm_vm_info:
 ; Original native order: fresh Object[2], then initialize/allocate fresh Long.
 ; A preparing record explicitly roots the array across Long.ensure.
 mov rcx,QWORD PTR [r13+48]
 lea rdx,[rsp+368]
 call boom_mhn_method_scratch_acquire
 test eax,eax
 jnz mhvm_unsupported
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
 jne mhvm_done
 test rax,rax
 jz mhvm_bad
 mov QWORD PTR [rsp+344],rax
 mov rcx,QWORD PTR [r13+48]
 lea rdx,[rsp+368]
 mov r8,rax
 xor r9d,r9d
 call boom_mhn_method_scratch_set
 test eax,eax
 jnz mhvm_unsupported
 mov rcx,QWORD PTR [r13+288]
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz mhvm_done
 cmp DWORD PTR [rbx],0
 jne mhvm_done
 mov rcx,r12
 mov rdx,QWORD PTR [r13+328]
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz mhvm_done
 mov ecx,DWORD PTR [r13+324]
 mov rdx,QWORD PTR [rsp+1424]
 mov QWORD PTR [rax+rcx],rdx
 mov QWORD PTR [rsp+336],rax
 mov rcx,QWORD PTR [r13+48]
 lea rdx,[rsp+368]
 mov r8,QWORD PTR [rsp+344]
 mov r9,rax
 call boom_mhn_method_scratch_set
 test eax,eax
 jnz mhvm_unsupported
 mov rax,QWORD PTR [rsp+344]
 mov rdx,QWORD PTR [rsp+336]
 mov QWORD PTR [rax],rdx
 mov QWORD PTR [rax+8],r14
 mov QWORD PTR [rsp+40],rax
 jmp mhvm_restore_success
mhvm_missing:
 cmp DWORD PTR [rsi+24],1
 je mhvm_done
 mov r8d,2
 mov r9d,3
 jmp mhvm_error
mhvm_access_denied:
 cmp DWORD PTR [rsi+24],1
 je mhvm_done
 mov r8d,3
 mov r9d,4
 jmp mhvm_error
mhvm_not_instance:
 cmp DWORD PTR [rsi+24],1
 je mhvm_done
 mov r8d,4
 mov r9d,3
 jmp mhvm_error
mhvm_null:
 xor r8d,r8d
 xor r9d,r9d
 jmp mhvm_error
mhvm_nothing:
 mov r8d,1
 mov r9d,2
mhvm_error:
 call mhvm_throw
 jmp mhvm_done
mhvm_restore_success:
 mov rax,QWORD PTR [rsp+48]
 mov QWORD PTR [rbx+4],rax
 mov eax,DWORD PTR [rsp+56]
 mov DWORD PTR [rbx+12],eax
 jmp mhvm_done
mhvm_bad:
 mov DWORD PTR [rbx],7
 jmp mhvm_done
mhvm_unsupported:
 cmp DWORD PTR [rbx],0
 jne mhvm_done
 mov DWORD PTR [rbx],20
mhvm_done:
 cmp DWORD PTR [rsp+356],0
 je mhvm_done_scratch
 mov rcx,QWORD PTR [r13+48]
 lea rdx,[rsp+368]
 call boom_mhn_method_scratch_release
 test eax,eax
 jz mhvm_done_scratch
 cmp DWORD PTR [rbx],0
 jne mhvm_done_scratch
 mov DWORD PTR [rbx],20
mhvm_done_scratch:
 cmp DWORD PTR [rsp+364],0
 je mhvm_return
 mov rcx,QWORD PTR [r13+48]
 call boom_mhn_method_owner_leave
 test eax,eax
 jz mhvm_return
 cmp DWORD PTR [rbx],0
 jne mhvm_return
 mov DWORD PTR [rbx],20
mhvm_return:
 xor eax,eax
 test rbx,rbx
 jz mhvm_epilog
 cmp DWORD PTR [rbx],0
 jne mhvm_epilog
 mov rax,QWORD PTR [rsp+40]
mhvm_epilog:
 add rsp,1472
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
mhvm_service ENDP
