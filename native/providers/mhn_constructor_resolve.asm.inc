; MHCR64/1: symbolic REF_newInvokeSpecial metadata resolution.
; Exact declared RTCN Row80 authority; canonical REF7 RMN in the old root bank.
; Resolution preserves all original name/type/resolution Java fields. It neither
; initializes the target holder nor allocates/invokes its constructor receiver.
.const
ALIGN 2
mhcr_ctor_name WORD 60,105,110,105,116,62
.code
PUBLIC boom_mhn_constructor_resolve_external
boom_mhn_constructor_resolve_external PROC FRAME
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
 test rbx,rbx
 jz mhcr_route_legacy
 cmp DWORD PTR [rbx],0
 jne mhcr_route_legacy
 cmp QWORD PTR [rbx+16],0
 jne mhcr_route_legacy
 test rsi,rsi
 jz mhcr_route_legacy
 mov rdx,QWORD PTR [rsi]
 test rdx,rdx
 jz mhcr_route_legacy
 mov rcx,QWORD PTR [boom_heap_ptr]
 test rcx,rcx
 jz mhcr_route_legacy
 call boom_heap_contains
 test eax,eax
 jz mhcr_route_legacy
 mov r10,QWORD PTR [rsi]
 lea r11,boom_mhn_method_pool
 mov rax,QWORD PTR [r11+120]
 cmp QWORD PTR [r10-8],rax
 jne mhcr_route_legacy
 mov eax,DWORD PTR [r10-24]
 and eax,0FFFFFFFDh
 cmp eax,0B00B0001h
 jne mhcr_route_legacy
 mov ecx,DWORD PTR [r11+244]
 mov eax,DWORD PTR [r10+rcx]
 and eax,0F0F0000h
 cmp eax,08020000h
 je mhcr_route_service
 cmp eax,07020000h
 jne mhcr_route_legacy
 mov ecx,DWORD PTR [r11+236]
 cmp QWORD PTR [r10+rcx],0
 je mhcr_route_legacy
mhcr_route_service:
 mov rcx,rbx
 mov rdx,rsi
 lea r8,boom_mhn_method_pool
 call mhcr_service
 jmp mhcr_route_return
mhcr_route_legacy:
 mov rcx,rbx
 mov rdx,rsi
 mov r8,rdi
 call boom_mhn_invoke_basic_resolve_external
mhcr_route_return:
 add rsp,48
 pop rdi
 pop rsi
 pop rbx
 ret
boom_mhn_constructor_resolve_external ENDP

; After owner.enter, before any Scratch publication. All private helpers are
; source-projected into this object; no EXTERN references to private old labels.
; R13 exact MHRM512, R12 actual heap. Only volatile registers are changed.
mhcr_authority_valid PROC PRIVATE
 xor eax,eax
 lea r10,boom_heap_ptr
 cmp QWORD PTR [r13+16],r10
 jne mhcr_av_no
 lea r10,boom_normal_method_pool
 cmp QWORD PTR [r13+64],r10
 jne mhcr_av_no
 lea r10,boom_mhn_constructor_resolve_pool
 cmp DWORD PTR [r10],05243484Dh
 jne mhcr_av_done
 cmp DWORD PTR [r10+4],1
 jne mhcr_av_done
 cmp DWORD PTR [r10+8],64
 jne mhcr_av_done
 cmp QWORD PTR [r10+16],r13
 jne mhcr_av_done
 mov edx,DWORD PTR [r10+12]
 cmp edx,DWORD PTR [r13+12]
 jae mhcr_av_done
 cmp QWORD PTR [r10+48],0
 jne mhcr_av_done
 cmp QWORD PTR [r10+56],0
 jne mhcr_av_done
 lea r11,boom_provider_constructor_pool
 cmp QWORD PTR [r10+24],r11
 jne mhcr_av_done
 cmp DWORD PTR [r11],04E435452h
 jne mhcr_av_done
 cmp DWORD PTR [r11+4],1
 jne mhcr_av_done
 cmp DWORD PTR [r11+112],16
 jne mhcr_av_done
 cmp DWORD PTR [r11+116],80
 jne mhcr_av_done
 mov ecx,DWORD PTR [r13+208]
 cmp DWORD PTR [r11+8],ecx
 jne mhcr_av_done
 mov rdx,QWORD PTR [r13+32]
 cmp QWORD PTR [r11+16],rdx
 jne mhcr_av_done
 mov rdx,QWORD PTR [r13+16]
 cmp QWORD PTR [r11+24],rdx
 jne mhcr_av_done
 cmp QWORD PTR [r11+32],0
 je mhcr_av_done
 cmp QWORD PTR [r11+40],0
 je mhcr_av_done
 lea rdx,boom_mhn_constructor_init_pool
 cmp QWORD PTR [r10+32],rdx
 jne mhcr_av_done
 cmp DWORD PTR [rdx],04D484349h
 jne mhcr_av_done
 cmp DWORD PTR [rdx+4],1
 jne mhcr_av_done
 cmp DWORD PTR [rdx+8],96
 jne mhcr_av_done
 cmp DWORD PTR [rdx+12],0
 jne mhcr_av_done
 cmp QWORD PTR [rdx+16],r13
 jne mhcr_av_done
 cmp QWORD PTR [rdx+24],r11
 jne mhcr_av_done
 mov rcx,QWORD PTR [r11+48]
 cmp QWORD PTR [rdx+32],rcx
 jne mhcr_av_done
 cmp DWORD PTR [rdx+68],0
 jne mhcr_av_done
 cmp QWORD PTR [rdx+72],0
 jne mhcr_av_done
 cmp QWORD PTR [rdx+80],0
 jne mhcr_av_done
 cmp QWORD PTR [rdx+88],0
 jne mhcr_av_done
 mov rdx,QWORD PTR [r13+64]
 mov rcx,QWORD PTR [r13+32]
 cmp QWORD PTR [rdx+16],rcx
 jne mhcr_av_done
 mov rcx,QWORD PTR [r13+16]
 cmp QWORD PTR [rdx+24],rcx
 jne mhcr_av_done
 cmp QWORD PTR [rdx+56],0
 je mhcr_av_done
 lea r11,boom_mhn_method_owner_pool
 cmp QWORD PTR [r13+56],r11
 jne mhcr_av_done
 lea r10,boom_mhn_method_owner
 cmp QWORD PTR [r13+48],r10
 jne mhcr_av_done
 cmp QWORD PTR [r10+48],r11
 jne mhcr_av_done
 mov rax,QWORD PTR [r13+16]
 cmp QWORD PTR [r11+16],rax
 jne mhcr_av_no
 cmp QWORD PTR [r10+56],rax
 jne mhcr_av_no
 mov rax,QWORD PTR [r13+32]
 cmp QWORD PTR [r11+80],rax
 jne mhcr_av_no
 mov rax,QWORD PTR [r13+24]
 cmp QWORD PTR [r11+88],rax
 jne mhcr_av_no
 mov rax,QWORD PTR [r13+64]
 cmp QWORD PTR [r11+120],rax
 jne mhcr_av_no
 mov rax,QWORD PTR [r13+88]
 cmp QWORD PTR [r11+96],rax
 jne mhcr_av_no
 mov rax,QWORD PTR [r13+160]
 cmp QWORD PTR [r11+64],rax
 jne mhcr_av_no
 mov rax,QWORD PTR [r13+168]
 cmp QWORD PTR [r11+72],rax
 jne mhcr_av_no
 mov eax,DWORD PTR [r13+212]
 cmp DWORD PTR [r11+104],eax
 jne mhcr_av_no
 mov eax,DWORD PTR [r13+208]
 cmp DWORD PTR [r11+112],eax
 jne mhcr_av_no
 mov eax,DWORD PTR [r13+284]
 cmp DWORD PTR [r11+108],eax
 jne mhcr_av_no
 mov rax,QWORD PTR [r11+48]
 cmp QWORD PTR [boom_mhn_constructor_resolve_pool+40],rax
 jne mhcr_av_no
 cmp QWORD PTR [r10+64],rax
 jne mhcr_av_no
 mov eax,1
 ret
mhcr_av_no:
 xor eax,eax
mhcr_av_done:
 xor eax,eax
 ret
mhcr_authority_valid ENDP

; Actual Row80 RCX / MHRM RDX / expected holder R8D -> EAX 1 valid,
; EDX UID, R8D canonical flags. No target-code readiness or Java callbacks.
mhcr_row_identity PROC PRIVATE
 mov r9,rcx
 mov r10,rdx
 mov r11,QWORD PTR [boom_mhn_constructor_resolve_pool+24]
 mov rax,rcx
 sub rax,QWORD PTR [r11+40]
 jc mhcr_ri_no
 mov edx,DWORD PTR [r11+12]
 imul rdx,80
 cmp rax,rdx
 jae mhcr_ri_no
 xor edx,edx
 mov ecx,80
 div rcx
 test rdx,rdx
 jnz mhcr_ri_no
 cmp r8d,DWORD PTR [r9]
 jne mhcr_ri_no
 cmp r8d,DWORD PTR [r10+208]
 jae mhcr_ri_no
 mov r11,QWORD PTR [r10+88]
 lea r11,[r11+r8*8]
 mov edx,DWORD PTR [r9+4]
 cmp edx,DWORD PTR [r11+4]
 jae mhcr_ri_no
 add edx,DWORD PTR [r11]
 jc mhcr_ri_no
 cmp edx,DWORD PTR [r10+212]
 jae mhcr_ri_no
 mov r8d,DWORD PTR [r9+8]
 test r8d,0508h
 jnz mhcr_ri_no
 and r8d,01DFFh
 or r8d,07020000h
 mov r11,QWORD PTR [r10+96]
 movzx ecx,BYTE PTR [r11+rdx]
 cmp ecx,1
 ja mhcr_ri_no
 shl ecx,20
 or r8d,ecx
 mov eax,1
 ret
mhcr_ri_no:
 xor eax,eax
 ret
mhcr_row_identity ENDP

; Pool512/query64/holderID/out32 -> 0 found, 1 missing, 2 unsupported.
; Only that holder's immutable RTCN ClassIndex16 is searched. Constructors are
; never inherited. Descriptor text is followed by exact Class-ID constraints.
mhcr_lookup PROC PRIVATE FRAME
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
 mov r15d,r8d
 mov rdi,r9
 mov QWORD PTR [rsp+32],0
 cmp DWORD PTR [rsi+8],6
 jne mhcr_lu_missing
 mov r10,QWORD PTR [rsi]
 lea r11,mhcr_ctor_name
 xor r9d,r9d
mhcr_lu_name:
 mov edx,r9d
 mov ecx,DWORD PTR [rsi+12]
 shl edx,cl
 movzx eax,BYTE PTR [r10+rdx]
 test ecx,ecx
 jz mhcr_lu_name_compare
 movzx eax,WORD PTR [r10+rdx]
mhcr_lu_name_compare:
 cmp ax,WORD PTR [r11+r9*2]
 jne mhcr_lu_missing
 inc r9d
 cmp r9d,6
 jb mhcr_lu_name
 mov eax,DWORD PTR [rsi+20]
 cmp eax,DWORD PTR [boom_mhn_constructor_resolve_pool+12]
 jne mhcr_lu_missing
 cmp r15d,DWORD PTR [rbx+208]
 jae mhcr_lu_unsupported
 mov eax,r15d
 shl rax,6
 add rax,QWORD PTR [rbx+72]
 test DWORD PTR [rax+4],200h
 jnz mhcr_lu_missing
 mov r10,QWORD PTR [boom_mhn_constructor_resolve_pool+24]
 mov eax,r15d
 shl rax,4
 add rax,QWORD PTR [r10+32]
 cmp DWORD PTR [rax+8],1
 jne mhcr_lu_unsupported
 cmp DWORD PTR [rax+12],0
 jne mhcr_lu_unsupported
 mov r12d,DWORD PTR [rax]
 mov r13d,DWORD PTR [rax+4]
 lea rdx,[r12+r13]
 mov ecx,DWORD PTR [r10+12]
 cmp rdx,rcx
 ja mhcr_lu_unsupported
 imul r12,80
 add r12,QWORD PTR [r10+40]
mhcr_lu_row:
 test r13d,r13d
 jz mhcr_lu_complete
 mov rcx,r12
 mov rdx,rbx
 mov r8d,r15d
 call mhcr_row_identity
 test eax,eax
 jz mhcr_lu_unsupported
 mov DWORD PTR [rsp+56],edx
 mov DWORD PTR [rsp+60],r8d
 mov eax,DWORD PTR [rsi+16]
 cmp eax,DWORD PTR [r12+12]
 jne mhcr_lu_next
 cmp DWORD PTR [r12+36],0
 jne mhcr_lu_unsupported
 xor r14d,r14d
mhcr_lu_params:
 cmp r14d,DWORD PTR [rsi+16]
 jae mhcr_lu_match
 mov rax,QWORD PTR [r12+16]
 test rax,rax
 jz mhcr_lu_unsupported
 mov edx,DWORD PTR [rax+r14*4]
 mov rax,QWORD PTR [rsi+24]
 mov ecx,DWORD PTR [rax+r14*4]
 mov r8,rbx
 call mhcr_type_text_equal
 cmp eax,2
 je mhcr_lu_unsupported
 test eax,eax
 jz mhcr_lu_next
 inc r14d
 jmp mhcr_lu_params
mhcr_lu_match:
 cmp QWORD PTR [rsp+32],0
 jne mhcr_lu_unsupported
 mov QWORD PTR [rsp+32],r12
 mov eax,DWORD PTR [rsp+56]
 mov DWORD PTR [rsp+40],eax
 mov eax,DWORD PTR [rsp+60]
 mov DWORD PTR [rsp+44],eax
mhcr_lu_next:
 add r12,80
 dec r13d
 jmp mhcr_lu_row
mhcr_lu_complete:
 mov rax,QWORD PTR [rsp+32]
 test rax,rax
 jz mhcr_lu_missing
 mov QWORD PTR [rdi],rax
 mov eax,DWORD PTR [rax+4]
 mov DWORD PTR [rdi+16],eax
 mov eax,DWORD PTR [rsp+40]
 mov DWORD PTR [rdi+8],eax
 mov DWORD PTR [rdi+12],r15d
 mov eax,DWORD PTR [rsp+44]
 mov DWORD PTR [rdi+20],eax
 mov QWORD PTR [rdi+24],0
 xor eax,eax
 jmp mhcr_lu_done
mhcr_lu_missing:
 mov eax,1
 jmp mhcr_lu_done
mhcr_lu_unsupported:
 mov eax,2
mhcr_lu_done:
 add rsp,64
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
mhcr_lookup ENDP

; Resolve uses the original four-QWORD native argv. Error Scratch32 at 1440,
; main Scratch32 at 368, flags 1472/356. Each is released before the owner lease.
mhcr_service PROC PRIVATE FRAME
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
 sub rsp,1536
 .allocstack 1536
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov r13,r8
 mov DWORD PTR [rsp+1472],0
 mov DWORD PTR [rsp+364],0
 mov DWORD PTR [rsp+356],0
 mov QWORD PTR [rsp+40],0
 test rbx,rbx
 jz mhcr_done
 cmp DWORD PTR [rbx],0
 jne mhcr_done
 cmp QWORD PTR [rbx+16],0
 jne mhcr_done
 mov rax,QWORD PTR [rbx+4]
 mov QWORD PTR [rsp+48],rax
 mov eax,DWORD PTR [rbx+12]
 mov DWORD PTR [rsp+56],eax
 test rsi,rsi
 jz mhcr_bad
 cmp DWORD PTR [rsi+24],1
 ja mhcr_bad
 call mhcr_pool_valid
 test eax,eax
 jz mhcr_bad
 mov rcx,QWORD PTR [r13+48]
 call boom_mhn_method_owner_enter
 test eax,eax
 jnz mhcr_unsupported
 mov DWORD PTR [rsp+364],1
 call mhcr_authority_valid
 test eax,eax
 jz mhcr_unsupported
 mov r14,QWORD PTR [rsi]
 test r14,r14
 jz mhcr_null
 mov rdx,r14
 mov r8,QWORD PTR [r13+120]
 call mhcr_check_object
 test rax,rax
 jz mhcr_done
 mov ecx,DWORD PTR [r13+244]
 mov eax,DWORD PTR [r14+rcx]
 mov DWORD PTR [rsp+60],eax
 and eax,0F0F0000h
 cmp eax,07020000h
 je mhcr_member_flags_valid
 cmp eax,08020000h
 jne mhcr_unsupported
mhcr_member_flags_valid:
 mov ecx,DWORD PTR [r13+236]
 mov rdi,QWORD PTR [r14+rcx]
 test rdi,rdi
 jnz mhcr_existing
 mov rax,QWORD PTR [rsi+8]
 mov QWORD PTR [rsp+104],rax
 mov DWORD PTR [rsp+112],-1
 test rax,rax
 jz mhcr_root_input
 mov rcx,rbx
 mov rdx,QWORD PTR [r13+32]
 mov r8,rax
 call boom_java_class_typeid
 cmp eax,-1
 je mhcr_done
 mov DWORD PTR [rsp+112],eax
 mov r8d,eax
 mov rdx,QWORD PTR [rsp+104]
 call mhcr_class_source_ok
 test eax,eax
 jz mhcr_unsupported
mhcr_root_input:
 mov QWORD PTR [rsp+368],0
 mov QWORD PTR [rsp+376],0
 mov QWORD PTR [rsp+384],0
 mov QWORD PTR [rsp+392],0
 mov rcx,QWORD PTR [r13+48]
 lea rdx,[rsp+368]
 call boom_mhn_method_scratch_acquire
 test eax,eax
 jnz mhcr_unsupported
 mov DWORD PTR [rsp+356],1
 mov rcx,QWORD PTR [r13+48]
 lea rdx,[rsp+368]
 mov r8,r14
 mov r9,QWORD PTR [rsp+104]
 call boom_mhn_method_scratch_set
 test eax,eax
 jnz mhcr_unsupported
 mov eax,DWORD PTR [rsp+60]
 and eax,0F0F0000h
 cmp eax,08020000h
 jne mhcr_unsupported
 mov ecx,DWORD PTR [r13+224]
 mov rax,QWORD PTR [r14+rcx]
 mov QWORD PTR [rsp+64],rax
 test rax,rax
 jz mhcr_nothing
 mov ecx,DWORD PTR [r13+228]
 mov rax,QWORD PTR [r14+rcx]
 mov QWORD PTR [rsp+72],rax
 test rax,rax
 jz mhcr_nothing
 mov ecx,DWORD PTR [r13+232]
 mov rax,QWORD PTR [r14+rcx]
 mov QWORD PTR [rsp+80],rax
 test rax,rax
 jz mhcr_nothing
 mov rcx,rbx
 mov rdx,QWORD PTR [r13+32]
 mov r8,QWORD PTR [rsp+64]
 call boom_java_class_typeid
 cmp eax,-1
 je mhcr_done
 mov DWORD PTR [rsp+88],eax
 cmp eax,DWORD PTR [r13+208]
 jae mhcr_unsupported
 mov r8d,eax
 mov rdx,QWORD PTR [rsp+64]
 call mhcr_class_source_ok
 test eax,eax
 jz mhcr_unsupported
 mov rdx,QWORD PTR [rsp+80]
 mov r8,QWORD PTR [r13+104]
 call mhcr_check_object
 test rax,rax
 jz mhcr_done
 mov ecx,DWORD PTR [r13+248]
 mov r8,QWORD PTR [rax+rcx]
 mov rcx,rbx
 mov rdx,QWORD PTR [r13+32]
 call boom_java_class_typeid
 cmp eax,-1
 je mhcr_done
 mov DWORD PTR [rsp+180],eax
 cmp eax,DWORD PTR [r13+12]
 jae mhcr_unsupported
 mov rax,QWORD PTR [rsp+80]
 mov ecx,DWORD PTR [r13+252]
 mov rdi,QWORD PTR [rax+rcx]
 mov rcx,r12
 mov rdx,rdi
 call boom_heap_contains
 test eax,eax
 jz mhcr_bad
 mov rcx,rdi
 mov rdx,QWORD PTR [r13+24]
 mov r8,rbx
 call boom_runtime_row
 test rax,rax
 jz mhcr_done
 mov ecx,DWORD PTR [r13+320]
 cmp DWORD PTR [rax+16],ecx
 jne mhcr_bad
 cmp DWORD PTR [rax+20],2
 jne mhcr_bad
 cmp DWORD PTR [rax+36],3
 jne mhcr_bad
 mov rax,QWORD PTR [rdi-16]
 test al,7
 jnz mhcr_bad
 shr rax,3
 cmp rax,255
 ja mhcr_unsupported
 cmp eax,DWORD PTR [rdi-20]
 jne mhcr_bad
 mov DWORD PTR [rsp+176],eax
 mov QWORD PTR [rsp+96],rdi
 lea rax,[rsp+400]
 mov QWORD PTR [rsp+184],rax
 xor r15d,r15d
mhcr_parameter_ids:
 cmp r15d,DWORD PTR [rsp+176]
 jae mhcr_name
 mov rax,QWORD PTR [rsp+96]
 mov r8,QWORD PTR [rax+r15*8]
 mov rcx,rbx
 mov rdx,QWORD PTR [r13+32]
 call boom_java_class_typeid
 cmp eax,-1
 je mhcr_done
 cmp eax,DWORD PTR [r13+12]
 jae mhcr_unsupported
 mov DWORD PTR [rsp+r15*4+400],eax
 inc r15d
 jmp mhcr_parameter_ids
mhcr_name:
 mov rdx,QWORD PTR [rsp+72]
 mov r8,QWORD PTR [r13+136]
 call mhcr_check_object
 test rax,rax
 jz mhcr_done
 mov ecx,DWORD PTR [r13+268]
 movzx edi,BYTE PTR [rax+rcx]
 cmp edi,1
 ja mhcr_bad
 mov ecx,DWORD PTR [r13+264]
 mov r15,QWORD PTR [rax+rcx]
 mov rcx,r12
 mov rdx,r15
 call boom_heap_contains
 test eax,eax
 jz mhcr_bad
 mov eax,DWORD PTR [r13+316]
 cmp QWORD PTR [r15-8],rax
 jne mhcr_bad
 cmp DWORD PTR [r15-20],0
 jne mhcr_bad
 mov rax,QWORD PTR [r15-16]
 cmp rax,131070
 ja mhcr_unsupported
 test edi,edi
 jz mhcr_name_count
 test al,1
 jnz mhcr_bad
 shr rax,1
mhcr_name_count:
 cmp rax,65535
 ja mhcr_unsupported
 mov QWORD PTR [rsp+160],r15
 mov DWORD PTR [rsp+168],eax
 mov DWORD PTR [rsp+172],edi
mhcr_lookup_ready:
 mov QWORD PTR [rsp+192],0
 mov QWORD PTR [rsp+200],0
 mov QWORD PTR [rsp+208],0
 mov QWORD PTR [rsp+216],0
 mov rcx,r13
 lea rdx,[rsp+160]
 mov r8d,DWORD PTR [rsp+88]
 lea r9,[rsp+224]
 call mhcr_lookup
 cmp eax,1
 je mhcr_missing
 cmp eax,2
 je mhcr_unsupported
 test eax,eax
 jnz mhcr_bad
 cmp DWORD PTR [rsp+112],-1
 je mhcr_constraints
 mov ecx,DWORD PTR [rsp+112]
 mov edx,DWORD PTR [rsp+236]
 mov r8d,DWORD PTR [rsp+244]
 call mhcr_member_access
 cmp eax,2
 je mhcr_unsupported
 test eax,eax
 jnz mhcr_access_denied
mhcr_constraints:
 cmp QWORD PTR [rsp+104],0
 je mhcr_static_check
 test DWORD PTR [rsi+16],20h
 jnz mhcr_static_check
 mov eax,DWORD PTR [rsp+112]
 shl rax,6
 add rax,QWORD PTR [r13+72]
 mov eax,DWORD PTR [rax+8]
 cmp eax,2
 ja mhcr_unsupported
 imul eax,DWORD PTR [r13+12]
 shl rax,2
 add rax,QWORD PTR [r13+216]
 mov QWORD PTR [rsp+120],rax
 ; Compare each signature identity in both known source loader namespaces.
 mov rdi,QWORD PTR [rsp+224]
 mov edx,DWORD PTR [boom_mhn_constructor_resolve_pool+12]
 mov rax,QWORD PTR [rsp+120]
 cmp edx,DWORD PTR [r13+12]
 jae mhcr_unsupported
 mov eax,DWORD PTR [rax+rdx*4]
 cmp eax,edx
 jne mhcr_unsupported
 xor r15d,r15d
mhcr_constraint_param:
 cmp r15d,DWORD PTR [rsp+176]
 jae mhcr_static_check
 mov rax,QWORD PTR [rdi+16]
 mov edx,DWORD PTR [rax+r15*4]
 cmp edx,DWORD PTR [r13+12]
 jae mhcr_unsupported
 mov rax,QWORD PTR [rsp+120]
 mov eax,DWORD PTR [rax+rdx*4]
 cmp eax,edx
 jne mhcr_unsupported
 inc r15d
 jmp mhcr_constraint_param
mhcr_static_check:
 ; Descriptor text selected a real declared constructor. Never publish a
 ; different loader identity from the actual MethodType's canonical mirrors.
 mov rdi,QWORD PTR [rsp+224]
 xor r15d,r15d
mhcr_parameter_identity:
 cmp r15d,DWORD PTR [rsp+176]
 jae mhcr_parameter_identity_done
 mov rax,QWORD PTR [rdi+16]
 mov edx,DWORD PTR [rax+r15*4]
 cmp edx,DWORD PTR [rsp+r15*4+400]
 jne mhcr_unsupported
 inc r15d
 jmp mhcr_parameter_identity
mhcr_parameter_identity_done:
 ; The target holder mirror is loaded (not initialized) before RMN allocation.
 mov rcx,rbx
 mov rdx,QWORD PTR [r13+32]
 mov r8d,DWORD PTR [rsp+236]
 call boom_java_class_load
 cmp DWORD PTR [rbx],0
 jne mhcr_done
 test rax,rax
 jz mhcr_bad
 mov QWORD PTR [rsp+128],rax
 mov rdx,rax
 mov r8d,DWORD PTR [rsp+236]
 call mhcr_class_source_ok
 test eax,eax
 jz mhcr_unsupported
 ; Only RMN initialization, never target-holder initialization or allocation.
 mov rcx,QWORD PTR [r13+160]
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz mhcr_callback_failed
 cmp DWORD PTR [rbx],0
 jne mhcr_done
 cmp QWORD PTR [rbx+16],0
 jne mhcr_done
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
 jz mhcr_done
 mov QWORD PTR [rsp+296],rax
 ; No Java callback occurs between object_new and this strong-root commit.
 mov rcx,QWORD PTR [r13+48]
 lea rdx,[rsp+256]
 lea r8,boom_mhn_constructor_init_pool
 call boom_mhn_constructor_owner_intern
 test eax,eax
 jnz mhcr_unsupported
 mov rdi,QWORD PTR [rsp+312]
 test rdi,rdi
 jz mhcr_bad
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
 jmp mhcr_restore_success
mhcr_existing:
 mov rdx,rdi
 mov r8,QWORD PTR [r13+168]
 call mhcr_check_object
 test rax,rax
 jz mhcr_done
 mov rcx,QWORD PTR [r13+48]
 mov rdx,rdi
 call boom_mhn_method_owner_find
 test rax,rax
 jz mhcr_unsupported
 mov QWORD PTR [rsp+136],rax
 cmp DWORD PTR [rax+4],1
 jne mhcr_unsupported
 cmp QWORD PTR [rax+48],0
 jne mhcr_unsupported
 mov edx,DWORD PTR [rax+28]
 mov ecx,DWORD PTR [rsp+60]
 mov r8d,ecx
 and r8d,0F0F0000h
 cmp r8d,08020000h
 jne mhcr_existing_REF7
 sub ecx,01000000h
mhcr_existing_REF7:
 cmp edx,ecx
 jne mhcr_unsupported
 mov ecx,DWORD PTR [r13+224]
 mov r8,QWORD PTR [r14+rcx]
 mov QWORD PTR [rsp+64],r8
 mov rcx,rbx
 mov rdx,QWORD PTR [r13+32]
 call boom_java_class_typeid
 cmp eax,-1
 je mhcr_done
 mov rdi,QWORD PTR [rsp+136]
 cmp eax,DWORD PTR [rdi+20]
 jne mhcr_unsupported
 mov r8d,eax
 mov rdx,QWORD PTR [rsp+64]
 call mhcr_class_source_ok
 test eax,eax
 jz mhcr_unsupported
 mov rcx,QWORD PTR [rdi+40]
 mov rdx,r13
 mov r8d,DWORD PTR [rdi+20]
 call mhcr_row_identity
 test eax,eax
 jz mhcr_unsupported
 cmp edx,DWORD PTR [rdi+16]
 jne mhcr_unsupported
 cmp r8d,DWORD PTR [rdi+28]
 jne mhcr_unsupported
 mov rax,QWORD PTR [rdi+40]
 mov eax,DWORD PTR [rax+4]
 cmp eax,DWORD PTR [rdi+24]
 jne mhcr_unsupported
 mov QWORD PTR [rsp+40],r14
 jmp mhcr_restore_success
mhcr_missing:
 cmp DWORD PTR [rsi+24],1
 je mhcr_done
 mov r8d,2
 mov r9d,3
 jmp mhcr_error
mhcr_access_denied:
 cmp DWORD PTR [rsi+24],1
 je mhcr_done
 mov r8d,3
 mov r9d,4
 jmp mhcr_error
mhcr_null:
 xor r8d,r8d
 xor r9d,r9d
 jmp mhcr_error
mhcr_nothing:
 mov r8d,1
 mov r9d,2
mhcr_error:
 call mhcr_throw
 jmp mhcr_done
mhcr_restore_success:
 mov rax,QWORD PTR [rsp+48]
 mov QWORD PTR [rbx+4],rax
 mov eax,DWORD PTR [rsp+56]
 mov DWORD PTR [rbx+12],eax
 jmp mhcr_done
mhcr_callback_failed:
 cmp DWORD PTR [rbx],0
 jne mhcr_done
 cmp QWORD PTR [rbx+16],0
 jne mhcr_done
 jmp mhcr_unsupported
mhcr_bad:
 mov DWORD PTR [rbx],7
 jmp mhcr_done
mhcr_unsupported:
 cmp DWORD PTR [rbx],0
 jne mhcr_done
 mov DWORD PTR [rbx],20
mhcr_done:
 cmp DWORD PTR [rsp+1472],0
 je mhcr_done_error_scratch
 mov rcx,QWORD PTR [r13+48]
 lea rdx,[rsp+1440]
 call boom_mhn_method_scratch_release
 test eax,eax
 jz mhcr_done_error_scratch
 cmp DWORD PTR [rbx],0
 jne mhcr_done_error_scratch
 mov DWORD PTR [rbx],20
mhcr_done_error_scratch:
 cmp DWORD PTR [rsp+356],0
 je mhcr_done_scratch
 mov rcx,QWORD PTR [r13+48]
 lea rdx,[rsp+368]
 call boom_mhn_method_scratch_release
 test eax,eax
 jz mhcr_done_scratch
 cmp DWORD PTR [rbx],0
 jne mhcr_done_scratch
 mov DWORD PTR [rbx],20
mhcr_done_scratch:
 cmp DWORD PTR [rsp+364],0
 je mhcr_return
 mov rcx,QWORD PTR [r13+48]
 call boom_mhn_method_owner_leave
 test eax,eax
 jz mhcr_return
 cmp DWORD PTR [rbx],0
 jne mhcr_return
 mov DWORD PTR [rbx],20
mhcr_return:
 xor eax,eax
 test rbx,rbx
 jz mhcr_epilog
 cmp DWORD PTR [rbx],0
 jne mhcr_epilog
 mov rax,QWORD PTR [rsp+40]
mhcr_epilog:
 add rsp,1536
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
mhcr_service ENDP
