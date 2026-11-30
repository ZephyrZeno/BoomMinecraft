; MHMI96/1: original reflective Method -> ordinary static MemberName metadata.
; Constructor/null/other targets retain the existing ctor callback unchanged.
PUBLIC boom_mhn_reflective_init_external
boom_mhn_reflective_init_external PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 test rbx,rbx
 jz mhmi_route_return
 cmp DWORD PTR [rbx],0
 jne mhmi_route_return
 cmp QWORD PTR [rbx+16],0
 jne mhmi_route_return
 test rsi,rsi
 jz mhmi_route_ctor
 cmp QWORD PTR [rsi],0
 je mhmi_route_ctor
 mov rdx,QWORD PTR [rsi+8]
 test rdx,rdx
 jz mhmi_route_ctor
 mov rcx,QWORD PTR [boom_heap_ptr]
 test rcx,rcx
 jz mhmi_route_ctor
 call boom_heap_contains
 test eax,eax
 jz mhmi_route_ctor
 mov rdx,QWORD PTR [rsi+8]
 mov rax,QWORD PTR [boom_mhn_method_init_pool+32]
 cmp QWORD PTR [rdx-8],rax
 jne mhmi_route_ctor
 mov rcx,rbx
 mov rdx,rsi
 lea r8,boom_mhn_method_init_pool
 add rsp,40
 pop rsi
 pop rbx
 jmp mhmi_service
mhmi_route_ctor:
 mov rcx,rbx
 mov rdx,rsi
 add rsp,40
 pop rsi
 pop rbx
 jmp boom_mhn_constructor_init_external
mhmi_route_return:
 xor eax,eax
 add rsp,40
 pop rsi
 pop rbx
 ret
boom_mhn_reflective_init_external ENDP

mhmi_service PROC PRIVATE FRAME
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
 sub rsp,224
 .allocstack 224
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov r15,r8
 mov DWORD PTR [rsp+52],0
 mov DWORD PTR [rsp+56],0
 test rbx,rbx
 jz mhmi_return
 cmp DWORD PTR [rbx],0
 jne mhmi_return
 cmp QWORD PTR [rbx+16],0
 jne mhmi_return
 test rsi,rsi
 jz mhmi_bad
 lea rax,boom_mhn_method_init_pool
 cmp r15,rax
 jne mhmi_bad
 cmp DWORD PTR [r15],0494D484Dh
 jne mhmi_bad
 cmp DWORD PTR [r15+4],1
 jne mhmi_bad
 cmp DWORD PTR [r15+8],96
 jne mhmi_bad
 cmp DWORD PTR [r15+12],0
 jne mhmi_bad
 cmp QWORD PTR [r15+40],0
 jne mhmi_bad
 cmp DWORD PTR [r15+68],0
 jne mhmi_bad
 cmp DWORD PTR [r15+84],01DFFh
 jne mhmi_bad
 cmp QWORD PTR [r15+88],0
 jne mhmi_bad
 mov r13,QWORD PTR [r15+16]
 call mhmi_pool_valid
 test eax,eax
 jz mhmi_bad
 mov rax,QWORD PTR [rbx+4]
 mov QWORD PTR [rsp+40],rax
 mov eax,DWORD PTR [rbx+12]
 mov DWORD PTR [rsp+48],eax
 mov r14,QWORD PTR [rsi]
 test r14,r14
 jz mhmi_bad
 mov rdi,QWORD PTR [rsi+8]
 test rdi,rdi
 jz mhmi_bad
 mov rdx,r14
 mov r8,QWORD PTR [r13+120]
 call mhmi_check_object
 test rax,rax
 jz mhmi_done
 mov rdx,rdi
 mov r8,QWORD PTR [r15+32]
 call mhmi_check_object
 test rax,rax
 jz mhmi_done
 ; Reuse the actual normal-method pool, ranges and original Method layout.
 mov r10,QWORD PTR [r15+24]
 test r10,r10
 jz mhmi_bad
 cmp r10,QWORD PTR [r13+64]
 jne mhmi_bad
 cmp DWORD PTR [r10],04E4D5448h
 jne mhmi_bad
 cmp DWORD PTR [r10+4],1
 jne mhmi_bad
 mov eax,DWORD PTR [r13+208]
 cmp DWORD PTR [r10+8],eax
 jne mhmi_bad
 cmp DWORD PTR [r10+120],144
 jne mhmi_bad
 cmp DWORD PTR [r10+124],16
 jne mhmi_bad
 mov rax,QWORD PTR [r13+32]
 cmp QWORD PTR [r10+16],rax
 jne mhmi_bad
 mov rax,QWORD PTR [r13+16]
 cmp QWORD PTR [r10+24],rax
 jne mhmi_bad
 mov rax,QWORD PTR [r15+32]
 cmp QWORD PTR [r10+48],rax
 jne mhmi_bad
 mov ecx,DWORD PTR [r15+48]
 mov rax,QWORD PTR [rdi+rcx]
 test rax,rax
 jz mhmi_bad
 mov QWORD PTR [rsp+64],rax
 mov rcx,rbx
 mov rdx,QWORD PTR [r13+32]
 mov r8,rax
 call boom_java_class_typeid
 cmp eax,-1
 je mhmi_done
 mov DWORD PTR [rsp+76],eax
 mov r8d,eax
 mov rdx,QWORD PTR [rsp+64]
 call mhmi_class_source_ok
 test eax,eax
 jz mhmi_unsupported
 mov ecx,DWORD PTR [r15+52]
 mov eax,DWORD PTR [rdi+rcx]
 mov DWORD PTR [rsp+72],eax
 ; Reflection slots address original Class declarations, not NMTH ordinals.
 mov ecx,DWORD PTR [rsp+76]
 cmp ecx,DWORD PTR [r13+208]
 jae mhmi_unsupported
 mov r10,QWORD PTR [r13+56]
 mov r10,QWORD PTR [r10+96]
 mov eax,DWORD PTR [rsp+72]
 cmp eax,DWORD PTR [r10+rcx*8+4]
 jae mhmi_bad
 add eax,DWORD PTR [r10+rcx*8]
 jc mhmi_bad
 cmp eax,DWORD PTR [r13+212]
 jae mhmi_bad
 mov DWORD PTR [rsp+88],eax
 ; Original signature-polymorphic declarations remain unresolved. Java owns
 ; their concrete signature path; erased native declarations are not targets.
 mov ecx,DWORD PTR [r15+80]
 cmp ecx,DWORD PTR [r13+212]
 ja mhmi_bad
 test ecx,ecx
 jz mhmi_normal_range
 mov r10,QWORD PTR [r15+72]
 test r10,r10
 jz mhmi_bad
 xor edx,edx
mhmi_sigpoly_scan:
 cmp eax,DWORD PTR [r10+rdx*4]
 je mhmi_restore_location
 inc edx
 cmp edx,ecx
 jb mhmi_sigpoly_scan
mhmi_normal_range:
 mov r10,QWORD PTR [r15+24]
 cmp QWORD PTR [r10+32],0
 je mhmi_bad
 cmp QWORD PTR [r10+40],0
 je mhmi_bad
 mov ecx,DWORD PTR [rsp+76]
 shl rcx,4
 add rcx,QWORD PTR [r10+32]
 cmp DWORD PTR [rcx+8],1
 jne mhmi_unsupported
 cmp DWORD PTR [rcx+12],0
 jne mhmi_bad
 mov eax,DWORD PTR [rcx]
 mov edx,DWORD PTR [rcx+4]
 add rdx,rax
 mov r11d,DWORD PTR [r10+12]
 cmp rdx,r11
 ja mhmi_bad
 imul rax,144
 add rax,QWORD PTR [r10+40]
 mov ecx,DWORD PTR [rcx+4]
mhmi_find_method:
 test ecx,ecx
 jz mhmi_bad
 mov edx,DWORD PTR [rsp+76]
 cmp DWORD PTR [rax],edx
 jne mhmi_bad
 mov edx,DWORD PTR [rsp+72]
 cmp DWORD PTR [rax+4],edx
 je mhmi_found
 add rax,144
 dec ecx
 jmp mhmi_find_method
mhmi_found:
 mov QWORD PTR [rsp+80],rax
 mov edx,DWORD PTR [rax+8]
 mov ecx,edx
 and ecx,01DFFh
 cmp ecx,edx
 jne mhmi_bad
 mov r10d,DWORD PTR [r15+56]
 cmp edx,DWORD PTR [rdi+r10]
 jne mhmi_bad
 test edx,8
 jz mhmi_unsupported
 test edx,0400h
 jnz mhmi_bad
 or edx,06010000h
 mov DWORD PTR [rsp+100],edx
 mov eax,DWORD PTR [rsp+88]
 mov r10,QWORD PTR [r13+96]
 movzx ecx,BYTE PTR [r10+rax]
 cmp ecx,1
 ja mhmi_bad
 shl ecx,20
 or DWORD PTR [rsp+100],ecx
 mov eax,DWORD PTR [rsp+76]
 mov DWORD PTR [rsp+92],eax
 mov eax,DWORD PTR [rsp+72]
 mov DWORD PTR [rsp+96],eax
 mov rax,QWORD PTR [rsp+80]
 mov QWORD PTR [rsp+104],rax
 mov QWORD PTR [rsp+112],0
 mov rax,QWORD PTR [rsp+64]
 mov QWORD PTR [rsp+120],rax
 mov QWORD PTR [rsp+128],0
 mov rax,QWORD PTR [r13+56]
 mov rax,QWORD PTR [rax+48]
 mov QWORD PTR [rsp+136],rax
 mov QWORD PTR [rsp+144],0
 mov rcx,QWORD PTR [r13+48]
 call boom_mhn_method_owner_enter
 test eax,eax
 jnz mhmi_unsupported
 mov DWORD PTR [rsp+52],1
 ; A lease alone does not establish a common heap/source domain. Join the
 ; actual opened owner pool before publishing input oops in its scratch bank.
 mov r10,QWORD PTR [r13+48]
 mov r11,QWORD PTR [r10+48]
 cmp r11,QWORD PTR [r13+56]
 jne mhmi_unsupported
 mov rax,QWORD PTR [r13+16]
 cmp QWORD PTR [r11+16],rax
 jne mhmi_unsupported
 mov rax,QWORD PTR [r13+32]
 cmp QWORD PTR [r11+80],rax
 jne mhmi_unsupported
 mov rax,QWORD PTR [r13+24]
 cmp QWORD PTR [r11+88],rax
 jne mhmi_unsupported
 mov rax,QWORD PTR [r13+64]
 cmp QWORD PTR [r11+120],rax
 jne mhmi_unsupported
 mov rax,QWORD PTR [r13+88]
 cmp QWORD PTR [r11+96],rax
 jne mhmi_unsupported
 mov rax,QWORD PTR [r13+160]
 cmp QWORD PTR [r11+64],rax
 jne mhmi_unsupported
 mov rax,QWORD PTR [r13+168]
 cmp QWORD PTR [r11+72],rax
 jne mhmi_unsupported
 mov eax,DWORD PTR [r13+212]
 cmp DWORD PTR [r11+104],eax
 jne mhmi_unsupported
 mov eax,DWORD PTR [r13+208]
 cmp DWORD PTR [r11+112],eax
 jne mhmi_unsupported
 mov eax,DWORD PTR [r13+284]
 cmp DWORD PTR [r11+108],eax
 jne mhmi_unsupported
 mov rax,QWORD PTR [r11+48]
 cmp QWORD PTR [r10+64],rax
 jne mhmi_unsupported
 ; Lease protects the owner lifecycle; the scratch pair separately protects
 ; both incoming normal oops across the RMN initialization Java callback.
 mov QWORD PTR [rsp+160],0
 mov QWORD PTR [rsp+168],0
 mov QWORD PTR [rsp+176],0
 mov QWORD PTR [rsp+184],0
 mov rcx,QWORD PTR [r13+48]
 lea rdx,[rsp+160]
 call boom_mhn_method_scratch_acquire
 test eax,eax
 jnz mhmi_unsupported
 mov DWORD PTR [rsp+56],1
 mov rcx,QWORD PTR [r13+48]
 lea rdx,[rsp+160]
 mov r8,r14
 mov r9,rdi
 call boom_mhn_method_scratch_set
 test eax,eax
 jnz mhmi_unsupported
 ; Only RMN class initialization is needed, not target-holder initialization.
 mov rcx,QWORD PTR [r13+160]
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz mhmi_done
 cmp DWORD PTR [rbx],0
 jne mhmi_done
 mov rcx,r12
 mov rdx,QWORD PTR [r13+168]
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz mhmi_done
 mov QWORD PTR [rsp+128],rax
 ; No allocation or Java callback before the existing strong-root commit.
 mov rcx,QWORD PTR [r13+48]
 lea rdx,[rsp+88]
 call boom_mhn_method_owner_intern
 test eax,eax
 jnz mhmi_unsupported
 mov rdi,QWORD PTR [rsp+144]
 test rdi,rdi
 jz mhmi_bad
 mov ecx,DWORD PTR [r13+224]
 mov rax,QWORD PTR [rsp+64]
 mov QWORD PTR [r14+rcx],rax
 mov ecx,DWORD PTR [r13+236]
 mov QWORD PTR [r14+rcx],rdi
 mov ecx,DWORD PTR [r13+244]
 mov eax,DWORD PTR [rsp+100]
 mov DWORD PTR [r14+rcx],eax
 ; name/type/resolution are still the original Java constructor's values.
mhmi_restore_location:
 mov rax,QWORD PTR [rsp+40]
 mov QWORD PTR [rbx+4],rax
 mov eax,DWORD PTR [rsp+48]
 mov DWORD PTR [rbx+12],eax
 jmp mhmi_done
mhmi_bad:
 cmp DWORD PTR [rbx],0
 jne mhmi_done
 mov DWORD PTR [rbx],7
 jmp mhmi_done
mhmi_unsupported:
 cmp DWORD PTR [rbx],0
 jne mhmi_done
 mov DWORD PTR [rbx],20
mhmi_done:
 cmp DWORD PTR [rsp+56],0
 je mhmi_leave_owner
 mov rcx,QWORD PTR [r13+48]
 lea rdx,[rsp+160]
 call boom_mhn_method_scratch_release
 test eax,eax
 jz mhmi_leave_owner
 cmp DWORD PTR [rbx],0
 jne mhmi_leave_owner
 mov DWORD PTR [rbx],20
mhmi_leave_owner:
 cmp DWORD PTR [rsp+52],0
 je mhmi_return
 mov rcx,QWORD PTR [r13+48]
 call boom_mhn_method_owner_leave
 test eax,eax
 jz mhmi_return
 cmp DWORD PTR [rbx],0
 jne mhmi_return
 mov DWORD PTR [rbx],20
mhmi_return:
 xor eax,eax
 add rsp,224
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
mhmi_service ENDP
