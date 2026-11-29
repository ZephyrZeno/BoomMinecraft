; MHCI96/1. Existing Constructor Row80 authority, normal RMN and shared owner.
; (ctx,argv{MemberName,Constructor}) external wrapper supplies exact own ROM.
PUBLIC boom_mhn_constructor_init_external
.code
boom_mhn_constructor_init_external PROC
 lea r8,boom_mhn_constructor_init_pool
 jmp mhci_service
boom_mhn_constructor_init_external ENDP

mhci_service PROC PRIVATE FRAME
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
 test rbx,rbx
 jz mhci_return
 cmp DWORD PTR [rbx],0
 jne mhci_return
 cmp QWORD PTR [rbx+16],0
 jne mhci_return
 test rsi,rsi
 jz mhci_bad
 lea rax,boom_mhn_constructor_init_pool
 cmp r15,rax
 jne mhci_bad
 cmp DWORD PTR [r15],04D484349h
 jne mhci_bad
 cmp DWORD PTR [r15+4],1
 jne mhci_bad
 cmp DWORD PTR [r15+8],96
 jne mhci_bad
 cmp DWORD PTR [r15+12],0
 jne mhci_bad
 cmp DWORD PTR [r15+68],0
 jne mhci_bad
 cmp QWORD PTR [r15+72],0
 jne mhci_bad
 cmp QWORD PTR [r15+80],0
 jne mhci_bad
 cmp QWORD PTR [r15+88],0
 jne mhci_bad
 mov r13,QWORD PTR [r15+16]
 call mhci_pool_valid
 test eax,eax
 jz mhci_bad
 mov rax,QWORD PTR [rbx+4]
 mov QWORD PTR [rsp+40],rax
 mov eax,DWORD PTR [rbx+12]
 mov DWORD PTR [rsp+48],eax
 mov r14,QWORD PTR [rsi]
 test r14,r14
 jz mhci_null_mname
 mov rdi,QWORD PTR [rsi+8]
 test rdi,rdi
 jz mhci_null_target
 mov rdx,r14
 mov r8,QWORD PTR [r13+120]
 call mhci_check_object
 test rax,rax
 jz mhci_done
 mov rcx,r12
 mov rdx,rdi
 call boom_heap_contains
 test eax,eax
 jz mhci_bad
 ; Method/Field/non-Constructor formats remain an explicit unsupported slice.
 mov rax,QWORD PTR [r15+32]
 cmp QWORD PTR [rdi-8],rax
 jne mhci_unsupported
 mov rdx,rdi
 mov r8,rax
 call mhci_check_object
 test rax,rax
 jz mhci_done
 mov r10,QWORD PTR [r15+24]
 test r10,r10
 jz mhci_bad
 cmp DWORD PTR [r10],04E435452h
 jne mhci_bad
 cmp DWORD PTR [r10+4],1
 jne mhci_bad
 cmp DWORD PTR [r10+112],16
 jne mhci_bad
 cmp DWORD PTR [r10+116],80
 jne mhci_bad
 mov rax,QWORD PTR [r15+32]
 cmp QWORD PTR [r10+48],rax
 jne mhci_bad
 mov ecx,DWORD PTR [r15+48]
 mov rax,QWORD PTR [rdi+rcx]
 test rax,rax
 jz mhci_bad
 mov QWORD PTR [rsp+64],rax
 mov rcx,rbx
 mov rdx,QWORD PTR [r13+32]
 mov r8,rax
 call boom_java_class_typeid
 cmp eax,-1
 je mhci_done
 mov DWORD PTR [rsp+76],eax
 mov r8d,eax
 mov rdx,QWORD PTR [rsp+64]
 call mhci_class_source_ok
 test eax,eax
 jz mhci_unsupported
 mov ecx,DWORD PTR [r15+52]
 mov eax,DWORD PTR [rdi+rcx]
 mov DWORD PTR [rsp+72],eax
 mov r10,QWORD PTR [r15+24]
 mov ecx,DWORD PTR [rsp+76]
 cmp ecx,DWORD PTR [r10+8]
 jae mhci_unsupported
 shl rcx,4
 add rcx,QWORD PTR [r10+32]
 cmp DWORD PTR [rcx+8],1
 jne mhci_unsupported
 cmp DWORD PTR [rcx+12],0
 jne mhci_bad
 mov eax,DWORD PTR [rcx]
 mov edx,DWORD PTR [rcx+4]
 add rdx,rax
 ; Range bounds compare the actual row count; no synthetic row namespace.
 mov r11d,DWORD PTR [r10+12]
 cmp rdx,r11
 ja mhci_bad
 imul rax,80
 add rax,QWORD PTR [r10+40]
 mov ecx,DWORD PTR [rcx+4]
mhci_find_ctor:
 test ecx,ecx
 jz mhci_bad
 mov edx,DWORD PTR [rsp+76]
 cmp DWORD PTR [rax],edx
 jne mhci_bad
 mov edx,DWORD PTR [rsp+72]
 cmp DWORD PTR [rax+4],edx
 je mhci_found
 add rax,80
 dec ecx
 jmp mhci_find_ctor
mhci_found:
 mov QWORD PTR [rsp+80],rax
 mov edx,DWORD PTR [rax+8]
 test edx,0508h
 jnz mhci_bad
 and edx,01DFFh
 or edx,07020000h
 mov DWORD PTR [rsp+100],edx
 mov ecx,DWORD PTR [rsp+76]
 cmp ecx,DWORD PTR [r13+208]
 jae mhci_unsupported
 mov r10,QWORD PTR [r13+56]
 mov r10,QWORD PTR [r10+96]
 mov eax,DWORD PTR [rsp+72]
 cmp eax,DWORD PTR [r10+rcx*8+4]
 jae mhci_bad
 add eax,DWORD PTR [r10+rcx*8]
 jc mhci_bad
 cmp eax,DWORD PTR [r13+212]
 jae mhci_bad
 mov DWORD PTR [rsp+88],eax
 mov r10,QWORD PTR [r13+96]
 movzx ecx,BYTE PTR [r10+rax]
 cmp ecx,1
 ja mhci_bad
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
 jnz mhci_unsupported
 mov DWORD PTR [rsp+52],1
 ; Class initialization callbacks finish before the fresh normal RMN exists.
 mov rcx,QWORD PTR [r13+160]
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz mhci_done
 cmp DWORD PTR [rbx],0
 jne mhci_done
 mov rcx,r12
 mov rdx,QWORD PTR [r13+168]
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz mhci_done
 mov QWORD PTR [rsp+128],rax
 ; No Java callback/alloc between this RMN allocation and the strong-root commit.
 mov rcx,QWORD PTR [r13+48]
 lea rdx,[rsp+88]
 mov r8,r15
 call boom_mhn_constructor_owner_intern
 test eax,eax
 jnz mhci_unsupported
 mov rdi,QWORD PTR [rsp+144]
 test rdi,rdi
 jz mhci_bad
 mov ecx,DWORD PTR [r13+224]
 mov rax,QWORD PTR [rsp+64]
 mov QWORD PTR [r14+rcx],rax
 mov ecx,DWORD PTR [r13+236]
 mov QWORD PTR [r14+rcx],rdi
 mov ecx,DWORD PTR [r13+244]
 mov eax,DWORD PTR [rsp+100]
 mov DWORD PTR [r14+rcx],eax
 ; Native init leaves name/type/resolution to the original MemberName Java ctor.
 mov rax,QWORD PTR [rsp+40]
 mov QWORD PTR [rbx+4],rax
 mov eax,DWORD PTR [rsp+48]
 mov DWORD PTR [rbx+12],eax
 jmp mhci_done
mhci_null_mname:
 xor r8d,r8d
 xor r9d,r9d
 call mhci_throw
 jmp mhci_done
mhci_null_target:
 xor r8d,r8d
 mov r9d,1
 call mhci_throw
 jmp mhci_done
mhci_bad:
 mov DWORD PTR [rbx],7
 jmp mhci_done
mhci_unsupported:
 cmp DWORD PTR [rbx],0
 jne mhci_done
 mov DWORD PTR [rbx],20
mhci_done:
 cmp DWORD PTR [rsp+52],0
 je mhci_return
 mov rcx,QWORD PTR [r13+48]
 call boom_mhn_method_owner_leave
 test eax,eax
 jz mhci_return
 cmp DWORD PTR [rbx],0
 jne mhci_return
 mov DWORD PTR [rbx],20
mhci_return:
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
mhci_service ENDP
