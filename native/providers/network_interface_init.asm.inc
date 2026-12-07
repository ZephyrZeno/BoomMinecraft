; Original Windows NetworkInterface.init metadata preparation, Context32 ABI.
; All pointers address Source-bound image metadata, never Java-supplied pointers.
; Pool64: magic/version/size/fieldCount; Class32[2]*16, Field32[9]*24,
; Ctor24[2]*32, Stage32[3]*40, ready DWORD*48, reserved QWORD56.
; Bootstrap TYPE/Class/layout identities are pinned for the image lifetime.
; Cached constructors are symbolic IDs; this operation never invokes them.
EXTERN boom_class_ensure32:PROC
EXTERN boom_inet_address_init:PROC
.code
; (Context32 RCX, unused argv RDX, Stage32 R8) -> 0.
; Stage: owner Class*0, holder Class*8, IADR80*16, family DWORD24, reserved28.
PUBLIC boom_network_inet_prepare
boom_network_inet_prepare PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rbx,rcx
 mov rsi,r8
 test rbx,rbx
 jz ni_inet_done
 cmp DWORD PTR [rbx],0
 jne ni_inet_done
 cmp QWORD PTR [rbx+16],0
 jne ni_inet_done
 test rsi,rsi
 jz ni_inet_bad
 test sil,7
 jnz ni_inet_bad
 cmp DWORD PTR [rsi+28],0
 jne ni_inet_bad
 mov eax,DWORD PTR [rsi+24]
 test eax,eax
 jz ni_inet_family_ok
 cmp eax,4
 je ni_inet_family_ok
 cmp eax,6
 jne ni_inet_bad
ni_inet_family_ok:
 mov rcx,QWORD PTR [rsi]
 test rcx,rcx
 jz ni_inet_bad
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz ni_inet_done
 cmp DWORD PTR [rbx],0
 jne ni_inet_done
 cmp QWORD PTR [rbx+16],0
 jne ni_inet_done
 mov rcx,QWORD PTR [rsi+8]
 test rcx,rcx
 jz ni_inet_bad
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz ni_inet_done
 cmp DWORD PTR [rbx],0
 jne ni_inet_done
 cmp QWORD PTR [rbx+16],0
 jne ni_inet_done
 mov rcx,rbx
 xor edx,edx
 mov r8,QWORD PTR [rsi+16]
 call boom_inet_address_init
 jmp ni_inet_done
ni_inet_bad:
 mov DWORD PTR [rbx],7
ni_inet_done:
 xor eax,eax
 add rsp,40
 pop rsi
 pop rbx
 ret
boom_network_inet_prepare ENDP

PUBLIC boom_network_interface_init
boom_network_interface_init PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 push r12
 .pushreg r12
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rbx,rcx
 mov rsi,r8
 test rbx,rbx
 jz ni_done
 cmp DWORD PTR [rbx],0
 jne ni_done
 cmp QWORD PTR [rbx+16],0
 jne ni_done
 test rsi,rsi
 jz ni_bad
 test sil,7
 jnz ni_bad
 cmp DWORD PTR [rsi],0494E494Eh
 jne ni_bad
 cmp DWORD PTR [rsi+4],1
 jne ni_bad
 cmp DWORD PTR [rsi+8],64
 jne ni_bad
 cmp DWORD PTR [rsi+12],9
 jne ni_bad
 cmp QWORD PTR [rsi+56],0
 jne ni_bad
 mov rax,QWORD PTR [rsi+48]
 test rax,rax
 jz ni_bad
 test al,3
 jnz ni_bad
 mov eax,DWORD PTR [rax]
 test eax,eax
 jz ni_validate_classes
 cmp eax,2
 jne ni_bad
ni_validate_classes:
 mov rdi,QWORD PTR [rsi+16]
 test rdi,rdi
 jz ni_bad
 xor r12d,r12d
ni_class_loop:
 cmp DWORD PTR [rdi+4],0
 jne ni_bad
 mov rax,QWORD PTR [rdi+8]
 test rax,rax
 jz ni_bad
 cmp DWORD PTR [rax],054595045h
 jne ni_bad
 cmp DWORD PTR [rax+4],1
 jne ni_bad
 cmp DWORD PTR [rax+8],1
 jne ni_bad
 mov rax,QWORD PTR [rdi+16]
 test rax,rax
 jz ni_bad
 cmp DWORD PTR [rax],0434C4153h
 jne ni_bad
 cmp DWORD PTR [rax+4],2
 jne ni_bad
 mov edx,DWORD PTR [rdi]
 cmp DWORD PTR [rax+24],edx
 jne ni_bad
 mov rax,QWORD PTR [rdi+24]
 test rax,rax
 jz ni_bad
 cmp DWORD PTR [rax],04F424A43h
 jne ni_bad
 cmp DWORD PTR [rax+4],2
 jne ni_bad
 mov edx,DWORD PTR [rax+16]
 cmp edx,DWORD PTR [rax+20]
 ja ni_bad
 shl rdx,3
 cmp rdx,QWORD PTR [rax+8]
 ja ni_bad
 add rdi,32
 inc r12d
 cmp r12d,2
 jb ni_class_loop
 mov rdi,QWORD PTR [rsi+24]
 test rdi,rdi
 jz ni_bad
 xor r12d,r12d
ni_field_loop:
 mov eax,DWORD PTR [rdi]
 cmp eax,1
 ja ni_bad
 shl rax,5
 add rax,QWORD PTR [rsi+16]
 mov ecx,DWORD PTR [rax]
 cmp DWORD PTR [rdi+24],ecx
 jne ni_bad
 cmp DWORD PTR [rdi+28],0
 jne ni_bad
 mov rax,QWORD PTR [rax+24]
 mov rdx,QWORD PTR [rdi+8]
 mov ecx,DWORD PTR [rdi+4]
 mov r8,rdx
 add r8,rcx
 jc ni_bad
 cmp r8,QWORD PTR [rax+8]
 ja ni_bad
 mov r9d,DWORD PTR [rax+16]
 shl r9,3
 cmp DWORD PTR [rdi+20],1
 ja ni_bad
 je ni_reference
 cmp ecx,2
 je ni_scalar
 cmp ecx,4
 jne ni_bad
ni_scalar:
 dec ecx
 test edx,ecx
 jnz ni_bad
 cmp rdx,r9
 jb ni_bad
 jmp ni_field_next
ni_reference:
 cmp ecx,8
 jne ni_bad
 test dl,7
 jnz ni_bad
 cmp r8,r9
 ja ni_bad
ni_field_next:
 add rdi,32
 inc r12d
 cmp r12d,9
 jb ni_field_loop
 mov rdi,QWORD PTR [rsi+32]
 test rdi,rdi
 jz ni_bad
 xor r12d,r12d
ni_ctor_loop:
 cmp DWORD PTR [rdi],r12d
 jne ni_bad
 cmp DWORD PTR [rdi+4],65535
 jae ni_bad
 cmp DWORD PTR [rdi+8],0
 je ni_bad
 cmp DWORD PTR [rdi+12],0
 jne ni_bad
 mov rax,r12
 shl rax,5
 add rax,QWORD PTR [rsi+16]
 mov rax,QWORD PTR [rax+16]
 cmp QWORD PTR [rdi+16],rax
 jne ni_bad
 add rdi,24
 inc r12d
 cmp r12d,2
 jb ni_ctor_loop
 ; JNI GetMethodID initializes InterfaceAddress; it only caches the ctor ID.
 mov rax,QWORD PTR [rsi+16]
 mov rcx,QWORD PTR [rax+48]
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz ni_done
 cmp DWORD PTR [rbx],0
 jne ni_done
 cmp QWORD PTR [rbx+16],0
 jne ni_done
 mov rdi,QWORD PTR [rsi+40]
 test rdi,rdi
 jz ni_bad
 xor r12d,r12d
ni_stage_loop:
 mov rcx,rbx
 xor edx,edx
 mov r8,rdi
 call boom_network_inet_prepare
 cmp DWORD PTR [rbx],0
 jne ni_done
 cmp QWORD PTR [rbx+16],0
 jne ni_done
 add rdi,32
 inc r12d
 cmp r12d,3
 jb ni_stage_loop
 ; Release publication only after every dependency completed successfully.
 mov rdx,QWORD PTR [rsi+48]
 mov eax,2
 xchg DWORD PTR [rdx],eax
 jmp ni_done
ni_bad:
 mov DWORD PTR [rbx],7
ni_done:
 xor eax,eax
 add rsp,40
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_network_interface_init ENDP
