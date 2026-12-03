; Append after the frozen class_define_builtin service in the same MASM TU.
; The existing private cdb_* helpers are deliberately reused in that TU.
; Source policy2 admits only exact named java.base bootstrap interfaces with
; no fields, no Code/native/static methods and no initializer. It preserves
; every original abstract declaration and closes the original dependencies.
; Explicit policy3 additionally preserves original interface Code as structure;
; it admits no Code execution. Its Source profile is fieldless/no-clinit.
; This VM operation performs no represented interface initialization.
.code
PUBLIC boom_class_define_bootstrap_interface
boom_class_define_bootstrap_interface PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push r12
 .pushreg r12
 push r13
 .pushreg r13
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov r13d,r8d
 test rbx,rbx
 jz cdb_bi_zero
 cmp DWORD PTR [rbx],0
 jne cdb_bi_zero
 cmp QWORD PTR [rbx+16],0
 jne cdb_bi_zero
 test r9d,r9d
 jnz cdb_bi_bad
 call cdb_pool_valid
 cmp DWORD PTR [rbx],0
 jne cdb_bi_zero
 cmp QWORD PTR [rbx+16],0
 jne cdb_bi_zero
 test eax,eax
 jz cdb_bi_bad
 mov rcx,rbx
 mov rdx,rsi
 mov r8,QWORD PTR [rsi+72]
 call cdbmeta_pool_valid
 cmp DWORD PTR [rbx],0
 jne cdb_bi_zero
 cmp QWORD PTR [rbx+16],0
 jne cdb_bi_zero
 test eax,eax
 jz cdb_bi_bad
 mov rcx,rbx
 mov rdx,rsi
 mov r8d,r13d
 call cdb_row_lookup
 cmp DWORD PTR [rbx],0
 jne cdb_bi_zero
 cmp QWORD PTR [rbx+16],0
 jne cdb_bi_zero
 test rax,rax
 jz cdb_bi_gap
 mov r12,rax
 cmp DWORD PTR [r12+16],2
 je cdb_bi_policy_ok
 cmp DWORD PTR [r12+16],3
 jne cdb_bi_gap
cdb_bi_policy_ok:
 cmp DWORD PTR [r12+8],0
 jne cdb_bi_bad
 cmp DWORD PTR [r12+12],0
 jne cdb_bi_bad
 cmp DWORD PTR [r12+20],-1
 jne cdb_bi_bad

 ; The real interface reflection view has no superclass. Its TYPE parent
 ; remains the separately qualified Object and must match that actual TYPE.
 mov r10,QWORD PTR [rsi+56]
 cmp r13d,DWORD PTR [r10+12]
 jae cdb_bi_bad
 mov r11,QWORD PTR [r10+24]
 mov eax,r13d
 imul rax,48
 add rax,r11
 cmp DWORD PTR [rax+12],-1
 jne cdb_bi_bad
 cmp DWORD PTR [rax+16],0
 jne cdb_bi_bad
 cmp DWORD PTR [rax+20],0
 jne cdb_bi_bad
 test DWORD PTR [rax+24],2
 jnz cdb_bi_bad
 mov edx,DWORD PTR [rax+28]
 and edx,0600h
 cmp edx,0600h
 jne cdb_bi_bad
 mov rax,QWORD PTR [rax]
 test rax,rax
 jz cdb_bi_bad
 cmp DWORD PTR [rax],054595045h
 jne cdb_bi_bad
 cmp DWORD PTR [rax+4],1
 jne cdb_bi_bad
 cmp DWORD PTR [rax+8],2
 jne cdb_bi_bad
 mov edx,DWORD PTR [rsi+112]
 cmp edx,-1
 je cdb_bi_gap
 cmp edx,r13d
 je cdb_bi_bad
 cmp edx,DWORD PTR [r10+12]
 jae cdb_bi_bad
 imul rdx,48
 mov rdx,QWORD PTR [r11+rdx]
 test rdx,rdx
 jz cdb_bi_bad
 cmp DWORD PTR [rdx],054595045h
 jne cdb_bi_bad
 cmp DWORD PTR [rdx+4],1
 jne cdb_bi_bad
 cmp DWORD PTR [rdx+8],1
 jne cdb_bi_bad
 cmp QWORD PTR [rdx+16],0
 jne cdb_bi_bad
 cmp QWORD PTR [rax+16],rdx
 jne cdb_bi_bad

 ; The immutable byte book remains the authority for this VM-only operation;
 ; a cached mirror by itself cannot select or complete a definition.
 mov eax,DWORD PTR [r12+32]
 mov r10,QWORD PTR [rsi+32]
 cmp eax,DWORD PTR [r10+12]
 jae cdb_bi_bad
 imul rax,40
 add rax,QWORD PTR [r10+40]
 cmp DWORD PTR [rax],r13d
 jne cdb_bi_bad
 cmp DWORD PTR [rax+4],0
 jne cdb_bi_bad
 cmp DWORD PTR [rax+12],1
 jne cdb_bi_bad
 cmp QWORD PTR [rax+32],0
 jne cdb_bi_bad

 ; Dependencies are Object first, followed by exact original direct
 ; superinterfaces. Later the shared helper requires each actual E1 entry.
 mov r8d,DWORD PTR [r12+24]
 mov r9d,DWORD PTR [r12+28]
 test r9d,r9d
 jz cdb_bi_bad
 mov eax,r8d
 mov edx,r9d
 add rax,rdx
 mov edx,DWORD PTR [rsi+20]
 cmp rax,rdx
 ja cdb_bi_bad
 mov r10,QWORD PTR [rsi+88]
 lea r10,[r10+r8*4]
 mov edx,DWORD PTR [rsi+112]
 cmp DWORD PTR [r10],edx
 jne cdb_bi_bad
 mov r11,QWORD PTR [rsi+56]
 mov r11,QWORD PTR [r11+24]
 mov r8d,1
cdb_bi_superinterfaces:
 cmp r8d,r9d
 jae cdb_bi_dependencies
 mov ecx,DWORD PTR [r10+r8*4]
 cmp ecx,DWORD PTR [rsi+16]
 jae cdb_bi_bad
 cmp ecx,r13d
 je cdb_bi_bad
 mov eax,ecx
 imul rax,48
 add rax,r11
 cmp DWORD PTR [rax+12],-1
 jne cdb_bi_bad
 cmp DWORD PTR [rax+16],0
 jne cdb_bi_bad
 cmp DWORD PTR [rax+20],0
 jne cdb_bi_bad
 test DWORD PTR [rax+24],2
 jnz cdb_bi_bad
 mov rax,QWORD PTR [rax]
 test rax,rax
 jz cdb_bi_bad
 cmp DWORD PTR [rax],054595045h
 jne cdb_bi_bad
 cmp DWORD PTR [rax+4],1
 jne cdb_bi_bad
 cmp DWORD PTR [rax+8],2
 jne cdb_bi_bad
 inc r8d
 jmp cdb_bi_superinterfaces
cdb_bi_dependencies:
 mov rcx,rbx
 mov rdx,rsi
 mov r8,r12
 xor r9d,r9d
 call cdb_dependencies_and_module
 cmp DWORD PTR [rbx],0
 jne cdb_bi_zero
 cmp QWORD PTR [rbx+16],0
 jne cdb_bi_zero
 test eax,eax
 jnz cdb_bi_gap
 mov rcx,rbx
 mov rdx,rsi
 mov r8,r12
 xor r9d,r9d
 call cdb_define_transaction
 cmp DWORD PTR [rbx],0
 jne cdb_bi_zero
 cmp QWORD PTR [rbx+16],0
 jne cdb_bi_zero
 test rax,rax
 jz cdb_bi_gap
 jmp cdb_bi_done
cdb_bi_bad:
 mov edx,7
 jmp cdb_bi_error
cdb_bi_gap:
 mov edx,20
cdb_bi_error:
 cmp DWORD PTR [rbx],0
 jne cdb_bi_zero
 cmp QWORD PTR [rbx+16],0
 jne cdb_bi_zero
 mov DWORD PTR [rbx],edx
cdb_bi_zero:
 xor eax,eax
cdb_bi_done:
 add rsp,40
 pop r13
 pop r12
 pop rsi
 pop rbx
 ret
boom_class_define_bootstrap_interface ENDP

; Leaf tail dispatcher. The interface entry rejects rows outside policy2/3.
; The existing Object entry retains its exact Source and checks.
PUBLIC boom_class_define_bootstrap_named
boom_class_define_bootstrap_named PROC
 test rcx,rcx
 jz cdb_bn_zero
 cmp DWORD PTR [rcx],0
 jne cdb_bn_zero
 cmp QWORD PTR [rcx+16],0
 jne cdb_bn_zero
 test r9d,r9d
 jnz cdb_bn_bad
 test rdx,rdx
 jz cdb_bn_bad
 test dl,7
 jnz cdb_bn_bad
 cmp DWORD PTR [rdx],044464243h
 jne cdb_bn_bad
 cmp DWORD PTR [rdx+4],1
 jne cdb_bn_bad
 cmp DWORD PTR [rdx+8],192
 jne cdb_bn_bad
 cmp r8d,DWORD PTR [rdx+112]
 je boom_class_define_bootstrap_root
 jmp boom_class_define_bootstrap_interface
cdb_bn_bad:
 cmp DWORD PTR [rcx],0
 jne cdb_bn_zero
 cmp QWORD PTR [rcx+16],0
 jne cdb_bn_zero
 mov DWORD PTR [rcx],7
cdb_bn_zero:
 xor eax,eax
 ret
boom_class_define_bootstrap_named ENDP
