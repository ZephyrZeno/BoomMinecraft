; Append to the Source-owned builtin definition TU after Object/interfaces.
; Policy5 is VM-only structural definition of qualified original java.base
; ordinary classes. It grants no Java Code, initialization or native admission.
EXTERN boom_class_loading_probe:PROC
.code
PUBLIC boom_class_define_bootstrap_class
boom_class_define_bootstrap_class PROC FRAME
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
 jz cdb_bc_zero
 cmp DWORD PTR [rbx],0
 jne cdb_bc_zero
 cmp QWORD PTR [rbx+16],0
 jne cdb_bc_zero
 test r9d,r9d
 jnz cdb_bc_bad
 call cdb_pool_valid
 test eax,eax
 jz cdb_bc_bad
 mov rcx,rbx
 mov rdx,rsi
 mov r8,QWORD PTR [rsi+72]
 call cdbmeta_pool_valid
 test eax,eax
 jz cdb_bc_bad
 mov rcx,rbx
 mov rdx,rsi
 mov r8d,r13d
 call cdb_row_lookup
 test rax,rax
 jz cdb_bc_gap
 mov r12,rax
 cmp DWORD PTR [r12+16],5
 jne cdb_bc_gap
 cmp DWORD PTR [r12+8],0
 jne cdb_bc_bad
 cmp DWORD PTR [r12+12],0
 jne cdb_bc_bad
 cmp DWORD PTR [r12+36],r13d
 jne cdb_bc_bad
 mov edx,DWORD PTR [r12+20]
 cmp edx,-1
 je cdb_bc_bad
 cmp edx,r13d
 je cdb_bc_bad
 cmp edx,DWORD PTR [rsi+16]
 jae cdb_bc_bad
 mov r10,QWORD PTR [rsi+56]
 cmp r13d,DWORD PTR [r10+12]
 jae cdb_bc_bad
 mov r11,QWORD PTR [r10+24]
 mov eax,r13d
 imul rax,48
 add rax,r11
 cmp DWORD PTR [rax+12],edx
 jne cdb_bc_bad
 cmp DWORD PTR [rax+16],0
 jne cdb_bc_bad
 cmp DWORD PTR [rax+20],0
 jne cdb_bc_bad
 cmp DWORD PTR [rax+24],1
 jne cdb_bc_bad
 test DWORD PTR [rax+28],0A200h
 jnz cdb_bc_bad
 mov rax,QWORD PTR [rax]
 test rax,rax
 jz cdb_bc_bad
 cmp DWORD PTR [rax],054595045h
 jne cdb_bc_bad
 cmp DWORD PTR [rax+4],1
 jne cdb_bc_bad
 cmp DWORD PTR [rax+8],1
 jne cdb_bc_bad
 imul rdx,48
 mov rdx,QWORD PTR [r11+rdx]
 test rdx,rdx
 jz cdb_bc_bad
 cmp DWORD PTR [rdx],054595045h
 jne cdb_bc_bad
 cmp DWORD PTR [rdx+4],1
 jne cdb_bc_bad
 cmp DWORD PTR [rdx+8],1
 jne cdb_bc_bad
 cmp QWORD PTR [rax+16],rdx
 jne cdb_bc_bad
 ; Complete immutable byte-book identity; this trusted path has no byte[] argv.
 mov eax,DWORD PTR [r12+32]
 mov r10,QWORD PTR [rsi+32]
 cmp eax,DWORD PTR [r10+12]
 jae cdb_bc_bad
 imul rax,40
 add rax,QWORD PTR [r10+40]
 cmp DWORD PTR [rax],r13d
 jne cdb_bc_bad
 cmp DWORD PTR [rax+4],0
 jne cdb_bc_bad
 cmp DWORD PTR [rax+8],10
 jb cdb_bc_bad
 cmp DWORD PTR [rax+12],1
 jne cdb_bc_bad
 cmp QWORD PTR [rax+32],0
 jne cdb_bc_bad
 mov r11,QWORD PTR [rax+24]
 test r11b,7
 jnz cdb_bc_bad
 mov edx,DWORD PTR [rax+8]
 add r11,rdx
 jc cdb_bc_bad
 cmp r11,QWORD PTR [r10+56]
 ja cdb_bc_bad
 ; The first VM dependency is the real superclass, then direct interfaces.
 mov r8d,DWORD PTR [r12+24]
 mov r9d,DWORD PTR [r12+28]
 test r9d,r9d
 jz cdb_bc_bad
 mov eax,r8d
 mov edx,r9d
 add rax,rdx
 mov edx,DWORD PTR [rsi+20]
 cmp rax,rdx
 ja cdb_bc_bad
 mov r10,QWORD PTR [rsi+88]
 lea r10,[r10+r8*4]
 mov edx,DWORD PTR [r12+20]
 cmp DWORD PTR [r10],edx
 jne cdb_bc_bad
 mov r11,QWORD PTR [rsi+56]
 mov r11,QWORD PTR [r11+24]
 mov r8d,1
cdb_bc_interfaces:
 cmp r8d,r9d
 jae cdb_bc_dependencies
 mov ecx,DWORD PTR [r10+r8*4]
 cmp ecx,DWORD PTR [rsi+16]
 jae cdb_bc_bad
 cmp ecx,r13d
 je cdb_bc_bad
 mov eax,ecx
 imul rax,48
 add rax,r11
 cmp DWORD PTR [rax+16],0
 jne cdb_bc_bad
 cmp DWORD PTR [rax+20],0
 jne cdb_bc_bad
 test DWORD PTR [rax+24],2
 jnz cdb_bc_bad
 mov rax,QWORD PTR [rax]
 test rax,rax
 jz cdb_bc_bad
 cmp DWORD PTR [rax],054595045h
 jne cdb_bc_bad
 cmp DWORD PTR [rax+4],1
 jne cdb_bc_bad
 cmp DWORD PTR [rax+8],2
 jne cdb_bc_bad
 inc r8d
 jmp cdb_bc_interfaces
cdb_bc_dependencies:
 mov rcx,rbx
 mov rdx,rsi
 mov r8,r12
 xor r9d,r9d
 call cdb_dependencies_and_module
 cmp DWORD PTR [rbx],0
 jne cdb_bc_zero
 cmp QWORD PTR [rbx+16],0
 jne cdb_bc_zero
 test eax,eax
 jnz cdb_bc_gap
 mov rcx,rbx
 mov rdx,rsi
 mov r8,r12
 xor r9d,r9d
 call cdb_define_transaction
 cmp DWORD PTR [rbx],0
 jne cdb_bc_zero
 cmp QWORD PTR [rbx+16],0
 jne cdb_bc_zero
 test rax,rax
 jz cdb_bc_gap
 jmp cdb_bc_done
cdb_bc_bad:
 mov edx,7
 jmp cdb_bc_error
cdb_bc_gap:
 mov edx,20
cdb_bc_error:
 cmp DWORD PTR [rbx],0
 jne cdb_bc_zero
 cmp QWORD PTR [rbx+16],0
 jne cdb_bc_zero
 mov DWORD PTR [rbx],edx
cdb_bc_zero:
 xor eax,eax
cdb_bc_done:
 add rsp,40
 pop r13
 pop r12
 pop rsi
 pop rbx
 ret
boom_class_define_bootstrap_class ENDP

; Internal (Context, Pool192, CID, depth). Source closure is acyclic; bound
; native recursion independently, without a process-global depth counter.
cdb_boot_acquire PROC PRIVATE FRAME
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
 sub rsp,48
 .allocstack 48
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov edi,r8d
 mov r12d,r9d
 test rbx,rbx
 jz cdb_ba_zero
 cmp DWORD PTR [rbx],0
 jne cdb_ba_zero
 cmp QWORD PTR [rbx+16],0
 jne cdb_ba_zero
 cmp r12d,128
 jae cdb_ba_gap
 call cdb_pool_valid
 test eax,eax
 jz cdb_ba_bad
 mov rcx,rbx
 mov rdx,rsi
 mov r8,QWORD PTR [rsi+72]
 call cdbmeta_pool_valid
 test eax,eax
 jz cdb_ba_bad
 mov rcx,rbx
 mov rdx,rsi
 mov r8d,edi
 call cdb_row_lookup
 test rax,rax
 jz cdb_ba_gap
 mov r13,rax
 cmp DWORD PTR [r13+8],0
 jne cdb_ba_gap
 cmp DWORD PTR [r13+12],0
 jne cdb_ba_gap
 mov eax,DWORD PTR [r13+16]
 cmp eax,5
 je cdb_ba_probe
 cmp eax,2
 je cdb_ba_probe
 cmp eax,3
 je cdb_ba_probe
 test eax,eax
 jnz cdb_ba_gap
 cmp edi,DWORD PTR [rsi+112]
 jne cdb_ba_gap
cdb_ba_probe:
 mov rcx,rbx
 mov rdx,QWORD PTR [rsi+48]
 xor r8d,r8d
 mov r9d,DWORD PTR [r13+4]
 call boom_class_loading_probe
 cmp DWORD PTR [rbx],0
 jne cdb_ba_zero
 cmp QWORD PTR [rbx+16],0
 jne cdb_ba_zero
 test rax,rax
 jz cdb_ba_new
 mov r10,QWORD PTR [rsi+56]
 cmp edi,DWORD PTR [r10+12]
 jae cdb_ba_bad
 mov r10,QWORD PTR [r10+16]
 cmp rax,QWORD PTR [r10+rdi*8]
 jne cdb_ba_bad
 jmp cdb_ba_done
cdb_ba_new:
 mov eax,DWORD PTR [r13+24]
 mov edx,DWORD PTR [r13+28]
 add rax,rdx
 mov edx,DWORD PTR [rsi+20]
 cmp rax,rdx
 ja cdb_ba_bad
 mov DWORD PTR [rsp+32],0
cdb_ba_parents:
 mov eax,DWORD PTR [rsp+32]
 cmp eax,DWORD PTR [r13+28]
 jae cdb_ba_define
 add eax,DWORD PTR [r13+24]
 mov r10,QWORD PTR [rsi+88]
 mov r8d,DWORD PTR [r10+rax*4]
 cmp r8d,edi
 je cdb_ba_bad
 mov rcx,rbx
 mov rdx,rsi
 lea r9d,[r12+1]
 call cdb_boot_acquire
 cmp DWORD PTR [rbx],0
 jne cdb_ba_zero
 cmp QWORD PTR [rbx+16],0
 jne cdb_ba_zero
 test rax,rax
 jz cdb_ba_gap
 inc DWORD PTR [rsp+32]
 jmp cdb_ba_parents
cdb_ba_define:
 mov rcx,rbx
 mov rdx,rsi
 mov r8d,edi
 xor r9d,r9d
 cmp DWORD PTR [r13+16],5
 je cdb_ba_class
 call boom_class_define_bootstrap_named
 jmp cdb_ba_guard
cdb_ba_class:
 call boom_class_define_bootstrap_class
cdb_ba_guard:
 cmp DWORD PTR [rbx],0
 jne cdb_ba_zero
 cmp QWORD PTR [rbx+16],0
 jne cdb_ba_zero
 test rax,rax
 jz cdb_ba_gap
 jmp cdb_ba_done
cdb_ba_bad:
 mov edx,7
 jmp cdb_ba_error
cdb_ba_gap:
 mov edx,20
cdb_ba_error:
 cmp DWORD PTR [rbx],0
 jne cdb_ba_zero
 cmp QWORD PTR [rbx+16],0
 jne cdb_ba_zero
 mov DWORD PTR [rbx],edx
cdb_ba_zero:
 xor eax,eax
cdb_ba_done:
 add rsp,48
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
cdb_boot_acquire ENDP

PUBLIC boom_class_define_bootstrap_acquire
boom_class_define_bootstrap_acquire PROC
 test rcx,rcx
 jz cdb_bap_zero
 cmp DWORD PTR [rcx],0
 jne cdb_bap_zero
 cmp QWORD PTR [rcx+16],0
 jne cdb_bap_zero
 test r9d,r9d
 jz cdb_boot_acquire
 mov DWORD PTR [rcx],7
cdb_bap_zero:
 xor eax,eax
 ret
boom_class_define_bootstrap_acquire ENDP

; Native policy4 uses this operation before its unchanged direct-dependency
; validator. Return EAX0 success/1 failure. Never defines the requested child.
PUBLIC boom_class_define_bootstrap_dependencies
boom_class_define_bootstrap_dependencies PROC FRAME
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
 mov r12d,r8d
 test rbx,rbx
 jz cdb_bd_fail
 cmp DWORD PTR [rbx],0
 jne cdb_bd_fail
 cmp QWORD PTR [rbx+16],0
 jne cdb_bd_fail
 test r9d,r9d
 jnz cdb_bd_bad
 call cdb_pool_valid
 test eax,eax
 jz cdb_bd_bad
 mov rcx,rbx
 mov rdx,rsi
 mov r8d,r12d
 call cdb_row_lookup
 test rax,rax
 jz cdb_bd_gap
 mov r12,rax
 cmp DWORD PTR [r12+8],0
 jne cdb_bd_gap
 cmp DWORD PTR [r12+16],4
 jne cdb_bd_gap
 mov eax,DWORD PTR [r12+24]
 mov edx,DWORD PTR [r12+28]
 add rax,rdx
 mov edx,DWORD PTR [rsi+20]
 cmp rax,rdx
 ja cdb_bd_bad
 xor r13d,r13d
cdb_bd_loop:
 cmp r13d,DWORD PTR [r12+28]
 jae cdb_bd_ok
 mov eax,r13d
 add eax,DWORD PTR [r12+24]
 mov r10,QWORD PTR [rsi+88]
 mov r8d,DWORD PTR [r10+rax*4]
 cmp r8d,DWORD PTR [r12]
 je cdb_bd_bad
 mov rcx,rbx
 mov rdx,rsi
 xor r9d,r9d
 call cdb_boot_acquire
 cmp DWORD PTR [rbx],0
 jne cdb_bd_fail
 cmp QWORD PTR [rbx+16],0
 jne cdb_bd_fail
 test rax,rax
 jz cdb_bd_gap
 inc r13d
 jmp cdb_bd_loop
cdb_bd_bad:
 mov edx,7
 jmp cdb_bd_error
cdb_bd_gap:
 mov edx,20
cdb_bd_error:
 cmp DWORD PTR [rbx],0
 jne cdb_bd_fail
 cmp QWORD PTR [rbx+16],0
 jne cdb_bd_fail
 mov DWORD PTR [rbx],edx
cdb_bd_fail:
 mov eax,1
 jmp cdb_bd_done
cdb_bd_ok:
 xor eax,eax
cdb_bd_done:
 add rsp,40
 pop r13
 pop r12
 pop rsi
 pop rbx
 ret
boom_class_define_bootstrap_dependencies ENDP
