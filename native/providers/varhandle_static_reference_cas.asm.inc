; Static reference CAS for a verified null literal and a typed replacement.
; RCX = Context32, RDX = [VarHandle, null, replacement], R8 = readonly site.
; VSCR v1, 160 bytes. The original Java callback owns casts and atomic access.
PUBLIC boom_varhandle_static_reference_cas
.code
boom_varhandle_static_reference_cas PROC FRAME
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
 sub rsp,80
 .allocstack 80
 .endprolog
 mov rbx,rcx
 mov r12,rdx
 mov r13,r8
 test rbx,rbx
 jz vsc_zero
 cmp DWORD PTR [rbx],0
 jne vsc_zero
 cmp QWORD PTR [rbx+16],0
 jne vsc_zero
 mov rax,QWORD PTR [rbx+4]
 mov QWORD PTR [rsp+40],rax
 mov eax,DWORD PTR [rbx+12]
 mov DWORD PTR [rsp+48],eax
 test r12,r12
 jz vsc_bad
 test r13,r13
 jz vsc_bad
 cmp DWORD PTR [r13],052435356h
 jne vsc_bad
 cmp DWORD PTR [r13+4],1
 jne vsc_bad
 cmp DWORD PTR [r13+8],160
 jne vsc_bad
 cmp DWORD PTR [r13+12],3
 jne vsc_bad
 cmp DWORD PTR [r13+28],1
 jne vsc_bad
 cmp DWORD PTR [r13+124],0
 je vsc_bad
 cmp DWORD PTR [r13+124],65535
 ja vsc_bad
 cmp DWORD PTR [r13+128],182
 jne vsc_bad
 cmp DWORD PTR [r13+132],1
 jne vsc_bad
 mov rax,QWORD PTR [r13+136]
 or rax,QWORD PTR [r13+144]
 or rax,QWORD PTR [r13+152]
 jnz vsc_bad
 mov ecx,32
vsc_pointers:
 cmp QWORD PTR [r13+rcx],0
 je vsc_bad
 add ecx,8
 cmp ecx,120
 jb vsc_pointers
 mov rdi,QWORD PTR [r13+32]
 mov rdi,QWORD PTR [rdi]
 test rdi,rdi
 jz vsc_bad
 cmp DWORD PTR [rdi],048454150h
 jne vsc_bad
 cmp DWORD PTR [rdi+4],1
 jne vsc_bad
 mov r10,QWORD PTR [r13+40]
 cmp DWORD PTR [r10],052545950h
 jne vsc_bad
 cmp DWORD PTR [r10+4],2
 jne vsc_bad
 mov r11,QWORD PTR [r13+48]
 cmp DWORD PTR [r11],04A434C53h
 jne vsc_bad
 cmp DWORD PTR [r11+4],1
 jne vsc_bad
 mov eax,DWORD PTR [r10+12]
 cmp eax,DWORD PTR [r11+12]
 jne vsc_bad
 cmp DWORD PTR [r13+16],eax
 jae vsc_bad
 cmp DWORD PTR [r13+20],eax
 jae vsc_bad
 cmp DWORD PTR [r13+24],eax
 jae vsc_bad
 cmp DWORD PTR [r13+120],eax
 jae vsc_bad
 mov rsi,QWORD PTR [r12]
 test rsi,rsi
 jz vsc_null
 cmp QWORD PTR [r12+8],0
 jne vsc_bad
 mov rcx,rdi
 mov rdx,rsi
 call boom_heap_contains
 test eax,eax
 jz vsc_bad
 mov rcx,rsi
 mov rdx,QWORD PTR [r13+40]
 mov r8,rbx
 call boom_runtime_row
 test rax,rax
 jz vsc_zero
 cmp DWORD PTR [rax+20],0
 jne vsc_unsupported
 mov eax,DWORD PTR [rax+16]
 cmp eax,DWORD PTR [r13+16]
 jne vsc_unsupported
 mov rcx,rsi
 mov rdx,QWORD PTR [r13+56]
 mov r8,rbx
 call boom_object_check
 test rax,rax
 jz vsc_zero
 mov rcx,rsi
 mov rdx,rbx
 call QWORD PTR [r13+64]
 cmp DWORD PTR [rbx],0
 jne vsc_zero
 test rax,rax
 jz vsc_bad
 movzx ecx,BYTE PTR [rax]
 cmp ecx,1
 ja vsc_bad
 mov DWORD PTR [rsp+64],ecx
 mov rcx,rsi
 mov rdx,rbx
 call QWORD PTR [r13+72]
 cmp DWORD PTR [rbx],0
 jne vsc_zero
 test rax,rax
 jz vsc_bad
 mov r8,QWORD PTR [rax]
 mov rcx,rbx
 mov rdx,QWORD PTR [r13+48]
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne vsc_zero
 ; A null literal is encoded as Void. Exact mode still compares both CP types.
 cmp DWORD PTR [rsp+64],0
 je vsc_adapt
 cmp eax,DWORD PTR [r13+20]
 jne vsc_wmt
 cmp eax,DWORD PTR [r13+24]
 jne vsc_wmt
 jmp vsc_delegate
vsc_adapt:
 cmp eax,DWORD PTR [r13+24]
 jne vsc_unsupported
vsc_delegate:
 mov rcx,rbx
 mov rdx,r12
 call QWORD PTR [r13+80]
 jmp vsc_done
vsc_wmt:
 mov rcx,QWORD PTR [r13+88]
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz vsc_zero
 mov rcx,rdi
 mov rdx,QWORD PTR [r13+96]
 mov r8,rbx
 call boom_object_new
 cmp DWORD PTR [rbx],0
 jne vsc_zero
 test rax,rax
 jz vsc_oom
 mov QWORD PTR [rsp+56],rax
 mov QWORD PTR [rsp+32],rax
 mov rcx,rbx
 lea rdx,[rsp+32]
 call QWORD PTR [r13+104]
 cmp DWORD PTR [rbx],0
 jne vsc_zero
 mov rax,QWORD PTR [rsp+40]
 mov QWORD PTR [rbx+4],rax
 mov eax,DWORD PTR [rsp+48]
 mov DWORD PTR [rbx+12],eax
 mov rcx,rbx
 mov rdx,QWORD PTR [rsp+56]
 mov r8,QWORD PTR [r13+40]
 mov r9,QWORD PTR [r13+112]
 call boom_exception_set32
 jmp vsc_zero
vsc_null:
 mov DWORD PTR [rbx],4
 jmp vsc_zero
vsc_bad:
 mov DWORD PTR [rbx],7
 jmp vsc_zero
vsc_oom:
 mov DWORD PTR [rbx],3
 jmp vsc_zero
vsc_unsupported:
 mov DWORD PTR [rbx],20
vsc_zero:
 xor eax,eax
vsc_done:
 add rsp,80
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_varhandle_static_reference_cas ENDP
