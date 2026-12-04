; VRAP160/1. Source-bound reference instance reads/writes; Context32.
; Win64(ctx RCX, unchanged argv RDX, immutable pool R8, Site32 R9).
; Pool matches VRCB160 field positions but has its own magic and dispatch.
; Site32: caller0,cp4,opcode8,mode+1 12,receiverTYPE16,value/returnTYPE20,
;         reference argument count24,result tag28 (0 void,2 reference).
; Dispatch64: op0,class4,originalJava8,layout16,exactFMAP24,receiverFMAP32,
;             fieldTYPEFMAP40,args48,result52,flags56=1,reserved60=0.
; Writes delegate to their intact original Java mode implementation in ASM.
; Reads adapt reference returns or discard them at nonexact void call sites.
; Context+24 is opaque; no native roots, resources or locks are introduced.
PUBLIC boom_varhandle_reference_access
.code
boom_varhandle_reference_access PROC FRAME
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
 sub rsp,96
 .allocstack 96
 .endprolog
 mov rbx,rcx
 mov r12,rdx
 mov r13,r8
 mov r14,r9
 test rbx,rbx
 jz vra_zero
 cmp DWORD PTR [rbx],0
 jne vra_zero
 cmp QWORD PTR [rbx+16],0
 jne vra_zero
 mov rax,QWORD PTR [rbx+4]
 mov QWORD PTR [rsp+48],rax
 mov eax,DWORD PTR [rbx+12]
 mov DWORD PTR [rsp+56],eax
 test r12,r12
 jz vra_bad
 test r13,r13
 jz vra_bad
 cmp DWORD PTR [r13],050415256h
 jne vra_bad
 cmp DWORD PTR [r13+4],1
 jne vra_bad
 cmp DWORD PTR [r13+8],160
 jne vra_bad
 mov eax,DWORD PTR [r13+12]
 dec eax
 cmp eax,0FFFFFh
 ja vra_bad
 cmp DWORD PTR [r13+60],32
 jne vra_bad
 cmp DWORD PTR [r13+64],64
 jne vra_bad
 cmp DWORD PTR [r13+68],0
 jne vra_bad
 mov eax,DWORD PTR [r13+56]
 dec eax
 cmp eax,31
 ja vra_bad
 mov ecx,104
vra_reserved:
 cmp QWORD PTR [r13+rcx],0
 jne vra_bad
 add ecx,8
 cmp ecx,160
 jb vra_reserved
 mov ecx,16
vra_pointers:
 cmp QWORD PTR [r13+rcx],0
 je vra_bad
 add ecx,8
 cmp ecx,56
 jb vra_pointers
 mov ecx,72
vra_exception_pointers:
 cmp QWORD PTR [r13+rcx],0
 je vra_bad
 add ecx,8
 cmp ecx,104
 jb vra_exception_pointers
 mov rdi,QWORD PTR [r13+16]
 mov rdi,QWORD PTR [rdi]
 test rdi,rdi
 jz vra_bad
 cmp DWORD PTR [rdi],048454150h
 jne vra_bad
 cmp DWORD PTR [rdi+4],1
 jne vra_bad
 mov QWORD PTR [rsp+72],rdi
 mov r10,QWORD PTR [r13+24]
 cmp DWORD PTR [r10],052545950h
 jne vra_bad
 cmp DWORD PTR [r10+4],2
 jne vra_bad
 mov r11,QWORD PTR [r13+32]
 cmp DWORD PTR [r11],04A434C53h
 jne vra_bad
 cmp DWORD PTR [r11+4],1
 jne vra_bad
 mov eax,DWORD PTR [r10+12]
 test eax,eax
 jz vra_bad
 cmp eax,DWORD PTR [r11+12]
 jne vra_bad
 mov rdx,r14
 sub rdx,QWORD PTR [r13+40]
 jc vra_bad
 test edx,31
 jnz vra_bad
 mov ecx,DWORD PTR [r13+12]
 shl rcx,5
 cmp rdx,rcx
 jae vra_bad
 cmp DWORD PTR [r14+8],182
 jne vra_bad
 cmp DWORD PTR [r14+12],1
 jb vra_unsupported
 cmp DWORD PTR [r14+12],8
 ja vra_unsupported
 cmp DWORD PTR [r14+16],eax
 jae vra_bad
 cmp DWORD PTR [r14+24],1
 je vra_read_site
 cmp DWORD PTR [r14+24],2
 jne vra_bad
 cmp DWORD PTR [r14+28],0
 jne vra_bad
 cmp DWORD PTR [r14+20],eax
 jae vra_bad
 jmp vra_site_valid
vra_read_site:
 cmp DWORD PTR [r14+28],0
 je vra_void_read_site
 cmp DWORD PTR [r14+28],2
 jne vra_bad
 cmp DWORD PTR [r14+20],eax
 jae vra_bad
 jmp vra_site_valid
vra_void_read_site:
 cmp DWORD PTR [r14+20],0FFFFFFFFh
 jne vra_bad
vra_site_valid:
 mov rsi,QWORD PTR [r12]
 test rsi,rsi
 jz vra_null
 mov rcx,rdi
 mov rdx,rsi
 call boom_heap_contains
 test eax,eax
 jz vra_bad
 mov rcx,rsi
 mov rdx,QWORD PTR [r13+24]
 mov r8,rbx
 call boom_runtime_row
 test rax,rax
 jz vra_zero
 cmp DWORD PTR [rax+20],0
 jne vra_unsupported
 mov edi,DWORD PTR [rax+16]
 mov r15,QWORD PTR [r13+48]
 mov ecx,DWORD PTR [r13+56]
vra_dispatch:
 mov edx,DWORD PTR [r14+12]
 cmp edx,DWORD PTR [r15]
 jne vra_next_dispatch
 cmp edi,DWORD PTR [r15+4]
 je vra_dispatch_found
vra_next_dispatch:
 add r15,64
 dec ecx
 jnz vra_dispatch
 jmp vra_unsupported
vra_dispatch_found:
 mov ecx,DWORD PTR [r15+48]
 cmp ecx,DWORD PTR [r14+24]
 jne vra_bad
 cmp ecx,1
 je vra_read_dispatch
 cmp ecx,2
 jne vra_bad
 cmp DWORD PTR [r15+52],0
 jne vra_bad
 jmp vra_dispatch_shape_valid
vra_read_dispatch:
 cmp DWORD PTR [r15+52],2
 jne vra_bad
vra_dispatch_shape_valid:
 cmp DWORD PTR [r15+56],1
 jne vra_bad
 cmp DWORD PTR [r15+60],0
 jne vra_bad
 mov ecx,8
vra_dispatch_pointers:
 cmp QWORD PTR [r15+rcx],0
 je vra_bad
 add ecx,8
 cmp ecx,48
 jb vra_dispatch_pointers
 mov rcx,rsi
 mov rdx,QWORD PTR [r15+16]
 mov r8,rbx
 call boom_object_check
 test rax,rax
 jz vra_zero
 mov rcx,rsi
 mov rdx,rbx
 call QWORD PTR [r15+24]
 cmp DWORD PTR [rbx],0
 jne vra_zero
 test rax,rax
 jz vra_bad
 movzx eax,BYTE PTR [rax]
 test eax,eax
 jz vra_call_original
 cmp eax,1
 jne vra_bad
 ; Exact mode compares symbolic CP coordinates with represented Class IDs.
 mov rcx,rsi
 mov rdx,rbx
 call QWORD PTR [r15+32]
 cmp DWORD PTR [rbx],0
 jne vra_zero
 test rax,rax
 jz vra_bad
 mov r8,QWORD PTR [rax]
 mov rcx,rbx
 mov rdx,QWORD PTR [r13+32]
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne vra_zero
 cmp eax,DWORD PTR [r14+16]
 jne vra_wrong_method_type
 mov rcx,rsi
 mov rdx,rbx
 call QWORD PTR [r15+40]
 cmp DWORD PTR [rbx],0
 jne vra_zero
 test rax,rax
 jz vra_bad
 mov r8,QWORD PTR [rax]
 mov rcx,rbx
 mov rdx,QWORD PTR [r13+32]
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne vra_zero
 cmp eax,DWORD PTR [r14+20]
 jne vra_wrong_method_type
vra_call_original:
 mov rcx,rbx
 mov rdx,r12
 call QWORD PTR [r15+8]
 cmp DWORD PTR [rbx],0
 jne vra_zero
 cmp QWORD PTR [rbx+16],0
 jne vra_zero
 cmp DWORD PTR [r14+24],1
 jne vra_zero
 cmp DWORD PTR [r14+28],0
 je vra_zero
 ; Reference return adaptation is part of the signature-polymorphic call.
 ; A null result remains a successful null, and void sites discard the value.
 mov rcx,rax
 mov rax,QWORD PTR [r13+32]
 mov rax,QWORD PTR [rax+24]
 mov r9d,DWORD PTR [r14+20]
 imul r9,r9,48
 mov r9,QWORD PTR [rax+r9]
 test r9,r9
 jz vra_bad
 cmp DWORD PTR [r9],054595045h
 jne vra_bad
 cmp DWORD PTR [r9+4],1
 jne vra_bad
 mov eax,DWORD PTR [r9+8]
 dec eax
 cmp eax,2
 ja vra_bad
 mov rdx,QWORD PTR [r13+24]
 mov r8,r9
 mov r9,rbx
 call boom_runtime_cast
 jmp vra_done
vra_wrong_method_type:
 ; Real selected original WMT() ctor; its detailed JDK message is out of scope.
 mov rcx,QWORD PTR [r13+72]
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz vra_zero
 mov rcx,QWORD PTR [rsp+72]
 mov rdx,QWORD PTR [r13+80]
 mov r8,rbx
 call boom_object_new
 cmp DWORD PTR [rbx],0
 jne vra_zero
 test rax,rax
 jz vra_oom
 mov QWORD PTR [rsp+80],rax
 mov QWORD PTR [rsp+32],rax
 mov rcx,rbx
 lea rdx,[rsp+32]
 call QWORD PTR [r13+88]
 cmp DWORD PTR [rbx],0
 jne vra_zero
 mov rax,QWORD PTR [rsp+48]
 mov QWORD PTR [rbx+4],rax
 mov eax,DWORD PTR [rsp+56]
 mov DWORD PTR [rbx+12],eax
 mov rcx,rbx
 mov rdx,QWORD PTR [rsp+80]
 mov r8,QWORD PTR [r13+24]
 mov r9,QWORD PTR [r13+96]
 call boom_exception_set32
 jmp vra_zero
vra_null:
 mov DWORD PTR [rbx],4
 jmp vra_zero
vra_bad:
 mov DWORD PTR [rbx],7
 jmp vra_zero
vra_oom:
 mov DWORD PTR [rbx],3
 jmp vra_zero
vra_unsupported:
 mov DWORD PTR [rbx],20
vra_zero:
 xor eax,eax
vra_done:
 add rsp,96
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_varhandle_reference_access ENDP
