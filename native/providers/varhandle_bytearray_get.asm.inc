; VBGP192/1. Plain GET byte-array-view six-family Source projection only.
; Win64(ctx RCX, unchanged argv RDX, immutable pool R8, immutable site R9).
; Site64: caller0/cp4/opcode8/get12,array16/index20/result24/wire28,slots32/res36..63.
; Dispatch80: get0/type4,target8/layout16/exactFMAP24,array32/index36/result40/wire44,
; args48/plain52,res56,targetClass64,res72.
; No Java field writes, native resources, persistent oop roots, or held locks.
PUBLIC boom_varhandle_bytearray_get
.code
boom_varhandle_bytearray_get PROC FRAME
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
 jz vbg_zero
 cmp DWORD PTR [rbx],0
 jne vbg_zero
 cmp QWORD PTR [rbx+16],0
 jne vbg_zero
 mov rax,QWORD PTR [rbx+4]
 mov QWORD PTR [rsp+48],rax
 mov eax,DWORD PTR [rbx+12]
 mov DWORD PTR [rsp+56],eax
 test r12,r12
 jz vbg_bad
 test r13,r13
 jz vbg_bad
 cmp DWORD PTR [r13],050474256h
 jne vbg_bad
 cmp DWORD PTR [r13+4],1
 jne vbg_bad
 cmp DWORD PTR [r13+8],192
 jne vbg_bad
 mov eax,DWORD PTR [r13+12]
 dec eax
 cmp eax,0FFFFFh
 ja vbg_bad
 cmp DWORD PTR [r13+60],64
 jne vbg_bad
 cmp DWORD PTR [r13+64],80
 jne vbg_bad
 cmp DWORD PTR [r13+68],3
 jne vbg_bad
 mov eax,DWORD PTR [r13+56]
 dec eax
 cmp eax,5
 ja vbg_bad
 mov ecx,144
vbg_reserved:
 cmp QWORD PTR [r13+rcx],0
 jne vbg_bad
 add ecx,8
 cmp ecx,192
 jb vbg_reserved
 mov ecx,16
vbg_pointers:
 cmp QWORD PTR [r13+rcx],0
 je vbg_bad
 add ecx,8
 cmp ecx,56
 jb vbg_pointers
 mov ecx,72
vbg_exception_pointers:
 cmp QWORD PTR [r13+rcx],0
 je vbg_bad
 add ecx,8
 cmp ecx,104
 jb vbg_exception_pointers
 mov rdi,QWORD PTR [r13+16]
 mov rdi,QWORD PTR [rdi]
 test rdi,rdi
 jz vbg_bad
 cmp DWORD PTR [rdi],048454150h
 jne vbg_bad
 cmp DWORD PTR [rdi+4],1
 jne vbg_bad
 mov QWORD PTR [rsp+72],rdi
 mov r10,QWORD PTR [r13+24]
 cmp DWORD PTR [r10],052545950h
 jne vbg_bad
 cmp DWORD PTR [r10+4],2
 jne vbg_bad
 mov r11,QWORD PTR [r13+32]
 cmp DWORD PTR [r11],04A434C53h
 jne vbg_bad
 cmp DWORD PTR [r11+4],1
 jne vbg_bad
 mov eax,DWORD PTR [r10+12]
 test eax,eax
 jz vbg_bad
 cmp eax,DWORD PTR [r11+12]
 jne vbg_bad
 cmp eax,DWORD PTR [r13+104]
 jne vbg_bad
 mov r10,QWORD PTR [r13+136]
 test r10,r10
 jz vbg_bad
 cmp DWORD PTR [r10],043505342h
 jne vbg_bad
 cmp DWORD PTR [r10+4],1
 jne vbg_bad
 cmp DWORD PTR [r10+8],128
 jne vbg_bad
 cmp eax,DWORD PTR [r10+12]
 jne vbg_bad
 mov rcx,QWORD PTR [r10+16]
 cmp rcx,QWORD PTR [r13+120]
 jne vbg_bad
 mov rcx,QWORD PTR [r10+24]
 cmp rcx,QWORD PTR [r13+128]
 jne vbg_bad
 cmp DWORD PTR [r13+116],0
 jne vbg_bad
 mov edx,DWORD PTR [r13+108]
 cmp edx,eax
 jae vbg_bad
 mov edx,DWORD PTR [r13+112]
 cmp edx,eax
 jae vbg_bad
 mov rdx,r14
 sub rdx,QWORD PTR [r13+40]
 jc vbg_bad
 test edx,63
 jnz vbg_bad
 mov ecx,DWORD PTR [r13+12]
 shl rcx,6
 cmp rdx,rcx
 jae vbg_bad
 cmp DWORD PTR [r14+8],182
 jne vbg_bad
 cmp DWORD PTR [r14+12],1
 jne vbg_unsupported
 cmp DWORD PTR [r14+32],3
 jne vbg_bad
 cmp DWORD PTR [r14+36],0
 jne vbg_bad
 cmp QWORD PTR [r14+40],0
 jne vbg_bad
 cmp QWORD PTR [r14+48],0
 jne vbg_bad
 cmp QWORD PTR [r14+56],0
 jne vbg_bad
 mov edx,DWORD PTR [r14+28]
 dec edx
 cmp edx,5
 ja vbg_unsupported
 cmp DWORD PTR [r14+16],eax
 jae vbg_bad
 cmp DWORD PTR [r14+20],eax
 jae vbg_bad
 cmp DWORD PTR [r14+24],eax
 jae vbg_bad
 mov rsi,QWORD PTR [r12]
 test rsi,rsi
 jz vbg_null
 mov rcx,rdi
 mov rdx,rsi
 call boom_heap_contains
 cmp DWORD PTR [rbx],0
 jne vbg_zero
 cmp QWORD PTR [rbx+16],0
 jne vbg_zero
 test eax,eax
 jz vbg_bad
 mov rcx,rsi
 mov rdx,QWORD PTR [r13+24]
 mov r8,rbx
 call boom_runtime_row
 cmp DWORD PTR [rbx],0
 jne vbg_zero
 cmp QWORD PTR [rbx+16],0
 jne vbg_zero
 test rax,rax
 jz vbg_zero
 cmp DWORD PTR [rax+20],0
 jne vbg_unsupported
 mov edi,DWORD PTR [rax+16]
 mov r15,QWORD PTR [r13+48]
 mov ecx,DWORD PTR [r13+56]
vbg_dispatch:
 mov edx,DWORD PTR [r14+12]
 cmp edx,DWORD PTR [r15]
 jne vbg_next_dispatch
 cmp edi,DWORD PTR [r15+4]
 je vbg_dispatch_found
vbg_next_dispatch:
 add r15,80
 dec ecx
 jnz vbg_dispatch
 jmp vbg_unsupported
vbg_dispatch_found:
 cmp QWORD PTR [r15+64],0
 je vbg_bad
 cmp QWORD PTR [r15+72],0
 jne vbg_bad
 cmp QWORD PTR [r15+56],0
 jne vbg_bad
 mov r10,QWORD PTR [r13+24]
 mov eax,DWORD PTR [r10+12]
 cmp DWORD PTR [r15+4],eax
 jae vbg_bad
 cmp DWORD PTR [r15+40],eax
 jae vbg_bad
 mov eax,DWORD PTR [r15+44]
 dec eax
 cmp eax,5
 ja vbg_bad
 cmp DWORD PTR [r15+48],2
 jne vbg_bad
 cmp DWORD PTR [r15+52],1
 jne vbg_bad
 mov eax,DWORD PTR [r13+108]
 cmp eax,DWORD PTR [r15+32]
 jne vbg_bad
 mov eax,DWORD PTR [r13+112]
 cmp eax,DWORD PTR [r15+36]
 jne vbg_bad
 mov ecx,8
vbg_dispatch_pointers:
 cmp QWORD PTR [r15+rcx],0
 je vbg_bad
 add ecx,8
 cmp ecx,32
 jb vbg_dispatch_pointers
 mov rcx,rsi
 mov rdx,QWORD PTR [r15+16]
 mov r8,rbx
 call boom_object_check
 cmp DWORD PTR [rbx],0
 jne vbg_zero
 cmp QWORD PTR [rbx+16],0
 jne vbg_zero
 test rax,rax
 jz vbg_zero
 mov rcx,rsi
 mov rdx,rbx
 call QWORD PTR [r15+24]
 cmp DWORD PTR [rbx],0
 jne vbg_zero
 cmp QWORD PTR [rbx+16],0
 jne vbg_zero
 test rax,rax
 jz vbg_bad
 movzx eax,BYTE PTR [rax]
 cmp eax,1
 ja vbg_bad
 mov DWORD PTR [rsp+64],eax
 mov eax,DWORD PTR [r15+32]
 cmp eax,DWORD PTR [r14+16]
 jne vbg_shape_mismatch
 mov eax,DWORD PTR [r15+36]
 cmp eax,DWORD PTR [r14+20]
 jne vbg_shape_mismatch
 mov eax,DWORD PTR [r15+40]
 cmp eax,DWORD PTR [r14+24]
 jne vbg_shape_mismatch
 mov eax,DWORD PTR [r15+44]
 cmp eax,DWORD PTR [r14+28]
 jne vbg_bad
 ; Normal static Java target; index/bounds/be/Unsafe/bitcast remain its Code.
 mov rcx,QWORD PTR [r15+64]
 mov rdx,rbx
 call boom_class_ensure32
 cmp DWORD PTR [rbx],0
 jne vbg_zero
 cmp QWORD PTR [rbx+16],0
 jne vbg_zero
 test eax,eax
 jnz vbg_zero
 mov rcx,rbx
 mov rdx,r12
 call QWORD PTR [r15+8]
 cmp DWORD PTR [rbx],0
 jne vbg_zero
 cmp QWORD PTR [rbx+16],0
 jne vbg_zero
 jmp vbg_done
vbg_shape_mismatch:
 cmp DWORD PTR [rsp+64],1
 je vbg_wrong_method_type
 ; Nonexact widening/boxing/coordinate adaptation is explicitly deferred.
 jmp vbg_unsupported
vbg_wrong_method_type:
 ; Real selected original WMT() ctor; its detailed JDK message is out of scope.
 mov rcx,QWORD PTR [r13+72]
 mov rdx,rbx
 call boom_class_ensure32
 cmp DWORD PTR [rbx],0
 jne vbg_zero
 cmp QWORD PTR [rbx+16],0
 jne vbg_zero
 test eax,eax
 jnz vbg_zero
 mov rcx,QWORD PTR [rsp+72]
 mov rdx,QWORD PTR [r13+80]
 mov r8,rbx
 call boom_object_new
 cmp DWORD PTR [rbx],0
 jne vbg_zero
 cmp QWORD PTR [rbx+16],0
 jne vbg_zero
 cmp DWORD PTR [rbx],0
 jne vbg_zero
 test rax,rax
 jz vbg_oom
 mov QWORD PTR [rsp+80],rax
 mov QWORD PTR [rsp+32],rax
 mov rcx,rbx
 lea rdx,[rsp+32]
 call QWORD PTR [r13+88]
 cmp DWORD PTR [rbx],0
 jne vbg_zero
 cmp QWORD PTR [rbx+16],0
 jne vbg_zero
 cmp DWORD PTR [rbx],0
 jne vbg_zero
 mov rax,QWORD PTR [rsp+48]
 mov QWORD PTR [rbx+4],rax
 mov eax,DWORD PTR [rsp+56]
 mov DWORD PTR [rbx+12],eax
 mov rcx,rbx
 mov rdx,QWORD PTR [rsp+80]
 mov r8,QWORD PTR [r13+24]
 mov r9,QWORD PTR [r13+96]
 call boom_exception_set32
 cmp DWORD PTR [rbx],0
 jne vbg_zero
 cmp QWORD PTR [rbx+16],0
 jne vbg_zero
 jmp vbg_zero
vbg_null:
 mov DWORD PTR [rbx],4
 jmp vbg_zero
vbg_bad:
 mov DWORD PTR [rbx],7
 jmp vbg_zero
vbg_oom:
 mov DWORD PTR [rbx],3
 jmp vbg_zero
vbg_unsupported:
 mov DWORD PTR [rbx],20
vbg_zero:
 xor eax,eax
vbg_done:
 add rsp,96
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_varhandle_bytearray_get ENDP
