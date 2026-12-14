; Windows x64 JNA 5.14.0. RCX Context32, RDX packed Java arguments,
; R8 registered module, R9D operation. Job128 lives after Win64 home space.
; Use the process memory owner for locking, range checks and shutdown.
.code
PUBLIC boom_jna_memory_service
boom_jna_memory_service PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,160
 .allocstack 160
 .endprolog
 mov rbx,rcx
 test rbx,rbx
 jz jmem_zero
 cmp DWORD PTR [rbx],0
 jne jmem_zero
 cmp QWORD PTR [rbx+16],0
 jne jmem_zero
 lea rax,boom_jna_dispatch_module
 cmp r8,rax
 jne jmem_bad
 cmp DWORD PTR [rax],2
 jne jmem_unavailable
 cmp DWORD PTR [rax+4],10004h
 jne jmem_unavailable
 cmp QWORD PTR [rax+8],0
 je jmem_unavailable
 cmp DWORD PTR [rax+44],1
 jne jmem_unavailable
 test rdx,rdx
 jz jmem_bad
 lea rcx,[rsp+32]
 pxor xmm0,xmm0
 movdqa XMMWORD PTR [rcx],xmm0
 movdqa XMMWORD PTR [rcx+16],xmm0
 movdqa XMMWORD PTR [rcx+32],xmm0
 movdqa XMMWORD PTR [rcx+48],xmm0
 movdqa XMMWORD PTR [rcx+64],xmm0
 movdqa XMMWORD PTR [rcx+80],xmm0
 movdqa XMMWORD PTR [rcx+96],xmm0
 movdqa XMMWORD PTR [rcx+112],xmm0
 lea rax,boom_main_native_memory_owner
 mov QWORD PTR [rcx],rax
 cmp r9d,3
 je jmem_malloc
 cmp r9d,4
 je jmem_free
 cmp r9d,5
 jne jmem_bad

 ; setMemory(Pointer keepAlive, long address, long offset, long count, byte value)
 ; The peer is retained by the caller. No raw pointer is dereferenced here.
 mov rax,QWORD PTR [rdx+8]
 mov r8,QWORD PTR [rdx+16]
 test r8,r8
 js jmem_negative
 add rax,r8
 jc jmem_bad
 jmp jmem_fill
jmem_negative:
 add rax,r8
 jnc jmem_bad
jmem_fill:
 mov QWORD PTR [rcx+8],rax
 mov rax,QWORD PTR [rdx+24]
 mov QWORD PTR [rcx+16],rax
 mov al,BYTE PTR [rdx+32]
 mov BYTE PTR [rcx+32],al
 mov DWORD PTR [rcx+72],5
 jmp jmem_submit
jmem_free:
 mov rax,QWORD PTR [rdx]
 mov QWORD PTR [rcx+8],rax
 mov DWORD PTR [rcx+72],2
 jmp jmem_submit
jmem_malloc:
 ; An unsigned size above LONG_MAX cannot fit the owner. A zero-size
 ; request gets a minimal freeable block on this Windows target.
 mov rax,QWORD PTR [rdx]
 test rax,rax
 js jmem_zero
 jnz jmem_size
 inc eax
jmem_size:
 mov QWORD PTR [rcx+16],rax
jmem_submit:
 call boom_native_memory_service
 test eax,eax
 jnz jmem_status
 mov rax,QWORD PTR [rsp+72]
 jmp jmem_return
jmem_status:
 ; Only allocation exhaustion maps to NULL. Other faults stop execution.
 cmp DWORD PTR [rsp+104],0
 jne jmem_unavailable
 cmp eax,4
 je jmem_zero
 cmp eax,7
 je jmem_zero
jmem_unavailable:
 mov DWORD PTR [rbx],20
 jmp jmem_zero
jmem_bad:
 mov DWORD PTR [rbx],7
jmem_zero:
 xor eax,eax
jmem_return:
 add rsp,160
 pop rbx
 ret
boom_jna_memory_service ENDP
