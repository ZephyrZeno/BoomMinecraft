; JNA Native._getPointer(long address). The original Java methods add the
; offset and wrap the result. Read only the eight bytes owned at address.
.data
ALIGN 8
PUBLIC boom_jna_pointer_load_report
boom_jna_pointer_load_report DWORD 04C504E4Ah,1,32,8
jpl_null DWORD 0
jpl_nonzero DWORD 0
jpl_invalid DWORD 0
jpl_unavailable DWORD 0
.code
PUBLIC boom_jna_pointer_load_service
boom_jna_pointer_load_service PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,160
 .allocstack 160
 .endprolog
 mov rbx,rcx
 test rbx,rbx
 jz jpl_zero
 cmp DWORD PTR [rbx],0
 jne jpl_zero
 cmp QWORD PTR [rbx+16],0
 jne jpl_zero
 cmp r9d,1
 jne jpl_bad
 lea rax,boom_jna_dispatch_module
 cmp r8,rax
 jne jpl_bad
 cmp DWORD PTR [rax],2
 jne jpl_unavailable_path
 cmp DWORD PTR [rax+4],10004h
 jne jpl_unavailable_path
 cmp QWORD PTR [rax+8],0
 je jpl_unavailable_path
 cmp DWORD PTR [rax+44],1
 jne jpl_unavailable_path
 test rdx,rdx
 jz jpl_bad
 mov rax,[rdx]
 test rax,rax
 jz jpl_bad

 ; Job128 operation 3 checks the whole span under the allocation lock.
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
 mov [rcx+8],rax
 lea rax,boom_main_native_memory_owner
 mov [rcx],rax
 mov QWORD PTR [rcx+16],8
 mov DWORD PTR [rcx+64],8
 mov DWORD PTR [rcx+72],3
 call boom_native_memory_service
 test eax,eax
 jnz jpl_unavailable_path
 cmp QWORD PTR [rsp+120],8
 jne jpl_unavailable_path
 ; Return all bits, including the high bit. Never follow the loaded value.
 mov rax,[rsp+72]
 test rax,rax
 jnz jpl_value
 lock inc jpl_null
 jmp jpl_return
jpl_value:
 lock inc jpl_nonzero
 jmp jpl_return
jpl_bad:
 mov DWORD PTR [rbx],7
 lock inc jpl_invalid
 jmp jpl_zero
jpl_unavailable_path:
 mov DWORD PTR [rbx],20
 lock inc jpl_unavailable
jpl_zero:
 xor eax,eax
jpl_return:
 add rsp,160
 pop rbx
 ret
boom_jna_pointer_load_service ENDP
