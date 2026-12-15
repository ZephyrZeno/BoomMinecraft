; JNA Native.setPointer(Pointer, long peer, long offset, long value), Win64.
; Keep the Java object live in its argument slot. The last slot holds the
; address bits supplied by Pointer.setPointer, never a Java object to unwrap.
.data
ALIGN 8
PUBLIC boom_jna_pointer_store_report
boom_jna_pointer_store_report DWORD 050534E4Ah,1,32,8
jps_null DWORD 0
jps_nonzero DWORD 0
jps_invalid DWORD 0
jps_unavailable DWORD 0
.code
PUBLIC boom_jna_pointer_store_service
boom_jna_pointer_store_service PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,160
 .allocstack 160
 .endprolog
 mov rbx,rcx
 test rbx,rbx
 jz jps_return
 cmp DWORD PTR [rbx],0
 jne jps_return
 cmp QWORD PTR [rbx+16],0
 jne jps_return
 cmp r9d,1
 jne jps_bad
 lea rax,boom_jna_dispatch_module
 cmp r8,rax
 jne jps_bad
 cmp DWORD PTR [rax],2
 jne jps_unavailable_path
 cmp DWORD PTR [rax+4],10004h
 jne jps_unavailable_path
 cmp QWORD PTR [rax+8],0
 je jps_unavailable_path
 cmp DWORD PTR [rax+44],1
 jne jps_unavailable_path
 test rdx,rdx
 jz jps_bad
 cmp QWORD PTR [rdx],0
 je jps_bad

 ; Add a signed Java offset to an unsigned address without wrapping.
 mov rax,[rdx+8]
 mov r8,[rdx+16]
 test r8,r8
 js jps_subtract
 add rax,r8
 jc jps_bad
 jmp jps_submit
jps_subtract:
 add rax,r8
 jnc jps_bad
jps_submit:
 ; Job128 operation 4 validates the whole span and stores under one lock.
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
 mov rax,[rdx+24]
 mov [rcx+32],rax
 mov DWORD PTR [rcx+64],8
 mov DWORD PTR [rcx+72],4
 call boom_native_memory_service
 test eax,eax
 jnz jps_unavailable_path
 cmp QWORD PTR [rsp+120],8
 jne jps_unavailable_path
 cmp QWORD PTR [rsp+64],0
 jne jps_value
 lock inc jps_null
 jmp jps_return
jps_value:
 lock inc jps_nonzero
 jmp jps_return
jps_bad:
 mov DWORD PTR [rbx],7
 lock inc jps_invalid
 jmp jps_return
jps_unavailable_path:
 mov DWORD PTR [rbx],20
 lock inc jps_unavailable
jps_return:
 xor eax,eax
 add rsp,160
 pop rbx
 ret
boom_jna_pointer_store_service ENDP
