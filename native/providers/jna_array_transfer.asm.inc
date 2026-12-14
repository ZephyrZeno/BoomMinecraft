; JNA 5.14.0 Native.read/write(Pointer, peer, offset, primitive[], index, length)
; RCX Context32, RDX packed slots, R8 module, R9D operation 1..14.
; Array payloads are on the nonmoving heap. No allocation or Java callbacks
; occur while the Java payload address and the owner lease are live.
.const
; JVM newarray atype and log2(element size) for B S C I J F D on Windows.
jat_types BYTE 8,9,5,10,11,6,7
jat_shifts BYTE 0,1,1,2,3,2,3
.data
ALIGN 8
PUBLIC boom_jna_array_transfer_report
boom_jna_array_transfer_report DWORD 054414E4Ah,1,96,14
jat_completed DWORD 14 DUP(0)
jat_rejected DWORD 0
jat_reserved DWORD 0
jat_read_bytes QWORD 0
jat_write_bytes QWORD 0
.code

PUBLIC boom_jna_array_transfer_service
boom_jna_array_transfer_service PROC FRAME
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
 sub rsp,160
 .allocstack 160
 .endprolog
 mov rbx,rcx
 test rbx,rbx
 jz jat_done
 cmp DWORD PTR [rbx],0
 jne jat_done
 cmp QWORD PTR [rbx+16],0
 jne jat_done
 lea rax,boom_jna_dispatch_module
 cmp r8,rax
 jne jat_bad
 cmp DWORD PTR [rax],2
 jne jat_unavailable
 cmp DWORD PTR [rax+4],10004h
 jne jat_unavailable
 cmp QWORD PTR [rax+8],0
 je jat_unavailable
 cmp DWORD PTR [rax+44],1
 jne jat_unavailable
 test rdx,rdx
 jz jat_bad
 mov rsi,rdx
 mov r12d,r9d
 dec r12d
 cmp r12d,13
 ja jat_bad

 mov rdi,QWORD PTR [rsi+24]
 test rdi,rdi
 jz jat_null
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,rdi
 call boom_heap_contains
 test eax,eax
 jz jat_bad
 ; Never treat references, a different primitive or a mis-sized block as bytes.
 cmp DWORD PTR [rdi-20],0
 jne jat_bad
 mov r10d,r12d
 cmp r10d,7
 jb jat_index
 sub r10d,7
jat_index:
 lea rdx,jat_types
 movzx eax,BYTE PTR [rdx+r10]
 add eax,256
 cmp QWORD PTR [rdi-8],rax
 jne jat_bad
 lea rdx,jat_shifts
 movzx ecx,BYTE PTR [rdx+r10]
 mov rax,QWORD PTR [rdi-16]
 shr rax,cl
 cmp rax,7FFFFFFFh
 ja jat_bad
 mov rdx,rax
 shl rdx,cl
 cmp rdx,QWORD PTR [rdi-16]
 jne jat_bad
 ; Both Java arguments are signed ints. Bounds checks use widened offsets.
 movsxd r15,DWORD PTR [rsi+32]
 cmp r15,rax
 ja jat_bounds
 sub rax,r15
 movsxd r14,DWORD PTR [rsi+40]
 cmp r14,rax
 ja jat_bounds
 shl r15,cl
 shl r14,cl
 add r15,rdi
 jc jat_bad

 ; The native offset is a signed byte displacement, independent of the index.
 mov r13,QWORD PTR [rsi+8]
 mov rax,QWORD PTR [rsi+16]
 test rax,rax
 js jat_negative
 add r13,rax
 jc jat_bad
 jmp jat_span
jat_negative:
 add r13,rax
 jnc jat_bad
jat_span:
 test r14,r14
 jz jat_count
 ; A single Job128 lease protects the full interval against a concurrent
 ; resize, free, close or conflicting transfer. Readers may share a block.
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
 mov QWORD PTR [rcx+8],r13
 mov QWORD PTR [rcx+16],r14
 xor eax,eax
 cmp r12d,7
 setae al
 inc eax
 mov DWORD PTR [rcx+68],eax
 mov DWORD PTR [rcx+72],8
 call boom_native_memory_service
 cmp QWORD PTR [rsp+80],0
 je jat_unavailable
 ; Every returned token takes the release path, including malformed replies.
 mov edi,1
 test eax,eax
 jnz jat_release
 cmp QWORD PTR [rsp+72],r13
 jne jat_release
 cmp QWORD PTR [rsp+120],r14
 jne jat_release
 cmp QWORD PTR [rsp+88],0
 je jat_release
 mov rsi,r13
 mov rdi,r15
 cmp r12d,7
 jb jat_copy
 mov rsi,r15
 mov rdi,r13
jat_copy:
 mov rcx,r14
 rep movsb
 xor edi,edi
jat_release:
 lea rcx,[rsp+32]
 mov DWORD PTR [rcx+68],0
 mov DWORD PTR [rcx+72],9
 call boom_native_memory_service
 or eax,edi
 jnz jat_unavailable
jat_count:
 lea rax,jat_completed
 lock inc DWORD PTR [rax+r12*4]
 cmp r12d,7
 jb jat_read
 lock add QWORD PTR [jat_write_bytes],r14
 jmp jat_done
jat_read:
 lock add QWORD PTR [jat_read_bytes],r14
 jmp jat_done
jat_null:
 mov DWORD PTR [rbx],4
 jmp jat_reject
jat_bounds:
 mov DWORD PTR [rbx],5
 jmp jat_reject
jat_bad:
 mov DWORD PTR [rbx],7
 jmp jat_reject
jat_unavailable:
 mov DWORD PTR [rbx],20
jat_reject:
 lock inc DWORD PTR [jat_rejected]
jat_done:
 xor eax,eax
 add rsp,160
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_jna_array_transfer_service ENDP
