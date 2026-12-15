; Post-execution observation of classes32.asm Descriptor64 ABI 2.
; RCX points to a build-verified vector of descriptor addresses, EDX is
; its count (at most 2^20), R8 is writable for 32 + 20*count bytes.
; No calls, stores to class state, or dereferences of retained causes.
; Return the number of meaningful bytes, including the header.
.code
PUBLIC boom_class_failure_collect
boom_class_failure_collect PROC
 mov DWORD PTR [r8],046494342h
 mov DWORD PTR [r8+4],1
 mov [r8+8],edx
 xor eax,eax
 mov [r8+12],eax
 pxor xmm0,xmm0
 movdqu XMMWORD PTR [r8+16],xmm0
 lea r11,[r8+32]
 mov edx,edx
 lea rdx,[rcx+rdx*8]
bcf_loop:
 cmp rcx,rdx
 je bcf_done
 mov rax,[rcx]
 add rcx,8
 test rax,rax
 jz bcf_invalid
 cmp DWORD PTR [rax],0434C4153h
 jne bcf_invalid
 cmp DWORD PTR [rax+4],2
 jne bcf_invalid
 mov r9d,[rax+8]
 cmp r9d,3
 ja bcf_invalid
 inc DWORD PTR [r8+r9*4+12]
 cmp r9d,3
 jne bcf_loop
 ; Only state 3 has a published failure. Copy four scalar Context32
 ; fields at +32. The descriptor's owner and cause-root pointer stay private.
 mov r10d,[rax+24]
 mov [r11],r10d
 movdqu xmm0,XMMWORD PTR [rax+32]
 movdqu XMMWORD PTR [r11+4],xmm0
 add r11,20
 jmp bcf_loop
bcf_invalid:
 inc DWORD PTR [r8+28]
 jmp bcf_loop
bcf_done:
 mov rax,r11
 sub rax,r8
 ret
boom_class_failure_collect ENDP
