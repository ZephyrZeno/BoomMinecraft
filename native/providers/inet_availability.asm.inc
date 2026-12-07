; Original InetAddress boolean queries over the retained libnet platform owner.
; Query32: magic/ABI/count/reserved, NETM80*16, reserved QWORD24.
; (Context32 RCX, unused argv RDX, Query32 R8, IPv4=0/IPv6=1 R9D).
; The original Boolean property callback and WinSock probes run in libnet load.
; A checked NETM lease prevents unload while reading its immutable results.
EXTERN boom_builtin_net_platform_acquire:PROC
EXTERN boom_builtin_net_platform_release:PROC
.code
PUBLIC boom_inet_availability_query
boom_inet_availability_query PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 push r12
 .pushreg r12
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rbx,rcx
 mov rsi,r8
 mov r12d,r9d
 xor edi,edi
 test rbx,rbx
 jz iaq_done
 cmp DWORD PTR [rbx],0
 jne iaq_done
 cmp QWORD PTR [rbx+16],0
 jne iaq_done
 test rsi,rsi
 jz iaq_bad
 test sil,7
 jnz iaq_bad
 cmp r12d,1
 ja iaq_bad
 cmp DWORD PTR [rsi],051414E49h
 jne iaq_bad
 cmp DWORD PTR [rsi+4],1
 jne iaq_bad
 cmp DWORD PTR [rsi+8],2
 jne iaq_bad
 cmp DWORD PTR [rsi+12],0
 jne iaq_bad
 cmp QWORD PTR [rsi+24],0
 jne iaq_bad
 mov rsi,QWORD PTR [rsi+16]
 test rsi,rsi
 jz iaq_bad
 test sil,7
 jnz iaq_bad
 mov rcx,rsi
 call boom_builtin_net_platform_acquire
 test eax,eax
 jnz iaq_unavailable
 ; The retained owner holds its lock for lease changes and cannot close while
 ; users>0. Snapshot results and preference remain immutable under this lease.
 cmp DWORD PTR [rsi+28],1
 ja iaq_bad_owned
 cmp DWORD PTR [rsi+32],1
 ja iaq_bad_owned
 cmp DWORD PTR [rsi+36],1
 ja iaq_bad_owned
 cmp DWORD PTR [rsi+28],1
 jne iaq_read
 cmp DWORD PTR [rsi+36],0
 jne iaq_bad_owned
iaq_read:
 mov edi,DWORD PTR [rsi+r12*4+32]
 jmp iaq_release
iaq_bad_owned:
 mov DWORD PTR [rbx],7
iaq_release:
 mov rcx,rsi
 call boom_builtin_net_platform_release
 test eax,eax
 jz iaq_done
 cmp DWORD PTR [rbx],0
 jne iaq_done
iaq_unavailable:
 mov DWORD PTR [rbx],20
 jmp iaq_done
iaq_bad:
 mov DWORD PTR [rbx],7
iaq_done:
 xor eax,eax
 test rbx,rbx
 jz iaq_epilog
 cmp DWORD PTR [rbx],0
 jne iaq_epilog
 cmp QWORD PTR [rbx+16],0
 jne iaq_epilog
 mov eax,edi
iaq_epilog:
 add rsp,40
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_inet_availability_query ENDP
