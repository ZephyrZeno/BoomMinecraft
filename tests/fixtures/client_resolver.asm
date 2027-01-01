; Fixture-only Winsock records. No network or DNS requests are made here.
EXTERN GetLastError:PROC
EXTERN SetLastError:PROC
EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC
EXTERN ExitProcess:PROC
DNSQ_IPV4 EQU 1
DNSQ_IPV6 EQU 2
DNSQ_IPV4_FIRST EQU 4
DNSQ_IPV6_FIRST EQU 8
.data
ALIGN 8
q_host BYTE 104,0
ALIGN 8
q_leases DWORD 0
q_freed DWORD 0
q_fail DWORD 0
q_calls DWORD 0
q_ipv4 WORD 2,0
 DWORD 0100007Fh,0,0
q_ipv6 WORD 23,0
 DWORD 0
 QWORD 0,0100000000000000h
 DWORD 7,0
q_first DWORD 0,2,0,0
 QWORD 16,0,OFFSET q_ipv4,OFFSET q_second
q_second DWORD 0,23,0,0
 QWORD 28,0,OFFSET q_ipv6,OFFSET q_last
q_last DWORD 0,2,0,0
 QWORD 16,0,OFFSET q_ipv4,0
q_req DWORD 051534E44h,1,64,1
 QWORD OFFSET q_host,OFFSET q_leases
 DWORD 11,0
 QWORD 0,0,0
q_rsp QWORD 8 DUP(0)
.code
boom_builtin_net_platform_acquire PROC
 inc DWORD PTR [rcx]
 xor eax,eax
 ret
boom_builtin_net_platform_acquire ENDP
boom_builtin_net_platform_release PROC
 dec DWORD PTR [rcx]
 xor eax,eax
 ret
boom_builtin_net_platform_release ENDP
getaddrinfo PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 inc q_calls
 cmp q_fail,0
 jne q_test_failure
 lea rax,q_first
 cmp DWORD PTR [r8+4],2
 jne q_test_fill
 lea rax,q_last
q_test_fill:
 mov QWORD PTR [r9],rax
 xor eax,eax
 jmp q_test_end
q_test_failure:
 mov ecx,11001
 call SetLastError
 mov eax,11001
q_test_end:
 add rsp,40
 ret
getaddrinfo ENDP
freeaddrinfo PROC
 inc q_freed
 ret
freeaddrinfo ENDP

; QUERY_KERNEL

q_run PROC
 lea rcx,q_req
 lea rdx,q_rsp
 jmp boom_inet_resolver_query
q_run ENDP
q_release PROC
 lea rcx,q_rsp
 jmp boom_inet_resolver_release
q_release ENDP
PUBLIC test_resolver
test_resolver PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 mov ebx,1
 ; Both families, prefer IPv6. The two IPv4 rows are identical.
 call q_run
 test eax,eax
 jne q_exit
 cmp DWORD PTR [q_rsp+24],2
 jne q_exit
 cmp DWORD PTR [q_rsp+28],1
 jne q_exit
 cmp DWORD PTR [q_rsp+32],1
 jne q_exit
 mov rsi,QWORD PTR [q_rsp+8]
 test rsi,rsi
 jz q_exit
 cmp DWORD PTR [rsi],23
 jne q_exit
 cmp DWORD PTR [rsi+24],7
 jne q_exit
 cmp DWORD PTR [rsi+40],2
 jne q_exit
 cmp DWORD PTR [rsi+48],0100007Fh
 jne q_exit
 ; A caller cannot overwrite its own unreleased response.
 inc ebx
 call q_run
 cmp eax,3
 jne q_exit
 cmp QWORD PTR [q_rsp+8],rsi
 jne q_exit
 call q_release
 test eax,eax
 jne q_exit
 call q_release
 test eax,eax
 jne q_exit
 inc ebx
 mov DWORD PTR [q_req+32],7
 call q_run
 test eax,eax
 jne q_exit
 mov rax,QWORD PTR [q_rsp+8]
 cmp DWORD PTR [rax],2
 jne q_exit
 cmp DWORD PTR [rax+40],23
 jne q_exit
 call q_release
 test eax,eax
 jne q_exit
 ; IPv4-only implementation ignores IPv6 policy bits.
 inc ebx
 mov DWORD PTR [q_req+12],0
 mov DWORD PTR [q_req+32],2
 call q_run
 test eax,eax
 jne q_exit
 cmp DWORD PTR [q_rsp+24],1
 jne q_exit
 cmp DWORD PTR [q_rsp+36],2
 jne q_exit
 call q_release
 test eax,eax
 jne q_exit
 inc ebx
 ; Malformed address list followed by a system lookup error.
 lea rax,q_last
 mov QWORD PTR [q_last+40],rax
 call q_run
 cmp eax,3
 jne q_exit
 mov QWORD PTR [q_last+40],0
 mov q_fail,1
 call q_run
 cmp eax,1
 jne q_exit
 cmp DWORD PTR [q_rsp+4],11001
 jne q_exit
 cmp QWORD PTR [q_rsp+8],0
 jne q_exit
 cmp q_calls,5
 jne q_exit
 cmp q_freed,4
 jne q_exit
 cmp q_leases,0
 jne q_exit
 xor ebx,ebx
q_exit:
 mov ecx,ebx
 call ExitProcess
 int 3
test_resolver ENDP
END
