; No external connections. The fixture controls the Winsock and Java callback results.
EXTERN ExitProcess:PROC
EXTERN AcquireSRWLockExclusive:PROC
EXTERN ReleaseSRWLockExclusive:PROC
EXTERN GetCurrentThreadId:PROC
.data
ALIGN 8
test_context DWORD 0,123,456,1
 QWORD 0,789
test_class DWORD 0434C4153h,2,2,0
test_type DWORD 054595045h,1,1,0
test_layout DWORD 04F424A43h,2
 QWORD 24
 DWORD 2,4
test_rows DWORD 0,8
 QWORD 0
 DWORD 2,1
 DWORD 1,4
 QWORD 16
 DWORD 2,0
 DWORD 1,4
 QWORD 20
 DWORD 3,0
 DWORD 1,8
 QWORD 8
 DWORD 1,1
 DWORD 1,8
 QWORD 0
 DWORD 0,1
test_cache DWORD 052444149h,1,0,5
 QWORD OFFSET test_class,OFFSET test_type,OFFSET test_type,OFFSET test_layout,OFFSET test_layout,OFFSET test_rows,0,0
test_platform DWORD 04D54454Eh,2
 QWORD 9 DUP(0)
test_preference QWORD 1
test_pool QWORD OFFSET test_cache,OFFSET test_preference,OFFSET test_parse,OFFSET test_platform
test_avail DWORD 051414E49h,1,2,0
 QWORD OFFSET test_platform,0
test_parses DWORD 0
test_starts DWORD 0
test_closes DWORD 0
test_sockets DWORD 0
test_failure DWORD 0
.code
boom_inet_address_init PROC FRAME
; CACHE_BODY
boom_inet_address_init ENDP

test_parse PROC
 inc test_parses
 mov DWORD PTR [rcx+4],9
 mov eax,DWORD PTR [rdx]
 ret
test_parse ENDP
WSAStartup PROC
 inc test_starts
 mov eax,test_failure
 ret
WSAStartup ENDP
WSACleanup PROC
 inc test_closes
 xor eax,eax
 ret
WSACleanup ENDP
WSAGetLastError PROC
 mov eax,123
 ret
WSAGetLastError ENDP
socket PROC
 inc test_sockets
 mov eax,ecx
 ret
socket ENDP
closesocket PROC
 dec test_sockets
 xor eax,eax
 ret
closesocket ENDP

test_init PROC
 lea rcx,test_context
 lea r8,test_pool
 jmp boom_client_inet_init
test_init ENDP
test_net_close PROC
 lea rcx,test_platform
 jmp boom_builtin_net_platform_close
test_net_close ENDP
test_query PROC
 mov r9d,ecx
 lea rcx,test_context
 lea r8,test_avail
 jmp boom_inet_availability_query
test_query ENDP
PUBLIC test_inet
test_inet PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 mov ebx,1
 call test_net_close
 test eax,eax
 jne test_fail
 cmp test_closes,0
 jne test_fail
 ; Invalid cached reference, then a preexisting Java exception.
 mov QWORD PTR [test_rows+8],16
 call test_init
 cmp DWORD PTR [test_context],7
 jne test_fail
 mov QWORD PTR [test_rows+8],0
 mov DWORD PTR [test_context],0
 mov QWORD PTR [test_context+16],123
 call test_init
 cmp QWORD PTR [test_context+16],123
 jne test_fail
 cmp test_parses,0
 jne test_fail
 cmp test_starts,0
 jne test_fail
 mov QWORD PTR [test_context+16],0
 inc ebx
 ; Preference is true. Both simulated sockets can open, only IPv4 is visible.
 call test_init
 call test_init
 cmp DWORD PTR [test_context],0
 jne test_fail
 cmp DWORD PTR [test_context+4],123
 jne test_fail
 cmp DWORD PTR [test_cache+8],2
 jne test_fail
 cmp test_starts,1
 jne test_fail
 cmp test_sockets,0
 jne test_fail
 xor ecx,ecx
 call test_query
 cmp eax,1
 jne test_fail
 mov ecx,1
 call test_query
 test eax,eax
 jne test_fail
 cmp DWORD PTR [test_context],0
 jne test_fail
 inc ebx
 lea rcx,test_platform
 call boom_builtin_net_platform_acquire
 test eax,eax
 jne test_fail
 call test_net_close
 cmp eax,170
 jne test_fail
 cmp test_closes,0
 jne test_fail
 lea rcx,test_platform
 call boom_builtin_net_platform_release
 test eax,eax
 jne test_fail
 call test_net_close
 test eax,eax
 jne test_fail
 cmp test_closes,1
 jne test_fail
 inc ebx
 mov test_failure,10091
 call test_init
 cmp DWORD PTR [test_context],20
 jne test_fail
 call test_net_close
 cmp test_closes,1
 jne test_fail
 mov DWORD PTR [test_context],0
 mov test_failure,0
 mov test_preference,0
 call test_init
 mov ecx,1
 call test_query
 cmp eax,1
 jne test_fail
 call test_net_close
 test eax,eax
 jne test_fail
 cmp test_closes,2
 jne test_fail
 cmp test_sockets,0
 jne test_fail
 cmp QWORD PTR [test_platform+48],2
 jne test_fail
 cmp QWORD PTR [test_platform+56],2
 jne test_fail
 xor ebx,ebx
test_fail:
 mov ecx,ebx
 call ExitProcess
 int 3
test_inet ENDP
