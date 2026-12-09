; Controlled provider and failure injection, not game code or DNS semantics.
EXTERN SetLastError:PROC
.data
ALIGN 8
PUBLIC test_head,test_os_status,test_os_error,test_queries,test_provider_frees
PUBLIC test_alloc_fail,test_free_fail,test_allocations,test_frees,test_release_fail
PUBLIC test_hints,test_service
PUBLIC test_real_alloc,test_real_free
test_real_alloc QWORD 0
test_real_free QWORD 0
test_head QWORD 0
test_os_status QWORD 0
test_os_error QWORD 0
test_queries QWORD 0
test_provider_frees QWORD 0
test_alloc_fail QWORD 0
test_free_fail QWORD 0
test_allocations QWORD 0
test_frees QWORD 0
test_release_fail QWORD 0
test_service QWORD 0
test_hints BYTE 48 DUP(0)
.code
PUBLIC getaddrinfo
getaddrinfo PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 lock inc QWORD PTR [test_queries]
 mov QWORD PTR [test_service],rdx
 lea r10,test_hints
 mov rax,QWORD PTR [r8]
 mov QWORD PTR [r10],rax
 mov rax,QWORD PTR [r8+8]
 mov QWORD PTR [r10+8],rax
 mov rax,QWORD PTR [r8+16]
 mov QWORD PTR [r10+16],rax
 mov rax,QWORD PTR [r8+24]
 mov QWORD PTR [r10+24],rax
 mov rax,QWORD PTR [r8+32]
 mov QWORD PTR [r10+32],rax
 mov rax,QWORD PTR [r8+40]
 mov QWORD PTR [r10+40],rax
 mov rax,QWORD PTR [test_head]
 mov QWORD PTR [r9],rax
 mov ecx,DWORD PTR [test_os_error]
 call SetLastError
 mov eax,DWORD PTR [test_os_status]
 add rsp,40
 ret
getaddrinfo ENDP
PUBLIC freeaddrinfo
freeaddrinfo PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 lock inc QWORD PTR [test_provider_frees]
 mov ecx,54321
 call SetLastError
 add rsp,40
 ret
freeaddrinfo ENDP
PUBLIC HeapAlloc
HeapAlloc PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 cmp QWORD PTR [test_alloc_fail],0
 jne test_alloc_failed
 call QWORD PTR [test_real_alloc]
 test rax,rax
 jz test_alloc_done
 lock inc QWORD PTR [test_allocations]
 jmp test_alloc_done
test_alloc_failed:
 xor eax,eax
test_alloc_done:
 add rsp,40
 ret
HeapAlloc ENDP
PUBLIC HeapFree
HeapFree PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 cmp QWORD PTR [test_free_fail],0
 jne test_free_failed
 call QWORD PTR [test_real_free]
 test eax,eax
 jz test_free_done
 lock inc QWORD PTR [test_frees]
 jmp test_free_done
test_free_failed:
 mov ecx,998
 call SetLastError
 xor eax,eax
test_free_done:
 add rsp,40
 ret
HeapFree ENDP
PUBLIC boom_builtin_net_platform_release
boom_builtin_net_platform_release PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 call test_real_release
 test eax,eax
 jnz test_release_done
 mov eax,DWORD PTR [test_release_fail]
test_release_done:
 add rsp,40
 ret
boom_builtin_net_platform_release ENDP
