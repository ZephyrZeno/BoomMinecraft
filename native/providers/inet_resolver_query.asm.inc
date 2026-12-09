; DNSQ64/1 -> DNSR64/1. Owned native address rows, not Java InetAddress[].
; Inputs are trusted, readable native buffers. Request/result are disjoint,
; aligned, caller-thread-confined; result.rows must be zero before query.
; Host is already encoded and NUL-terminated; Java/JNU glue is separate.
; Only policy constants recovered from the original Classfile are EQU inputs.
EXTERN getaddrinfo:PROC
EXTERN freeaddrinfo:PROC
EXTERN GetLastError:PROC
EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC
EXTERN boom_builtin_net_platform_acquire:PROC
EXTERN boom_builtin_net_platform_release:PROC
.code
PUBLIC boom_inet_resolver_query
boom_inet_resolver_query PROC FRAME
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
 sub rsp,128
 .allocstack 128
 .endprolog
 mov rbx,rcx
 mov rdi,rdx
 mov eax,3
 test rdi,rdi
 jz dnsq_done
 test dil,7
 jnz dnsq_done
 test rbx,rbx
 jz dnsq_done
 test bl,7
 jnz dnsq_done
 mov rax,rbx
 sub rax,rdi
 cmp rax,64
 jb dnsq_reject
 mov rax,rdi
 sub rax,rbx
 cmp rax,64
 jb dnsq_reject
 cmp QWORD PTR [rdi+8],0
 jne dnsq_reject
 xor eax,eax
 mov QWORD PTR [rdi],rax
 mov QWORD PTR [rdi+8],rax
 mov QWORD PTR [rdi+16],rax
 mov QWORD PTR [rdi+24],rax
 mov QWORD PTR [rdi+32],rax
 mov QWORD PTR [rdi+40],rax
 mov QWORD PTR [rdi+48],rax
 mov QWORD PTR [rdi+56],rax
 mov QWORD PTR [rsp+80],rax ; original OS list
 mov QWORD PTR [rsp+88],rax ; lease owned
 mov QWORD PTR [rsp+96],rax ; allocated upper bound rows
 mov QWORD PTR [rsp+104],rax ; selected pass family
 cmp DWORD PTR [rbx],051534E44h
 jne dnsq_bad
 cmp DWORD PTR [rbx+4],1
 jne dnsq_bad
 cmp DWORD PTR [rbx+8],64
 jne dnsq_bad
 cmp DWORD PTR [rbx+12],1
 ja dnsq_bad
 cmp QWORD PTR [rbx+16],0
 je dnsq_bad
 cmp QWORD PTR [rbx+24],0
 je dnsq_bad
 cmp DWORD PTR [rbx+36],0
 jne dnsq_bad
 cmp QWORD PTR [rbx+40],0
 jne dnsq_bad
 cmp QWORD PTR [rbx+48],0
 jne dnsq_bad
 cmp QWORD PTR [rbx+56],0
 jne dnsq_bad
 ; ADDRINFOA48, flags AI_CANONNAME, all other hints initially zero.
 lea rsi,[rsp+32]
 xor eax,eax
 mov QWORD PTR [rsi],rax
 mov QWORD PTR [rsi+8],rax
 mov QWORD PTR [rsi+16],rax
 mov QWORD PTR [rsi+24],rax
 mov QWORD PTR [rsi+32],rax
 mov QWORD PTR [rsi+40],rax
 mov DWORD PTR [rsi],2
 mov eax,2
 cmp DWORD PTR [rbx+12],0
 je dnsq_family
 mov edx,DWORD PTR [rbx+32]
 and edx,DNSQ_IPV4 OR DNSQ_IPV6
 cmp edx,DNSQ_IPV4
 je dnsq_family
 mov eax,23
 cmp edx,DNSQ_IPV6
 je dnsq_family
 xor eax,eax
dnsq_family:
 mov DWORD PTR [rsi+4],eax
 mov DWORD PTR [rdi+36],eax
 mov rcx,QWORD PTR [rbx+24]
 call boom_builtin_net_platform_acquire
 mov DWORD PTR [rdi+52],eax
 test eax,eax
 jnz dnsq_lease_error
 mov QWORD PTR [rsp+88],1
 mov rcx,QWORD PTR [rbx+16]
 xor edx,edx
 mov r8,rsi
 lea r9,[rsp+80]
 call getaddrinfo
 mov DWORD PTR [rdi+48],eax
 test eax,eax
 jz dnsq_validate
 ; Snapshot immediately, before freeaddrinfo, heap or lease operations.
 call GetLastError
 mov DWORD PTR [rdi+4],eax
 mov DWORD PTR [rdi],1
 jmp dnsq_cleanup
dnsq_validate:
 ; A provider-owned cycle is malformed, never a successful empty answer.
 mov rax,QWORD PTR [rsp+80]
 mov rdx,rax
dnsq_cycle:
 test rdx,rdx
 jz dnsq_count_start
 mov rdx,QWORD PTR [rdx+40]
 test rdx,rdx
 jz dnsq_count_start
 mov rdx,QWORD PTR [rdx+40]
 mov rax,QWORD PTR [rax+40]
 cmp rax,rdx
 je dnsq_bad
 jmp dnsq_cycle
dnsq_count_start:
 mov rsi,QWORD PTR [rsp+80]
 xor r12d,r12d
dnsq_count:
 test rsi,rsi
 jz dnsq_allocate
 cmp r12d,07FFFFFFFh
 jae dnsq_bad
 mov ecx,DWORD PTR [rsi+4]
 mov rax,QWORD PTR [rsi+32]
 test rax,rax
 jz dnsq_bad
 cmp cx,WORD PTR [rax]
 jne dnsq_bad
 cmp DWORD PTR [rdi+36],0
 je dnsq_validate_family
 cmp ecx,DWORD PTR [rdi+36]
 jne dnsq_bad
dnsq_validate_family:
 cmp ecx,2
 je dnsq_v4_size
 cmp ecx,23
 jne dnsq_bad
 cmp QWORD PTR [rsi+16],28
 jne dnsq_bad
 jmp dnsq_count_next
dnsq_v4_size:
 cmp QWORD PTR [rsi+16],16
 jne dnsq_bad
dnsq_count_next:
 inc r12d
 mov rsi,QWORD PTR [rsi+40]
 jmp dnsq_count
dnsq_allocate:
 test r12d,r12d
 jz dnsq_cleanup
 mov QWORD PTR [rsp+96],r12
 imul r12,r12,40
 mov QWORD PTR [rdi+40],r12
 call GetProcessHeap
 test rax,rax
 jz dnsq_oom
 mov QWORD PTR [rdi+16],rax
 mov rcx,rax
 mov edx,8 ; HEAP_ZERO_MEMORY: deterministic padding and IPv4 tail.
 mov r8,r12
 call HeapAlloc
 test rax,rax
 jz dnsq_oom
 mov QWORD PTR [rdi+8],rax
 mov r14,rax
 xor r15d,r15d
 cmp DWORD PTR [rbx+12],0
 je dnsq_pass_start
 mov eax,DWORD PTR [rbx+32]
 test eax,DNSQ_IPV6_FIRST
 jnz dnsq_prefer6
 test eax,DNSQ_IPV4_FIRST
 jz dnsq_pass_start
 mov QWORD PTR [rsp+104],2
 jmp dnsq_pass_start
dnsq_prefer6:
 mov QWORD PTR [rsp+104],23
dnsq_pass_start:
 mov rsi,QWORD PTR [rsp+80]
dnsq_node:
 test rsi,rsi
 jz dnsq_next_pass
 mov r13d,DWORD PTR [rsi+4]
 cmp DWORD PTR [rsp+104],0
 je dnsq_find
 cmp r13d,DWORD PTR [rsp+104]
 jne dnsq_node_next
dnsq_find:
 mov r12,QWORD PTR [rsi+32]
 mov r10,QWORD PTR [rdi+8]
 xor r11d,r11d
dnsq_unique:
 cmp r11d,r15d
 jae dnsq_append
 cmp r13d,DWORD PTR [r10]
 jne dnsq_unique_next
 cmp r13d,2
 je dnsq_compare4
 mov rax,QWORD PTR [r12+8]
 cmp rax,QWORD PTR [r10+8]
 jne dnsq_unique_next
 mov rax,QWORD PTR [r12+16]
 cmp rax,QWORD PTR [r10+16]
 je dnsq_node_next ; scope intentionally ignored: retain first occurrence.
 jmp dnsq_unique_next
dnsq_compare4:
 mov eax,DWORD PTR [r12+4]
 cmp eax,DWORD PTR [r10+8]
 je dnsq_node_next
dnsq_unique_next:
 add r10,40
 inc r11d
 jmp dnsq_unique
dnsq_append:
 cmp r15,QWORD PTR [rsp+96]
 jae dnsq_bad
 mov DWORD PTR [r14],r13d
 cmp r13d,2
 je dnsq_append4
 mov DWORD PTR [r14+4],28
 mov rax,QWORD PTR [r12+8]
 mov QWORD PTR [r14+8],rax
 mov rax,QWORD PTR [r12+16]
 mov QWORD PTR [r14+16],rax
 mov eax,DWORD PTR [r12+24]
 mov DWORD PTR [r14+24],eax
 inc DWORD PTR [rdi+32]
 jmp dnsq_appended
dnsq_append4:
 mov DWORD PTR [r14+4],16
 mov eax,DWORD PTR [r12+4]
 mov DWORD PTR [r14+8],eax ; network byte order, Java conversion is later.
 inc DWORD PTR [rdi+28]
dnsq_appended:
 inc r15d
 mov DWORD PTR [rdi+24],r15d
 add r14,40
dnsq_node_next:
 mov rsi,QWORD PTR [rsi+40]
 jmp dnsq_node
dnsq_next_pass:
 cmp DWORD PTR [rsp+108],-1
 je dnsq_cleanup
 mov eax,DWORD PTR [rsp+104]
 test eax,eax
 jz dnsq_cleanup
 cmp eax,2
 je dnsq_pass6
 mov DWORD PTR [rsp+104],2
 jmp dnsq_last_pass
dnsq_pass6:
 mov DWORD PTR [rsp+104],23
dnsq_last_pass:
 ; Negative high DWORD marks second pass, low DWORD remains the family.
 mov DWORD PTR [rsp+108],-1
 jmp dnsq_pass_start
dnsq_bad:
 mov DWORD PTR [rdi],3
 jmp dnsq_cleanup
dnsq_oom:
 mov DWORD PTR [rdi],2
 jmp dnsq_cleanup
dnsq_lease_error:
 mov DWORD PTR [rdi],4
dnsq_cleanup:
 mov rcx,QWORD PTR [rsp+80]
 test rcx,rcx
 jz dnsq_release_lease
 call freeaddrinfo
 mov QWORD PTR [rsp+80],0
dnsq_release_lease:
 cmp QWORD PTR [rsp+88],0
 je dnsq_release_rows
 mov rcx,QWORD PTR [rbx+24]
 call boom_builtin_net_platform_release
 mov DWORD PTR [rdi+52],eax
 test eax,eax
 jz dnsq_release_rows
 cmp DWORD PTR [rdi],0
 jne dnsq_release_rows
 mov DWORD PTR [rdi],4
dnsq_release_rows:
 cmp DWORD PTR [rdi],0
 je dnsq_status
 mov rcx,rdi
 call boom_inet_resolver_release
dnsq_status:
 mov eax,DWORD PTR [rdi]
 jmp dnsq_done
dnsq_reject:
 mov eax,3 ; leave an existing owned result intact on illegal reuse/alias.
dnsq_done:
 add rsp,128
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_inet_resolver_query ENDP

; release(result) -> 0/3/5. Idempotent, caller-thread-confined. A failed
; HeapFree retains pointer/capacity for explicit retry, never hides a leak.
PUBLIC boom_inet_resolver_release
boom_inet_resolver_release PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 mov eax,3
 test rbx,rbx
 jz dnsq_free_done
 test bl,7
 jnz dnsq_free_done
 mov r8,QWORD PTR [rbx+8]
 test r8,r8
 jz dnsq_freed
 mov rcx,QWORD PTR [rbx+16]
 test rcx,rcx
 jz dnsq_free_done
 xor edx,edx
 call HeapFree
 test eax,eax
 jnz dnsq_freed
 call GetLastError
 mov DWORD PTR [rbx+56],eax
 mov eax,DWORD PTR [rbx]
 cmp eax,5
 je dnsq_free_failed
 mov DWORD PTR [rbx+60],eax
dnsq_free_failed:
 mov DWORD PTR [rbx],5
 mov eax,5
 jmp dnsq_free_done
dnsq_freed:
 xor eax,eax
 mov QWORD PTR [rbx+8],rax
 mov QWORD PTR [rbx+16],rax
 mov QWORD PTR [rbx+24],rax
 mov DWORD PTR [rbx+32],eax
 mov QWORD PTR [rbx+40],rax
dnsq_free_done:
 add rsp,32
 pop rbx
 ret
boom_inet_resolver_release ENDP
