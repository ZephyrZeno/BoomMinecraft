; Original Windows NetworkInterface property natives, Context32 ABI.
; Pool240 carries Source-bound metadata and GetIfEntry2-specific error labels.
; Operations:0=isUp,1=isP2P,2=isLoopback,3=MAC,4=MTU,5=multicast.
; Name/legacy address arguments are ignored exactly as in the Windows reference.
EXTERN boom_builtin_net_platform_acquire:PROC
EXTERN boom_builtin_net_platform_release:PROC
EXTERN boom_heap_alloc:PROC
EXTERN boom_network_interface_os_error:PROC
EXTERN GetIfEntry2:PROC
.code
PUBLIC boom_network_interface_property
boom_network_interface_property PROC FRAME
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
 sub rsp,1448
 .allocstack 1448
 .endprolog
 ; Row64..1415, origin1416, firstStatus1424, lease1428, copyLength1432.
 mov rbx,rcx
 mov rsi,r8
 mov r12,rdx
 mov r13d,r9d
 xor r14d,r14d
 test rbx,rbx
 jz niqp_done
 cmp DWORD PTR [rbx],0
 jne niqp_done
 cmp QWORD PTR [rbx+16],0
 jne niqp_done
 test rsi,rsi
 jz niqp_bad
 test sil,7
 jnz niqp_bad
 cmp DWORD PTR [rsi],05050494Eh
 jne niqp_bad
 cmp DWORD PTR [rsi+4],1
 jne niqp_bad
 cmp DWORD PTR [rsi+8],240
 jne niqp_bad
 cmp DWORD PTR [rsi+12],6
 jne niqp_bad
 cmp QWORD PTR [rsi+232],0
 jne niqp_bad
 cmp r13d,6
 jae niqp_bad
 mov rax,QWORD PTR [rsi+56]
 cmp DWORD PTR [rax],2
 jne niqp_bad
 mov rax,QWORD PTR [rbx+4]
 mov QWORD PTR [rsp+1416],rax
 ; The original Windows multicast native deliberately assumes availability.
 cmp r13d,5
 je niqp_multicast
 test r12,r12
 jz niqp_bad
 mov rax,QWORD PTR [rsi+16]
 cmp QWORD PTR [rax],0
 je niqp_unbound
 mov DWORD PTR [rsp+1428],0
 mov rcx,QWORD PTR [rsi+24]
 call boom_builtin_net_platform_acquire
 test eax,eax
 jnz niqp_lease_error
 mov DWORD PTR [rsp+1428],1
 lea rdi,[rsp+64]
 mov ecx,NIQP_ROW_BYTES/8
 xor eax,eax
 rep stosq
 mov eax,DWORD PTR [r12+8]
 cmp r13d,3
 jne niqp_index_ready
 mov eax,DWORD PTR [r12+16]
niqp_index_ready:
 mov DWORD PTR [rsp+64+NIQP_INDEX],eax
 lea rcx,[rsp+64]
 call GetIfEntry2
 test eax,eax
 jnz niqp_os_error
 test r13d,r13d
 jz niqp_up
 cmp r13d,1
 je niqp_p2p
 cmp r13d,2
 je niqp_loopback
 cmp r13d,4
 je niqp_mtu
 mov ecx,DWORD PTR [rsp+64+NIQP_MAC_LENGTH]
 test ecx,ecx
 jz niqp_release
 cmp ecx,NIQP_MAC_BYTES
 ja niqp_invalid_data
 mov DWORD PTR [rsp+1432],ecx
 mov rax,QWORD PTR [rsi+16]
 mov rcx,QWORD PTR [rax]
 mov edx,DWORD PTR [rsp+1432]
 xor r8d,r8d
 mov r9d,264
 call boom_heap_alloc
 test rax,rax
 jz niqp_oom
 mov r14,rax
 xor ecx,ecx
niqp_copy_mac:
 cmp ecx,DWORD PTR [rsp+1432]
 jae niqp_release
 movzx eax,BYTE PTR [rsp+rcx+64+NIQP_MAC]
 mov BYTE PTR [r14+rcx],al
 inc ecx
 jmp niqp_copy_mac
niqp_up:
 cmp DWORD PTR [rsp+64+NIQP_ADMIN],NIQP_ADMIN_UP
 jne niqp_release
 cmp DWORD PTR [rsp+64+NIQP_OPER],NIQP_OPER_UP
 sete r14b
 jmp niqp_release
niqp_p2p:
 cmp DWORD PTR [rsp+64+NIQP_ACCESS],NIQP_POINT_TO_POINT
 sete r14b
 jmp niqp_release
niqp_loopback:
 cmp DWORD PTR [rsp+64+NIQP_TYPE],NIQP_SOFTWARE_LOOPBACK
 sete r14b
 jmp niqp_release
niqp_mtu:
 movsxd r14,DWORD PTR [rsp+64+NIQP_MTU]
 jmp niqp_release
niqp_oom:
 mov DWORD PTR [rbx],3
niqp_release:
 mov DWORD PTR [rsp+1428],0
 mov rcx,QWORD PTR [rsi+24]
 call boom_builtin_net_platform_release
 cmp DWORD PTR [rbx],0
 jne niqp_zero
 test eax,eax
 jnz niqp_bad
 mov rax,QWORD PTR [rsp+1416]
 mov QWORD PTR [rbx+4],rax
 jmp niqp_done
niqp_invalid_data:
 mov eax,13
niqp_os_error:
 mov DWORD PTR [rsp+1424],eax
 cmp DWORD PTR [rsp+1428],0
 je niqp_os_throw
 mov DWORD PTR [rsp+1428],0
 mov rcx,QWORD PTR [rsi+24]
 call boom_builtin_net_platform_release
niqp_os_throw:
 mov edx,DWORD PTR [rsp+1424]
 mov r9d,1
 jmp niqp_throw
niqp_lease_error:
 mov edx,eax
 xor r9d,r9d
niqp_throw:
 mov rcx,rbx
 mov r8,rsi
 call boom_network_interface_os_error
 jmp niqp_zero
niqp_multicast:
 mov r14d,1
 jmp niqp_done
niqp_unbound:
 mov DWORD PTR [rbx],20
 jmp niqp_zero
niqp_bad:
 mov DWORD PTR [rbx],7
niqp_zero:
 xor r14d,r14d
niqp_done:
 mov rax,r14
 add rsp,1448
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_network_interface_property ENDP
