; The base JDK initializer stores PREFER_IPV4_STACK_VALUE before calling
; InetAddress.init. Parse that same String with the translated Boolean method.
; The client keeps one NETM80 owner across availability and hostname calls.
; Client pool: IADR*, preference cell*, Boolean.parseBoolean*, NETM80*.
.code
boom_client_inet_init PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 sub rsp,72
 .allocstack 72
 .endprolog
 mov rbx,rcx
 mov rsi,r8
 test rbx,rbx
 jz cin_done
 cmp DWORD PTR [rbx],0
 jne cin_done
 cmp QWORD PTR [rbx+16],0
 jne cin_done
 test rsi,rsi
 jz cin_bad
 mov r8,QWORD PTR [rsi]
 call boom_inet_address_init
 cmp DWORD PTR [rbx],0
 jne cin_done
 mov rax,QWORD PTR [rsi+8]
 test rax,rax
 jz cin_bad
 cmp QWORD PTR [rsi+16],0
 je cin_bad
 mov rax,QWORD PTR [rax]
 mov QWORD PTR [rsp+32],rax
 mov rax,QWORD PTR [rbx+4]
 mov QWORD PTR [rsp+40],rax
 mov eax,DWORD PTR [rbx+12]
 mov DWORD PTR [rsp+48],eax
 mov rax,QWORD PTR [rbx+24]
 mov QWORD PTR [rsp+56],rax
 mov rcx,rbx
 lea rdx,[rsp+32]
 call QWORD PTR [rsi+16]
 cmp DWORD PTR [rbx],0
 jne cin_done
 cmp QWORD PTR [rbx+16],0
 jne cin_done
 mov r10d,DWORD PTR [rsp+48]
 cmp DWORD PTR [rbx+12],r10d
 jne cin_bad
 mov r10,QWORD PTR [rsp+56]
 cmp QWORD PTR [rbx+24],r10
 jne cin_bad
 mov r10,QWORD PTR [rsp+40]
 mov QWORD PTR [rbx+4],r10
 cmp eax,1
 ja cin_bad
 mov edx,eax
 mov rcx,QWORD PTR [rsi+24]
 call boom_builtin_net_platform_start
 test eax,eax
 jz cin_done
 mov DWORD PTR [rbx],20
 jmp cin_done
cin_bad:
 mov DWORD PTR [rbx],7
cin_done:
 xor eax,eax
 add rsp,72
 pop rsi
 pop rbx
 ret
boom_client_inet_init ENDP
