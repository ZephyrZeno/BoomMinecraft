EXTERN GetCurrentThreadStackLimits:PROC
EXTERN GetLastError:PROC
EXTERN SetLastError:PROC
.code
boom_java_check_deep_stack PROC FRAME
 push rbp
 .pushreg rbp
 sub rsp,208
 .allocstack 208
 mov rbp,rsp
 .setframe rbp,0
 .endprolog
 mov QWORD PTR [rsp+48],rax
 mov QWORD PTR [rsp+56],rcx
 mov QWORD PTR [rsp+64],rdx
 mov QWORD PTR [rsp+72],r8
 mov QWORD PTR [rsp+80],r9
 mov QWORD PTR [rsp+88],r10
 mov QWORD PTR [rsp+96],r11
 movaps XMMWORD PTR [rsp+112],xmm0
 movaps XMMWORD PTR [rsp+128],xmm1
 movaps XMMWORD PTR [rsp+144],xmm2
 movaps XMMWORD PTR [rsp+160],xmm3
 movaps XMMWORD PTR [rsp+176],xmm4
 movaps XMMWORD PTR [rsp+192],xmm5
 call GetLastError
 mov DWORD PTR [rsp+104],eax
 lea rcx,[rsp+32]
 lea rdx,[rsp+40]
 call GetCurrentThreadStackLimits
 mov ecx,DWORD PTR [rsp+104]
 call SetLastError
 mov rax,rsp
 mov rcx,QWORD PTR [rsp+32]
 test rcx,rcx
 jz deep_deny
 cmp rax,QWORD PTR [rsp+40]
 jae deep_deny
 sub rax,rcx
 jc deep_deny
 cmp rax,1048576
 jmp deep_restore
deep_deny:
 stc
deep_restore:
 movaps xmm0,XMMWORD PTR [rsp+112]
 movaps xmm1,XMMWORD PTR [rsp+128]
 movaps xmm2,XMMWORD PTR [rsp+144]
 movaps xmm3,XMMWORD PTR [rsp+160]
 movaps xmm4,XMMWORD PTR [rsp+176]
 movaps xmm5,XMMWORD PTR [rsp+192]
 mov r11,QWORD PTR [rsp+96]
 mov r10,QWORD PTR [rsp+88]
 mov r9,QWORD PTR [rsp+80]
 mov r8,QWORD PTR [rsp+72]
 mov rdx,QWORD PTR [rsp+64]
 mov rcx,QWORD PTR [rsp+56]
 mov rax,QWORD PTR [rsp+48]
 lea rsp,[rbp+208]
 pop rbp
 ret
boom_java_check_deep_stack ENDP
