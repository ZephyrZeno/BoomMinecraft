; Isolated Win64 check with the same Job128 owner as the service.
option casemap:none
EXTERN ExitProcess:PROC
.data
ALIGN 16
boom_main_native_memory_owner BYTE 128 DUP(0)
job BYTE 128 DUP(0)
ctx BYTE 32 DUP(0)
args QWORD 0
boom_jna_dispatch_module DWORD 2,10004h
 QWORD 1
 BYTE 28 DUP(0)
 DWORD 1
include native_memory_owner64.asm.inc
include jna_pointer_load.asm.inc

READ_SLOT MACRO expected, value
 lea rcx,ctx
 lea rdx,args
 lea r8,boom_jna_dispatch_module
 mov r9d,1
 call boom_jna_pointer_load_service
 cmp DWORD PTR [ctx],expected
 jne failed
 mov rdx,value
 cmp rax,rdx
 jne failed
 mov DWORD PTR [ctx],0
ENDM

.code
PUBLIC check_pointer
check_pointer PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 lea rcx,boom_main_native_memory_owner
 mov edx,128
 mov r8d,16
 mov r9d,4096
 call boom_native_memory_init
 test eax,eax
 jnz failed
 lea rcx,job
 lea rax,boom_main_native_memory_owner
 mov [rcx],rax
 mov QWORD PTR [rcx+16],16
 call boom_native_memory_service
 test eax,eax
 jnz failed
 mov rbx,QWORD PTR [job+40]
 test rbx,rbx
 jz failed
 mov QWORD PTR [rbx],0
 mov [args],rbx
 READ_SLOT 0,0
 mov BYTE PTR [rbx],11h
 mov BYTE PTR [rbx+9],22h
 lea rax,[rbx+1]
 mov [args],rax
 mov rax,0FEDCBA9876543210h
 mov [rbx+1],rax
 READ_SLOT 0,0FEDCBA9876543210h
 cmp BYTE PTR [rbx],11h
 jne failed
 cmp BYTE PTR [rbx+9],22h
 jne failed

 ; Neither pending Java exception form may cause an access.
 mov QWORD PTR [ctx+16],1
 READ_SLOT 0,0
 mov QWORD PTR [ctx+16],0
 mov DWORD PTR [ctx],13
 READ_SLOT 13,0
 mov DWORD PTR [boom_jna_dispatch_module+44],0
 READ_SLOT 20,0
 mov DWORD PTR [boom_jna_dispatch_module+44],1

 lea rax,[rbx+8]
 mov [args],rax
 mov QWORD PTR [rbx+8],-1
 READ_SLOT 0,-1
 inc args
 READ_SLOT 20,0
 mov args,-1
 READ_SLOT 20,0
 mov args,0
 READ_SLOT 7,0
 mov [args],rbx
 lea rcx,job
 mov [rcx+8],rbx
 mov QWORD PTR [rcx+16],0
 mov DWORD PTR [rcx+72],2
 call boom_native_memory_service
 test eax,eax
 jnz failed
 READ_SLOT 20,0
 cmp jpl_null,1
 jne failed
 cmp jpl_nonzero,2
 jne failed
 cmp jpl_invalid,1
 jne failed
 cmp jpl_unavailable,4
 jne failed
 lea rcx,boom_main_native_memory_owner
 call boom_native_memory_close
 test eax,eax
 jnz failed
 xor ecx,ecx
 call ExitProcess
failed:
 mov ecx,1
 call ExitProcess
check_pointer ENDP
END
