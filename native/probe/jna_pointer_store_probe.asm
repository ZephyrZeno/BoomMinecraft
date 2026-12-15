; Isolated Win64 check with the same Job128 owner as the service.
option casemap:none
EXTERN ExitProcess:PROC
.data
ALIGN 16
boom_main_native_memory_owner BYTE 128 DUP(0)
job BYTE 128 DUP(0)
ctx BYTE 32 DUP(0)
args QWORD 1,0,0,0
boom_jna_dispatch_module DWORD 2,10004h
 QWORD 1
 BYTE 28 DUP(0)
 DWORD 1
include native_memory_owner64.asm.inc
include jna_pointer_store.asm.inc

WRITE_SLOT MACRO expected
 lea rcx,ctx
 lea rdx,args
 lea r8,boom_jna_dispatch_module
 mov r9d,1
 call boom_jna_pointer_store_service
 cmp DWORD PTR [ctx],expected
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
 mov BYTE PTR [rbx],11h
 mov BYTE PTR [rbx+9],22h
 mov QWORD PTR [args+8],rbx
 mov QWORD PTR [args+16],1
 mov rax,0FEDCBA9876543210h
 mov QWORD PTR [args+24],rax
 WRITE_SLOT 0
 mov rax,QWORD PTR [args+24]
 cmp [rbx+1],rax
 jne failed
 cmp BYTE PTR [rbx],11h
 jne failed
 cmp BYTE PTR [rbx+9],22h
 jne failed

 ; A pending Java exception must suppress the store.
 mov QWORD PTR [ctx+16],1
 mov QWORD PTR [args+24],0
 WRITE_SLOT 0
 cmp QWORD PTR [rbx+1],0
 je failed
 mov QWORD PTR [ctx+16],0
 lea rax,[rbx+8]
 mov QWORD PTR [args+8],rax
 mov QWORD PTR [args+16],-7
 WRITE_SLOT 0
 cmp QWORD PTR [rbx+1],0
 jne failed
 cmp BYTE PTR [rbx],11h
 jne failed
 cmp BYTE PTR [rbx+9],22h
 jne failed

 mov QWORD PTR [args+16],1
 WRITE_SLOT 20
 cmp BYTE PTR [rbx+9],22h
 jne failed
 mov QWORD PTR [args+8],-1
 WRITE_SLOT 7
 mov QWORD PTR [args+8],1
 mov rax,8000000000000000h
 mov QWORD PTR [args+16],rax
 WRITE_SLOT 7
 mov QWORD PTR [args+8],rbx
 mov QWORD PTR [args+16],0
 mov QWORD PTR [args],0
 WRITE_SLOT 7
 mov QWORD PTR [args],1
 mov DWORD PTR [boom_jna_dispatch_module+44],0
 WRITE_SLOT 20
 mov DWORD PTR [boom_jna_dispatch_module+44],1
 lea rcx,job
 mov [rcx+8],rbx
 mov QWORD PTR [rcx+16],0
 mov DWORD PTR [rcx+72],2
 call boom_native_memory_service
 test eax,eax
 jnz failed
 WRITE_SLOT 20
 cmp jps_null,1
 jne failed
 cmp jps_nonzero,1
 jne failed
 cmp jps_invalid,3
 jne failed
 cmp jps_unavailable,3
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
