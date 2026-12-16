; Exercise the runtime heap, type lookup, library reader and real Win64 call.
option casemap:none
EXTERN ExitProcess:PROC
EXTERN GetModuleHandleW:PROC
EXTERN GetProcAddress:PROC
EXTERN GetNativeSystemInfo:PROC
EXTERN WakeAllConditionVariable:PROC
EXTERN boom_heap_create:PROC
EXTERN boom_heap_destroy:PROC
EXTERN boom_heap_alloc:PROC
EXTERN boom_heap_contains:PROC
EXTERN boom_object_new:PROC
EXTERN boom_object_check:PROC
EXTERN boom_runtime_type:PROC

.data
ALIGN 16
boom_main_native_memory_owner BYTE 128 DUP(0)
job BYTE 128 DUP(0)
ctx BYTE 32 DUP(0)
control BYTE 48 DUP(0)
boom_heap_ptr QWORD 0
jsl_lock QWORD 0
jsym_idle QWORD 0
readers QWORD 0
jsl_busy DWORD 0
stage DWORD 1
hkernel QWORD 0
peer QWORD 0
vector QWORD 0
receiver QWORD 0
kernel_name WORD 107,101,114,110,101,108,51,50,46,100,108,108,0
ALIGN 8
JII_STRUCTURE DWORD 04F424A43h,2
 QWORD 24
 DWORD 1,3
JII_ADDRESS EQU 8
JII_BYTES EQU 16
JIL_ARGS DWORD 054595045h,1,3
ALIGN 8
array_row QWORD 513,OFFSET JIL_ARGS
 DWORD 0,2
 QWORD 0
 DWORD 0,3
boom_runtime_type_map DWORD 052545950h,1,1,1
 QWORD OFFSET array_row,0
.code
include native_memory_owner64.asm.inc
include jna_system_info.asm.inc

jil_object PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 mov rdx,rcx
 mov rcx,boom_heap_ptr
 call boom_heap_contains
 test eax,eax
 jz not_live
 mov rcx,rbx
 lea rdx,JII_STRUCTURE
 lea r8,ctx
 call boom_object_check
not_live:
 add rsp,32
 pop rbx
 ret
jil_object ENDP

TRY_INFO MACRO expected
 inc stage
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 inc readers
 inc jsl_busy
 lea rcx,ctx
 mov rdx,vector
 mov r8,peer
 mov r9,hkernel
 lea rax,readers
 mov [rsp+32],rax
 call boom_jna_system_info
 cmp DWORD PTR [ctx],expected
 jne failed
 mov DWORD PTR [ctx],0
 cmp readers,0
 jne failed
 cmp jsl_busy,0
 jne failed
ENDM

PUBLIC check_system_info
check_system_info PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,48
 .allocstack 48
 .endprolog
 lea rcx,kernel_name
 call GetModuleHandleW
 test rax,rax
 jz failed
 mov hkernel,rax
 mov rcx,rax
 lea rdx,jsi_name
 call GetProcAddress
 test rax,rax
 jz failed
 mov peer,rax
 lea rcx,control
 call GetNativeSystemInfo
 cmp DWORD PTR [control+4],0
 je failed
 cmp DWORD PTR [control+32],0
 je failed

 mov ecx,65536
 call boom_heap_create
 test rax,rax
 jz failed
 mov boom_heap_ptr,rax
 mov rcx,rax
 mov edx,8
 mov r8d,1
 mov r9d,513
 call boom_heap_alloc
 test rax,rax
 jz failed
 mov vector,rax
 mov rcx,boom_heap_ptr
 lea rdx,JII_STRUCTURE
 lea r8,ctx
 call boom_object_new
 test rax,rax
 jz failed
 mov receiver,rax
 mov rdx,vector
 mov [rdx],rax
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
 mov QWORD PTR [rcx+16],64
 call boom_native_memory_service
 test eax,eax
 jnz failed
 mov rbx,QWORD PTR [job+40]
 test rbx,rbx
 jz failed
 mov QWORD PTR [rbx],-1
 mov QWORD PTR [rbx+56],-1
 mov rax,receiver
 lea rdx,[rbx+8]
 mov [rax+8],rdx
 mov QWORD PTR [rax+16],48
 TRY_INFO 0
 lea rsi,control
 lea rdi,[rbx+8]
 mov ecx,48
 repe cmpsb
 jne failed
 cmp QWORD PTR [rbx],-1
 jne failed
 cmp QWORD PTR [rbx+56],-1
 jne failed

 ; Every refused call leaves all 64 bytes untouched.
 mov rdi,rbx
 mov rax,-1
 mov ecx,8
 rep stosq
 inc peer
 TRY_INFO 7
 dec peer
 mov rax,vector
 mov QWORD PTR [rax],0
 TRY_INFO 7
 mov rax,receiver
 mov rdx,vector
 mov [rdx],rax
 mov QWORD PTR [rax+16],47
 TRY_INFO 20
 mov rax,receiver
 mov QWORD PTR [rax+16],48
 lea rdx,[rbx+24]
 mov [rax+8],rdx
 TRY_INFO 20
 mov rax,receiver
 lea rdx,[rbx+9]
 mov [rax+8],rdx
 TRY_INFO 7
 mov rax,receiver
 lea rdx,[rbx+8]
 mov [rax+8],rdx
 lea rcx,job
 mov [rcx+8],rbx
 mov DWORD PTR [rcx+68],1
 mov DWORD PTR [rcx+72],8
 call boom_native_memory_service
 test eax,eax
 jnz failed
 TRY_INFO 20
 lea rcx,job
 mov DWORD PTR [rcx+68],0
 mov DWORD PTR [rcx+72],9
 call boom_native_memory_service
 test eax,eax
 jnz failed
 mov rdi,rbx
 mov rax,-1
 mov ecx,8
 repe scasq
 jne failed
 lea rcx,job
 mov [rcx+8],rbx
 mov QWORD PTR [rcx+16],0
 mov DWORD PTR [rcx+72],2
 call boom_native_memory_service
 test eax,eax
 jnz failed
 TRY_INFO 20
 inc stage
 cmp jsi_requests,8
 jne failed
 cmp jsi_completed,1
 jne failed
 cmp jsi_invalid,3
 jne failed
 cmp jsi_unsupported,4
 jne failed
 cmp jsi_resolved,7
 jne failed
 cmp jsi_calls,1
 jne failed
 cmp jsi_acquired,8
 jne failed
 cmp jsi_retired,8
 jne failed
 cmp jsi_borrowed,1
 jne failed
 cmp jsi_released,1
 jne failed
 cmp jsi_span_errors,4
 jne failed
 cmp jsi_release_errors,0
 jne failed
 lea rcx,boom_main_native_memory_owner
 call boom_native_memory_close
 test eax,eax
 jnz failed
 mov rcx,boom_heap_ptr
 call boom_heap_destroy
 test eax,eax
 jz failed
 xor ecx,ecx
 call ExitProcess
failed:
 mov ecx,stage
 call ExitProcess
check_system_info ENDP
END
