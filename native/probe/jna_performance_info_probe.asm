; Test the fixed Psapi call with real heap objects, an owned span and guard bytes.
option casemap:none
EXTERN ExitProcess:PROC
EXTERN GetModuleHandleW:PROC
EXTERN GetProcAddress:PROC
EXTERN TlsAlloc:PROC
EXTERN TlsFree:PROC
EXTERN TlsGetValue:PROC
EXTERN TlsSetValue:PROC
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
control BYTE 104 DUP(0)
boom_heap_ptr QWORD 0
jsl_lock QWORD 0
jsym_idle QWORD 0
jsym_readers QWORD 64 DUP(0)
jsl_slots QWORD 64 DUP(0)
jsl_stopping DWORD 0
jpq_index DWORD -1
jpq_tls_created DWORD 0
jsl_busy DWORD 0
stage DWORD 1
hpsapi QWORD 0
peer QWORD 0
vector QWORD 0
receiver QWORD 0
length_arg QWORD 0
jsl_names BYTE (48*13+8) DUP(0)
psapi_name WORD 112,115,97,112,105,46,100,108,108,0
ALIGN 8
JII_STRUCTURE DWORD 04F424A43h,2
 QWORD 24
 DWORD 1,3
JII_ADDRESS EQU 8
JII_BYTES EQU 16
JII_INTEGER DWORD 04F424A43h,2
 QWORD 4
 DWORD 0,3
JII_I32 EQU 0
JII_ARGS DWORD 054595045h,1,3
ALIGN 8
array_row QWORD 513,OFFSET JII_ARGS
 DWORD 0,2
 QWORD 0
 DWORD 0,3
boom_runtime_type_map DWORD 052545950h,1,1,1
 QWORD OFFSET array_row,0
.code
include native_memory_owner64.asm.inc
include jna_performance_info.asm.inc

jil_object PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,48
 .allocstack 48
 .endprolog
 mov rbx,rcx
 mov [rsp+32],rdx
 mov rdx,rcx
 mov rcx,boom_heap_ptr
 call boom_heap_contains
 test eax,eax
 jz not_live
 mov rcx,rbx
 mov rdx,[rsp+32]
 lea r8,ctx
 call boom_object_check
not_live:
 add rsp,48
 pop rbx
 ret
jil_object ENDP

TRY_INFO MACRO expected
 inc stage
 mov DWORD PTR [ctx],0

 lea rcx,ctx
 mov rdx,vector
 mov r8,peer
 mov r9,hpsapi

 call boom_jna_performance_info
 test eax,eax
 IF expected EQ 0
  jz failed
 ELSE
  jnz failed
 ENDIF
 cmp DWORD PTR [ctx],expected
 jne failed
 mov DWORD PTR [ctx],0
 cmp jsym_readers,0
 jne failed
 cmp jsl_busy,0
 jne failed
ENDM

PUBLIC check_performance_info
check_performance_info PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,48
 .allocstack 48
 .endprolog
 lea rcx,psapi_name
 call GetModuleHandleW
 test rax,rax
 jz failed
 mov hpsapi,rax
 mov jsl_slots,rax
 mov rcx,rax
 lea rdx,jpi_name
 call GetProcAddress
 test rax,rax
 jz failed
 mov peer,rax
 lea rcx,control
 mov edx,104
 call GetPerformanceInfo
 test eax,eax
 jz failed
 cmp DWORD PTR [control],104
 jne failed
 cmp QWORD PTR [control+80],0
 je failed

 mov ecx,65536
 call boom_heap_create
 test rax,rax
 jz failed
 mov boom_heap_ptr,rax
 mov rcx,rax
 mov edx,16
 mov r8d,2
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
 mov rcx,boom_heap_ptr
 lea rdx,JII_INTEGER
 lea r8,ctx
 call boom_object_new
 test rax,rax
 jz failed
 mov length_arg,rax
 mov DWORD PTR [rax],104
 mov rdx,vector
 mov [rdx+8],rax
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
 mov QWORD PTR [rcx+16],120
 call boom_native_memory_service
 test eax,eax
 jnz failed
 mov rbx,QWORD PTR [job+40]
 test rbx,rbx
 jz failed
 mov QWORD PTR [rbx],-1
 mov QWORD PTR [rbx+112],-1
 mov rax,receiver
 lea rdx,[rbx+8]
 mov [rax+8],rdx
 mov QWORD PTR [rax+16],104
 TRY_INFO 0
 cmp jpq_tls_created,1
 jne failed
 mov ecx,jpq_index
 call TlsGetValue
 test rax,rax
 jnz failed
 cmp DWORD PTR [rbx+8],104
 jne failed
 mov rax,[rbx+8+80]
 cmp rax,QWORD PTR [control+80]
 jne failed
 cmp QWORD PTR [rbx+8+16],0
 je failed

 cmp QWORD PTR [rbx],-1
 jne failed
 cmp QWORD PTR [rbx+112],-1
 jne failed

 ; Every refusal must leave the entire 120-byte allocation unchanged.
 mov rdi,rbx
 mov rax,-1
 mov ecx,15
 rep stosq
 mov jsl_stopping,1
 TRY_INFO 20
 mov jsl_stopping,0
 mov jsl_slots,0
 TRY_INFO 7
 mov rax,hpsapi
 mov jsl_slots,rax
 mov rax,length_arg
 mov DWORD PTR [rax],103
 TRY_INFO 20
 mov rax,length_arg
 mov DWORD PTR [rax],105
 TRY_INFO 20
 mov rax,length_arg
 mov DWORD PTR [rax],104
 mov rdx,vector
 mov QWORD PTR [rdx+8],0
 TRY_INFO 7
 mov rdx,vector
 mov rax,length_arg
 mov [rdx+8],rax
 inc peer
 TRY_INFO 7
 dec peer
 mov rax,vector
 mov QWORD PTR [rax],0
 TRY_INFO 7
 mov rax,receiver
 mov rdx,vector
 mov [rdx],rax
 mov QWORD PTR [rax+16],103
 TRY_INFO 20
 mov rax,receiver
 mov QWORD PTR [rax+16],104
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
 mov ecx,15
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
 cmp jpi_requests,13
 jne failed
 cmp jpi_completed,1
 jne failed
 cmp jpi_invalid,5
 jne failed
 cmp jpi_unsupported,7
 jne failed
 cmp jpi_resolved,10
 jne failed
 cmp jpi_calls,1
 jne failed
 cmp jpi_acquired,11
 jne failed
 cmp jpi_retired,11
 jne failed
 cmp jpi_borrowed,1
 jne failed
 cmp jpi_released,1
 jne failed
 cmp jpi_span_errors,6
 jne failed
 cmp jpi_release_errors,0
 jne failed
 cmp jpi_confirmed,1
 jne failed
 cmp jpi_successes,1
 jne failed
 cmp jpi_failures,0
 jne failed
 cmp jpi_tls_errors,0
 jne failed
 mov ecx,jpq_index
 call TlsFree
 test eax,eax
 jz failed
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
check_performance_info ENDP
END
