; Test the fixed PDH call with real heap objects, an owned span and guard bytes.
option casemap:none
EXTERN ExitProcess:PROC
EXTERN GetModuleHandleW:PROC
EXTERN GetProcAddress:PROC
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
boom_heap_ptr QWORD 0
jsl_lock QWORD 0
jsym_idle QWORD 0
jsym_readers QWORD 64 DUP(0)
jsl_slots QWORD 64 DUP(0)
jsl_stopping DWORD 0
jsl_busy DWORD 0
stage DWORD 1
hmodule QWORD 0
args1 QWORD 0
args2 QWORD 0
args3 QWORD 0
args4 QWORD 0
user_arg QWORD 0
query_arg QWORD 0
counter_arg QWORD 0
path_arg QWORD 0
out_arg QWORD 0
raw_arg QWORD 0
output_base QWORD 0
raw_base QWORD 0
path_base QWORD 0
jsl_names BYTE (48*11+8) DUP(0)
pdh_name WORD 112,100,104,46,100,108,108,0
local_path WORD 92,77,101,109,111,114,121,92,65,118,97,105,108,97,98,108,101,32,66,121,116,101,115,0
PATH_BYTES EQU ($-local_path)
ALIGN 8
JII_LONG DWORD 04F424A43h,2
 QWORD 8
 DWORD 0,1
JII_I64 EQU 0
boom_layout26965 DWORD 04F424A43h,2
 QWORD 8
 DWORD 0,1
boom_layout26938 DWORD 04F424A43h,2
 QWORD 24
 DWORD 1,3
boom_layout26963 DWORD 04F424A43h,2
 QWORD 32
 DWORD 2,4
JII_STRUCTURE DWORD 04F424A43h,2
 QWORD 24
 DWORD 1,3
JII_ADDRESS EQU 8
JII_BYTES EQU 16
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
include jna_pdh.asm.inc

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

NEW_ARGS MACRO arity, slot
 mov rcx,boom_heap_ptr
 mov edx,8*arity
 mov r8d,arity
 mov r9d,513
 call boom_heap_alloc
 test rax,rax
 jz failed
 mov slot,rax
ENDM

NEW_VALUE MACRO layout, slot
 mov rcx,boom_heap_ptr
 lea rdx,layout
 lea r8,ctx
 call boom_object_new
 test rax,rax
 jz failed
 mov slot,rax
ENDM

NEW_SPAN MACRO bytes, slot
 lea rdi,job
 xor eax,eax
 mov ecx,16
 rep stosq
 lea rcx,job
 lea rax,boom_main_native_memory_owner
 mov [rcx],rax
 mov QWORD PTR [rcx+16],bytes
 call boom_native_memory_service
 test eax,eax
 jnz failed
 mov rax,QWORD PTR [job+40]
 mov slot,rax
ENDM

DROP_SPAN MACRO slot
 lea rcx,job
 mov rax,slot
 mov [rcx+8],rax
 mov QWORD PTR [rcx+16],0
 mov DWORD PTR [rcx+72],2
 call boom_native_memory_service
 test eax,eax
 jnz failed
ENDM

TRY_PDH MACRO op, vector, expected, symbol:=<0>
 inc stage
 mov DWORD PTR [ctx],0
 mov rcx,hmodule
 lea rdx,jpd_names
 IF symbol EQ 0
  mov rdx,[rdx+8*(op-1)]
 ELSE
  mov rdx,[rdx+8*(symbol-1)]
 ENDIF
 call GetProcAddress
 test rax,rax
 jz failed
 mov [rsp+32],rax
 lea rcx,ctx
 mov edx,op
 mov r8,vector
 mov r9,hmodule
 call boom_jna_pdh
 test eax,eax
 jnz failed
 cmp DWORD PTR [ctx],expected
 jne failed
 mov DWORD PTR [ctx],0
 cmp jsym_readers,0
 jne failed
 cmp jsl_busy,0
 jne failed
 mov eax,jpd_borrowed
 cmp eax,jpd_returned
 jne failed
ENDM

SET_ARG MACRO vector, idx, value
 mov rdx,vector
 mov rax,value
 mov [rdx+8*idx],rax
ENDM

PUBLIC check_pdh
check_pdh PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,48
 .allocstack 48
 .endprolog
 lea rcx,pdh_name
 call GetModuleHandleW
 test rax,rax
 jz failed
 mov hmodule,rax
 mov jsl_slots,rax
 inc stage
 mov ecx,65536
 call boom_heap_create
 test rax,rax
 jz failed
 mov boom_heap_ptr,rax
 inc stage
 NEW_ARGS 1,args1
 NEW_ARGS 2,args2
 NEW_ARGS 3,args3
 NEW_ARGS 4,args4
 inc stage
 NEW_VALUE JII_LONG,user_arg
 mov rdx,123456789abcdefh
 mov [rax],rdx
 NEW_VALUE boom_layout26965,query_arg
 NEW_VALUE boom_layout26965,counter_arg
 NEW_VALUE boom_layout26938,out_arg
 NEW_VALUE boom_layout26963,path_arg
 NEW_VALUE JII_STRUCTURE,raw_arg
 inc stage
 lea rcx,boom_main_native_memory_owner
 mov edx,128
 mov r8d,16
 mov r9d,4096
 call boom_native_memory_init
 test eax,eax
 jnz failed
 inc stage
 NEW_SPAN 24,output_base
 inc stage
 NEW_SPAN 56,raw_base
 inc stage
 NEW_SPAN PATH_BYTES,path_base
 lea rsi,local_path
 mov rdi,path_base
 mov ecx,PATH_BYTES
 rep movsb
 mov rcx,path_arg
 mov rax,path_base
 mov [rcx+16],rax
 mov QWORD PTR [rcx+24],PATH_BYTES
 mov rcx,raw_arg
 mov rax,raw_base
 mov QWORD PTR [rax],-1
 mov QWORD PTR [rax+48],-1
 add rax,8
 mov [rcx+8],rax
 mov QWORD PTR [rcx+16],40
 mov rbx,output_base
 mov QWORD PTR [rbx],-1
 mov QWORD PTR [rbx+8],-1
 mov QWORD PTR [rbx+16],-1
 mov rcx,out_arg
 lea rax,[rbx+8]
 mov [rcx+8],rax
 mov QWORD PTR [rcx+16],8
 SET_ARG args3,0,0
 SET_ARG args3,1,user_arg
 SET_ARG args3,2,out_arg
 ; Refuse a shutdown, mismatched export, wrong arity and a short span.
 mov jsl_stopping,1
 TRY_PDH 1,args3,20
 mov jsl_stopping,0
 TRY_PDH 1,args3,7,2
 TRY_PDH 1,args2,20
 mov rcx,out_arg
 mov QWORD PTR [rcx+16],4
 TRY_PDH 1,args3,20
 mov rcx,out_arg
 mov QWORD PTR [rcx+16],8
 lea rax,[rbx+24]
 mov [rcx+8],rax
 TRY_PDH 1,args3,20
 mov rcx,out_arg
 lea rax,[rbx+8]
 mov [rcx+8],rax
 cmp QWORD PTR [rbx+8],-1
 jne failed
 cmp jpd_open_calls,0
 jne failed
 TRY_PDH 1,args3,0
 mov rcx,query_arg
 mov rax,[rbx+8]
 test rax,rax
 jz failed
 cmp rax,-1
 je failed
 mov [rcx],rax
 SET_ARG args1,0,query_arg
 SET_ARG args4,0,query_arg
 SET_ARG args4,1,path_arg
 SET_ARG args4,2,user_arg
 SET_ARG args4,3,out_arg
 ; An invalid local path is rejected without publishing a counter.
 mov rax,path_base
 mov WORD PTR [rax+2],92
 TRY_PDH 3,args4,20
 mov rax,path_base
 mov WORD PTR [rax+2],77
 mov ecx,1
 mov WORD PTR [rax+PATH_BYTES-2],cx
 cmp WORD PTR [rax+PATH_BYTES-2],cx
 jne failed
 TRY_PDH 3,args4,20
 mov rax,path_base
 xor ecx,ecx
 mov WORD PTR [rax+PATH_BYTES-2],cx
 TRY_PDH 3,args4,0
 mov rcx,counter_arg
 mov rax,[rbx+8]
 mov [rcx],rax
 TRY_PDH 6,args1,0
 SET_ARG args2,0,query_arg
 SET_ARG args2,1,out_arg
 mov QWORD PTR [rbx+8],0
 TRY_PDH 7,args2,0
 cmp QWORD PTR [rbx+8],0
 je failed
 SET_ARG args3,0,counter_arg
 SET_ARG args3,1,0
 SET_ARG args3,2,raw_arg
 TRY_PDH 8,args3,0
 mov rcx,raw_base
 cmp QWORD PTR [rcx],-1
 jne failed
 cmp QWORD PTR [rcx+48],-1
 jne failed
 cmp DWORD PTR [rcx+8],1
 ja failed
 SET_ARG args1,0,counter_arg
 TRY_PDH 2,args1,20
 TRY_PDH 5,args1,0
 TRY_PDH 5,args1,20
 TRY_PDH 3,args4,0
 SET_ARG args1,0,query_arg
 TRY_PDH 2,args1,0
 TRY_PDH 2,args1,20
 cmp jpd_cascade,1
 jne failed
 SET_ARG args3,0,0
 SET_ARG args3,1,user_arg
 SET_ARG args3,2,out_arg
 TRY_PDH 1,args3,0
 call boom_jna_pdh_drain
 test eax,eax
 jnz failed
 call boom_jna_pdh_drain
 test eax,eax
 jnz failed
 inc stage
 cmp jpd_opened,2
 jne failed
 cmp jpd_closed,2
 jne failed
 cmp jpd_drained,1
 jne failed
 cmp jpd_query_live,0
 jne failed
 cmp jpd_counter_live,0
 jne failed
 cmp jpd_errors,0
 jne failed
 cmp jpd_release_errors,0
 jne failed
 cmp jpd_drain_errors,0
 jne failed
 cmp jpd_rejected_handles,3
 jne failed
 cmp jpd_reads,1
 jne failed
 cmp jpd_added,2
 jne failed
 cmp jpd_removed,1
 jne failed
 cmp QWORD PTR [rbx],-1
 jne failed
 cmp QWORD PTR [rbx+16],-1
 jne failed
 DROP_SPAN output_base
 DROP_SPAN raw_base
 DROP_SPAN path_base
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
 mov ecx,jpd_last_stage
 shl ecx,8
 or ecx,jpd_add_calls
 shl ecx,8
 or ecx,DWORD PTR [ctx]
 shl ecx,8
 or ecx,stage
 call ExitProcess
check_pdh ENDP
END
