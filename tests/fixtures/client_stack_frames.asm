; Controlled SWCP / TracePool with two calls to one method at different PCs.
; Real cursor, metadata checks, object writes and token publication. Only the
; surrounding VM services and the JDK callback are simulated.
EXTERN ExitProcess:PROC
EXTERN AcquireSRWLockExclusive:PROC
EXTERN ReleaseSRWLockExclusive:PROC
EXTERN GetCurrentThreadId:PROC
SW_SUPPORTED_MODE EQU 6
SW_BUFFER_START EQU 2
SW_NATIVE_FIRST EQU 61
SW_NATIVE_FETCH EQU 62
SW_FRAME_INFO EQU 1
SW_ROW_COUNT EQU 35
SW_CLIENT_LAMBDA_ROWS EQU SW_ROW_COUNT
SW_CLASS_COUNT EQU 2
SW_METHOD_COUNT EQU 63
SW_TEXT_WORDS EQU 5
; INSERT_WALK_KERNEL
; INSERT_FRAME_KERNEL

.data
ALIGN 8
heap DQ 1
registry DQ 1
thread_kind DQ 0
array_kind DQ 0
finder_kind DQ 0
walker_kind DQ 0
virtual_kind DQ 0
thread_obj DQ 0
receiver DQ thread_obj,0,0,0
mirror DQ 0
token DQ 0
thrown DQ 0
boom_t1 DQ 0
boom_t2 DQ 0
boom_class3 DQ 0
boom_layout3 DQ 0
boom_java_vm_properties_pool DQ 0
boom_java_string_intern_pool DQ 0
boom_client_handle_roots DQ SW_METHOD_COUNT DUP(0)
boom_client_handle_classes DD 8 DUP(0)
 DD 0,0,0,0,1,1,0,0
boom_client_frame_text DD 1,066h,3,00290028h,056h
sw_client_lambda_bits DD 0,3
boom_client_frame_rows DD 1,1,50,06010009h,0,2,186 DUP(0)
 DD 53,1,040003h,0,0,0
 DD 54,1,050004h,0,0,0
 DD 53,1,040003h,0,0,0
copies DD 0
fail_copy DD 0
allocations DD 0
skip_ids DD 0
ALIGN 8
classes DQ walker_kind,5 DUP(0)
 DQ thread_kind,5 DUP(0)
mirror_pool DD 0,0,0,2
 DQ 0,classes
method_rows DD 1,0
 DQ thread_kind
 DD 50,1
 DQ 0
 DD SW_NATIVE_FIRST,32
 DQ walker_kind
 DD 0,0
 DQ 0
 DD SW_NATIVE_FETCH,32
 DQ walker_kind
 DD 0,0
 DQ 0
 DQ 116 DUP(0)
lambda_method DD 53,4
 DQ thread_kind
 DD 3,1
 DQ 0
lambda_ctor DD 54,5
 DQ thread_kind
 DD 4,1
 DQ 0
foreign_method DD 53,4
 DQ thread_kind
 DD 3,1
 DQ 0
trace_pool DD 05452504Ch,3,2,0,SW_ROW_COUNT,0
 DQ method_rows,0,0

pool_for MACRO label_name, kind
label_name DD 053574350h,1,1,128
 DQ heap,trace_pool,mirror_pool,registry,classes,walker_kind,array_kind,skip_ids
 DD 1,0
 DQ field_thread,field_mode,field_scope,field_scope,callback,virtual_kind,kind
ENDM
pool_for boom_provider_stack_walk_pool,finder_kind
pool_for sw_client_frame_pool,walker_kind
node_for MACRO nextptr, row, pc
 DD 04652414Dh,2
 DQ nextptr,row
 DD pc,0
 DQ ctx,trace_pool
ENDM
ctx DQ 0,0,0,top_node
top_node LABEL BYTE
 node_for lambda_node,method_rows+32,0
lambda_node LABEL BYTE
 node_for first_node,lambda_method,2
first_node LABEL BYTE
 node_for ctor_node,method_rows,41
ctor_node LABEL BYTE
 node_for second_node,lambda_ctor,3
second_node LABEL BYTE
 node_for 0,method_rows,42
fetch_node LABEL BYTE
 node_for 0,method_rows+64,0

objects MACRO fm,mm
 DD 0,3
 DQ 29,boom_t1
fm DQ mm,0,0
 DD 0,1
 DD 0,5
 DQ 44,boom_t2
mm DQ 0,0,0,0,0,0
ENDM
objects frame1,member1
objects frame2,member2
 DD 0,3
 DQ 24,array_kind
buffer DQ 0,99,frame1
start_args DQ receiver,0,0,0,0,1,2,buffer
more_args DQ receiver,0,0,1,2,buffer

.code
boom_heap_contains PROC
 xor eax,eax
 test rdx,rdx
 setnz al
 ret
boom_heap_contains ENDP
boom_runtime_type PROC
 lea rax,walker_kind
 lea r10,receiver
 cmp rcx,r10
 je type_ok
 lea rax,thread_kind
 lea r10,thread_obj
 cmp rcx,r10
 je type_ok
 mov rax,[rcx-8]
type_ok:
 ret
boom_runtime_type ENDP
boom_threads_current PROC
 lea rax,thread_obj
 ret
boom_threads_current ENDP
boom_type_assignable PROC
 xor eax,eax
 ret
boom_type_assignable ENDP
field_thread PROC
 mov rax,rcx
 ret
field_thread ENDP
field_mode PROC
 lea rax,[rcx+8]
 ret
field_mode ENDP
field_scope PROC
 lea rax,[rcx+16]
 ret
field_scope ENDP
boom_trace_head PROC
 mov rax,[rdx+24]
 ret
boom_trace_head ENDP
boom_java_class_load PROC
 lea rax,mirror
 cmp r8d,1
 je mirror_ok
 xor eax,eax
mirror_ok:
 ret
boom_java_class_load ENDP
boom_class_ensure32 PROC
 xor eax,eax
 ret
boom_class_ensure32 ENDP
boom_object_new PROC
 inc allocations
 lea rax,token
 ret
boom_object_new ENDP
boom_java_property_copy PROC
 inc copies
 mov eax,copies
 cmp eax,fail_copy
 jne copy_ok
 lea rax,thrown
 mov [rcx+16],rax
 xor eax,eax
 ret
copy_ok:
 mov rax,r8
 cmp r9d,[r8-4]
 je length_ok
 xor eax,eax
length_ok:
 ret
boom_java_property_copy ENDP
boom_java_string_intern PROC
 mov rax,[rdx]
 ret
boom_java_string_intern ENDP

callback PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 cmp QWORD PTR [rdx+40],3
 jne callback_bad
 mov rax,[rdx+8]
 mov QWORD PTR [more_args+16],rax
 lea rax,fetch_node
 mov QWORD PTR [ctx+24],rax
 lea rax,frame2
 mov QWORD PTR [buffer+16],rax
 lea rdx,more_args
 lea r8,boom_provider_stack_walk_pool
 mov r9d,2
 call boom_provider_stack_walk_service
 cmp eax,3
 jne callback_bad
 mov rax,QWORD PTR [member2+24]
 jmp callback_done
callback_bad:
 mov DWORD PTR [ctx],7
 xor eax,eax
callback_done:
 add rsp,40
 ret
callback ENDP

walk PROC
 lea rcx,ctx
 lea rdx,start_args
 lea r8,boom_provider_stack_walk_pool
 mov r9d,1
 jmp boom_provider_stack_walk_service
walk ENDP

check_frame MACRO fm,mm,pc
 cmp DWORD PTR [fm+24],pc
 jne failed
 cmp DWORD PTR [fm+28],1
 jne failed
 lea rax,mirror
 cmp QWORD PTR [mm],rax
 jne failed
 lea rax,boom_client_frame_text+4
 cmp QWORD PTR [mm+8],rax
 jne failed
 lea rax,boom_client_frame_text+12
 cmp QWORD PTR [mm+16],rax
 jne failed
 lea rax,token
 cmp QWORD PTR [mm+24],rax
 jne failed
 cmp DWORD PTR [mm+40],06010009h
 jne failed
ENDM

reject_lambda MACRO status,which
 mov DWORD PTR [ctx],0
 call walk
 mov ecx,which
 cmp DWORD PTR [ctx],status
 jne failed
 cmp copies,0
 jne failed
 cmp boom_stack_walk_active_count,0
 jne failed
 mov DWORD PTR [ctx],0
ENDM

PUBLIC test_frames
test_frames PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 ; Same id, owner, length and flags at an unmarked physical row.
 lea rax,foreign_method
 mov QWORD PTR [lambda_node+16],rax
 reject_lambda 20,5
 lea rax,lambda_method
 mov QWORD PTR [lambda_node+16],rax
 mov DWORD PTR [lambda_method],52
 reject_lambda 7,6
 mov DWORD PTR [lambda_method],53
 mov DWORD PTR [lambda_method+4],5
 reject_lambda 7,7
 mov DWORD PTR [lambda_method+4],132
 reject_lambda 20,8
 mov DWORD PTR [lambda_method+4],4
 mov DWORD PTR [lambda_method+16],4
 reject_lambda 7,9
 mov DWORD PTR [lambda_method+16],3
 mov DWORD PTR [lambda_method+20],0
 reject_lambda 7,10
 mov DWORD PTR [lambda_method+20],1
 mov DWORD PTR [lambda_node+24],3
 reject_lambda 7,11
 mov DWORD PTR [lambda_node+24],2
 mov DWORD PTR [trace_pool+16],36
 reject_lambda 7,12
 mov DWORD PTR [trace_pool+16],SW_ROW_COUNT
 ; A stale row and an out-of-range string must stop before publication.
 mov DWORD PTR [boom_client_frame_rows+4],0
 call walk
 mov ecx,1
 cmp DWORD PTR [ctx],7
 jne failed
 cmp copies,0
 jne failed
 mov DWORD PTR [boom_client_frame_rows+4],1
 mov DWORD PTR [boom_client_frame_rows+16],SW_TEXT_WORDS
 mov DWORD PTR [ctx],0
 call walk
 mov ecx,2
 cmp DWORD PTR [ctx],7
 jne failed
 cmp copies,0
 jne failed
 mov DWORD PTR [boom_client_frame_rows+16],0
 ; A pending exception during descriptor creation must survive intact.
 mov DWORD PTR [ctx],0
 mov fail_copy,2
 call walk
 mov ecx,3
 cmp DWORD PTR [ctx],0
 jne failed
 lea rax,thrown
 cmp QWORD PTR [ctx+16],rax
 jne failed
 cmp QWORD PTR [member1],0
 jne failed
 cmp DWORD PTR [frame1+24],0
 jne failed
 cmp allocations,0
 jne failed
 cmp boom_stack_walk_active_count,0
 jne failed
 mov QWORD PTR [ctx+16],0
 mov fail_copy,0
 call walk
 mov ecx,4
 lea rdx,token
 cmp rax,rdx
 jne failed
 cmp QWORD PTR [boom_client_handle_roots+8],rdx
 jne failed
 cmp allocations,1
 jne failed
 cmp QWORD PTR [ctx],0
 jne failed
 cmp QWORD PTR [ctx+16],0
 jne failed
 cmp QWORD PTR [buffer],0
 jne failed
 cmp QWORD PTR [buffer+8],99
 jne failed
 cmp boom_stack_walk_active_count,0
 jne failed
 cmp QWORD PTR [boom_stack_walk_counters+16],1
 jne failed
 cmp QWORD PTR [boom_stack_walk_counters+24],2
 jne failed
 check_frame frame1,member1,41
 check_frame frame2,member2,42
 xor ecx,ecx
failed:
 call ExitProcess
 int 3
test_frames ENDP
END
