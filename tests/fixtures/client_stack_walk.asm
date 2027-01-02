; Two complete SWCP calls on different Windows threads. The second callback
; leaves a pending throwable. Only the VM services and Java callback are shims.
EXTERN CreateEventW:PROC
EXTERN SetEvent:PROC
EXTERN CreateThread:PROC
EXTERN WaitForSingleObject:PROC
EXTERN CloseHandle:PROC
EXTERN ExitProcess:PROC
EXTERN AcquireSRWLockExclusive:PROC
EXTERN ReleaseSRWLockExclusive:PROC
EXTERN GetCurrentThreadId:PROC
SW_SUPPORTED_MODE EQU 6
SW_BUFFER_START EQU 2
SW_NATIVE_FIRST EQU 61
SW_NATIVE_FETCH EQU 62
; INSERT_WALK_KERNEL

.data
ALIGN 8
heap DQ 1
registry DQ 1
thread_type DQ 0
array_type DQ 0
finder_type DQ 0
virtual_type DQ 0
thread_obj DQ 0
receiver DQ thread_obj,6,0,0
mirrors DQ 3 DUP(0)
thrown DQ 0
skip_ids DD 0
ALIGN 8
classes DQ finder_type,5 DUP(0)
 DQ thread_type,5 DUP(0)
 DQ array_type,5 DUP(0)
mirror_pool DD 0,0,0,3
 DQ 0,classes
method_rows DD SW_NATIVE_FIRST,32
 DQ finder_type
 DD 0,0
 DQ 0
 DD SW_NATIVE_FETCH,32
 DQ finder_type
 DD 0,0
 DQ 0
 DD 81,0
 DQ thread_type
 DD 6,1
 DQ 0
 DD 82,0
 DQ array_type
 DD 6,2
 DQ 0
IFDEF SW_CLIENT_LAMBDA_ROWS
 DD 91,4
 DQ array_type
 DD 6,2
 DQ 0
sw_client_lambda_bits DD 16
boom_client_frame_rows DD 24 DUP(0),91,2,040006h,0,0,0
trace_pool DD 05452504Ch,3,2,0,SW_CLIENT_LAMBDA_ROWS,0
ELSE
trace_pool DD 05452504Ch,3,2,0,4,0
ENDIF
 DQ method_rows,0,0
walk_pool DD 053574350h,1,1,128
 DQ heap,trace_pool,mirror_pool,registry,classes,finder_type,array_type,skip_ids
 DD 1,0
 DQ field_thread,field_mode,field_scope,field_scope,callback,virtual_type,finder_type

walk_node MACRO owner, nextptr, method
 DD 04652414Dh,2
 DQ nextptr,method
 DD 0,0
 DQ owner,trace_pool
ENDM
; Context32. Its opaque slot holds this thread's controlled TracePool head.
; The first batch skips the native method and returns one of two visible frames.
lane MACRO base,other
base LABEL BYTE
 DQ 0,0,0,base+32
IFDEF SW_CLIENT_LAMBDA_ROWS
 walk_node base,base+416,method_rows
 walk_node base,base+464,method_rows+64
ELSE
 walk_node base,base+80,method_rows
 walk_node base,base+128,method_rows+64
ENDIF
 walk_node base,0,method_rows+96
 walk_node base,0,method_rows+32
 ; Class[4] with header at 224 and payload at 248. Preserve slot 1.
 DD 0,4
 DQ 32,array_type
 DQ 0,77,0,0
 ; callStackWalk at 280, fetchStackFrames at 344, result at 392.
 DQ receiver,6,0,0,0,1,2,base+248
 DQ receiver,6,0,1,2,base+248
 DQ 0,0,other
IFDEF SW_CLIENT_LAMBDA_ROWS
 ; One bridge before each visible caller, including across the fetch.
 walk_node base,base+80,method_rows+128
 walk_node base,base+128,method_rows+128
ENDIF
ENDM
lane left_ctx,right_ctx
lane right_ctx,left_ctx
worker DQ 0

.code
boom_heap_contains PROC
 mov eax,1
 ret
boom_heap_contains ENDP
boom_runtime_type PROC
 lea rax,finder_type
 lea r10,receiver
 cmp rcx,r10
 je type_done
 lea rax,thread_type
 lea r10,thread_obj
 cmp rcx,r10
 je type_done
 lea rax,array_type
type_done:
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
 lea rax,mirrors
 lea rax,[rax+r8*8]
 ret
boom_java_class_load ENDP

callback PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 mov rax,[rdx+8]
 test rax,rax
 jz callback_bad
 mov [rbx+360],rax
 cmp QWORD PTR [rdx+40],3
 jne callback_bad
 lea rax,mirrors+8
 cmp [rbx+264],rax
 jne callback_bad
 mov rcx,[rbx+400]
 call SetEvent
 test eax,eax
 jz callback_bad
 mov rax,[rbx+408]
 mov rcx,[rax+400]
 mov edx,10000
 call WaitForSingleObject
 test eax,eax
 jnz callback_bad
 ; The fetch uses its own native top frame. Only the saved cursor can
 ; advance to the next caller. Both callbacks use the same Java receiver.
 lea rax,[rbx+176]
 mov [rbx+24],rax
 mov rcx,rbx
 lea rdx,[rbx+344]
 lea r8,walk_pool
 mov r9d,2
 call boom_provider_stack_walk_service
 cmp eax,3
 jne callback_bad
 lea rax,mirrors+16
 cmp [rbx+264],rax
 jne callback_bad
 lea rcx,right_ctx
 cmp rbx,rcx
 jne callback_done
 lea rcx,thrown
 mov [rbx+16],rcx
 jmp callback_done
callback_bad:
 mov DWORD PTR [rbx],7
 xor eax,eax
callback_done:
 add rsp,32
 pop rbx
 ret
callback ENDP

run_walk PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 lea rdx,[rbx+280]
 lea r8,walk_pool
 mov r9d,1
 call boom_provider_stack_walk_service
 mov [rbx+392],rax
 xor eax,eax
 add rsp,32
 pop rbx
 ret
run_walk ENDP

ready_event MACRO lane_id
 xor ecx,ecx
 mov edx,1
 xor r8d,r8d
 xor r9d,r9d
 call CreateEventW
 test rax,rax
 jz failed
 mov QWORD PTR [lane_id+400],rax
ENDM

PUBLIC test_walk
test_walk PROC FRAME
 sub rsp,56
 .allocstack 56
 .endprolog
 ready_event left_ctx
 ready_event right_ctx
 xor ecx,ecx
 xor edx,edx
 lea r8,run_walk
 lea r9,right_ctx
 mov QWORD PTR [rsp+32],0
 mov QWORD PTR [rsp+40],0
 call CreateThread
 test rax,rax
 jz failed
 mov worker,rax
 lea rcx,left_ctx
 call run_walk
 mov rcx,worker
 mov edx,15000
 call WaitForSingleObject
 test eax,eax
 jnz failed
 mov rcx,worker
 call CloseHandle
 mov rcx,QWORD PTR [left_ctx+400]
 call CloseHandle
 mov rcx,QWORD PTR [right_ctx+400]
 call CloseHandle
 mov ecx,2
 cmp QWORD PTR [left_ctx],0
 jne finish
 cmp QWORD PTR [right_ctx],0
 jne finish
 cmp QWORD PTR [left_ctx+16],0
 jne finish
 lea rax,thrown
 cmp QWORD PTR [right_ctx+16],rax
 jne finish
 lea rax,mirrors+16
 cmp QWORD PTR [left_ctx+392],rax
 jne finish
 cmp QWORD PTR [right_ctx+392],0
 jne finish
 mov ecx,3
 mov rax,QWORD PTR [left_ctx+360]
 cmp rax,QWORD PTR [right_ctx+360]
 je finish
 cmp QWORD PTR [left_ctx+248],0
 jne finish
 cmp QWORD PTR [right_ctx+248],0
 jne finish
 cmp QWORD PTR [left_ctx+256],77
 jne finish
 cmp QWORD PTR [right_ctx+256],77
 jne finish
 mov ecx,4
 cmp boom_stack_walk_active_count,0
 jne finish
 cmp QWORD PTR [boom_stack_walk_counters+8],2
 jne finish
 cmp QWORD PTR [boom_stack_walk_counters+16],2
 jne finish
 cmp QWORD PTR [boom_stack_walk_counters+24],4
 jne finish
 cmp QWORD PTR [boom_stack_walk_counters+48],2
 jne finish
 cmp QWORD PTR [boom_stack_walk_counters+56],2
 jne finish
 xor ecx,ecx
 jmp finish
failed:
 mov ecx,1
finish:
 call ExitProcess
 int 3
test_walk ENDP
END
