; Windows x64 process entry for the no-account client diagnostic.
; Java calls use Context32 in RCX and argument slots in RDX.
; Record the first failure. No missing implementation can return to Java.
option casemap:none
EXTERN boom_heap_create:PROC
EXTERN boom_client_jimage_open:PROC
EXTERN boom_client_jimage_close:PROC
EXTERN boom_client_memory_open:PROC
EXTERN boom_client_memory_close:PROC
EXTERN boom_builtin_net_platform_close:PROC
EXTERN boom_builtin_net_pool:BYTE
EXTERN boom_inet_resolver_native_resources:BYTE
EXTERN boom_inet_resolver_drain_resources:PROC
EXTERN boom_windows_directory_drain:PROC
EXTERN boom_random_access_file_io_drain:PROC
EXTERN boom_class_ensure32:PROC
EXTERN boom_client_init_pool:BYTE
@EARLY_CLASSES@
EXTERN boom_heap_ptr:QWORD
EXTERN boom_heap_contains:PROC
EXTERN boom_runtime_row:PROC
EXTERN boom_runtime_type_map:BYTE
EXTERN boom_java_string_literals_bind_heap:PROC
EXTERN boom_java_property_copy:PROC
EXTERN boom_java_vm_properties_pool:BYTE
EXTERN boom_trace_pool:BYTE
EXTERN boom_trace_head:PROC
EXTERN boom_trace_leave:PROC
EXTERN boom_typed_multi_new:PROC
EXTERN boom_t@ARRAY@:BYTE
EXTERN boom_m@PHASE1@:PROC
EXTERN boom_m@PHASE2@:PROC
EXTERN boom_m@PHASE3@:PROC
EXTERN boom_m@MAIN@:PROC
EXTERN boom_client_thread_pool:BYTE
EXTERN boom_client_thread_roots:QWORD
EXTERN boom_vm_thread_bootstrap:PROC
EXTERN boom_provider_signal_open:PROC
EXTERN boom_provider_signal_close:PROC
EXTERN boom_provider_signal_pool:BYTE
EXTERN boom_client_workers_open:PROC
EXTERN boom_client_workers_close:PROC
EXTERN boom_provider_thread_registry:QWORD
EXTERN boom_provider_thread_bind:PROC
EXTERN boom_threads_detach:PROC
EXTERN boom_threads_destroy:PROC
EXTERN GetCurrentThreadId:PROC
IFDEF BOOM_INIT_CHECKS
EXTERN GetEnvironmentVariableA:PROC
ENDIF
EXTERN WriteFile:PROC
EXTERN CreateFileW:PROC
EXTERN CloseHandle:PROC
EXTERN ExitProcess:PROC

check_java MACRO
 cmp DWORD PTR [ctx],0
 jne java_error
 cmp QWORD PTR [ctx+16],0
 jne java_error
ENDM

.const
IFDEF BOOM_INIT_CHECKS
init_mode_name BYTE "BOOM_DIAGNOSTIC_ENTRY",0
ENDIF
@STRINGS@
report_name WORD @REPORT_NAME@,0
.data
ALIGN 8
report_file QWORD -1
ctx QWORD 4 DUP(0)
trace_ctx QWORD 4 DUP(0)
exception_ctx QWORD 4 DUP(0)
arg QWORD 0,0
argc64 QWORD @ARGC@
owner_tid DWORD 0
report_gate DWORD 0
; magic, version, stage, exit, terminal index, context kind/pc/id,
; pending exception present, phase 2 return code, thread flags, cleanup status
receipt DWORD 04D4F4F42h,5,10 DUP(0)
frames DWORD 512 DUP(0)
worker_stats DWORD 16 DUP(0)
exception_type DWORD 0,0
.code
PUBLIC boom_start
boom_start PROC FRAME
 sub rsp,56
 .allocstack 56
 .endprolog
 ; Each diagnostic owns a fresh working directory. Keep the binary receipt
 ; separate from Java System.out and System.err, even on an early stop.
 lea rcx,report_name
 mov edx,40000000h
 xor r8d,r8d
 xor r9d,r9d
 mov DWORD PTR [rsp+32],1 ; CREATE_NEW
 mov DWORD PTR [rsp+40],100h ; FILE_ATTRIBUTE_TEMPORARY
 mov QWORD PTR [rsp+48],0
 call CreateFileW
 cmp rax,-1
 jne report_ready
 mov ecx,95
 call ExitProcess
 int 3
report_ready:
 mov report_file,rax
 call GetCurrentThreadId
 mov owner_tid,eax
 mov ecx,@HEAP@
 call boom_heap_create
 test rax,rax
 jz host_error
 mov rcx,rax
 call boom_java_string_literals_bind_heap
 test eax,eax
 jz host_error

 mov DWORD PTR [receipt+8],17
 call boom_client_jimage_open
 test eax,eax
 jnz host_error
 mov DWORD PTR [receipt+8],18
 mov ecx,@HEAP@
 call boom_client_memory_open
 test eax,eax
 jnz host_error
 lea rax,boom_client_init_pool
 mov QWORD PTR [ctx+24],rax
@EARLY_INIT@
 ; Invoke the original ThreadGroup, AccessControlContext and Thread
 ; constructors before the system initializer asks for currentThread().
 mov DWORD PTR [receipt+8],14
 lea rcx,ctx
 lea rdx,boom_client_thread_pool
 call boom_vm_thread_bootstrap
 check_java
 test rax,rax
 jz host_error
 mov DWORD PTR [receipt+40],1
 mov DWORD PTR [receipt+8],15
 lea rcx,ctx
 mov rdx,QWORD PTR [boom_client_thread_roots+16]
 lea r8,boom_provider_signal_pool
 call boom_provider_signal_open
 check_java
 test rax,rax
 jz host_error
 or DWORD PTR [receipt+40],2
 mov DWORD PTR [receipt+8],16
 lea rcx,worker_stats
 call boom_client_workers_open
 test eax,eax
 jnz host_error

 mov DWORD PTR [receipt+8],1
 lea rcx,ctx
 lea rdx,arg
 call boom_m@PHASE1@
 check_java

 mov DWORD PTR [receipt+8],2
 ; initPhase2(false,false), using the two zero-initialized argument slots.
 lea rcx,ctx
 lea rdx,arg
 call boom_m@PHASE2@
 mov DWORD PTR [receipt+36],eax
 check_java
 test eax,eax
 jnz phase_error

 mov DWORD PTR [receipt+8],3
 lea rcx,ctx
 lea rdx,arg
 call boom_m@PHASE3@
 check_java

IFDEF BOOM_INIT_CHECKS
 ; The compiler launches independent processes from one verified image.
 ; Only M constructs arguments and calls Main.main.
 mov DWORD PTR [receipt+8],19
 lea rcx,init_mode_name
 lea rdx,[rsp+32]
 mov r8d,2
 call GetEnvironmentVariableA
 cmp eax,1
 jne host_error
 mov al,BYTE PTR [rsp+32]
 cmp al,'M'
 je build_main_args
@INIT_ROUTES@
 jmp host_error
check_initializer:
 cmp DWORD PTR [rcx+8],0
 jne host_error
 mov QWORD PTR [rsp+40],rcx
 lea rdx,ctx
 call boom_class_ensure32
 check_java
 test eax,eax
 jnz host_error
 mov rcx,QWORD PTR [rsp+40]
 cmp DWORD PTR [rcx+8],2
 jne host_error
 mov ecx,91
 jmp finish
build_main_args:
ENDIF
 mov DWORD PTR [receipt+8],4
 mov rcx,boom_heap_ptr
 lea rdx,argc64
 lea r8,boom_t@ARRAY@
 cmp QWORD PTR [boom_java_vm_properties_pool+32],r8
 jne host_error
 mov r9d,1
 lea rax,ctx
 mov QWORD PTR [rsp+32],rax
 call boom_typed_multi_new
 check_java
 test rax,rax
 jz host_error
 mov arg,rax
@COPIES@
 mov DWORD PTR [receipt+8],5
 lea rcx,ctx
 lea rdx,arg
 call boom_m@MAIN@
 check_java
 mov ecx,89
 jmp finish
phase_error:
 mov ecx,90
 jmp finish
java_error:
 mov ecx,87
 jmp finish
host_error:
 mov ecx,88
finish:
 xor edx,edx
 add rsp,56
 jmp write_report
boom_start ENDP
boom_unresolved PROC PRIVATE
 mov ecx,86
 mov edx,r10d
 jmp write_report
boom_unresolved ENDP
write_report PROC PRIVATE FRAME
 sub rsp,56
 .allocstack 56
 .endprolog
 ; The dispatcher can also encounter a terminal call. Save only the
 ; first cause, including when another stop occurs inside Thread.exit.
 xor eax,eax
 mov r8d,1
 lock cmpxchg report_gate,r8d
 jne secondary_stop
 mov DWORD PTR [receipt+12],ecx
 mov DWORD PTR [receipt+16],edx
 mov eax,DWORD PTR [ctx]
 mov DWORD PTR [receipt+20],eax
 mov eax,DWORD PTR [ctx+4]
 mov DWORD PTR [receipt+24],eax
 mov eax,DWORD PTR [ctx+8]
 mov DWORD PTR [receipt+28],eax
 cmp QWORD PTR [ctx+16],0
 setne BYTE PTR [receipt+32]
 ; Resolve only the identity of a thrown object. Do not invoke Java,
 ; consume the pending exception, or export the pointer or its contents.
 je report_trace
 cmp DWORD PTR [ctx],16
 jne report_trace
 mov rcx,QWORD PTR [boom_heap_ptr]
 test rcx,rcx
 jz report_trace
 mov rdx,QWORD PTR [ctx+16]
 call boom_heap_contains
 test eax,eax
 jz report_trace
 mov rcx,QWORD PTR [ctx+16]
 lea rdx,boom_runtime_type_map
 lea r8,exception_ctx
 call boom_runtime_row
 test rax,rax
 jz report_trace
 cmp DWORD PTR [rax+20],0
 jne report_trace
 mov eax,DWORD PTR [rax+16]
 mov DWORD PTR [exception_type+4],eax
 mov DWORD PTR [exception_type],1
report_trace:
 lea rcx,boom_trace_pool
 lea rdx,trace_ctx
 call boom_trace_head
 lea r10,frames
 mov r11d,128
walk:
 test rax,rax
 jz done
 cmp DWORD PTR [rax],04652414Dh
 jne done
 mov rcx,QWORD PTR [rax+16]
 test rcx,rcx
 jz done
 mov edx,DWORD PTR [rcx]
 mov DWORD PTR [r10],edx
 mov edx,DWORD PTR [rax+24]
 mov DWORD PTR [r10+4],edx
 mov edx,DWORD PTR [rcx+20]
 mov DWORD PTR [r10+8],edx
 mov DWORD PTR [r10+12],1
 add r10,16
 mov rax,QWORD PTR [rax+8]
 dec r11d
 jnz walk
done:
 ; Publish the completed stack before shutdown can invoke more Java code.
 mov eax,2
 xchg report_gate,eax
 call GetCurrentThreadId
 cmp eax,owner_tid
 jne foreign_stop
 test DWORD PTR [receipt+40],1
 jz close_native_memory
 ; A terminal tail jump bypasses ordinary Java epilogues. After copying
 ; the diagnostic stack, release each owner frame through the TLS API.
 ; Signal unbinding refuses a live trace, even after the worker has left.
 ; The receipt records at most 128 frames. Drain the full Java chain.
 mov DWORD PTR [rsp+32],@CALL_DEPTH@
drain_trace:
 lea rcx,boom_trace_pool
 lea rdx,trace_ctx
 call boom_trace_head
 cmp DWORD PTR [trace_ctx],0
 jne trace_error
 test rax,rax
 jz trace_empty
 cmp DWORD PTR [rsp+32],0
 je trace_error
 dec DWORD PTR [rsp+32]
 cmp DWORD PTR [rax],04652414Dh
 jne trace_error
 mov rdx,rax
 lea r8,ctx
 cmp QWORD PTR [rdx+32],r8
 jne trace_error
 lea rcx,boom_trace_pool
 call boom_trace_leave
 test eax,eax
 jnz trace_error
 jmp drain_trace
trace_error:
 mov DWORD PTR [receipt+44],5
 jmp submit
trace_empty:
 test DWORD PTR [receipt+40],2
 jz detach_owner
 cmp DWORD PTR [worker_stats],1
 jne close_dispatcher
 lea rcx,worker_stats
 call boom_client_workers_close
 test eax,eax
 jnz worker_error
close_dispatcher:
 xor eax,eax
 mov QWORD PTR [trace_ctx],rax
 mov QWORD PTR [trace_ctx+8],rax
 mov QWORD PTR [trace_ctx+16],rax
 mov QWORD PTR [trace_ctx+24],rax
 lea rcx,trace_ctx
 lea rdx,boom_provider_signal_pool
 call boom_provider_signal_close
 test eax,eax
 jnz close_error
 cmp DWORD PTR [trace_ctx],0
 jne close_error
 cmp QWORD PTR [trace_ctx+16],0
 jne close_error
 cmp DWORD PTR [boom_provider_signal_pool+8],4
 jne close_error
 ; Require one successful Java exit and the matching attach/detach pair.
 cmp QWORD PTR [boom_provider_signal_pool+200],1
 jne close_error
 cmp QWORD PTR [boom_provider_signal_pool+208],1
 jne close_error
 cmp QWORD PTR [boom_provider_signal_pool+216],1
 jne close_error
 or DWORD PTR [receipt+40],4
detach_owner:
 mov rcx,boom_provider_thread_registry
 mov QWORD PTR [rsp+40],rcx
 call boom_threads_detach
 test eax,eax
 jnz detach_error
 xor ecx,ecx
 call boom_provider_thread_bind
 test eax,eax
 jnz detach_error
 mov rcx,QWORD PTR [rsp+40]
 call boom_threads_destroy
 test eax,eax
 jnz detach_error
 or DWORD PTR [receipt+40],8
close_native_memory:
 ; No file users are left. Drain while the Java heap and native owners
 ; are still available, then shut down the counters and both memory owners.
 cmp DWORD PTR [receipt+8],0
 je close_memory
 cmp DWORD PTR [receipt+8],17
 je close_memory
 cmp DWORD PTR [receipt+8],18
 je close_memory
 ; Try both handle tables even if directory cleanup fails. The memory
 ; owner drains NIO attributes separately before releasing its buffers.
 call boom_windows_directory_drain
 test eax,eax
 jz close_random_access
 mov DWORD PTR [receipt+44],10
close_random_access:
 call boom_random_access_file_io_drain
 test eax,eax
 jz close_memory
 mov DWORD PTR [receipt+44],10
close_memory:
 call boom_client_memory_close
 test eax,eax
 jz close_module_image
 cmp DWORD PTR [receipt+44],10
 je close_file_memory_error
 mov DWORD PTR [receipt+44],8
 jmp close_module_image
close_file_memory_error:
 mov DWORD PTR [receipt+44],12
close_module_image:
 lea rcx,frames
 call boom_client_jimage_close
 test eax,eax
 jz close_network
 cmp DWORD PTR [receipt+44],0
 jne another_owner_failed
 mov DWORD PTR [receipt+44],7
 jmp close_network
another_owner_failed:
 ; Even codes 8, 10 and 12 also report module close failure when odd.
 inc DWORD PTR [receipt+44]
close_network:
 ; Retry deferred resolver frees after workers stop, before releasing Winsock.
 lea rcx,boom_inet_resolver_native_resources
 call boom_inet_resolver_drain_resources
 test eax,eax
 jz close_winsock
 or DWORD PTR [receipt+44],16
close_winsock:
 ; A cold network owner has no Winsock reference.
 lea rcx,boom_builtin_net_pool
 call boom_builtin_net_platform_close
 test eax,eax
 jz submit
 or DWORD PTR [receipt+44],16
 jmp submit
worker_error:
 mov DWORD PTR [receipt+44],6
 jmp submit
foreign_stop:
 ; A dispatcher or Java worker must never try to join itself.
 mov DWORD PTR [receipt+44],1
 jmp submit
close_error:
 mov DWORD PTR [receipt+44],2
 jmp submit
detach_error:
 mov DWORD PTR [receipt+44],3
 jmp submit
secondary_stop:
 pause
 cmp report_gate,1
 je secondary_stop
 mov eax,2
 mov ecx,3
 lock cmpxchg report_gate,ecx
 jne wait_exit
 mov DWORD PTR [receipt+44],4
 jmp emit_report
wait_exit:
 pause
 jmp wait_exit
submit:
 mov eax,2
 mov ecx,3
 lock cmpxchg report_gate,ecx
 jne wait_exit
emit_report:
 mov rcx,report_file
 lea rdx,receipt
 mov r8d,2168
 mov DWORD PTR [rsp+40],r8d
 lea r9,[rsp+48]
 mov QWORD PTR [rsp+32],0
 call WriteFile
 test eax,eax
 jz report_failed
 mov eax,DWORD PTR [rsp+48]
 cmp eax,DWORD PTR [rsp+40]
 jne report_failed
 mov rcx,report_file
 call CloseHandle
 test eax,eax
 jz report_failed
 mov ecx,DWORD PTR [receipt+12]
 call ExitProcess
 int 3
report_failed:
 mov ecx,95
 call ExitProcess
 int 3
write_report ENDP
