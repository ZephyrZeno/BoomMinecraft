; Isolate the real Frame8 provider and its VM capability/activation words.
; The test heap accepts one receiver and checks the layout and context.
.data
ALIGN 8
ctx DWORD 8 DUP(0)
MGMT_LAYOUT QWORD 0
boom_heap_ptr QWORD 1
boom_java_platform_properties_pool QWORD 0
boom_builtin_module_pool QWORD 0
boom_management_library_module QWORD 8 DUP(0)
receiver QWORD 0
argv QWORD OFFSET receiver
.code
boom_vm_current_time_millis:
boom_vm_nano_time:
boom_processor_count:
boom_builtin_module_check:
boom_java_property_copy:
 ud2
boom_heap_contains:
 cmp rcx,1
 jne monitor_bad
 lea rax,receiver
 cmp rdx,rax
 sete al
 movzx eax,al
 ret
boom_object_check:
 lea rax,receiver
 cmp rcx,rax
 jne monitor_bad
 lea r10,MGMT_LAYOUT
 cmp rdx,r10
 jne monitor_bad
 lea r10,ctx
 cmp r8,r10
 jne monitor_bad
 ret
monitor_bad:
 ud2

query_monitor PROC
 lea rcx,ctx
 lea rdx,argv
 lea r8,boom_management_interface
 jmp boom_management_service
query_monitor ENDP

verify_thread_monitors PROC
 sub rsp,40
 mov DWORD PTR [boom_management_epoch],2
 mov r9d,8
 call query_monitor
 cmp DWORD PTR [ctx],20
 jne failed
 mov DWORD PTR [boom_management_library_module+12],1
 mov QWORD PTR [boom_management_library_module+16],1
 mov DWORD PTR [boom_management_library_module+28],1
@CASES@
 mov DWORD PTR [ctx],0
 mov r9d,10
 call query_monitor
 cmp DWORD PTR [ctx],7
 jne failed
 mov DWORD PTR [ctx],0
 mov QWORD PTR [argv],0
 mov r9d,8
 call query_monitor
 cmp DWORD PTR [ctx],4
 jne failed
 mov DWORD PTR [ctx],0
 mov QWORD PTR [argv],1
 mov r9d,9
 call query_monitor
 cmp DWORD PTR [ctx],7
 jne failed
 mov DWORD PTR [ctx],0
 mov QWORD PTR [ctx+16],1
 mov r9d,7
 call query_monitor
 test rax,rax
 jnz failed
 cmp DWORD PTR [ctx],0
 jne failed
 cmp QWORD PTR [ctx+16],1
 jne failed
 mov DWORD PTR [ctx],11
 mov r9d,7
 call query_monitor
 cmp DWORD PTR [ctx],11
 jne failed
 xor eax,eax
 jmp done
failed:
 mov eax,1
done:
 add rsp,40
 ret
verify_thread_monitors ENDP
END
