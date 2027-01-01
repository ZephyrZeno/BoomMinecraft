; Internal Win64 management provider for the assembly VM. This is not a JNI
; function table. All public Java entries use the original Frame8 adapters.
EXTERN boom_vm_current_time_millis:PROC
EXTERN boom_vm_nano_time:PROC
EXTERN boom_processor_count:PROC
EXTERN GetCurrentProcessId:PROC

.const
ALIGN 8
PUBLIC boom_management_interface
; magic, internal ABI, management version, supported optional facilities.
; No optional monitor or instrumentation capability is advertised.
boom_management_interface DWORD 0544D474Dh,1,020040000h,0
 QWORD OFFSET mgmt_version,OFFSET mgmt_init_optional,OFFSET mgmt_pid
 QWORD OFFSET mgmt_vm_args,OFFSET mgmt_start_time,OFFSET mgmt_uptime
 QWORD OFFSET boom_processor_count
 QWORD OFFSET mgmt_contention_enabled,OFFSET mgmt_cpu_enabled,OFFSET mgmt_allocated_enabled
.data
ALIGN 8
PUBLIC boom_management_epoch
; Startup anchor belongs to the VM. Library unload/reload must not restart it.
; 0 cold, 1 initializing, 2 ready. The following DWORD is the VM option count.
boom_management_epoch DWORD 0,0
 QWORD 0,0
; Active instrumentation belongs to the VM, not to the Java receiver.
; Bits follow the capability word in boom_management_interface. No thread
; monitors are enabled on startup. Module load/unload leaves this word alone.
mgmt_enabled DWORD 0
.code

; Invoked once by the main image owner, before any Java code runs.
PUBLIC boom_management_start
boom_management_start PROC FRAME
 sub rsp,72
 .allocstack 72
 .endprolog
 xor eax,eax
 mov edx,1
 lock cmpxchg DWORD PTR [boom_management_epoch],edx
 jz mgs_first
 cmp eax,2
 je mgs_ready
 mov eax,170
 jmp mgs_done
mgs_first:
 xor eax,eax
 mov QWORD PTR [rsp+32],rax
 mov QWORD PTR [rsp+40],rax
 mov QWORD PTR [rsp+48],rax
 mov QWORD PTR [rsp+56],rax
 lea rcx,[rsp+32]
 call boom_vm_nano_time
 cmp DWORD PTR [rsp+32],0
 jne mgs_error
 mov QWORD PTR [boom_management_epoch+16],rax
 call boom_vm_current_time_millis
 mov QWORD PTR [boom_management_epoch+8],rax
 mov eax,2
 xchg DWORD PTR [boom_management_epoch],eax
mgs_ready:
 xor eax,eax
 jmp mgs_done
mgs_error:
 xor eax,eax
 xchg DWORD PTR [boom_management_epoch],eax
 mov eax,31
mgs_done:
 add rsp,72
 ret
boom_management_start ENDP

; A module may be published only from a registered VM thread with a live
; startup epoch and the versioned interface wired to this image.
PUBLIC boom_management_on_load
boom_management_on_load PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 lea rax,boom_management_library_module
 cmp rdx,rax
 jne mgl_bad
 lea rax,boom_management_interface
 cmp QWORD PTR [rdx+48],rax
 jne mgl_bad
 cmp DWORD PTR [rax],0544D474Dh
 jne mgl_bad
 cmp DWORD PTR [rax+4],1
 jne mgl_bad
 cmp DWORD PTR [rax+8],020040000h
 jne mgl_bad
 cmp DWORD PTR [boom_management_epoch],2
 jne mgl_bad
 lea rdx,boom_builtin_module_pool
 mov r8d,00010002h
 call boom_builtin_module_check
 test eax,eax
 jnz mgl_bad
 mov eax,00010008h
 jmp mgl_done
mgl_bad:
 cmp DWORD PTR [rbx],0
 jne mgl_zero
 mov DWORD PTR [rbx],20
mgl_zero:
 xor eax,eax
mgl_done:
 add rsp,32
 pop rbx
 ret
boom_management_on_load ENDP

; lib_close_module owns the pin. There are no module-local heap roots.
mgmt_on_close PROC PRIVATE
 xor eax,eax
 ret
mgmt_on_close ENDP

PUBLIC boom_management_service
boom_management_service PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov edi,r9d
 test rbx,rbx
 jz mgv_zero
 cmp DWORD PTR [rbx],0
 jne mgv_zero
 cmp QWORD PTR [rbx+16],0
 jne mgv_zero
 lea rax,boom_management_interface
 cmp r8,rax
 jne mgv_bad
 cmp edi,9
 ja mgv_bad
 cmp DWORD PTR [boom_management_epoch],2
 jne mgv_unloaded
 cmp DWORD PTR [boom_management_library_module+28],1
 jne mgv_unloaded
 cmp DWORD PTR [boom_management_library_module+12],0
 je mgv_unloaded
 cmp QWORD PTR [boom_management_library_module+16],0
 je mgv_unloaded
 cmp edi,2
 jb mgv_dispatch
 ; Instance natives require the original VMManagementImpl receiver.
 test rsi,rsi
 jz mgv_bad
 mov rsi,QWORD PTR [rsi]
 test rsi,rsi
 jz mgv_null
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,rsi
 call boom_heap_contains
 test eax,eax
 jz mgv_bad
 mov rcx,rsi
 lea rdx,MGMT_LAYOUT
 mov r8,rbx
 call boom_object_check
 test rax,rax
 jz mgv_zero
mgv_dispatch:
 mov rcx,rbx
 lea rax,boom_management_interface
 call QWORD PTR [rax+rdi*8+16]
 jmp mgv_done
mgv_null:
 mov DWORD PTR [rbx],4
 jmp mgv_zero
mgv_unloaded:
 mov DWORD PTR [rbx],20
 jmp mgv_zero
mgv_bad:
 mov DWORD PTR [rbx],7
mgv_zero:
 xor eax,eax
mgv_done:
 add rsp,32
 pop rdi
 pop rsi
 pop rbx
 ret
boom_management_service ENDP

; Return a fresh java.lang.String for the supported major.minor version.
mgmt_version PROC PRIVATE FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 mov eax,DWORD PTR [boom_management_interface+8]
 movzx edx,ah
 shr eax,16
 and eax,0fffh
 add eax,48
 add edx,48
 mov WORD PTR [rsp+32],ax
 mov WORD PTR [rsp+34],46
 mov WORD PTR [rsp+36],dx
 lea rdx,boom_java_platform_properties_pool
 lea r8,[rsp+32]
 mov r9d,3
 call boom_java_property_copy
 add rsp,40
 ret
mgmt_version ENDP

mgmt_init_optional PROC PRIVATE
 mov eax,DWORD PTR [boom_management_interface+12]
 ; MGMT_OPTIONAL_STORES
 xor eax,eax
 ret
mgmt_init_optional ENDP

; Check the enabled state separately from support. Either current-thread
; or other-thread CPU accounting can enable the shared CPU-time query.
mgmt_contention_enabled PROC PRIVATE
 mov edx,02h
 jmp mgmt_monitor_enabled
mgmt_contention_enabled ENDP
mgmt_cpu_enabled PROC PRIVATE
 mov edx,0Ch
 jmp mgmt_monitor_enabled
mgmt_cpu_enabled ENDP
mgmt_allocated_enabled PROC PRIVATE
 mov edx,40h
 jmp mgmt_monitor_enabled
mgmt_allocated_enabled ENDP
mgmt_monitor_enabled PROC PRIVATE
 and edx,DWORD PTR [mgmt_enabled]
 mov eax,DWORD PTR [boom_management_interface+12]
 not eax
 test eax,edx
 jnz mgmt_inconsistent
 xor eax,eax
 test edx,edx
 setnz al
 ret
mgmt_inconsistent:
 ; A broken provider must not report an unsupported monitor as active.
 mov DWORD PTR [rcx],20
 xor eax,eax
 ret
mgmt_monitor_enabled ENDP

mgmt_pid PROC PRIVATE
 jmp GetCurrentProcessId
mgmt_pid ENDP

; The native launch has no JVM options. Application arguments such as
; nogui are separate. The original Java wrapper converts null to emptyList.
mgmt_vm_args PROC PRIVATE
 cmp DWORD PTR [boom_management_epoch+4],0
 je mga_empty
 mov DWORD PTR [rcx],20
mga_empty:
 xor eax,eax
 ret
mgmt_vm_args ENDP

mgmt_start_time PROC PRIVATE
 mov rax,QWORD PTR [boom_management_epoch+8]
 ret
mgmt_start_time ENDP

mgmt_uptime PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 call boom_vm_nano_time
 cmp DWORD PTR [rbx],0
 jne mgu_error
 sub rax,QWORD PTR [boom_management_epoch+16]
 js mgu_invalid
 xor edx,edx
 mov r8d,1000000
 div r8
 jmp mgu_done
mgu_invalid:
 mov DWORD PTR [rbx],7
mgu_error:
 xor eax,eax
mgu_done:
 add rsp,32
 pop rbx
 ret
mgmt_uptime ENDP
