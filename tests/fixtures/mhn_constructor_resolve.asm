; Controlled normal-heap objects for native resolver tests.
; These are fixture constructors, not implementations of original Java Code.
option casemap:none
EXTERN boom_object_new:PROC
EXTERN boom_typed_multi_new:PROC
EXTERN boom_mhn_method_pool:BYTE
.data
ALIGN 8
PUBLIC fixture_method_type_layout
fixture_method_type_layout DWORD 04F424A43h,2
 QWORD 16
 DWORD 2,2
.code
PUBLIC fixture_new_symbolic_member
; argv {heap,holder,name,MethodType,resolution,flags}.
fixture_new_symbolic_member PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov rcx,QWORD PTR [rsi]
 lea rax,boom_mhn_method_pool
 mov rdx,QWORD PTR [rax+120]
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz fixture_symbolic_done
 mov rdx,QWORD PTR [rsi+8]
 mov QWORD PTR [rax],rdx
 mov rdx,QWORD PTR [rsi+16]
 mov QWORD PTR [rax+8],rdx
 mov rdx,QWORD PTR [rsi+24]
 mov QWORD PTR [rax+16],rdx
 mov rdx,QWORD PTR [rsi+32]
 mov QWORD PTR [rax+32],rdx
 mov edx,DWORD PTR [rsi+40]
 mov DWORD PTR [rax+40],edx
fixture_symbolic_done:
 add rsp,40
 pop rsi
 pop rbx
 ret
fixture_new_symbolic_member ENDP

PUBLIC fixture_new_method_type
; argv {heap,returnClass,parameterClassPointer,count,ClassArrayType}.
fixture_new_method_type PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,64
 .allocstack 64
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov rax,QWORD PTR [rsi+24]
 mov QWORD PTR [rsp+40],rax
 mov QWORD PTR [rsp+32],rbx
 mov rcx,QWORD PTR [rsi]
 lea rdx,[rsp+40]
 mov r8,QWORD PTR [rsi+32]
 mov r9d,1
 call boom_typed_multi_new
 test rax,rax
 jz fixture_method_type_done
 mov rdi,rax
 xor ecx,ecx
 mov rdx,QWORD PTR [rsi+16]
fixture_method_type_parameters:
 cmp rcx,QWORD PTR [rsi+24]
 jae fixture_method_type_allocate
 mov rax,QWORD PTR [rdx+rcx*8]
 mov QWORD PTR [rdi+rcx*8],rax
 inc ecx
 jmp fixture_method_type_parameters
fixture_method_type_allocate:
 ; No automatic collection runs in this explicit/quiescent fixture.
 mov rcx,QWORD PTR [rsi]
 lea rdx,fixture_method_type_layout
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz fixture_method_type_done
 mov rdx,QWORD PTR [rsi+8]
 mov QWORD PTR [rax],rdx
 mov QWORD PTR [rax+8],rdi
fixture_method_type_done:
 add rsp,64
 pop rdi
 pop rsi
 pop rbx
 ret
fixture_new_method_type ENDP

; Controlled fixture callbacks only. They do not execute original Java bodies.
option casemap:none
EXTERN boom_heap_ptr:QWORD
EXTERN boom_mhn_resolved_method_roots:BYTE
EXTERN boom_mhn_method_owner:BYTE
EXTERN boom_mhn_method_pool:BYTE
EXTERN boom_java_class_pool:BYTE
EXTERN fixture_rmn_initializations:DWORD
EXTERN fixture_callback_failure:DWORD
EXTERN fixture_rmn_layout:BYTE
EXTERN boom_heap_collect:PROC
EXTERN boom_heap_contains:PROC
EXTERN boom_object_new:PROC
EXTERN boom_mhn_method_owner_close:PROC
.data
ALIGN 8
PUBLIC fixture640_loader_layout
fixture640_loader_layout DWORD 04F424A43h,2
 QWORD 8
 DWORD 0,1
PUBLIC fixture640_gc_enabled
fixture640_gc_enabled DWORD 0
PUBLIC fixture640_gc_calls
fixture640_gc_calls DWORD 0
PUBLIC fixture640_gc_alive
fixture640_gc_alive DWORD 0
PUBLIC fixture640_gc_roots
fixture640_gc_roots DWORD 0
PUBLIC fixture640_gc_freed
fixture640_gc_freed QWORD 0
PUBLIC fixture640_watch
fixture640_watch QWORD 6 DUP(0)
PUBLIC fixture640_close_inside
fixture640_close_inside DWORD 0
PUBLIC fixture640_close_status
fixture640_close_status DWORD 0
PUBLIC fixture640_legacy_calls
fixture640_legacy_calls DWORD 0
PUBLIC fixture640_legacy_registration
fixture640_legacy_registration QWORD 0
.data?
ALIGN 8
fixture640_gc_snapshot QWORD 122000 DUP(?)
.code
PUBLIC fixture640_flags
fixture640_flags PROC
 mov DWORD PTR [rcx+40],edx
 ret
fixture640_flags ENDP
PUBLIC boom_mhn_invoke_basic_resolve_external
boom_mhn_invoke_basic_resolve_external PROC
 lock inc DWORD PTR [fixture640_legacy_calls]
 mov QWORD PTR [fixture640_legacy_registration],r8
 mov eax,064006400h
 ret
boom_mhn_invoke_basic_resolve_external ENDP
PUBLIC boom_mhn_resolve_external
boom_mhn_resolve_external PROC
 jmp boom_mhn_invoke_basic_resolve_external
boom_mhn_resolve_external ENDP
PUBLIC boom_mhn_member_vm_info_external
boom_mhn_member_vm_info_external PROC
 jmp boom_mhn_invoke_basic_resolve_external
boom_mhn_member_vm_info_external ENDP

; Only actual registered owner/JCLS/loader/module banks enter the collector.
; Watch values remain native diagnostics and are deliberately absent as roots.
PUBLIC fixture640_collect
fixture640_collect PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 push r12
 .pushreg r12
 push r13
 .pushreg r13
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,QWORD PTR [boom_heap_ptr]
 lea rdi,fixture640_gc_snapshot
 lea rsi,boom_mhn_resolved_method_roots
 mov ecx,8192
 rep movsq
 mov r12d,8192
 mov rsi,QWORD PTR [boom_java_class_pool+16]
 mov ecx,DWORD PTR [boom_java_class_pool+12]
 cmp ecx,111967
 ja fixture640_gc_bad
 add r12d,ecx
 rep movsq
 mov rsi,QWORD PTR [boom_java_class_pool+56]
 mov ecx,DWORD PTR [boom_java_class_pool+84]
 cmp ecx,3
 ja fixture640_gc_bad
 add r12d,ecx
 rep movsq
 mov rsi,QWORD PTR [boom_java_class_pool+64]
 mov ecx,DWORD PTR [boom_java_class_pool+88]
 cmp ecx,45
 ja fixture640_gc_bad
 add r12d,ecx
 rep movsq
 lea r10,boom_mhn_resolved_method_roots
 xor edx,edx
 xor eax,eax
fixture640_gc_count:
 cmp QWORD PTR [r10+rdx*8],0
 je fixture640_gc_count_next
 inc eax
fixture640_gc_count_next:
 inc edx
 cmp edx,8192
 jb fixture640_gc_count
 mov DWORD PTR [fixture640_gc_roots],eax
 mov rcx,rbx
 lea rdx,fixture640_gc_snapshot
 mov r8d,r12d
 call boom_heap_collect
 mov QWORD PTR [fixture640_gc_freed],rax
 inc DWORD PTR [fixture640_gc_calls]
 mov DWORD PTR [fixture640_gc_alive],0
 xor r12d,r12d
 lea r13,fixture640_watch
fixture640_gc_watch:
 mov rcx,rbx
 mov rdx,QWORD PTR [r13+r12*8]
 call boom_heap_contains
 test eax,eax
 jz fixture640_gc_watch_next
 mov eax,1
 mov ecx,r12d
 shl eax,cl
 or DWORD PTR [fixture640_gc_alive],eax
fixture640_gc_watch_next:
 inc r12d
 cmp r12d,6
 jb fixture640_gc_watch
 mov rax,QWORD PTR [fixture640_gc_freed]
 jmp fixture640_gc_done
fixture640_gc_bad:
 int 3
 xor eax,eax
fixture640_gc_done:
 add rsp,32
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
fixture640_collect ENDP

PUBLIC fixture640_initialize
fixture640_initialize PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 inc DWORD PTR [fixture_rmn_initializations]
 cmp DWORD PTR [fixture640_gc_enabled],0
 je fixture640_initialize_close
 call fixture640_collect
fixture640_initialize_close:
 cmp DWORD PTR [fixture640_close_inside],0
 je fixture640_initialize_status
 lea rcx,boom_mhn_method_owner
 call boom_mhn_method_owner_close
 mov DWORD PTR [fixture640_close_status],eax
fixture640_initialize_status:
 mov eax,DWORD PTR [fixture_callback_failure]
 test eax,eax
 jz fixture640_initialize_done
 mov DWORD PTR [rbx],eax
fixture640_initialize_done:
 xor eax,eax
 add rsp,32
 pop rbx
 ret
fixture640_initialize ENDP

PUBLIC fixture640_exhaust
fixture640_exhaust PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
fixture640_exhaust_loop:
 mov rcx,QWORD PTR [boom_heap_ptr]
 lea rdx,fixture_rmn_layout
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jnz fixture640_exhaust_loop
 add rsp,32
 pop rbx
 ret
fixture640_exhaust ENDP

END
