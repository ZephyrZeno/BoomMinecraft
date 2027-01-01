; One quiescent mark/sweep heap. Only MemoryImpl's synchronized Java
; getters publish the arrays. No static Java references live in this kernel.
.const
ALIGN 2
bean_heap_name WORD 66,111,111,109,32,72,101,97,112
bean_gc_name WORD 66,111,111,109,32,77,97,114,107,32,83,119,101,101,112
.code
PUBLIC boom_management_memory_service
boom_management_memory_service PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,80
 .allocstack 80
 .endprolog
 mov rbx,rcx
 mov edi,r9d
 test rbx,rbx
 jz bean_zero
 cmp DWORD PTR [rbx],0
 jne bean_zero
 cmp QWORD PTR [rbx+16],0
 jne bean_zero
 lea rax,boom_management_interface
 cmp r8,rax
 jne bean_bad
 cmp edi,1
 ja bean_bad
 cmp DWORD PTR [boom_management_epoch],2
 jne bean_unloaded
 cmp DWORD PTR [boom_management_library_module+28],1
 jne bean_unloaded
 cmp DWORD PTR [boom_management_library_module+12],0
 je bean_unloaded
 cmp QWORD PTR [boom_management_library_module+16],0
 je bean_unloaded
 cmp QWORD PTR [boom_management_library_module+48],rax
 jne bean_unloaded
 cmp QWORD PTR [boom_heap_ptr],0
 je bean_bad
 lea rdx,boom_java_platform_properties_pool
 lea r8,bean_heap_name
 mov r9d,LENGTHOF bean_heap_name
 test edi,edi
 jz bean_copy
 lea r8,bean_gc_name
 mov r9d,LENGTHOF bean_gc_name
bean_copy:
 call boom_java_property_copy
 cmp DWORD PTR [rbx],0
 jne bean_zero
 cmp QWORD PTR [rbx+16],0
 jne bean_zero
 test rax,rax
 jz bean_bad
 mov QWORD PTR [rsp+48],rax
 mov rcx,rbx
 lea rdx,[rsp+48]
 test edi,edi
 jnz bean_make_gc
 ; Frame8 packs longs in single slots. Heap pool, no threshold sensors.
 mov QWORD PTR [rsp+56],1
 mov QWORD PTR [rsp+64],-1
 mov QWORD PTR [rsp+72],-1
 call BEAN_POOL_FACTORY
 jmp bean_validate
bean_make_gc:
 ; The pinned JDK factory only consumes the name. Supply the collector
 ; name as the type argument as well.
 mov QWORD PTR [rsp+56],rax
 call BEAN_GC_FACTORY
bean_validate:
 cmp DWORD PTR [rbx],0
 jne bean_zero
 cmp QWORD PTR [rbx+16],0
 jne bean_zero
 test rax,rax
 jz bean_bad
 mov rsi,rax
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,rsi
 call boom_heap_contains
 test eax,eax
 jz bean_bad
 mov rcx,rsi
 lea rdx,boom_runtime_type_map
 lea r8,BEAN_POOL_TYPE
 lea rax,BEAN_MANAGER_TYPE
 test edi,edi
 cmovnz r8,rax
 mov r9,rbx
 call boom_runtime_instanceof
 cmp DWORD PTR [rbx],0
 jne bean_zero
 cmp QWORD PTR [rbx+16],0
 jne bean_zero
 cmp eax,1
 jne bean_bad
 ; The collector runs only at quiescent points. No Java callbacks occur
 ; between this allocation and the checked store.
 mov QWORD PTR [rsp+40],1
 mov QWORD PTR [rsp+32],rbx
 mov rcx,QWORD PTR [boom_heap_ptr]
 lea rdx,[rsp+40]
 lea r8,BEAN_POOL_ARRAY
 lea rax,BEAN_MANAGER_ARRAY
 test edi,edi
 cmovnz r8,rax
 mov r9d,1
 call boom_typed_multi_new
 cmp DWORD PTR [rbx],0
 jne bean_zero
 cmp QWORD PTR [rbx+16],0
 jne bean_zero
 test rax,rax
 jz bean_bad
 mov QWORD PTR [rax],rsi
 jmp bean_done
bean_unloaded:
 mov DWORD PTR [rbx],20
 jmp bean_zero
bean_bad:
 mov DWORD PTR [rbx],7
bean_zero:
 xor eax,eax
bean_done:
 add rsp,80
 pop rdi
 pop rsi
 pop rbx
 ret
boom_management_memory_service ENDP
