; Type identities for the two MXBean interfaces, implementations and arrays.
.const
ALIGN 8
BEAN_POOL_TYPE DWORD 054595045h,1,2,0
 QWORD 0,0,0
BEAN_MANAGER_TYPE DWORD 054595045h,1,2,0
 QWORD 0,0,0
pool_parents QWORD OFFSET BEAN_POOL_TYPE
manager_parents QWORD OFFSET BEAN_MANAGER_TYPE
pool_impl DWORD 054595045h,1,1,0
 QWORD 0,OFFSET pool_parents,1
collector_impl DWORD 054595045h,1,1,0
 QWORD 0,OFFSET manager_parents,1
BEAN_POOL_ARRAY DWORD 054595045h,1,3,0
 QWORD OFFSET BEAN_POOL_TYPE,0,0
BEAN_MANAGER_ARRAY DWORD 054595045h,1,3,0
 QWORD OFFSET BEAN_MANAGER_TYPE,0,0
bean_rows QWORD 301,OFFSET pool_impl
 DWORD 0,0
 QWORD 8,0
 QWORD 302,OFFSET collector_impl
 DWORD 1,0
 QWORD 8,0
boom_runtime_type_map DWORD 052545950h,1,2,2
 QWORD OFFSET bean_rows

.data
ALIGN 8
ctx QWORD 4 DUP(0)
roots QWORD 0,0
boom_heap_ptr QWORD 0
boom_java_platform_properties_pool QWORD 0
boom_management_interface QWORD 0
boom_management_library_module QWORD 8 DUP(0)
boom_management_epoch DWORD 2
failure DWORD 0
factory_calls DWORD 0
.code
boom_mirror_load:
boom_mirror_typeid:
boom_runtime_lookup_indexed:
fixture_invalid:
 ud2

; Only the String constructor and Java factory callbacks are substituted.
boom_java_property_copy PROC
 lea rax,ctx
 cmp rcx,rax
 jne fixture_invalid
 lea rax,boom_java_platform_properties_pool
 cmp rdx,rax
 jne fixture_invalid
 cmp DWORD PTR [failure],1
 jne copy_ok
 mov DWORD PTR [rcx],3
copy_ok:
 lea rax,bean_heap_name
 cmp r8,rax
 jne check_gc_name
 cmp r9d,9
 jne fixture_invalid
 ret
check_gc_name:
 lea rax,bean_gc_name
 cmp r8,rax
 jne fixture_invalid
 cmp r9d,15
 jne fixture_invalid
 ret
boom_java_property_copy ENDP

BEAN_POOL_FACTORY PROC
 lea rax,bean_heap_name
 cmp QWORD PTR [rdx],rax
 jne fixture_invalid
 cmp QWORD PTR [rdx+8],1
 jne fixture_invalid
 cmp QWORD PTR [rdx+16],-1
 jne fixture_invalid
 cmp QWORD PTR [rdx+24],-1
 jne fixture_invalid
 mov r9d,301
 jmp construct
BEAN_POOL_FACTORY ENDP
BEAN_GC_FACTORY PROC
 lea rax,bean_gc_name
 cmp QWORD PTR [rdx],rax
 jne fixture_invalid
 cmp QWORD PTR [rdx+8],rax
 jne fixture_invalid
 mov r9d,302
 jmp construct
BEAN_GC_FACTORY ENDP
construct PROC
 lea rax,ctx
 cmp rcx,rax
 jne fixture_invalid
 inc DWORD PTR [factory_calls]
 cmp DWORD PTR [failure],2
 jne factory_value
 mov QWORD PTR [rcx+16],17
 ret
factory_value:
 cmp DWORD PTR [failure],3
 jne factory_cast
 xor eax,eax
 ret
factory_cast:
 cmp DWORD PTR [failure],4
 jne factory_alloc
 mov r9d,301
factory_alloc:
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov edx,8
 xor r8d,r8d
 jmp boom_heap_alloc
construct ENDP

query_beans PROC
 lea rcx,ctx
 xor edx,edx
 lea r8,boom_management_interface
 jmp boom_management_memory_service
query_beans ENDP

verify_memory_beans PROC
 push rbx
 sub rsp,32
 mov ecx,4096
 call boom_heap_create
 test rax,rax
 jz failed
 mov rbx,rax
 mov QWORD PTR [boom_heap_ptr],rax
 xor r9d,r9d
 call query_beans
 cmp DWORD PTR [ctx],20
 jne failed
 mov DWORD PTR [ctx],0
 mov DWORD PTR [boom_management_library_module+28],1
 mov DWORD PTR [boom_management_library_module+12],1
 mov QWORD PTR [boom_management_library_module+16],1
 mov r9d,1
 call query_beans
 cmp DWORD PTR [ctx],20
 jne failed
 mov DWORD PTR [ctx],0
 lea rax,boom_management_interface
 mov QWORD PTR [boom_management_library_module+48],rax
 mov r9d,2
 call query_beans
 cmp DWORD PTR [ctx],7
 jne failed
 mov DWORD PTR [ctx],0
 mov DWORD PTR [failure],1
 xor r9d,r9d
 call query_beans
 cmp DWORD PTR [ctx],3
 jne failed
 cmp DWORD PTR [factory_calls],0
 jne failed
 mov DWORD PTR [ctx],0
 mov DWORD PTR [failure],2
 mov r9d,1
 call query_beans
 test rax,rax
 jnz failed
 cmp QWORD PTR [ctx+16],17
 jne failed
 mov r9d,1
 call query_beans
 cmp DWORD PTR [factory_calls],1
 jne failed
 cmp DWORD PTR [ctx],0
 jne failed
 mov QWORD PTR [ctx+16],0
 mov DWORD PTR [failure],3
 mov r9d,1
 call query_beans
 cmp DWORD PTR [ctx],7
 jne failed
 mov DWORD PTR [ctx],0
 mov DWORD PTR [failure],4
 mov r9d,1
 call query_beans
 test rax,rax
 jnz failed
 cmp DWORD PTR [ctx],7
 jne failed
 ; The wrong-class factory created one unreachable object and no array.
 cmp QWORD PTR [rbx+56],1
 jne failed
 mov DWORD PTR [ctx],0
 mov DWORD PTR [failure],0
 xor r9d,r9d
 call query_beans
 test rax,rax
 jz failed
 mov QWORD PTR [roots],rax
 lea rdx,BEAN_POOL_ARRAY
 cmp QWORD PTR [rax-8],rdx
 jne failed
 cmp DWORD PTR [rax-20],1
 jne failed
 mov rdx,QWORD PTR [rax]
 cmp QWORD PTR [rdx-8],301
 jne failed
 mov r9d,1
 call query_beans
 test rax,rax
 jz failed
 mov QWORD PTR [roots+8],rax
 lea rdx,BEAN_MANAGER_ARRAY
 cmp QWORD PTR [rax-8],rdx
 jne failed
 cmp DWORD PTR [rax-20],1
 jne failed
 mov rdx,QWORD PTR [rax]
 cmp QWORD PTR [rdx-8],302
 jne failed
 cmp DWORD PTR [ctx],0
 jne failed
 mov rcx,rbx
 lea rdx,roots
 mov r8d,2
 call boom_heap_collect
 cmp rax,1
 jne failed
 cmp QWORD PTR [rbx+56],4
 jne failed
 ; Drop both roots and reclaim both arrays and their contents.
 mov rcx,rbx
 xor edx,edx
 xor r8d,r8d
 call boom_heap_collect
 cmp rax,4
 jne failed
 cmp QWORD PTR [rbx+56],0
 jne failed
 ; Leave room for exactly one bean but not its array.
 mov rcx,rbx
 mov edx,3888
 xor r8d,r8d
 mov r9d,301
 call boom_heap_alloc
 test rax,rax
 jz failed
 mov r9d,1
 call query_beans
 test rax,rax
 jnz failed
 cmp DWORD PTR [ctx],3
 jne failed
 mov rcx,rbx
 call boom_heap_destroy
 test eax,eax
 jz failed
 xor eax,eax
 jmp finished
failed:
 mov eax,1
finished:
 add rsp,32
 pop rbx
 ret
verify_memory_beans ENDP
END
