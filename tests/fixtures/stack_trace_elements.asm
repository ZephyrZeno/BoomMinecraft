; Controlled object shapes and callbacks only; all allocations/String/interning
; and the production STE service execute their actual assembly implementations.
option casemap:none
.data
ALIGN 8
PUBLIC boom_java_class_pool
boom_java_class_pool BYTE 144 DUP(0)
PUBLIC boom_provider_access_pool
boom_provider_access_pool BYTE 192 DUP(0)
PUBLIC boom_class_protection_domain_pool
boom_class_protection_domain_pool BYTE 64 DUP(0)
PUBLIC boom_stack_trace_elements_pool
boom_stack_trace_elements_pool BYTE 96 DUP(0)
PUBLIC boom_java_string_intern_pool
boom_java_string_intern_pool BYTE 96 DUP(0)
PUBLIC fixture_string_pool
fixture_string_pool BYTE 80 DUP(0)
PUBLIC fixture_copy_pool
fixture_copy_pool BYTE 112 DUP(0)
PUBLIC fixture_callback_kind
fixture_callback_kind DWORD 0
.const
ALIGN 8
PUBLIC fixture_module_layout
fixture_module_layout DWORD 04F424A43h,2
 QWORD 16
 DWORD 2,2
PUBLIC fixture_descriptor_layout
fixture_descriptor_layout DWORD 04F424A43h,2
 QWORD 16
 DWORD 2,2
PUBLIC fixture_version_layout
fixture_version_layout DWORD 04F424A43h,2
 QWORD 8
 DWORD 1,1
.code
PUBLIC fixture_class_name
fixture_class_name PROC
 mov eax,DWORD PTR [fixture_callback_kind]
 test eax,eax
 jnz fixture_class_failed
 mov rax,QWORD PTR [rdx]
 mov rax,QWORD PTR [rax+16]
 ret
fixture_class_failed:
 mov DWORD PTR [rcx],eax
 xor eax,eax
 ret
fixture_class_name ENDP
PUBLIC fixture_loader_name
fixture_loader_name PROC
 mov rax,QWORD PTR [rdx]
 mov rax,QWORD PTR [rax]
 ret
fixture_loader_name ENDP
; Test-only managed field initialization remains assembly.
PUBLIC fixture_reference_fields
fixture_reference_fields PROC
 mov rax,QWORD PTR [rdx]
 mov r8,QWORD PTR [rdx+8]
 mov QWORD PTR [rax],r8
 mov r8,QWORD PTR [rdx+16]
 mov QWORD PTR [rax+8],r8
 ret
fixture_reference_fields ENDP
PUBLIC fixture_reference_one
fixture_reference_one PROC
 mov rax,QWORD PTR [rdx]
 mov r8,QWORD PTR [rdx+8]
 mov QWORD PTR [rax],r8
 ret
fixture_reference_one ENDP
PUBLIC fixture_array_element
fixture_array_element PROC
 mov rax,QWORD PTR [rdx]
 mov r8,QWORD PTR [rdx+8]
 mov r9,QWORD PTR [rdx+16]
 mov QWORD PTR [rax+r8*8],r9
 ret
fixture_array_element ENDP
PUBLIC fixture_class_fields
fixture_class_fields PROC
 mov rax,QWORD PTR [rdx]
 mov r8,QWORD PTR [rdx+8]
 mov QWORD PTR [rax],r8
 mov r8,QWORD PTR [rdx+16]
 mov QWORD PTR [rax+8],r8
 mov r8,QWORD PTR [rdx+24]
 mov QWORD PTR [rax+16],r8
 ret
fixture_class_fields ENDP
END
