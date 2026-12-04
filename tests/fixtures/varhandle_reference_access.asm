; Controlled callbacks for the reference access dispatcher. Production Java
; mode bodies are verified separately in the actual original-entry graph.
option casemap:none
.data
ALIGN 8
PUBLIC boom_java_class_pool
boom_java_class_pool BYTE 144 DUP(0)
PUBLIC boom_provider_access_pool
boom_provider_access_pool BYTE 192 DUP(0)
PUBLIC boom_class_protection_domain_pool
boom_class_protection_domain_pool BYTE 64 DUP(0)
PUBLIC fixture_access_pool
fixture_access_pool BYTE 160 DUP(0)
PUBLIC fixture_wmt_class
fixture_wmt_class DWORD 0434C4153h,2,2,0
 QWORD 0
 DWORD 11,0
 QWORD 0,0,0,OFFSET fixture_cause
PUBLIC fixture_callback_kind
fixture_callback_kind DWORD 0
.const
ALIGN 8
PUBLIC fixture_vh_layout
fixture_vh_layout DWORD 04F424A43h,2
 QWORD 33
 DWORD 2,5
PUBLIC fixture_readonly_layout
fixture_readonly_layout DWORD 04F424A43h,2
 QWORD 33
 DWORD 2,5
PUBLIC fixture_bean_layout
fixture_bean_layout DWORD 04F424A43h,2
 QWORD 8
 DWORD 1,1
PUBLIC fixture_value_layout
fixture_value_layout DWORD 04F424A43h,2
 QWORD 0
 DWORD 0,0
PUBLIC fixture_wmt_layout
fixture_wmt_layout DWORD 04F424A43h,2
 QWORD 8
 DWORD 1,1
.data?
fixture_cause QWORD ?
.code
PUBLIC fixture_exact_address
fixture_exact_address PROC
 lea rax,[rcx+32]
 ret
fixture_exact_address ENDP
PUBLIC fixture_receiver_address
fixture_receiver_address PROC
 mov rax,rcx
 ret
fixture_receiver_address ENDP
PUBLIC fixture_field_address
fixture_field_address PROC
 lea rax,[rcx+8]
 ret
fixture_field_address ENDP
PUBLIC fixture_get
fixture_get PROC
 mov eax,DWORD PTR [fixture_callback_kind]
 test eax,eax
 jnz fixture_get_failed
 mov rax,QWORD PTR [rdx+8]
 mov rax,QWORD PTR [rax]
 ret
fixture_get_failed:
 mov DWORD PTR [rcx],eax
 xor eax,eax
 ret
fixture_get ENDP
PUBLIC fixture_set
fixture_set PROC
 mov eax,DWORD PTR [fixture_callback_kind]
 test eax,eax
 jnz fixture_set_failed
 mov rax,QWORD PTR [rdx+8]
 mov r8,QWORD PTR [rdx+16]
 mov QWORD PTR [rax],r8
 xor eax,eax
 ret
fixture_set_failed:
 mov DWORD PTR [rcx],eax
 xor eax,eax
 ret
fixture_set ENDP
PUBLIC fixture_set_volatile
fixture_set_volatile PROC
 mov rax,QWORD PTR [rdx+8]
 mov r8,QWORD PTR [rdx+16]
 xchg QWORD PTR [rax],r8
 xor eax,eax
 ret
fixture_set_volatile ENDP
PUBLIC fixture_wmt_constructor
fixture_wmt_constructor PROC
 xor eax,eax
 ret
fixture_wmt_constructor ENDP
PUBLIC fixture_prepare_handle
fixture_prepare_handle PROC
 mov rax,QWORD PTR [rdx]
 mov r8,QWORD PTR [rdx+8]
 mov QWORD PTR [rax],r8
 mov r8,QWORD PTR [rdx+16]
 mov QWORD PTR [rax+8],r8
 mov r8d,DWORD PTR [rdx+24]
 mov BYTE PTR [rax+32],r8b
 ret
fixture_prepare_handle ENDP
END
