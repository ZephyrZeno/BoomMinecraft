; Controlled VM metadata/storage only; production static memory code is external.
option casemap:none
EXTERN boom_object_check:PROC
EXTERN boom_unsafe_static_find:PROC
.data
ALIGN 8
PUBLIC boom_java_unsafe_field_pool
boom_java_unsafe_field_pool BYTE 128 DUP(0)
PUBLIC boom_runtime_type_map
boom_runtime_type_map BYTE 48 DUP(0)
PUBLIC boom_heap_ptr
boom_heap_ptr QWORD 0
PUBLIC fixture_unsafe_bootstrap
fixture_unsafe_bootstrap BYTE 80 DUP(0)
PUBLIC fixture_instance_layout_pointer
fixture_instance_layout_pointer QWORD 0
PUBLIC fixture_unsafe_layout
fixture_unsafe_layout DWORD 04F424A43h,2
 QWORD 0
 DWORD 0,0
PUBLIC boom_probe_static_root_count
boom_probe_static_root_count QWORD 4
PUBLIC fixture_registered_root_spans
fixture_registered_root_spans QWORD OFFSET boom_probe_static_roots,4
PUBLIC fixture_registered_root_span_count
fixture_registered_root_span_count QWORD 1
PUBLIC boom_s2_0
boom_s2_0 QWORD 0
PUBLIC boom_s2_1
boom_s2_1 QWORD 0
PUBLIC boom_s2_2
boom_s2_2 QWORD 0
PUBLIC boom_s2_3
boom_s2_3 QWORD 0
PUBLIC boom_s2_4
boom_s2_4 QWORD 0
PUBLIC boom_s2_5
boom_s2_5 QWORD 0
PUBLIC boom_s2_6
boom_s2_6 QWORD 0
PUBLIC boom_s2_7
boom_s2_7 QWORD 0
.data?
ALIGN 8
PUBLIC boom_java_unsafe_field_page0
boom_java_unsafe_field_page0 BYTE 65536 DUP(?)
ALIGN 8
PUBLIC boom_probe_static_roots
PUBLIC boom_s2_8
boom_s2_8 LABEL QWORD
boom_probe_static_roots QWORD 4 DUP(?)
.code
PUBLIC fixture_register_runtime_roots
; Only the explicit test root span is written. Not Java object fields.
fixture_register_runtime_roots PROC
 mov QWORD PTR [boom_probe_static_roots+8],rcx
 mov QWORD PTR [boom_probe_static_roots+16],rdx
 ret
fixture_register_runtime_roots ENDP
PUBLIC fixture_instance_address
; Real ordinary instance address callback. No static flag is cleared.
fixture_instance_address PROC
 mov r8,rdx
 mov rdx,QWORD PTR [fixture_instance_layout_pointer]
 jmp boom_object_check
fixture_instance_address ENDP
PUBLIC fixture_find_static
; FieldID ECX, status DWORD* RDX -> actual production binding row/NULL.
fixture_find_static PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rdx
 call boom_unsafe_static_find
 mov DWORD PTR [rbx],edx
 add rsp,32
 pop rbx
 ret
fixture_find_static ENDP
END
