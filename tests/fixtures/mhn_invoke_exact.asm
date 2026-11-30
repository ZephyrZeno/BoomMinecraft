; Real normal heap allocations with controlled metadata and original field offsets.
option casemap:none
EXTERN boom_object_new:PROC
EXTERN boom_object_check:PROC
EXTERN boom_typed_multi_new:PROC
.data
ALIGN 8
PUBLIC boom_mhn_invoke_exact_pool
boom_mhn_invoke_exact_pool BYTE 160 DUP(0)
PUBLIC fixture_exact_field_reads
fixture_exact_field_reads DWORD 5 DUP(0)
PUBLIC fixture_exact_MH_layout
fixture_exact_MH_layout DWORD 04F424A43h,2
 QWORD 34
 DWORD 4,6
PUBLIC fixture_exact_LF_layout
fixture_exact_LF_layout DWORD 04F424A43h,2
 QWORD 54
 DWORD 5,10
PUBLIC fixture_method_type_layout
fixture_method_type_layout DWORD 04F424A43h,2
 QWORD 48
 DWORD 6,6
PUBLIC fixture_exact_field_maps
fixture_exact_field_maps QWORD OFFSET fixture_exact_map_type,OFFSET fixture_exact_map_form
 QWORD OFFSET fixture_exact_map_vmentry,OFFSET fixture_exact_map_rtype,OFFSET fixture_exact_map_ptypes
.code
; (ctx, {heap,layout,offsets,values,count})->normal oop. Fixture ASM alone writes fields.
PUBLIC fixture_exact_new_object
fixture_exact_new_object PROC FRAME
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
 mov rdx,QWORD PTR [rsi+8]
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz fixture_exact_new_done
 xor ecx,ecx
 mov r8,QWORD PTR [rsi+16]
 mov r9,QWORD PTR [rsi+24]
fixture_exact_new_fields:
 cmp rcx,QWORD PTR [rsi+32]
 jae fixture_exact_new_done
 mov edx,DWORD PTR [r8+rcx*4]
 mov r10,QWORD PTR [r9+rcx*8]
 mov QWORD PTR [rax+rdx],r10
 inc ecx
 jmp fixture_exact_new_fields
fixture_exact_new_done:
 add rsp,40
 pop rsi
 pop rbx
 ret
fixture_exact_new_object ENDP

fixture_exact_map_type PROC
 inc DWORD PTR [fixture_exact_field_reads]
 xor r9d,r9d
 lea r8,fixture_exact_MH_layout
 jmp fixture_exact_field
fixture_exact_map_type ENDP
fixture_exact_map_form PROC
 inc DWORD PTR [fixture_exact_field_reads+4]
 mov r9d,8
 lea r8,fixture_exact_MH_layout
 jmp fixture_exact_field
fixture_exact_map_form ENDP
fixture_exact_map_vmentry PROC
 inc DWORD PTR [fixture_exact_field_reads+8]
 mov r9d,24
 lea r8,fixture_exact_LF_layout
 jmp fixture_exact_field
fixture_exact_map_vmentry ENDP
fixture_exact_map_rtype PROC
 inc DWORD PTR [fixture_exact_field_reads+12]
 xor r9d,r9d
 lea r8,fixture_method_type_layout
 jmp fixture_exact_field
fixture_exact_map_rtype ENDP
fixture_exact_map_ptypes PROC
 inc DWORD PTR [fixture_exact_field_reads+16]
 mov r9d,8
 lea r8,fixture_method_type_layout
 jmp fixture_exact_field
fixture_exact_map_ptypes ENDP
fixture_exact_field PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov ebx,r9d
 mov r9,rdx
 mov rdx,r8
 mov r8,r9
 call boom_object_check
 test rax,rax
 jz fixture_exact_field_done
 add rax,rbx
fixture_exact_field_done:
 add rsp,32
 pop rbx
 ret
fixture_exact_field ENDP

PUBLIC fixture_new_method_type
; Original generic test constructor, using the actual 48B/6ref MethodType layout.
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
END
