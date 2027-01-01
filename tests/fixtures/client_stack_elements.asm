; Test-only Method64 expansion and real backtrace decode. The fixture
; substitutes object, mirror and String services with static test storage.
EXTERN ExitProcess:PROC
STE_COMPACT EQU 1
STE_METHOD_CAPACITY EQU 5
SW_ROW_COUNT EQU 2
SW_TEXT_WORDS EQU 4
STE_LINE_COUNT EQU 2
STE_FILE_WORDS EQU 3
STE_DECLARING_CLASS_OBJECT EQU 0
STE_CLASS_LOADER_NAME EQU 8
STE_MODULE_NAME EQU 16
STE_MODULE_VERSION EQU 24
STE_DECLARING_CLASS EQU 32
STE_METHOD_NAME EQU 40
STE_FILE_NAME EQU 48
STE_LINE_NUMBER EQU 56
STE_CLASS_MODULE EQU 0
STE_CLASS_LOADER EQU 8
STE_MODULE_NAME_FIELD EQU 0
STE_MODULE_DESCRIPTOR EQU 8
STE_DESCRIPTOR_VERSION EQU 0
STE_DESCRIPTOR_RAW_VERSION EQU 8
STE_VERSION_STRING EQU 0
.data
ALIGN 8
ctx QWORD 4 DUP(0)
heap QWORD 1
boom_java_string_intern_pool QWORD 0
STE_MODULE_LAYOUT QWORD 0
STE_DESCRIPTOR_LAYOUT QWORD 0
STE_VERSION_LAYOUT QWORD 0
mock_version QWORD 92
mock_desc QWORD OFFSET mock_version,93
mock_module QWORD 91,OFFSET mock_desc
mock_class QWORD OFFSET mock_module,90
mock_type QWORD 42
mock_type_row QWORD 0,OFFSET mock_type
 DWORD 0,2
trace_rows DWORD 1,0
 QWORD 0
 DWORD 8,2
 QWORD 0
native_row DWORD 4,32
 QWORD 0
 DWORD 0,3
 QWORD 0
trace DWORD 05452504Ch,3,0,0,2,0
 QWORD OFFSET trace_rows
boom_client_access_methods QWORD 4 DUP(0)
 QWORD OFFSET trace_rows,11 DUP(0)
 QWORD OFFSET native_row,0,0,0
boom_client_frame_rows DWORD 1,2,8,0,0,0
 DWORD 4,3,00200000h,0,2,0
boom_client_frame_text DWORD 1,65,1,66
boom_client_source_files DWORD 0,1,67
source_rows DWORD 1,0,0,2,0,2
boom_client_source_lines DWORD 000A0001h,00140005h
ALIGN 8
pool DWORD 050455453h,1,2,128
 QWORD OFFSET heap,OFFSET trace,1,1,1,OFFSET source_rows,1,OFFSET mock_type,0,0
first_element QWORD 8 DUP(0)
last_element QWORD 8 DUP(0)
 DWORD 0,2
 QWORD 16,OFFSET mock_type
elements QWORD OFFSET first_element,OFFSET last_element
 DWORD 0,0
 QWORD 32,267
backtrace QWORD 0000000142545243h,OFFSET trace
pc_row DWORD 6,1
native_pc DWORD 0,4
params QWORD OFFSET elements,OFFSET backtrace,2
.code
boom_heap_contains PROC
 mov eax,1
 ret
boom_heap_contains ENDP
boom_runtime_row PROC
 lea rax,mock_type_row
 ret
boom_runtime_row ENDP
boom_object_check PROC
 mov rax,rcx
 ret
boom_object_check ENDP
boom_java_class_load PROC
 lea rax,mock_class
 ret
boom_java_class_load ENDP
STE_CLASS_NAME_CALLBACK PROC
 mov eax,88
 ret
STE_CLASS_NAME_CALLBACK ENDP
STE_LOADER_NAME_CALLBACK PROC
 mov eax,89
 ret
STE_LOADER_NAME_CALLBACK ENDP
boom_java_property_copy PROC
 xor eax,eax
 cmp r9d,1
 jne text_end
 movzx eax,WORD PTR [r8]
text_end:
 ret
boom_java_property_copy ENDP
boom_java_string_intern PROC
 mov rax,QWORD PTR [rdx]
 ret
boom_java_string_intern ENDP
; CLIENT_LOOKUP
; ELEMENT_PROVIDER
run_case PROC
 mov DWORD PTR [ctx],0
 lea rcx,ctx
 lea rdx,params
 lea r8,pool
 xor r9d,r9d
 jmp boom_stack_trace_elements_initialize
run_case ENDP
PUBLIC test_elements
test_elements PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 mov ebx,1
 call run_case
 cmp DWORD PTR [ctx],0
 jne finish
 lea rax,mock_class
 cmp QWORD PTR [first_element],rax
 jne finish
 cmp QWORD PTR [first_element+8],89
 jne finish
 cmp QWORD PTR [first_element+16],91
 jne finish
 cmp QWORD PTR [first_element+24],92
 jne finish
 cmp QWORD PTR [first_element+32],88
 jne finish
 cmp QWORD PTR [first_element+40],65
 jne finish
 cmp QWORD PTR [first_element+48],67
 jne finish
 cmp DWORD PTR [first_element+56],20
 jne finish
 cmp DWORD PTR [last_element+56],-2
 jne finish
 cmp QWORD PTR [last_element+40],66
 jne finish
 cmp QWORD PTR [last_element+48],0
 jne finish
 inc ebx
 mov DWORD PTR [pc_row],1
 mov QWORD PTR [mock_desc],0
 call run_case
 cmp DWORD PTR [ctx],0
 jne finish
 cmp DWORD PTR [first_element+56],10
 jne finish
 cmp QWORD PTR [first_element+24],93
 jne finish
 inc ebx
 mov DWORD PTR [pc_row],0
 call run_case
 cmp DWORD PTR [first_element+56],-1
 jne finish
 inc ebx
 mov DWORD PTR [pc_row],8
 call run_case
 cmp DWORD PTR [ctx],7
 jne finish
 inc ebx
 mov DWORD PTR [pc_row],0
 mov DWORD PTR [native_pc],1
 call run_case
 cmp DWORD PTR [ctx],7
 jne finish
 inc ebx
 mov DWORD PTR [native_pc],0
 mov DWORD PTR [pc_row+4],2
 call run_case
 cmp DWORD PTR [ctx],20
 jne finish
 inc ebx
 mov DWORD PTR [pc_row+4],1
 mov DWORD PTR [source_rows+12],3
 call run_case
 cmp DWORD PTR [ctx],20
 jne finish
 inc ebx
 mov DWORD PTR [source_rows+12],2
 mov DWORD PTR [source_rows],3
 call run_case
 cmp DWORD PTR [ctx],20
 jne finish
 inc ebx
 mov DWORD PTR [source_rows],1
 mov DWORD PTR [boom_client_frame_rows+16],4
 call run_case
 cmp DWORD PTR [ctx],20
 jne finish
 inc ebx
 mov DWORD PTR [boom_client_frame_rows+16],0
 mov QWORD PTR [params+16],1
 call run_case
 cmp DWORD PTR [ctx],5
 jne finish
 xor ebx,ebx
finish:
 mov ecx,ebx
 call ExitProcess
 int 3
test_elements ENDP
END
