; STEP96/1, normal StackTraceElement[] materialization from NTHP64/1 backtraces.
; RCX Context32, RDX argv {elements,backtrace,depth}, R8 pool, R9D operation0.
; Pool: magic/ABI/count/maxDepth0/4/8/12; heapCell16,Trace24,JCLS32,RTYP40,
; StringCopyPool48,sorted Method64 records56,STE layout64,STE[] TYPE72,zero80/88.
; Method64: UID0,Class4,flags8,CodeBytes12,TraceRow16,UTF16name24,lines32,
; UTF16file40,nameUnits48,fileUnits52,lineCount56,zero60. Line8: BCI0,line4.
; Source-qualified EQU/layout/callback aliases precede this fragment.
; Context+24 is opaque. No implicit GC or new persistent native roots.
option casemap:none
EXTERN boom_heap_contains:PROC
EXTERN boom_object_check:PROC
EXTERN boom_runtime_row:PROC
EXTERN boom_java_class_load:PROC
EXTERN boom_java_property_copy:PROC
EXTERN boom_java_string_intern:PROC
EXTERN boom_java_string_intern_pool:BYTE
PUBLIC boom_stack_trace_elements_initialize
.code

IFNDEF STE_COMPACT
STE_LOCAL_BYTES EQU 104
; Lookup is bounded and read-only; it uses no Context and changes no metadata.
ste_find_method PROC PRIVATE
 mov r8,QWORD PTR [rcx+56]
 xor r9d,r9d
 mov r10d,DWORD PTR [rcx+8]
ste_find_loop:
 cmp r9d,r10d
 jae ste_find_missing
 lea r11d,[r9+r10]
 shr r11d,1
 mov eax,r11d
 shl rax,6
 add rax,r8
 cmp edx,DWORD PTR [rax]
 je ste_find_done
 jb ste_find_lower
 lea r9d,[r11+1]
 jmp ste_find_loop
ste_find_lower:
 mov r10d,r11d
 jmp ste_find_loop
ste_find_missing:
 xor eax,eax
ste_find_done:
 ret
ste_find_method ENDP
ELSE
; The client expands one Method64 on the stack at rsp+64.
STE_LOCAL_BYTES EQU 136
ENDIF

; Context, pool, UTF16*, units -> fresh normal String, then canonical intern.
ste_text PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 sub rsp,48
 .allocstack 48
 .endprolog
 mov rbx,rcx
 mov rdx,QWORD PTR [rdx+48]
 call boom_java_property_copy
 cmp DWORD PTR [rbx],0
 jne ste_text_zero
 cmp QWORD PTR [rbx+16],0
 jne ste_text_zero
 test rax,rax
 jz ste_text_missing
 mov QWORD PTR [rsp+32],rax
 mov rcx,rbx
 lea rdx,[rsp+32]
 lea r8,boom_java_string_intern_pool
 call boom_java_string_intern
 jmp ste_text_done
ste_text_missing:
 mov DWORD PTR [rbx],20
ste_text_zero:
 xor eax,eax
ste_text_done:
 add rsp,48
 pop rbx
 ret
ste_text ENDP

boom_stack_trace_elements_initialize PROC FRAME
 push rbx
 .pushreg rbx
 push rbp
 .pushreg rbp
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 push r12
 .pushreg r12
 push r13
 .pushreg r13
 push r14
 .pushreg r14
 push r15
 .pushreg r15
 sub rsp,STE_LOCAL_BYTES
 .allocstack STE_LOCAL_BYTES
 .endprolog
 mov rbx,rcx
 mov r12,r8
 test rbx,rbx
 jz ste_return
 cmp DWORD PTR [rbx],0
 jne ste_return
 cmp QWORD PTR [rbx+16],0
 jne ste_return
 test rdx,rdx
 jz ste_bad
 test r12,r12
 jz ste_bad
 test r9d,r9d
 jnz ste_bad
 cmp DWORD PTR [r12],050455453h
 jne ste_bad
 cmp DWORD PTR [r12+4],1
 jne ste_bad
 mov eax,DWORD PTR [r12+8]
 dec eax
 cmp eax,0FFFFFh
 ja ste_bad
 cmp DWORD PTR [r12+12],128
 jne ste_bad
 cmp QWORD PTR [r12+80],0
 jne ste_bad
 cmp QWORD PTR [r12+88],0
 jne ste_bad
 mov eax,16
ste_pool_pointer:
 cmp QWORD PTR [r12+rax],0
 je ste_bad
 add eax,8
 cmp eax,80
 jb ste_pool_pointer
 mov rsi,QWORD PTR [rdx]
 mov rdi,QWORD PTR [rdx+8]
 mov ebp,DWORD PTR [rdx+16]
 test rsi,rsi
 jz ste_null
 test rdi,rdi
 jz ste_null
 test ebp,ebp
 js ste_bounds
 cmp ebp,128
 ja ste_bad
 mov rax,QWORD PTR [r12+16]
 mov rcx,QWORD PTR [rax]
 test rcx,rcx
 jz ste_missing
 mov rdx,rsi
 call boom_heap_contains
 test eax,eax
 jz ste_bad
 mov rax,QWORD PTR [r12+16]
 mov rcx,QWORD PTR [rax]
 mov rdx,rdi
 call boom_heap_contains
 test eax,eax
 jz ste_bad
 mov rcx,rsi
 mov rdx,QWORD PTR [r12+40]
 mov r8,rbx
 call boom_runtime_row
 test rax,rax
 jz ste_return
 cmp DWORD PTR [rax+20],2
 jne ste_bad
 mov rdx,QWORD PTR [r12+72]
 cmp QWORD PTR [rax+8],rdx
 jne ste_bad
 cmp DWORD PTR [rsi-20],ebp
 jne ste_bounds
 cmp DWORD PTR [rdi-20],0
 jne ste_bad
 cmp QWORD PTR [rdi-8],267
 jne ste_bad
 mov eax,ebp
 add eax,2
 shl rax,3
 cmp QWORD PTR [rdi-16],rax
 jne ste_bad
 mov rax,0000000142545243h
 cmp QWORD PTR [rdi],rax
 jne ste_bad
 mov rax,QWORD PTR [r12+24]
 cmp QWORD PTR [rdi+8],rax
 jne ste_bad
 cmp DWORD PTR [rax],05452504Ch
 jne ste_bad
 cmp DWORD PTR [rax+4],3
 jne ste_bad
 xor r13d,r13d
ste_frame:
 cmp r13d,ebp
 jae ste_return
 mov r15,QWORD PTR [rsi+r13*8]
 test r15,r15
 jz ste_null
 mov rax,QWORD PTR [r12+16]
 mov rcx,QWORD PTR [rax]
 mov rdx,r15
 call boom_heap_contains
 test eax,eax
 jz ste_bad
 mov rcx,r15
 mov rdx,QWORD PTR [r12+64]
 mov r8,rbx
 call boom_object_check
 cmp DWORD PTR [rbx],0
 jne ste_return
 mov rdx,QWORD PTR [rdi+r13*8+16]
 mov DWORD PTR [rsp+40],edx
 shr rdx,32
 mov rcx,r12
IFDEF STE_COMPACT
 lea r8,[rsp+64]
ENDIF
 call ste_find_method
 test rax,rax
 jz ste_missing
 mov r14,rax
 cmp DWORD PTR [r14+60],0
 jne ste_bad
 mov rax,QWORD PTR [r14+16]
 test rax,rax
 jz ste_bad
 mov rdx,QWORD PTR [r12+24]
 mov r8,rax
 sub r8,QWORD PTR [rdx+24]
 jc ste_bad
 test r8d,31
 jnz ste_bad
 shr r8,5
 mov ecx,DWORD PTR [rdx+16]
 cmp r8,rcx
 jae ste_bad
 mov edx,DWORD PTR [r14]
 cmp DWORD PTR [rax],edx
 jne ste_bad
 mov edx,DWORD PTR [r14+4]
 cmp DWORD PTR [rax+20],edx
 jne ste_bad
 mov edx,DWORD PTR [r14+8]
 cmp DWORD PTR [rax+4],edx
 jne ste_bad
 mov edx,DWORD PTR [r14+12]
 cmp DWORD PTR [rax+16],edx
 jne ste_bad
 cmp QWORD PTR [rax+24],0
 jne ste_bad
 test DWORD PTR [r14+8],32
 jnz ste_native_pc
 test edx,edx
 jz ste_bad
 cmp DWORD PTR [rsp+40],edx
 jae ste_bad
 mov DWORD PTR [rsp+44],-1
 mov ecx,DWORD PTR [r14+56]
 cmp ecx,65535
 ja ste_bad
 test ecx,ecx
 jz ste_identity
 mov r8,QWORD PTR [r14+32]
 test r8,r8
 jz ste_bad
 xor edx,edx
ste_line:
 cmp edx,ecx
 jae ste_identity
IFDEF STE_COMPACT
 movzx eax,WORD PTR [r8+rdx*4]
ELSE
 mov eax,DWORD PTR [r8+rdx*8]
ENDIF
 cmp eax,DWORD PTR [r14+12]
 jae ste_bad
 cmp eax,DWORD PTR [rsp+40]
 ja ste_identity
IFDEF STE_COMPACT
 movzx eax,WORD PTR [r8+rdx*4+2]
ELSE
 mov eax,DWORD PTR [r8+rdx*8+4]
ENDIF
 mov DWORD PTR [rsp+44],eax
 inc edx
 jmp ste_line
ste_native_pc:
 cmp DWORD PTR [rsp+40],0
 jne ste_bad
 cmp DWORD PTR [r14+12],0
 jne ste_bad
 cmp DWORD PTR [r14+56],0
 jne ste_bad
 mov DWORD PTR [rsp+44],-2
ste_identity:
 mov rcx,rbx
 mov rdx,QWORD PTR [r12+32]
 mov r8d,DWORD PTR [r14+4]
 call boom_java_class_load
 cmp DWORD PTR [rbx],0
 jne ste_return
 test rax,rax
 jz ste_missing
 mov QWORD PTR [rsp+48],rax
 mov QWORD PTR [rsp+32],rax
 mov rcx,rbx
 lea rdx,[rsp+32]
 call STE_CLASS_NAME_CALLBACK
 cmp DWORD PTR [rbx],0
 jne ste_return
 cmp QWORD PTR [rbx+16],0
 jne ste_return
 test rax,rax
 jz ste_missing
 mov QWORD PTR [r15+STE_DECLARING_CLASS],rax
 mov rax,QWORD PTR [rsp+48]
 mov QWORD PTR [r15+STE_DECLARING_CLASS_OBJECT],rax
 mov rcx,rbx
 mov rdx,r12
 mov r8,QWORD PTR [r14+24]
 mov r9d,DWORD PTR [r14+48]
 call ste_text
 cmp DWORD PTR [rbx],0
 jne ste_return
 cmp QWORD PTR [rbx+16],0
 jne ste_return
 test rax,rax
 jz ste_missing
 mov QWORD PTR [r15+STE_METHOD_NAME],rax
 mov rax,QWORD PTR [rsp+48]
 mov rax,QWORD PTR [rax+STE_CLASS_LOADER]
 test rax,rax
 jz ste_module
 mov QWORD PTR [rsp+32],rax
 mov rcx,rbx
 lea rdx,[rsp+32]
 call STE_LOADER_NAME_CALLBACK
 cmp DWORD PTR [rbx],0
 jne ste_return
 cmp QWORD PTR [rbx+16],0
 jne ste_return
 test rax,rax
 jz ste_module
 mov QWORD PTR [r15+STE_CLASS_LOADER_NAME],rax
ste_module:
 mov rax,QWORD PTR [rsp+48]
 mov rcx,QWORD PTR [rax+STE_CLASS_MODULE]
 test rcx,rcx
 jz ste_missing
 lea rdx,STE_MODULE_LAYOUT
 mov r8,rbx
 call boom_object_check
 cmp DWORD PTR [rbx],0
 jne ste_return
 mov QWORD PTR [rsp+56],rax
 mov rax,QWORD PTR [rax+STE_MODULE_NAME_FIELD]
 test rax,rax
 jz ste_file
 mov QWORD PTR [rsp+32],rax
 mov rcx,rbx
 lea rdx,[rsp+32]
 lea r8,boom_java_string_intern_pool
 call boom_java_string_intern
 cmp DWORD PTR [rbx],0
 jne ste_return
 test rax,rax
 jz ste_missing
 mov QWORD PTR [r15+STE_MODULE_NAME],rax
 mov rax,QWORD PTR [rsp+56]
 mov rcx,QWORD PTR [rax+STE_MODULE_DESCRIPTOR]
 test rcx,rcx
 jz ste_no_version
 lea rdx,STE_DESCRIPTOR_LAYOUT
 mov r8,rbx
 call boom_object_check
 cmp DWORD PTR [rbx],0
 jne ste_return
 mov rcx,QWORD PTR [rax+STE_DESCRIPTOR_VERSION]
 test rcx,rcx
 jz ste_raw_version
 lea rdx,STE_VERSION_LAYOUT
 mov r8,rbx
 call boom_object_check
 cmp DWORD PTR [rbx],0
 jne ste_return
 mov rax,QWORD PTR [rax+STE_VERSION_STRING]
 test rax,rax
 jz ste_bad
 jmp ste_intern_version
ste_raw_version:
 mov rax,QWORD PTR [rax+STE_DESCRIPTOR_RAW_VERSION]
 test rax,rax
 jz ste_no_version
ste_intern_version:
 mov QWORD PTR [rsp+32],rax
 mov rcx,rbx
 lea rdx,[rsp+32]
 lea r8,boom_java_string_intern_pool
 call boom_java_string_intern
 cmp DWORD PTR [rbx],0
 jne ste_return
 cmp QWORD PTR [rbx+16],0
 jne ste_return
 test rax,rax
 jz ste_missing
 jmp ste_store_version
ste_no_version:
 xor eax,eax
ste_store_version:
 mov QWORD PTR [r15+STE_MODULE_VERSION],rax
ste_file:
 mov r8,QWORD PTR [r14+40]
 test r8,r8
 jz ste_no_file
 mov rcx,rbx
 mov rdx,r12
 mov r9d,DWORD PTR [r14+52]
 call ste_text
 cmp DWORD PTR [rbx],0
 jne ste_return
 cmp QWORD PTR [rbx+16],0
 jne ste_return
 test rax,rax
 jz ste_missing
 jmp ste_store_file
ste_no_file:
 xor eax,eax
ste_store_file:
 mov QWORD PTR [r15+STE_FILE_NAME],rax
 mov eax,DWORD PTR [rsp+44]
 mov DWORD PTR [r15+STE_LINE_NUMBER],eax
 inc r13d
 jmp ste_frame
ste_null:
 mov DWORD PTR [rbx],4
 jmp ste_return
ste_bounds:
 mov DWORD PTR [rbx],5
 jmp ste_return
ste_bad:
 mov DWORD PTR [rbx],7
 jmp ste_return
ste_missing:
 mov DWORD PTR [rbx],20
ste_return:
 xor eax,eax
 add rsp,STE_LOCAL_BYTES
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbp
 pop rbx
 ret
boom_stack_trace_elements_initialize ENDP
