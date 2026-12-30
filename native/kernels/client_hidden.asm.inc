; ClassLoader.defineClass0 for bootstrap JDK LambdaForms. A candidate is
; private until this call supplies the matching bytes and real class data.
@HF_IMPORTS@
.const
ALIGN 8
hf_route LABEL DWORD
@HF_ROUTE@
hf_table LABEL BYTE
@HF_TABLE@
@HF_BYTES@
hf_dmh BYTE "java/lang/invoke/LambdaForm$DMH"
hf_mh BYTE "java/lang/invoke/LambdaForm$MH"
.code

; RDX = oop, R8D = expected nominal ID, RBX = current Context32.
hf_typed PROC PRIVATE FRAME
 sub rsp,56
 .allocstack 56
 .endprolog
 mov QWORD PTR [rsp+32],rdx
 mov DWORD PTR [rsp+40],r8d
 mov rcx,QWORD PTR [boom_heap_ptr]
 call boom_heap_contains
 test eax,eax
 jz hf_wrong
 mov rcx,QWORD PTR [rsp+32]
 lea rdx,boom_runtime_type_map
 mov r8,rbx
 call boom_runtime_row
 test rax,rax
 jz hf_wrong
 mov ecx,DWORD PTR [rsp+40]
 cmp DWORD PTR [rax+16],ecx
 jne hf_wrong
 mov rax,QWORD PTR [rsp+32]
 jmp hf_typed_exit
hf_wrong:
 xor eax,eax
hf_typed_exit:
 add rsp,56
 ret
hf_typed ENDP

hf_define PROC PRIVATE FRAME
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
 push r14
 .pushreg r14
 push r15
 .pushreg r15
 sub rsp,112
 .allocstack 112
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 call GetCurrentThreadId
 cmp eax,owner_tid
 jne hf_stop_here
 lea rax,ctx
 cmp rbx,rax
 jne hf_stop_here
 test rsi,rsi
 jz hf_stop_here
 cmp DWORD PTR [rbx],0
 jne hf_stop_here
 cmp QWORD PTR [rbx+16],0
 jne hf_stop_here
 cmp DWORD PTR [hf_report+4],0
 jne hf_stop_here
 cmp DWORD PTR [report_gate],0
 jne hf_stop_here
 mov rax,QWORD PTR [rbx+4]
 mov QWORD PTR [rsp+32],rax

 ; Only the original four-method route may request a compilation.
 lea rcx,boom_trace_pool
 mov rdx,rbx
 call boom_trace_head
 lea r10,hf_route
 mov r11d,4
hf_caller:
 test rax,rax
 jz hf_stop_here
 cmp DWORD PTR [rax],04652414Dh
 jne hf_stop_here
 cmp QWORD PTR [rax+32],rbx
 jne hf_stop_here
 mov rcx,QWORD PTR [rax+16]
 test rcx,rcx
 jz hf_stop_here
 mov edx,DWORD PTR [r10]
 cmp DWORD PTR [rcx],edx
 jne hf_stop_here
 mov edx,DWORD PTR [r10+4]
 cmp DWORD PTR [rcx+20],edx
 jne hf_stop_here
 mov rax,QWORD PTR [rax+8]
 add r10,8
 dec r11d
 jnz hf_caller

 ; Null bootstrap loader and protection domain, initialize, hidden + VM annotations.
 cmp QWORD PTR [rsi],0
 jne hf_stop_here
 cmp QWORD PTR [rsi+48],0
 jne hf_stop_here
 cmp DWORD PTR [rsi+56],1
 jne hf_stop_here
 cmp DWORD PTR [rsi+64],10
 jne hf_stop_here
 mov rcx,rbx
 lea rdx,boom_java_class_pool
 mov r8,QWORD PTR [rsi+8]
 call boom_java_class_typeid
 cmp eax,@HF_HOST@
 jne hf_stop_here
 mov rdx,QWORD PTR [rsi+72]
 mov r8d,@HF_HOST@
 call hf_typed
 test rax,rax
 jz hf_stop_here
 mov rdx,QWORD PTR [rsi+16]
 mov r8d,@HF_STRING@
 call hf_typed
 test rax,rax
 jz hf_stop_here
 cmp BYTE PTR [rax+@HF_CODER@],0
 jne hf_stop_here
 mov rdx,QWORD PTR [rax+@HF_VALUE@]
 mov r8d,@HF_BYTES_ID@
 call hf_typed
 test rax,rax
 jz hf_stop_here
 cmp QWORD PTR [rax-8],264
 jne hf_stop_here
 mov r14,rax
 mov r8,QWORD PTR [rax-16]
 lea rdx,hf_mh
 cmp r8,30
 je hf_name_check
 lea rdx,hf_dmh
 cmp r8,31
 jne hf_stop_here
hf_name_check:
 xor ecx,ecx
hf_name_byte:
 mov al,BYTE PTR [r14+rcx]
 cmp al,BYTE PTR [rdx+rcx]
 jne hf_stop_here
 inc ecx
 cmp ecx,r8d
 jb hf_name_byte

 mov rdx,QWORD PTR [rsi+24]
 mov r8d,@HF_BYTES_ID@
 call hf_typed
 test rax,rax
 jz hf_stop_here
 cmp QWORD PTR [rax-8],264
 jne hf_stop_here
 mov ecx,DWORD PTR [rsi+32]
 test ecx,ecx
 js hf_stop_here
 mov r13d,DWORD PTR [rsi+40]
 cmp r13d,16
 jb hf_stop_here
 cmp r13d,65535
 ja hf_stop_here
 lea rdx,[rcx+r13]
 cmp rdx,QWORD PTR [rax-16]
 ja hf_stop_here
 lea r12,[rax+rcx]
 cmp DWORD PTR [r12],0BEBAFECAh
 jne hf_stop_here

IF @HF_COUNT@ GT 0
 lea r15,hf_table
 mov edi,@HF_COUNT@
hf_find:
 mov eax,DWORD PTR [r15+44]
 test DWORD PTR [hf_report+8],eax
 jnz hf_next
 cmp r13d,DWORD PTR [r15+32]
 jne hf_next
 mov rdx,QWORD PTR [r15]
 xor ecx,ecx
hf_compare:
 mov al,BYTE PTR [r12+rcx]
 cmp al,BYTE PTR [rdx+rcx]
 jne hf_next
 inc ecx
 cmp ecx,r13d
 jb hf_compare
 mov r8d,DWORD PTR [r15+36]
 cmp r8,QWORD PTR [r14-16]
 jne hf_stop_here
 mov rdx,QWORD PTR [r15+8]
 xor ecx,ecx
hf_compare_name:
 mov al,BYTE PTR [r14+rcx]
 cmp al,BYTE PTR [rdx+rcx]
 jne hf_stop_here
 inc ecx
 cmp ecx,r8d
 jb hf_compare_name
 jmp hf_claim
hf_next:
 add r15,48
 dec edi
 jnz hf_find
ENDIF
 ; No free specialization. Send only the bounded classfile to the
 ; launcher after terminating this diagnostic through its normal path.
 lea rdx,hf_capture
 xor ecx,ecx
hf_copy:
 mov al,BYTE PTR [r12+rcx]
 mov BYTE PTR [rdx+rcx],al
 inc ecx
 cmp ecx,r13d
 jb hf_copy
 mov DWORD PTR [hf_report+4],r13d
 jmp hf_stop_here

IF @HF_COUNT@ GT 0
hf_claim:
 cmp DWORD PTR [rbx+12],128
 jae hf_limit
 mov eax,DWORD PTR [r15+44]
 or DWORD PTR [hf_report+8],eax
 inc DWORD PTR [rbx+12]
 mov QWORD PTR [rsp+48],0
 lea rcx,boom_trace_pool
 lea rdx,[rsp+48]
 lea r8,boom_trace_method@HF_NATIVE@
 mov r9,rbx
 call boom_trace_enter
 test eax,eax
 jnz hf_failed

 ; A new definition requires pristine storage. Install classData before
 ; the original initializer calls MethodHandles.classData on its own mirror.
 mov rcx,QWORD PTR [r15+16]
 cmp DWORD PTR [rcx+8],0
 jne hf_failed
 mov rcx,QWORD PTR [r15+24]
 cmp QWORD PTR [rcx],0
 jne hf_failed
 mov rcx,rbx
 lea rdx,boom_java_class_pool
 mov r8d,DWORD PTR [r15+40]
 call boom_java_class_load
 test rax,rax
 jz hf_failed
 mov rdi,rax
 mov rcx,rax
 mov rdx,rbx
 call boom_field_map@HF_MAP@
 test rax,rax
 jz hf_failed
 cmp QWORD PTR [rax],0
 jne hf_failed
 mov rdx,QWORD PTR [rsi+72]
 mov QWORD PTR [rax],rdx
 mov rcx,QWORD PTR [r15+16]
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz hf_failed
 cmp DWORD PTR [rbx],0
 jne hf_failed
 cmp QWORD PTR [rbx+16],0
 jne hf_failed
 mov rcx,QWORD PTR [r15+24]
 mov rax,QWORD PTR [rsi+72]
 cmp QWORD PTR [rcx],rax
 jne hf_failed
 mov eax,DWORD PTR [r15+44]
 or DWORD PTR [hf_report+12],eax
 jmp hf_leave
hf_failed:
 xor edi,edi
 cmp DWORD PTR [rbx],0
 jne hf_leave
 mov DWORD PTR [rbx],20
hf_leave:
 lea rcx,boom_trace_pool
 lea rdx,[rsp+48]
 mov r8,rbx
 call boom_trace_leave
 dec DWORD PTR [rbx+12]
 test eax,eax
 jnz hf_zero
 cmp DWORD PTR [rbx],0
 jne hf_zero
 mov rdx,QWORD PTR [rsp+32]
 mov QWORD PTR [rbx+4],rdx
 mov rax,rdi
 jmp hf_done
hf_limit:
 mov DWORD PTR [rbx],10
hf_zero:
 xor eax,eax
 jmp hf_done
ENDIF
hf_stop_here:
 mov rax,-1
hf_done:
 add rsp,112
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 cmp rax,-1
 je hf_terminal
 ret
hf_terminal:
 mov r10d,HF_STOP
 jmp boom_unresolved
hf_define ENDP
