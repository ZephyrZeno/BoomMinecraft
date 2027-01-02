; ClassLoader.defineClass0 for LambdaForms, injected classes and named species. A candidate is
; private until this call supplies the matching bytes and real class data.
@HF_IMPORTS@
.const
ALIGN 8
hf_route LABEL DWORD
@HF_ROUTE@
hf_bind_route LABEL DWORD
@HF_BIND_ROUTE@
hf_service_route LABEL DWORD
@HF_SERVICE_ROUTE@
hf_species_route LABEL DWORD
@HF_SPECIES_ROUTE@
hf_species_prefix BYTE "@HF_SPECIES_PREFIX@"
ALIGN 8
hf_table LABEL BYTE
@HF_TABLE@
@HF_BYTES@
hf_dmh BYTE "java/lang/invoke/LambdaForm$DMH"
hf_bmh BYTE "java/lang/invoke/LambdaForm$BMH"
hf_mh BYTE "java/lang/invoke/LambdaForm$MH"
hf_suffix BYTE "@HF_SUFFIX@"
hf_service_suffix BYTE "@HF_SERVICE_SUFFIX@"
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

; RDX = compact String oop. Return only a validated byte[] with coder 0.
hf_compact PROC PRIVATE FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 mov r8d,@HF_STRING@
 call hf_typed
 test rax,rax
 jz hf_compact_bad
 cmp BYTE PTR [rax+@HF_CODER@],0
 jne hf_compact_bad
 mov rdx,QWORD PTR [rax+@HF_VALUE@]
 mov r8d,@HF_BYTES_ID@
 call hf_typed
 test rax,rax
 jz hf_compact_bad
 cmp QWORD PTR [rax-8],264
 je hf_compact_exit
hf_compact_bad:
 xor eax,eax
hf_compact_exit:
 add rsp,40
 ret
hf_compact ENDP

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

 ; Select one exact JDK route. Service actions require six matching frames.
 lea rcx,boom_trace_pool
 mov rdx,rbx
 call boom_trace_head
 cmp DWORD PTR [rsi+64],4 ; strong, named, no initial class data
 jne hf_hidden_route
 cmp DWORD PTR [rsi+56],0
 jne hf_stop_here
 mov r11d,7
 lea r10,hf_species_route
 jmp hf_route_ready
hf_hidden_route:
 cmp DWORD PTR [rsi+56],1
 jne hf_stop_here
 mov r11d,4
 lea r10,hf_route
 cmp DWORD PTR [rsi+64],10
 je hf_route_ready
 lea r10,hf_bind_route
 cmp DWORD PTR [rsi+64],3
 je hf_route_ready
 cmp DWORD PTR [rsi+64],7 ; hidden, nestmate, strong
 jne hf_stop_here
 mov r11d,6
 lea r10,hf_service_route
hf_route_ready:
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

 mov rcx,rbx
 lea rdx,boom_java_class_pool
 mov r8,QWORD PTR [rsi+8]
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne hf_stop_here
 mov DWORD PTR [rsp+40],eax
 cmp DWORD PTR [rsi+64],4
 je hf_species
 cmp DWORD PTR [rsi+64],10
 jne hf_application
 ; Null bootstrap loader and protection domain, hidden + VM annotations.
 cmp eax,@HF_HOST@
 jne hf_stop_here
 cmp QWORD PTR [rsi],0
 jne hf_stop_here
 cmp QWORD PTR [rsi+48],0
 jne hf_stop_here
 mov rdx,QWORD PTR [rsi+72]
 mov r8d,@HF_HOST@
 call hf_typed
 test rax,rax
 jz hf_stop_here
 mov rdx,QWORD PTR [rsi+16]
 call hf_compact
 test rax,rax
 jz hf_stop_here
 mov r14,rax
 mov r8,QWORD PTR [rax-16]
 lea rdx,hf_mh
 cmp r8,SIZEOF hf_mh
 je hf_name_check
 cmp r8,SIZEOF hf_dmh
 jne hf_stop_here
 ; DMH and BMH are equal in length. Select a candidate only after the
 ; length check, then compare every byte including the class prefix.
 lea rdx,hf_dmh
 cmp BYTE PTR [r14+28],'B'
 jne hf_name_check
 lea rdx,hf_bmh
hf_name_check:
 xor ecx,ecx
hf_name_byte:
 mov al,BYTE PTR [r14+rcx]
 cmp al,BYTE PTR [rdx+rcx]
 jne hf_stop_here
 inc ecx
 cmp ecx,r8d
 jb hf_name_byte
 jmp hf_classfile

hf_species:
 ; Only ClassSpecializer on the real BoundMethodHandle bootstrap mirror.
 cmp eax,@HF_SPECIES_HOST@
 jne hf_stop_here
 cmp QWORD PTR [rsi],0
 jne hf_stop_here
 cmp QWORD PTR [rsi+48],0
 jne hf_stop_here
 cmp QWORD PTR [rsi+72],0
 jne hf_stop_here
 mov rdx,QWORD PTR [rsi+16]
 call hf_compact
 test rax,rax
 jz hf_stop_here
 mov r14,rax
 mov r8,QWORD PTR [rax-16]
 cmp r8,SIZEOF hf_species_prefix
 jbe hf_stop_here
 cmp r8,SIZEOF hf_species_prefix+250
 ja hf_stop_here
 lea rdx,hf_species_prefix
 xor ecx,ecx
hf_species_byte:
 mov al,BYTE PTR [rdx+rcx]
 cmp al,BYTE PTR [r14+rcx]
 jne hf_stop_here
 inc ecx
 cmp ecx,SIZEOF hf_species_prefix
 jb hf_species_byte
hf_species_arg:
 mov al,BYTE PTR [r14+rcx]
 cmp al,'L'
 je hf_species_next
 cmp al,'I'
 je hf_species_next
 cmp al,'J'
 je hf_species_next
 cmp al,'F'
 je hf_species_next
 cmp al,'D'
 jne hf_stop_here
hf_species_next:
 inc ecx
 cmp ecx,r8d
 jb hf_species_arg
 jmp hf_classfile

hf_application:
 ; BindCaller supplies the lookup Class as classData. A direct static
 ; service action has no classData and captures its arguments in fields.
 mov rdi,QWORD PTR [rsi+8]
 mov r15d,@HF_SUFFIX_LENGTH@
 mov rcx,rdi
 cmp DWORD PTR [rsi+64],3
 je hf_application_data
 mov r15d,@HF_SERVICE_SUFFIX_LENGTH@
 xor ecx,ecx
hf_application_data:
 cmp rcx,QWORD PTR [rsi+72]
 jne hf_stop_here
 lea r10,boom_java_class_pool
 cmp DWORD PTR [r10+84],@HF_APP_LOADER@
 jbe hf_stop_here
 mov rdx,QWORD PTR [r10+56]
 mov rcx,QWORD PTR [rdx+@HF_APP_LOADER@*8]
 test rcx,rcx
 jz hf_stop_here
 cmp QWORD PTR [rsi],rcx
 jne hf_stop_here
 mov edx,DWORD PTR [r10+96]
 cmp QWORD PTR [rdi+rdx],rcx
 jne hf_stop_here
 imul rax,rax,48
 add rax,QWORD PTR [r10+24]
 cmp DWORD PTR [rax+16],@HF_APP_LOADER@
 jne hf_stop_here
 mov ecx,DWORD PTR [rax+20]
 cmp ecx,DWORD PTR [r10+88]
 jae hf_stop_here
 mov rdx,QWORD PTR [r10+64]
 mov rcx,QWORD PTR [rdx+rcx*8]
 test rcx,rcx
 jz hf_stop_here
 mov edx,DWORD PTR [r10+100]
 cmp QWORD PTR [rdi+rdx],rcx
 jne hf_stop_here
 lea rcx,boom_provider_access_pool
 mov edx,DWORD PTR [rsp+40]
 mov r8,QWORD PTR [rsi+48]
 mov r9d,-1
 call boom_client_injected_domain
 test eax,eax
 jz hf_stop_here

 ; The JDK has already run Class.getName. Verify every byte of the
 ; internal name and suffix here, and the compiler's immutable name on use.
 mov rdx,QWORD PTR [rsi+16]
 call hf_compact
 test rax,rax
 jz hf_stop_here
 mov r14,rax
 mov rdx,QWORD PTR [rdi+@HF_CLASS_NAME@]
 call hf_compact
 test rax,rax
 jz hf_stop_here
 mov r8,QWORD PTR [rax-16]
 test r8,r8
 jz hf_stop_here
 cmp r8,65535
 ja hf_stop_here
 lea rdx,[r8+r15]
 cmp rdx,65535
 ja hf_stop_here
 cmp rdx,QWORD PTR [r14-16]
 jne hf_stop_here
 xor ecx,ecx
hf_host_byte:
 mov dl,BYTE PTR [rax+rcx]
 test dl,dl
 jle hf_stop_here
 cmp dl,46
 jne hf_host_letter
 mov dl,47
hf_host_letter:
 cmp dl,BYTE PTR [r14+rcx]
 jne hf_stop_here
 inc ecx
 cmp ecx,r8d
 jb hf_host_byte
 lea rax,hf_suffix
 lea r9,hf_service_suffix
 cmp DWORD PTR [rsi+64],7
 cmove rax,r9
 lea rdx,[r14+r8]
 xor ecx,ecx
hf_suffix_byte:
 mov r10b,BYTE PTR [rax+rcx]
 cmp BYTE PTR [rdx+rcx],r10b
 jne hf_stop_here
 inc ecx
 cmp ecx,r15d
 jb hf_suffix_byte

hf_classfile:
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
 mov eax,DWORD PTR [rsp+40]
 cmp eax,DWORD PTR [r15+48]
 jne hf_next
 ; Row +44 holds a bit within the pair at byte offset +52.
 mov eax,DWORD PTR [r15+44]
 mov ecx,DWORD PTR [r15+52]
 lea r10,hf_report
 test DWORD PTR [r10+rcx+8],eax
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
 add r15,56
 dec edi
 jnz hf_find
ENDIF
 ; No free specialization. Send only the bounded classfile to the
 ; launcher after terminating this diagnostic through its normal path.
 lea rdx,hf_capture
 cmp DWORD PTR [rsi+64],4
 jne hf_hidden_capture
 ; Keep the actual name argument alongside the bytes. The compiler checks
 ; it against this_class, fields, method descriptors and all instructions.
 mov r8d,DWORD PTR [r14-16]
 lea eax,[r8+r13+8]
 cmp eax,65535
 ja hf_stop_here
 mov DWORD PTR [rdx],053435053h ; SPCS
 mov DWORD PTR [rdx+4],r8d
 add rdx,8
 xor ecx,ecx
hf_species_copy:
 mov al,BYTE PTR [r14+rcx]
 mov BYTE PTR [rdx+rcx],al
 inc ecx
 cmp ecx,r8d
 jb hf_species_copy
 add rdx,r8
 jmp hf_copy_start
hf_hidden_capture:
 cmp DWORD PTR [rsi+64],10
 je hf_copy_start
 cmp r13d,65535-8
 ja hf_stop_here
 mov eax,0444E4942h ; BIND
 mov ecx,056524553h ; SERV
 cmp DWORD PTR [rsi+64],7
 cmove eax,ecx
 mov DWORD PTR [rdx],eax
 mov eax,DWORD PTR [rsp+40]
 mov DWORD PTR [rdx+4],eax
 add rdx,8
hf_copy_start:
 xor ecx,ecx
hf_copy:
 mov al,BYTE PTR [r12+rcx]
 mov BYTE PTR [rdx+rcx],al
 inc ecx
 cmp ecx,r13d
 jb hf_copy
 lea rax,hf_capture
 sub rdx,rax
 add r13d,edx
hf_report_size:
 mov DWORD PTR [hf_report+4],r13d
 jmp hf_stop_here

IF @HF_COUNT@ GT 0
hf_claim:
 cmp DWORD PTR [rbx+12],128
 jb hf_depth_ready
 cmp DWORD PTR [rbx+12],@HF_CALL_DEPTH@
 jae hf_limit
 call boom_java_check_deep_stack
 jc hf_limit
hf_depth_ready:
 mov eax,DWORD PTR [r15+44]
 mov ecx,DWORD PTR [r15+52]
 lea r10,hf_report
 or DWORD PTR [r10+rcx+8],eax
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
 cmp DWORD PTR [rsi+64],4
 jne hf_check_data
 test rcx,rcx
 jz hf_failed
 cmp DWORD PTR [rcx],0
 jne hf_failed
 jmp hf_load_mirror
hf_check_data:
 cmp DWORD PTR [rsi+64],10
 jne hf_no_static
 test rcx,rcx
 jz hf_failed
 cmp QWORD PTR [rcx],0
 jne hf_failed
 jmp hf_load_mirror
hf_no_static:
 test rcx,rcx
 jnz hf_failed
hf_load_mirror:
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
 cmp DWORD PTR [rsi+64],10
 je hf_install
 ; The loaded mirror must share both the lookup loader and Module. Publish
 ; the existing domain under the same lock used by access stack walks.
 mov r12,rax
 lea r10,boom_java_class_pool
 mov rcx,QWORD PTR [rsi+8]
 mov edx,DWORD PTR [r10+96]
 mov r8,QWORD PTR [rcx+rdx]
 cmp QWORD PTR [rdi+rdx],r8
 jne hf_failed
 mov edx,DWORD PTR [r10+100]
 mov r8,QWORD PTR [rcx+rdx]
 cmp QWORD PTR [rdi+rdx],r8
 jne hf_failed
 ; defineClass(false) leaves BMH_SPECIES and the original ClassState
 ; untouched. Java links the species data after the mirror is returned.
 cmp DWORD PTR [rsi+64],4
 je hf_leave
 lea rcx,boom_provider_access_pool
 mov edx,DWORD PTR [rsp+40]
 mov r8,QWORD PTR [rsi+48]
 mov r9d,DWORD PTR [r15+40]
 call boom_client_injected_domain
 test eax,eax
 jz hf_failed
 mov rax,r12
hf_install:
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
 test rcx,rcx
 jz hf_initialized
 mov rax,QWORD PTR [rsi+72]
 cmp QWORD PTR [rcx],rax
 jne hf_failed
hf_initialized:
 mov eax,DWORD PTR [r15+44]
 mov ecx,DWORD PTR [r15+52]
 lea r10,hf_report
 or DWORD PTR [r10+rcx+12],eax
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
 cmp DWORD PTR [rsi+64],4
 jne hf_restore
 test rdi,rdi
 jz hf_zero
 cmp QWORD PTR [rbx+16],0
 jne hf_zero
 ; Publish a named class and its array together, only after leaving the
 ; native frame successfully. The initialized bit remains clear.
 mov rcx,QWORD PTR [r15+24]
 mov eax,1
 xchg DWORD PTR [rcx],eax
hf_restore:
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
