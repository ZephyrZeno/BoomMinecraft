; Select a named OleAut32 export in the original Native.invokeInt route.
; jii_check_module also checks the handle and pins a live library slot.
.const
jvc_symbol BYTE "VariantClear",0
JVC_LENGTH EQU ($ - jvc_symbol - 1)
JVC_SELECT MACRO
 LOCAL other_library, next_char
 cmp eax,JVC_INDEX
 jne other_library
 mov rcx,rbx
 mov rdx,[rdi+JII_NAME]
 call jna_text
 test rax,rax
 jz jii_bad
 cmp edx,JVC_LENGTH
 jne jii_unknown
 lea rdi,jvc_symbol
 xor ecx,ecx
next_char:
 movzx edx,BYTE PTR [rdi+rcx]
 cmp dx,WORD PTR [rax+rcx*2]
 jne jii_unknown
 inc ecx
 cmp ecx,JVC_LENGTH
 jb next_char
 mov rsi,[rsi+24]
 lea rcx,[jsl_names+8+48*(JVC_INDEX-1)]
 jmp jii_check_module
other_library:
ENDM

JVC_DISPATCH MACRO
 LOCAL other_symbol
 lea rax,jvc_symbol
 cmp rdi,rax
 jne other_symbol
 lock dec jii_requests
 mov rcx,rbx
 mov rdx,rsi
 mov r8,r14
 mov r9,r13
 mov [rsp+32],r15
 call boom_jna_wbem_variant_clear
 jmp jii_done
other_symbol:
ENDM

.data
ALIGN 8
PUBLIC boom_jna_wbem_variant_clear_report
boom_jna_wbem_variant_clear_report DWORD 043564E4Ah,1,96,24
jvc_requests DWORD 0
jvc_completed DWORD 0
jvc_invalid DWORD 0
jvc_unsupported DWORD 0
jvc_resolved DWORD 0
jvc_arguments DWORD 0
jvc_admitted DWORD 0
jvc_retired DWORD 0
jvc_borrowed DWORD 0
jvc_returned DWORD 0
jvc_matched DWORD 0
jvc_calls DWORD 0
jvc_cleared DWORD 0
jvc_failed DWORD 0
jvc_cleanup_errors DWORD 0
jvc_stage DWORD 0
jvc_thread DWORD 0
jvc_hresult DWORD 0
jvc_reserved DWORD 2 DUP(0)
.code

; RCX is the 24-byte AutoAllocated address. The caller reserves the
; apartment before releasing jsl_lock. No Java or COM callback is needed.
; Each result carries its destination and allocation generation at +40/+48.
jvc_clear PROC PRIVATE FRAME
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
 sub rsp,176
 .allocstack 176
 .endprolog
 mov rsi,rcx
 mov ebx,20
 mov DWORD PTR [rsp+160],0
 mov jvc_stage,4
 test rsi,rsi
 jz jvc_done
 test sil,7
 jnz jvc_done
 cmp jco_active,1
 jne jvc_done
 call GetCurrentThreadId
 test eax,eax
 jz jvc_done
 cmp eax,jco_owner
 jne jvc_done
 cmp eax,jwg_thread
 jne jvc_done
 cmp jwn_drain_thread,0
 jne jvc_done
 cmp jwg_drain_thread,0
 jne jvc_done
 cmp jwg_stage,0
 jne jvc_done
 mov jvc_thread,eax
 mov jvc_stage,5
 lea rdi,[rsp+32]
 xor eax,eax
 mov ecx,16
 rep stosq
 lea rcx,[rsp+32]
 lea rax,boom_main_native_memory_owner
 mov [rcx],rax
 mov [rcx+8],rsi
 mov QWORD PTR [rcx+16],24
 mov DWORD PTR [rcx+68],2
 mov DWORD PTR [rcx+72],8
 call boom_native_memory_service
 cmp QWORD PTR [rsp+80],0
 je jvc_done
 inc jvc_borrowed
 test eax,eax
 jnz jvc_unpin
 cmp [rsp+72],rsi
 jne jvc_unpin
 cmp QWORD PTR [rsp+120],24
 jne jvc_unpin
 mov rdx,[rsp+88]
 test rdx,rdx
 jz jvc_unpin

 mov jvc_stage,6
 mov ecx,jwg_live
 cmp ecx,jwg_published
 ja jvc_unpin
 lea r12,jwg_head
jvc_find:
 test ecx,ecx
 jz jvc_unpin
 mov r13,[r12]
 test r13,r13
 jz jvc_unpin
 cmp [r13+40],rsi
 jne jvc_next
 cmp [r13+48],rdx
 je jvc_match
jvc_next:
 mov r12,r13
 dec ecx
 jmp jvc_find
jvc_match:
 ; Never follow a VARIANT pointer taken from a changed Java buffer.
 mov jvc_stage,7
 mov rax,[r13+8]
 cmp [rsi],rax
 jne jvc_unpin
 mov rax,[r13+16]
 cmp [rsi+8],rax
 jne jvc_unpin
 mov rax,[r13+24]
 cmp [rsi+16],rax
 jne jvc_unpin
 inc jvc_matched
 mov jvc_stage,8
 mov rcx,rsi
 inc jvc_calls
 call VariantClear
 mov [rsp+160],eax
 mov jvc_hresult,eax
 xor ebx,ebx
 test eax,eax
 js jvc_failed_call
 ; The private copy aliases the same resources. Unlink before freeing
 ; the node, so neither BSTR lookup nor shutdown can use it again.
 mov rax,[r13]
 mov [r12],rax
 dec jwg_live
 inc jwg_cleared
 inc jvc_cleared
 call GetProcessHeap
 mov rcx,rax
 xor edx,edx
 mov r8,r13
 call HeapFree
 test eax,eax
 jnz jvc_unpin
 inc jvc_cleanup_errors
 mov ebx,20
 jmp jvc_unpin
jvc_failed_call:
 inc jvc_failed
jvc_unpin:
 lea rcx,[rsp+32]
 mov DWORD PTR [rcx+68],0
 mov DWORD PTR [rcx+72],9
 call boom_native_memory_service
 test eax,eax
 jnz jvc_release_error
 inc jvc_returned
 jmp jvc_done
jvc_release_error:
 inc jvc_cleanup_errors
 mov ebx,20
jvc_done:
 mov eax,[rsp+160]
 mov edx,ebx
 add rsp,176
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
jvc_clear ENDP

IFNDEF JVC_ABI_TEST
; Enter holding jsl_lock with a module reader owned by this call.
PUBLIC boom_jna_wbem_variant_clear
boom_jna_wbem_variant_clear PROC FRAME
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
 sub rsp,48
 .allocstack 48
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov r12,r8
 mov [rsp+32],r9
 mov r13,[rsp+128]
 mov DWORD PTR [rsp+40],0
 inc jvc_requests
 mov edi,20
 cmp jsl_stopping,0
 jne jvc_release
 cmp jco_closed,0
 jne jvc_release
 cmp jco_outstanding,0
 je jvc_release
 cmp jco_active,0
 jne jvc_release
 call GetCurrentThreadId
 test eax,eax
 jz jvc_release
 cmp eax,jco_owner
 jne jvc_release
 mov jco_active,1
 inc jvc_admitted
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 mov jvc_stage,1
 mov rcx,[rsp+32]
 lea rdx,jvc_symbol
 call GetProcAddress
 mov edi,7
 test rax,rax
 jz jvc_finish
 cmp rax,r12
 jne jvc_finish
 inc jvc_resolved
 mov jvc_stage,2
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,rsi
 call boom_heap_contains
 test eax,eax
 jz jvc_finish
 mov rcx,rsi
 lea rdx,boom_runtime_type_map
 mov r8,rbx
 call boom_runtime_type
 lea rcx,JII_ARGS
 cmp rax,rcx
 jne jvc_finish
 cmp DWORD PTR [rsi-20],1
 jne jvc_finish
 cmp QWORD PTR [rsi-16],8
 jne jvc_finish
 mov jvc_stage,3
 mov rcx,[rsi]
 lea rdx,JII_STRUCTURE
 mov r8,rbx
 call jil_object
 test rax,rax
 jz jvc_finish
 cmp QWORD PTR [rax+JII_BYTES],24
 jne jvc_finish
 inc jvc_arguments
 mov rcx,[rax+JII_ADDRESS]
 call jvc_clear
 mov edi,edx
 mov [rsp+40],eax
jvc_finish:
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 inc jvc_retired
 mov jco_active,0
jvc_release:
 dec jsl_busy
 dec QWORD PTR [r13]
 jnz jvc_record
 lea rcx,jsym_idle
 call WakeAllConditionVariable
jvc_record:
 test edi,edi
 jnz jvc_error
 inc jvc_completed
 mov jvc_stage,0
 jmp jvc_return
jvc_error:
 cmp edi,7
 jne jvc_unsupported_call
 inc jvc_invalid
 jmp jvc_publish
jvc_unsupported_call:
 inc jvc_unsupported
jvc_publish:
 cmp DWORD PTR [rbx],0
 jne jvc_return
 cmp QWORD PTR [rbx+16],0
 jne jvc_return
 mov [rbx],edi
jvc_return:
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 mov eax,[rsp+40]
 add rsp,48
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_jna_wbem_variant_clear ENDP
ENDIF
