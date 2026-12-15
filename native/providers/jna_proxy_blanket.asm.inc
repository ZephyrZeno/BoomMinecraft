; The shared Native.invokeInt owner has already checked Function, peer,
; calling convention, the Java library name and exact Ole32 identity.
.const
jpb_symbol BYTE "CoSetProxyBlanket",0
JPB_LENGTH EQU ($ - jpb_symbol - 1)
.data
ALIGN 8
PUBLIC boom_jna_proxy_blanket_report
boom_jna_proxy_blanket_report DWORD 042504E4Ah,1,80,1
jpb_requests DWORD 0
jpb_completed DWORD 0
jpb_invalid DWORD 0
jpb_unsupported DWORD 0
jpb_thread DWORD 0
jpb_last_hresult DWORD 0
jpb_authn DWORD 0
jpb_authz DWORD 0
jpb_level DWORD 0
jpb_impersonation DWORD 0
jpb_capabilities DWORD 0
jpb_failed DWORD 0
jpb_exports DWORD 0
jpb_owned DWORD 0
jpb_rejected_at DWORD 0
jpb_null_pairs DWORD 0
.code

; RAX is the checked UTF-16 function name. Preserve both operands for
; subsequent Ole32 routes when the length differs.
JPB_SELECT MACRO
 LOCAL other_name, next_unit
 cmp edx,JPB_LENGTH
 jne other_name
 lea rdi,jpb_symbol
 xor ecx,ecx
next_unit:
 movzx edx,BYTE PTR [rdi+rcx]
 cmp dx,WORD PTR [rax+rcx*2]
 jne jii_unknown
 inc ecx
 cmp ecx,JPB_LENGTH
 jb next_unit
 mov rsi,[rsi+24]
 lea rcx,[jsl_names+8+48*(JCO_OLE_INDEX-1)]
 jmp jii_check_module
other_name:
ENDM

JPB_DISPATCH MACRO
 LOCAL other_symbol
 lea rax,jpb_symbol
 cmp rdi,rax
 jne other_symbol
 lock dec jii_requests
 mov rcx,rbx
 mov rdx,rsi
 mov r8,r14
 mov r9,r13
 mov [rsp+32],r15
 call boom_jna_proxy_blanket
 jmp jii_done
other_symbol:
ENDM

; Read a boxed Java int only after checking its exact runtime class.
JPB_INTEGER MACRO slot, value, dest
 mov DWORD PTR [rsp+108],8+slot
 mov rcx,[rsi+slot*8]
 lea rdx,JII_INTEGER
 mov r8,rbx
 call jil_object
 test rax,rax
 jz jpb_finish
 mov eax,[rax+JII_I32]
 cmp eax,value
 jne jpb_different
 mov DWORD PTR [rsp+dest],eax
ENDM

; The registered reader lives across the Win64 call. Never hold the SRW
; lock while calling COM. Re-entrancy shares the apartment admission flag.
PUBLIC boom_jna_proxy_blanket
boom_jna_proxy_blanket PROC FRAME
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
 sub rsp,112
 .allocstack 112
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov r12,r8
 mov [rsp+72],r9
 mov r13,[rsp+192]
 mov DWORD PTR [rsp+80],0
 inc jpb_requests
 mov edi,20
 mov DWORD PTR [rsp+108],1
 cmp jco_active,0
 jne jpb_release
 mov DWORD PTR [rsp+108],2
 call GetCurrentThreadId
 cmp eax,jco_owner
 jne jpb_release
 cmp eax,jwc_thread
 jne jpb_release
 cmp jco_closed,0
 jne jpb_release
 cmp jco_outstanding,0
 je jpb_release
 mov [rsp+104],eax
 mov jco_active,1
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 mov DWORD PTR [rsp+108],3
 mov rcx,[rsp+72]
 lea rdx,jpb_symbol
 call GetProcAddress
 mov edi,7
 test rax,rax
 jz jpb_finish
 cmp rax,r12
 jne jpb_finish
 inc jpb_exports
 mov DWORD PTR [rsp+108],4
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,rsi
 call boom_heap_contains
 test eax,eax
 jz jpb_finish
 mov rcx,rsi
 lea rdx,boom_runtime_type_map
 mov r8,rbx
 call boom_runtime_type
 test rax,rax
 jz jpb_finish
 lea rcx,JII_ARGS
 cmp rax,rcx
 jne jpb_different
 cmp DWORD PTR [rsi-20],8
 jne jpb_different
 cmp QWORD PTR [rsi-16],64
 jne jpb_finish
 mov DWORD PTR [rsp+108],5
 mov rax,[rsi+24]
 or rax,[rsi+48]
 jnz jpb_different
 inc jpb_null_pairs
 mov DWORD PTR [rsp+108],6
 mov rcx,[rsi]
 lea rdx,JWC_POINTER
 mov r8,rbx
 call jil_object
 test rax,rax
 jz jpb_finish
 ; Treat the Java peer as an opaque key. Only use the owned COM reference.
 mov DWORD PTR [rsp+108],7
 mov r12,[rax+JWC_PEER]
 test r12,r12
 jz jpb_different
 mov ecx,jwc_live
 mov rdx,jwc_head
jpb_find:
 test ecx,ecx
 jz jpb_different
 test rdx,rdx
 jz jpb_different
 cmp [rdx+8],r12
 je jpb_match
 mov rdx,[rdx]
 dec ecx
 jmp jpb_find
jpb_match:
 mov r12,[rdx+8]
 inc jpb_owned
 JPB_INTEGER 1,10,84
 JPB_INTEGER 2,0,88
 JPB_INTEGER 4,3,92
 JPB_INTEGER 5,3,96
 JPB_INTEGER 7,0,100
 ; Only the exact local WbemcliUtil.connectServer policy is supported.
 mov eax,[rsp+92]
 mov [rsp+32],rax
 mov eax,[rsp+96]
 mov [rsp+40],rax
 mov QWORD PTR [rsp+48],0
 mov eax,[rsp+100]
 mov [rsp+56],rax
 mov rcx,r12
 mov edx,[rsp+84]
 mov r8d,[rsp+88]
 xor r9d,r9d
 call CoSetProxyBlanket
 mov [rsp+80],eax
 xor edi,edi
 jmp jpb_finish
jpb_different:
 mov edi,20
jpb_finish:
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 mov jco_active,0
jpb_release:
 dec jsl_busy
 dec QWORD PTR [r13]
 jnz jpb_record
 lea rcx,jsym_idle
 call WakeAllConditionVariable
jpb_record:
 test edi,edi
 jnz jpb_rejection
 inc jpb_completed
 mov eax,[rsp+104]
 mov jpb_thread,eax
 mov eax,[rsp+84]
 mov jpb_authn,eax
 mov eax,[rsp+88]
 mov jpb_authz,eax
 mov eax,[rsp+92]
 mov jpb_level,eax
 mov eax,[rsp+96]
 mov jpb_impersonation,eax
 mov eax,[rsp+100]
 mov jpb_capabilities,eax
 mov eax,[rsp+80]
 mov jpb_last_hresult,eax
 test eax,eax
 jns jpb_return
 inc jpb_failed
 jmp jpb_return
jpb_rejection:
 mov eax,[rsp+108]
 mov jpb_rejected_at,eax
 cmp edi,7
 jne jpb_other
 inc jpb_invalid
 jmp jpb_publish
jpb_other:
 inc jpb_unsupported
jpb_publish:
 cmp DWORD PTR [rbx],0
 jne jpb_return
 cmp QWORD PTR [rbx+16],0
 jne jpb_return
 mov [rbx],edi
jpb_return:
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 mov eax,[rsp+80]
 add rsp,112
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_jna_proxy_blanket ENDP
