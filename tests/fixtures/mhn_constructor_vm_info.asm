; Explicit test callbacks; no original Java or production field fallback claim.
OPTION CASEMAP:NONE
EXTERN boom_mhn_method_owner:BYTE
EXTERN boom_mhn_method_pool:BYTE
.data
ALIGN 8
PUBLIC boom_heap_ptr
boom_heap_ptr QWORD 0
PUBLIC fixture_vm_info_legacy_calls
fixture_vm_info_legacy_calls QWORD 0
PUBLIC fixture_vm_info_long_calls
fixture_vm_info_long_calls DWORD 0
PUBLIC fixture_vm_info_scratch_seen
fixture_vm_info_scratch_seen DWORD 0
PUBLIC fixture_vm_info_long_failure
fixture_vm_info_long_failure DWORD 0
.code

; Java fields in this fixture are changed only by explicit ASM constructors.
PUBLIC fixture_member_flags
fixture_member_flags PROC FRAME
 .endprolog
 mov DWORD PTR [rcx+40],edx
 ret
fixture_member_flags ENDP

PUBLIC boom_mhn_resolve_external
boom_mhn_resolve_external PROC FRAME
 .endprolog
 jmp fixture_vm_info_legacy
boom_mhn_resolve_external ENDP
PUBLIC boom_mhn_member_vm_info_external
boom_mhn_member_vm_info_external PROC FRAME
 .endprolog
 jmp fixture_vm_info_legacy
boom_mhn_member_vm_info_external ENDP
fixture_vm_info_legacy PROC FRAME
 .endprolog
 lock inc QWORD PTR [fixture_vm_info_legacy_calls]
 test rcx,rcx
 jz fixture_vm_info_legacy_return
 cmp DWORD PTR [rcx],0
 jne fixture_vm_info_legacy_return
 cmp QWORD PTR [rcx+16],0
 jne fixture_vm_info_legacy_return
 mov DWORD PTR [rcx],20
fixture_vm_info_legacy_return:
 xor eax,eax
 ret
fixture_vm_info_legacy ENDP

; Observe the actual PREPARING root during a cold Long.ensure callback.
; This callback is test-only and is not the original Long initializer.
PUBLIC fixture_vm_info_long_init
fixture_vm_info_long_init PROC FRAME
 .endprolog
 inc DWORD PTR [fixture_vm_info_long_calls]
 lea r10,boom_mhn_method_owner
 cmp DWORD PTR [r10+80],1
 jne fixture_vm_info_long_bad
 mov r8,QWORD PTR [r10+32]
 mov r9,QWORD PTR [r10+40]
 xor edx,edx
fixture_vm_info_find_scratch:
 cmp DWORD PTR [r8],1
 je fixture_vm_info_scratch_found
 add r8,128
 add r9,16
 inc edx
 cmp edx,4096
 jb fixture_vm_info_find_scratch
 jmp fixture_vm_info_long_bad
fixture_vm_info_scratch_found:
 mov rax,QWORD PTR [r9]
 test rax,rax
 jz fixture_vm_info_long_bad
 cmp QWORD PTR [r9+8],0
 jne fixture_vm_info_long_bad
 cmp DWORD PTR [rax-20],2
 jne fixture_vm_info_long_bad
 lea r10,boom_mhn_method_pool
 mov r10,QWORD PTR [r10+296]
 cmp QWORD PTR [rax-8],r10
 jne fixture_vm_info_long_bad
 mov DWORD PTR [fixture_vm_info_scratch_seen],1
 mov eax,DWORD PTR [fixture_vm_info_long_failure]
 test eax,eax
 jz fixture_vm_info_long_return
 mov DWORD PTR [rcx],eax
 jmp fixture_vm_info_long_return
fixture_vm_info_long_bad:
 mov DWORD PTR [rcx],7
fixture_vm_info_long_return:
 xor eax,eax
 ret
fixture_vm_info_long_init ENDP
END
