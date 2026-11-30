; Controlled original-signature asType protocol, not the Java asType body.
option casemap:none
EXTERN boom_object_new:PROC
EXTERN boom_heap_collect:PROC
EXTERN boom_heap_contains:PROC
EXTERN boom_exception_set32:PROC
EXTERN boom_mhn_method_owner_close:PROC
EXTERN boom_mhn_method_owner:BYTE
EXTERN boom_mhn_resolved_method_roots:BYTE
EXTERN fixture_exact_MH_layout:BYTE
EXTERN fixture_wmt_layout:BYTE
.data
ALIGN 8
PUBLIC boom_mhn_invoke_adapt_pool
boom_mhn_invoke_adapt_pool BYTE 128 DUP(0)
PUBLIC fixture_adapt_state
fixture_adapt_state BYTE 256 DUP(0)
; Q0 calls,D8 mode,Q16heap,Q24inputMH,Q32expectedMT,Q40adaptedMH,
; Q48actualMT,Q56callerRef,D64MHlive,D68MTlive,D72reflive,Q80GCfreed,
; D88leases,D92scratch,Q96closeStatus,Q112WMT,Q120RTYP,Q128ThrowableTYPE,
; Context32@160.
.code
PUBLIC fixture_adapt_as_type
fixture_adapt_as_type PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 lea rdi,fixture_adapt_state
 lock inc QWORD PTR [rdi]
 mov rax,[rsi]
 mov [rdi+24],rax
 mov rdx,[rax]
 mov [rdi+48],rdx
 mov rax,[rsi+8]
 mov [rdi+32],rax
 cmp DWORD PTR [rdi+8],1
 je fixture_adapt_zero
 cmp DWORD PTR [rdi+8],2
 je fixture_adapt_pending
 cmp DWORD PTR [rdi+8],3
 je fixture_adapt_wrong
 cmp DWORD PTR [rdi+8],4
 jne fixture_adapt_after_gc
 call fixture_adapt_collect
fixture_adapt_after_gc:
 cmp DWORD PTR [rdi+8],5
 je fixture_adapt_throw
 cmp DWORD PTR [rdi+8],6
 jne fixture_adapt_allocate
 lea rcx,boom_mhn_method_owner
 call boom_mhn_method_owner_close
 mov [rdi+96],rax
fixture_adapt_allocate:
 cmp DWORD PTR [rdi+8],7
 je fixture_adapt_original
 mov rcx,[rdi+16]
 lea rdx,fixture_exact_MH_layout
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz fixture_adapt_done
 mov rdx,[rsi+8]
 mov [rax],rdx
 mov rdx,[rsi]
 mov rdx,[rdx+8]
 mov [rax+8],rdx
 mov [rdi+40],rax
 jmp fixture_adapt_done
fixture_adapt_original:
 mov rax,[rsi]
 jmp fixture_adapt_done
fixture_adapt_wrong:
 mov rax,[rdi+56]
 jmp fixture_adapt_done
fixture_adapt_throw:
 mov rcx,[rdi+16]
 lea rdx,fixture_wmt_layout
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz fixture_adapt_done
 mov [rdi+112],rax
 mov rdx,rax
 mov rcx,rbx
 mov r8,[rdi+120]
 mov r9,[rdi+128]
 call boom_exception_set32
 xor eax,eax
 jmp fixture_adapt_done
fixture_adapt_pending:
 mov rax,[rdi+160]
 mov [rbx],rax
 mov rax,[rdi+168]
 mov [rbx+8],rax
 mov rax,[rdi+176]
 mov [rbx+16],rax
 mov rax,[rdi+184]
 mov [rbx+24],rax
fixture_adapt_zero:
 xor eax,eax
fixture_adapt_done:
 add rsp,32
 pop rdi
 pop rsi
 pop rbx
 ret
fixture_adapt_as_type ENDP

fixture_adapt_collect PROC PRIVATE FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 mov eax,DWORD PTR [boom_mhn_method_owner+72]
 mov [rdi+88],eax
 mov eax,DWORD PTR [boom_mhn_method_owner+80]
 mov [rdi+92],eax
 mov rcx,[rdi+16]
 lea rdx,boom_mhn_resolved_method_roots
 mov r8d,8192
 call boom_heap_collect
 mov [rdi+80],rax
 mov rcx,[rdi+16]
 mov rdx,[rdi+24]
 call boom_heap_contains
 mov [rdi+64],eax
 mov rcx,[rdi+16]
 mov rdx,[rdi+32]
 call boom_heap_contains
 mov [rdi+68],eax
 mov rcx,[rdi+16]
 mov rdx,[rdi+56]
 call boom_heap_contains
 mov [rdi+72],eax
 add rsp,40
 ret
fixture_adapt_collect ENDP
END
