; Controlled original-signature callbacks, not implementations of Java factory Code.
option casemap:none
EXTERN boom_object_new:PROC
EXTERN boom_heap_collect:PROC
EXTERN boom_heap_contains:PROC
EXTERN boom_mhn_method_owner:BYTE
EXTERN boom_mhn_resolved_method_roots:BYTE
EXTERN fixture_method_type_layout:BYTE
.data
ALIGN 8
PUBLIC fixture_wmt_state
fixture_wmt_state BYTE 256 DUP(0)
; Q0 MTcalls,Q8 WMTcalls,D16 mode,Q24 heap,Q32 rtype,Q40 Class[],Q48 expectedMT,
; Q56 actualMT,Q64 expectedMT,Q72 Throwable,Q80 userRef,D88 userContains,
; D92 expectedMTContains,D96 actualMTContains,D100 arrayContains,Q104 GCfreed,
; Context32 at112,D144 nonzero roots,D148 old leases,D152 oldscratch,
; D160 MTClassinitcalls,D164 InvokersClassinitcalls.
PUBLIC fixture_wmt_layout
fixture_wmt_layout DWORD 04F424A43h,2
 QWORD 44
 DWORD 5,6
.code
PUBLIC fixture_wmt_MT_initialize
fixture_wmt_MT_initialize PROC
 inc DWORD PTR [fixture_wmt_state+160]
 cmp DWORD PTR [fixture_wmt_state+16],8
 jne fixture_wmt_mt_init_done
 mov DWORD PTR [rcx],20
fixture_wmt_mt_init_done:
 xor eax,eax
 ret
fixture_wmt_MT_initialize ENDP
PUBLIC fixture_wmt_Invokers_initialize
fixture_wmt_Invokers_initialize PROC
 inc DWORD PTR [fixture_wmt_state+164]
 cmp DWORD PTR [fixture_wmt_state+16],10
 jne fixture_wmt_inv_init_done
 mov DWORD PTR [rcx],20
fixture_wmt_inv_init_done:
 xor eax,eax
 ret
fixture_wmt_Invokers_initialize ENDP

PUBLIC fixture_wmt_method_type_factory
; (ctx,{canonical rtype Class,actual Class[]})->normal MT
fixture_wmt_method_type_factory PROC FRAME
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
 lea rdi,fixture_wmt_state
 inc QWORD PTR [rdi]
 mov rax,QWORD PTR [rsi]
 mov QWORD PTR [rdi+32],rax
 mov rax,QWORD PTR [rsi+8]
 mov QWORD PTR [rdi+40],rax
 cmp DWORD PTR [rdi+16],1
 je fixture_wmt_mt_pending
 cmp DWORD PTR [rdi+16],3
 je fixture_wmt_mt_zero
 cmp DWORD PTR [rdi+16],9
 je fixture_wmt_mt_wrong
 cmp DWORD PTR [rdi+16],5
 je fixture_wmt_mt_gc
 cmp DWORD PTR [rdi+16],7
 jne fixture_wmt_mt_allocate
fixture_wmt_mt_gc:
 call fixture_wmt_collect
fixture_wmt_mt_allocate:
 mov rcx,QWORD PTR [rdi+24]
 lea rdx,fixture_method_type_layout
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz fixture_wmt_mt_done
 mov rdx,QWORD PTR [rsi]
 mov QWORD PTR [rax],rdx
 mov rdx,QWORD PTR [rsi+8]
 mov QWORD PTR [rax+8],rdx
 mov QWORD PTR [rdi+48],rax
 jmp fixture_wmt_mt_done
fixture_wmt_mt_pending:
 call fixture_wmt_pending
fixture_wmt_mt_zero:
 xor eax,eax
 jmp fixture_wmt_mt_done
fixture_wmt_mt_wrong:
 mov rax,QWORD PTR [rdi+80]
fixture_wmt_mt_done:
 add rsp,32
 pop rdi
 pop rsi
 pop rbx
 ret
fixture_wmt_method_type_factory ENDP

PUBLIC fixture_wmt_exception_factory
; (ctx,{actual MT,expected MT})->normal WrongMethodTypeException fixture object
fixture_wmt_exception_factory PROC FRAME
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
 lea rdi,fixture_wmt_state
 inc QWORD PTR [rdi+8]
 mov rax,QWORD PTR [rsi]
 mov QWORD PTR [rdi+56],rax
 mov rax,QWORD PTR [rsi+8]
 mov QWORD PTR [rdi+64],rax
 cmp DWORD PTR [rdi+16],2
 je fixture_wmt_throw_pending
 cmp DWORD PTR [rdi+16],4
 je fixture_wmt_throw_zero
 cmp DWORD PTR [rdi+16],6
 je fixture_wmt_throw_gc
 cmp DWORD PTR [rdi+16],7
 jne fixture_wmt_throw_allocate
fixture_wmt_throw_gc:
 call fixture_wmt_collect
fixture_wmt_throw_allocate:
 mov rcx,QWORD PTR [rdi+24]
 lea rdx,fixture_wmt_layout
 mov r8,rbx
 call boom_object_new
 mov QWORD PTR [rdi+72],rax
 jmp fixture_wmt_throw_done
fixture_wmt_throw_pending:
 call fixture_wmt_pending
fixture_wmt_throw_zero:
 xor eax,eax
fixture_wmt_throw_done:
 add rsp,32
 pop rdi
 pop rsi
 pop rbx
 ret
fixture_wmt_exception_factory ENDP

fixture_wmt_pending PROC PRIVATE
 mov rax,QWORD PTR [rdi+112]
 mov QWORD PTR [rbx],rax
 mov rax,QWORD PTR [rdi+120]
 mov QWORD PTR [rbx+8],rax
 mov rax,QWORD PTR [rdi+128]
 mov QWORD PTR [rbx+16],rax
 mov rax,QWORD PTR [rdi+136]
 mov QWORD PTR [rbx+24],rax
 ret
fixture_wmt_pending ENDP

fixture_wmt_collect PROC PRIVATE FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 mov eax,DWORD PTR [boom_mhn_method_owner+72]
 mov DWORD PTR [rdi+148],eax
 mov eax,DWORD PTR [boom_mhn_method_owner+80]
 mov DWORD PTR [rdi+152],eax
 xor ecx,ecx
 xor edx,edx
 lea r10,boom_mhn_resolved_method_roots
fixture_wmt_count_roots:
 cmp QWORD PTR [r10+rcx*8],0
 je fixture_wmt_count_next
 inc edx
fixture_wmt_count_next:
 inc ecx
 cmp ecx,8192
 jb fixture_wmt_count_roots
 mov DWORD PTR [rdi+144],edx
 mov rcx,QWORD PTR [rdi+24]
 lea rdx,boom_mhn_resolved_method_roots
 mov r8d,8192
 call boom_heap_collect
 add QWORD PTR [rdi+104],rax
 mov rcx,QWORD PTR [rdi+24]
 mov rdx,QWORD PTR [rdi+80]
 call boom_heap_contains
 mov DWORD PTR [rdi+88],eax
 mov rcx,QWORD PTR [rdi+24]
 mov rdx,QWORD PTR [rdi+64]
 call boom_heap_contains
 mov DWORD PTR [rdi+92],eax
 mov rcx,QWORD PTR [rdi+24]
 mov rdx,QWORD PTR [rdi+56]
 call boom_heap_contains
 mov DWORD PTR [rdi+96],eax
 mov rcx,QWORD PTR [rdi+24]
 mov rdx,QWORD PTR [rdi+40]
 call boom_heap_contains
 mov DWORD PTR [rdi+100],eax
 add rsp,40
 ret
fixture_wmt_collect ENDP
END
