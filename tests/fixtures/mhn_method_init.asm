OPTION CASEMAP:NONE
EXTERN boom_object_new:PROC
EXTERN boom_heap_collect:PROC
EXTERN boom_heap_contains:PROC
EXTERN boom_mhn_resolved_method_roots:BYTE
EXTERN boom_java_class_pool:BYTE
EXTERN fixture_rmn_initializations:DWORD
EXTERN fixture_callback_failure:DWORD
.data
ALIGN 8
PUBLIC boom_heap_ptr
boom_heap_ptr QWORD 0
PUBLIC boom_normal_method_pool
boom_normal_method_pool BYTE 192 DUP(0)
PUBLIC boom_layout5218
boom_layout5218 DWORD 04F424A43h,2
 QWORD 130
 DWORD 15,19
PUBLIC fixture619_gc_enabled
fixture619_gc_enabled DWORD 0
PUBLIC fixture619_gc_calls
fixture619_gc_calls DWORD 0
PUBLIC fixture619_gc_alive
fixture619_gc_alive DWORD 0
PUBLIC fixture619_gc_root_cells
fixture619_gc_root_cells DWORD 0
PUBLIC fixture619_gc_freed
fixture619_gc_freed QWORD 0
PUBLIC fixture619_watch_member
fixture619_watch_member QWORD 0
PUBLIC fixture619_watch_method
fixture619_watch_method QWORD 0
.data?
ALIGN 8
fixture619_gc_snapshot QWORD 20000 DUP(?)
.code
PUBLIC fixture619_new_method
fixture619_new_method PROC FRAME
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
 lea rdx,boom_layout5218
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz fixture619_new_method_done
 mov rdx,QWORD PTR [rsi+8]
 mov QWORD PTR [rax+24],rdx
 mov edx,DWORD PTR [rsi+16]
 mov DWORD PTR [rax+120],edx
 mov edx,DWORD PTR [rsi+24]
 mov DWORD PTR [rax+124],edx
 mov rdx,QWORD PTR [rsi+32]
 mov QWORD PTR [rax+112],rdx
fixture619_new_method_done:
 add rsp,40
 pop rsi
 pop rbx
 ret
fixture619_new_method ENDP

; Snapshot only registered owner and canonical-Class root banks. Watch pointers
; are diagnostics and are deliberately absent from the collector's root input.
PUBLIC fixture619_collect
fixture619_collect PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,48
 .allocstack 48
 .endprolog
 mov rbx,QWORD PTR [boom_heap_ptr]
 lea rsi,boom_mhn_resolved_method_roots
 lea rdi,fixture619_gc_snapshot
 mov ecx,8192
 rep movsq
 mov rsi,QWORD PTR [boom_java_class_pool+16]
 mov ecx,DWORD PTR [boom_java_class_pool+12]
 cmp ecx,6000
 ja fixture619_collect_bad
 mov DWORD PTR [rsp+32],ecx
 rep movsq
 xor edx,edx
 xor eax,eax
 lea r10,boom_mhn_resolved_method_roots
fixture619_count_roots:
 cmp QWORD PTR [r10+rdx*8],0
 je fixture619_count_next
 inc eax
fixture619_count_next:
 inc edx
 cmp edx,8192
 jb fixture619_count_roots
 mov DWORD PTR [fixture619_gc_root_cells],eax
 mov rcx,rbx
 lea rdx,fixture619_gc_snapshot
 mov r8d,DWORD PTR [rsp+32]
 add r8d,8192
 call boom_heap_collect
 mov QWORD PTR [fixture619_gc_freed],rax
 inc DWORD PTR [fixture619_gc_calls]
 mov DWORD PTR [fixture619_gc_alive],0
 mov rcx,rbx
 mov rdx,QWORD PTR [fixture619_watch_member]
 call boom_heap_contains
 test eax,eax
 jz fixture619_check_method
 or DWORD PTR [fixture619_gc_alive],1
fixture619_check_method:
 mov rcx,rbx
 mov rdx,QWORD PTR [fixture619_watch_method]
 call boom_heap_contains
 test eax,eax
 jz fixture619_collect_done
 or DWORD PTR [fixture619_gc_alive],2
fixture619_collect_done:
 mov rax,QWORD PTR [fixture619_gc_freed]
 jmp fixture619_collect_return
fixture619_collect_bad:
 int 3
 xor eax,eax
fixture619_collect_return:
 add rsp,48
 pop rdi
 pop rsi
 pop rbx
 ret
fixture619_collect ENDP

; Controlled SALC2 callback, not an original Java initializer implementation.
PUBLIC fixture619_rmn_initialize
fixture619_rmn_initialize PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 inc DWORD PTR [fixture_rmn_initializations]
 cmp DWORD PTR [fixture619_gc_enabled],0
 je fixture619_rmn_status
 call fixture619_collect
fixture619_rmn_status:
 mov eax,DWORD PTR [fixture_callback_failure]
 test eax,eax
 jz fixture619_rmn_done
 mov DWORD PTR [rbx],eax
fixture619_rmn_done:
 xor eax,eax
 add rsp,32
 pop rbx
 ret
fixture619_rmn_initialize ENDP
END
