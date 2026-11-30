; CWGW65536 / CWGP192 / CWST64. New native gateway; old635/Win32 stay opaque.
; One exact owner and one HWND. Java roots exist ONLY in the explicit130 bank.
; No callback is available merely because its abstract declaration exists.
EXTERN GetCurrentThreadId:PROC
EXTERN AcquireSRWLockExclusive:PROC
EXTERN ReleaseSRWLockExclusive:PROC
EXTERN AcquireSRWLockShared:PROC
EXTERN ReleaseSRWLockShared:PROC
EXTERN SetWindowSubclass:PROC
EXTERN GetWindowSubclass:PROC
EXTERN RemoveWindowSubclass:PROC
EXTERN DefSubclassProc:PROC
EXTERN PeekMessageW:PROC
EXTERN TranslateMessage:PROC
EXTERN DispatchMessageW:PROC
EXTERN PostQuitMessage:PROC
EXTERN GetClientRect:PROC
EXTERN GetWindowRect:PROC
EXTERN SetWindowTextW:PROC
EXTERN QueryPerformanceCounter:PROC
EXTERN QueryPerformanceFrequency:PROC
EXTERN GetDpiForWindow:PROC
EXTERN boom_heap_contains:PROC
EXTERN boom_runtime_instanceof:PROC
EXTERN boom_vulkan_render_owner_init:PROC
EXTERN boom_vulkan_render_owner_open:PROC
EXTERN boom_vulkan_render_owner_close:PROC
EXTERN boom_client_window_gateway_pool:BYTE

CW_FRAME MACRO fn, space, visibility:=<PRIVATE>
fn PROC visibility FRAME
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
 sub rsp,space
 .allocstack space
 .endprolog
ENDM
CW_RETURN MACRO fn, space
 add rsp,space
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
fn ENDP
ENDM
.data
ALIGN 8
PUBLIC boom_client_window_gateway_owner
PUBLIC boom_client_window_callback_roots
boom_client_window_gateway_owner BYTE 65536 DUP(0)
boom_client_window_callback_roots QWORD 130 DUP(0)
.const
PUBLIC boom_client_window_callback_span
boom_client_window_callback_span QWORD boom_client_window_callback_roots,130
.code
; Pool pointers are trusted immutable source metadata, not caller fn pointers.
; It must be the exact linked pool, actual JCLS heap/map and source namespace.
cw_pool PROC PRIVATE
 xor eax,eax
 lea r10,boom_client_window_gateway_pool
 cmp rcx,r10
 jne cw_pool_done
 cmp DWORD PTR [rcx],050475743h
 jne cw_pool_done
 cmp DWORD PTR [rcx+4],1
 jne cw_pool_done
 cmp DWORD PTR [rcx+8],192
 jne cw_pool_done
 cmp DWORD PTR [rcx+12],128
 jne cw_pool_done
 lea r10,boom_client_window_callback_roots
 cmp [rcx+40],r10
 jne cw_pool_done
 lea r10,boom_client_window_gateway_owner
 cmp [rcx+80],r10
 jne cw_pool_done
 add r10,8192
 cmp [rcx+48],r10
 jne cw_pool_done
 lea r10,boom_client_window_callback_span
 cmp [rcx+88],r10
 jne cw_pool_done
 cmp DWORD PTR [rcx+100],130
 jne cw_pool_done
 cmp DWORD PTR [rcx+104],13
 jne cw_pool_done
 mov r10d,[rcx+108]
 and r10d,NOT 60
 jnz cw_pool_done
 cmp QWORD PTR [rcx+56],0
 je cw_pool_done
 cmp QWORD PTR [rcx+64],0
 je cw_pool_done
 cmp QWORD PTR [rcx+72],0
 je cw_pool_done
 cmp QWORD PTR [rcx+128],0
 je cw_pool_done
 cmp DWORD PTR [rcx+136],0
 je cw_pool_done
 cmp DWORD PTR [rcx+136],65536
 ja cw_pool_done
 cmp DWORD PTR [rcx+140],64
 jne cw_pool_done
 mov r10,[rcx+16]
 test r10,r10
 jz cw_pool_done
 mov r10,[r10]
 test r10,r10
 jz cw_pool_done
 cmp DWORD PTR [r10],048454150h
 jne cw_pool_done
 cmp DWORD PTR [r10+4],1
 jne cw_pool_done
 mov r10,[rcx+24]
 test r10,r10
 jz cw_pool_done
 cmp DWORD PTR [r10],052545950h
 jne cw_pool_done
 cmp DWORD PTR [r10+4],2
 je cw_pool_indexed
 cmp DWORD PTR [r10+4],1
 jne cw_pool_done
 mov r11d,[r10+8]
 dec r11d
 cmp r11d,65535
 ja cw_pool_done
 mov r11d,[r10+12]
 dec r11d
 cmp r11d,16383
 ja cw_pool_done
 jmp cw_pool_rows
cw_pool_indexed:
 mov r11d,[r10+8]
 dec r11d
 cmp r11d,0FFFFFh
 ja cw_pool_done
 mov r11d,[r10+12]
 dec r11d
 cmp r11d,0FFFFFh
 ja cw_pool_done
cw_pool_rows:
 cmp QWORD PTR [r10+16],0
 je cw_pool_done
 mov r11d,[r10+12]
 cmp [rcx+96],r11d
 jne cw_pool_done
 mov r10,[rcx+32]
 test r10,r10
 jz cw_pool_done
 cmp DWORD PTR [r10],04A434C53h
 jne cw_pool_done
 cmp DWORD PTR [r10+4],1
 jne cw_pool_done
 cmp [r10+12],r11d
 jne cw_pool_done
 mov r11,[rcx+16]
 cmp [r10+48],r11
 jne cw_pool_done
 mov r11,[rcx+24]
 cmp [r10+40],r11
 jne cw_pool_done
 mov eax,1
cw_pool_done:
 ret
cw_pool ENDP

; Return exact owner or NULL; same-thread and root-lease checks are per operation.
cw_owner PROC PRIVATE
 xor eax,eax
 lea r10,boom_client_window_gateway_owner
 cmp rcx,r10
 jne cw_owner_done
 cmp DWORD PTR [rcx],057475743h
 jne cw_owner_done
 cmp DWORD PTR [rcx+4],1
 jne cw_owner_done
 cmp DWORD PTR [rcx+8],65536
 jne cw_owner_done
 cmp [rcx+16],rcx
 jne cw_owner_done
 lea r10,boom_client_window_gateway_pool
 cmp [rcx+72],r10
 jne cw_owner_done
 mov r10,[rcx+32]
 test r10,r10
 jz cw_owner_done
 mov r10,[r10]
 cmp [rcx+184],r10
 jne cw_owner_done
 mov rax,rcx
cw_owner_done:
 ret
cw_owner ENDP

; Nonoverlap/overflow guard, no dereference. RCX/RDX buffer; R8/R9 protected.
cw_disjoint PROC PRIVATE
 mov r10,rcx
 add r10,rdx
 jc cw_disjoint_bad
 mov r11,r8
 add r11,r9
 jc cw_disjoint_bad
 cmp r10,r8
 jbe cw_disjoint_good
 cmp rcx,r11
 jb cw_disjoint_bad
cw_disjoint_good:
 mov eax,1
 ret
cw_disjoint_bad:
 xor eax,eax
 ret
cw_disjoint ENDP

PUBLIC boom_client_window_gateway_init
CW_FRAME boom_client_window_gateway_init,32,PUBLIC
 mov rbx,rcx
 mov r12,rdx
 mov rcx,rdx
 call cw_pool
 test eax,eax
 jz cw_init_bad
 lea rax,boom_client_window_gateway_owner
 cmp rbx,rax
 jne cw_init_bad
 mov rsi,rbx
 mov ecx,8192
cw_init_zero:
 cmp QWORD PTR [rsi],0
 jne cw_init_state
 add rsi,8
 dec ecx
 jnz cw_init_zero
 lea rsi,boom_client_window_callback_roots
 mov ecx,130
cw_init_roots_zero:
 cmp QWORD PTR [rsi],0
 jne cw_init_state
 add rsi,8
 dec ecx
 jnz cw_init_roots_zero
 mov DWORD PTR [rbx],057475743h
 mov DWORD PTR [rbx+4],1
 mov DWORD PTR [rbx+8],65536
 mov DWORD PTR [rbx+12],1
 mov [rbx+16],rbx
 mov [rbx+72],r12
 mov rax,[r12+16]
 mov [rbx+32],rax
 mov rax,[rax]
 mov [rbx+184],rax
 mov rax,[r12+24]
 mov [rbx+40],rax
 mov rax,[r12+32]
 mov [rbx+48],rax
 mov rax,[r12+64]
 mov [rbx+56],rax
 mov rax,[r12+72]
 mov [rbx+64],rax
 lea rax,boom_client_window_callback_roots
 mov [rbx+144],rax
 mov QWORD PTR [rbx+152],130
 mov DWORD PTR [rbx+124],256
 mov QWORD PTR [rbx+160],1
 call GetCurrentThreadId
 mov [rbx+24],eax
 lea rcx,[rbx+4096]
 call boom_vulkan_render_owner_init
 jmp cw_init_done
cw_init_bad:
 mov eax,13
 jmp cw_init_done
cw_init_state:
 mov eax,5023
cw_init_done:
 CW_RETURN boom_client_window_gateway_init,32

; Validate a closure token. RBX owner, RDX token -> RAX Record64 or0.
cw_token PROC PRIVATE
 xor eax,eax
 mov r10,rdx
 shr r10,56
 cmp r10d,0CBh
 jne cw_token_done
 movzx r10d,dx
 dec r10d
 cmp r10d,128
 jae cw_token_done
 shl r10d,6
 lea r11,[rbx+r10+8192]
 cmp DWORD PTR [r11],1
 jne cw_token_done
 cmp [r11+16],rdx
 jne cw_token_done
 mov eax,[r11+24]
 cmp eax,128
 jae cw_token_no
 lea r10,boom_client_window_callback_roots
 cmp QWORD PTR [r10+rax*8],0
 je cw_token_no
 mov rax,r11
 ret
cw_token_no:
 xor eax,eax
cw_token_done:
 ret
cw_token ENDP

; Caller has validated source kind/heap/type, no Java/OS call while holding lock.
; RBX owner, R12 pool, R13 oop, R14D kind -> RAX native closure token.
CW_FRAME cw_callback_create,32
 lea rcx,[rbx+224]
 call AcquireSRWLockExclusive
 xor edi,edi
cw_cb_find:
 mov eax,edi
 shl eax,6
 lea rsi,[rbx+rax+8192]
 cmp DWORD PTR [rsi],0
 je cw_cb_commit
 inc edi
 cmp edi,128
 jb cw_cb_find
 mov DWORD PTR [rbx+128],122
 xor r15d,r15d
 jmp cw_cb_unlock
cw_cb_commit:
 mov rax,[rbx+160]
 mov edx,0FFFFFFFFh
 cmp rax,rdx
 jae cw_cb_generation
 inc QWORD PTR [rbx+160]
 mov [rsi+8],rax
 shl rax,16
 mov r15,0CB00000000000000h
 or r15,rax
 lea eax,[rdi+1]
 or r15,rax
 mov [rsi+16],r15
 mov [rsi+4],r14d
 mov [rsi+24],edi
 mov eax,r14d
 dec eax
 shl eax,5
 mov rdx,[r12+56]
 mov ecx,[rdx+rax+8]
 mov [rsi+28],ecx
 mov rcx,[rdx+rax+24]
 mov [rsi+32],rcx
 lea rdx,boom_client_window_callback_roots
 mov [rdx+rdi*8],r13
 mov DWORD PTR [rsi],1
 jmp cw_cb_unlock
cw_cb_generation:
 mov DWORD PTR [rbx+128],50
 xor r15d,r15d
cw_cb_unlock:
 lea rcx,[rbx+224]
 call ReleaseSRWLockExclusive
 mov rax,r15
 CW_RETURN cw_callback_create,32

; Window query is read-only; do not write the opaque original close flag.
cw_window_token PROC PRIVATE
 xor eax,eax
 cmp DWORD PTR [rbx+12],3
 jne cw_wtoken_done
 cmp [rbx+80],rdx
 jne cw_wtoken_done
 mov r10,[rbx+88]
 test r10,r10
 jz cw_wtoken_done
 cmp [rbx+6048],r10
 jne cw_wtoken_done
 mov eax,1
cw_wtoken_done:
 ret
cw_window_token ENDP

PUBLIC boom_client_window_gateway_roots_begin
CW_FRAME boom_client_window_gateway_roots_begin,32,PUBLIC
 mov r12,rcx
 mov r13,rdx
 call cw_pool
 test eax,eax
 jz cw_roots_bad
 test r13,r13
 jz cw_roots_bad
 test r13b,7
 jnz cw_roots_bad
 mov rcx,r13
 mov edx,16
 lea r8,boom_client_window_gateway_owner
 mov r9d,65536
 call cw_disjoint
 test eax,eax
 jz cw_roots_bad
 mov rcx,r13
 mov edx,16
 lea r8,boom_client_window_callback_roots
 mov r9d,1040
 call cw_disjoint
 test eax,eax
 jz cw_roots_bad
 mov rcx,r13
 mov edx,16
 mov r8,r12
 mov r9d,192
 call cw_disjoint
 test eax,eax
 jz cw_roots_bad
 lea rbx,boom_client_window_gateway_owner
 mov rcx,rbx
 call cw_owner
 test rax,rax
 jz cw_roots_bad
 ; Claim before acquiring the shared lock. Recursive same-thread calls return
 ; busy instead of attempting shared->exclusive or nested shared acquisition.
 call GetCurrentThreadId
 mov edx,eax
 xor eax,eax
 lock cmpxchg DWORD PTR [rbx+108],edx
 jnz cw_roots_busy
 lea rcx,[rbx+224]
 call AcquireSRWLockShared
 lea rax,boom_client_window_callback_roots
 mov [r13],rax
 mov QWORD PTR [r13+8],130
 xor eax,eax
 jmp cw_roots_done
cw_roots_busy:
 mov eax,170
 jmp cw_roots_done
cw_roots_bad:
 mov eax,13
cw_roots_done:
 CW_RETURN boom_client_window_gateway_roots_begin,32

PUBLIC boom_client_window_gateway_roots_end
CW_FRAME boom_client_window_gateway_roots_end,32,PUBLIC
 call cw_pool
 test eax,eax
 jz cw_rend_bad
 lea rbx,boom_client_window_gateway_owner
 call GetCurrentThreadId
 cmp [rbx+108],eax
 jne cw_rend_thread
 lea rcx,[rbx+224]
 call ReleaseSRWLockShared
 mov DWORD PTR [rbx+108],0
 cmp DWORD PTR [rbx+208],1
 jne cw_rend_clean
 mov rcx,rbx
 call cw_finish_dispatch
cw_rend_clean:
 xor eax,eax
 jmp cw_rend_done
cw_rend_bad:
 mov eax,13
 jmp cw_rend_done
cw_rend_thread:
 mov eax,1444
cw_rend_done:
 CW_RETURN boom_client_window_gateway_roots_end,32

; RCX Context32, RDX rawargv, R8 exact member of sourceSite catalogue, R9 pool.
; Return is raw native scalar; status lives in owner. Facade/source adaptation
; must map it according to the ORIGINAL operation descriptor, never fake GL caps.
PUBLIC boom_client_window_gateway_call
CW_FRAME boom_client_window_gateway_call,288,PUBLIC
 mov r15,rcx
 mov r13,rdx
 mov r14,r8
 mov r12,r9
 xor eax,eax
 test r15,r15
 jz cw_call_done
 cmp DWORD PTR [r15],0
 jne cw_call_done
 cmp QWORD PTR [r15+16],0
 jne cw_call_done
 mov rcx,r12
 call cw_pool
 test eax,eax
 jz cw_call_unbound
 lea rbx,boom_client_window_gateway_owner
 mov rcx,rbx
 call cw_owner
 test rax,rax
 jz cw_call_unbound
 call GetCurrentThreadId
 cmp eax,[rbx+24]
 jne cw_call_thread
 cmp DWORD PTR [rbx+108],0
 jne cw_call_busy
 cmp DWORD PTR [rbx+28],0
 jne cw_call_busy
 mov rax,r14
 sub rax,[r12+128]
 jc cw_call_bad
 test eax,63
 jnz cw_call_bad
 shr rax,6
 mov ecx,[r12+136]
 cmp rax,rcx
 jae cw_call_bad
 cmp DWORD PTR [r14],054535743h
 jne cw_call_bad
 cmp DWORD PTR [r14+4],1
 jne cw_call_bad
 cmp DWORD PTR [r14+8],64
 jne cw_call_bad
 ; Initial component catalogue is explicitly INTERNAL. It does not invent
 ; an original Java class/method/CP identity while source adapters are absent.
 cmp DWORD PTR [r14+20],080000001h
 jne cw_call_bad
 cmp DWORD PTR [r14+24],0
 jne cw_call_bad
 cmp DWORD PTR [r14+28],0
 jne cw_call_bad
 cmp QWORD PTR [r14+32],0
 jne cw_call_bad
 mov rax,[r12+64]
 cmp [r14+40],rax
 jne cw_call_bad
 mov rax,[r12+72]
 cmp [r14+48],rax
 jne cw_call_bad
 cmp QWORD PTR [r14+56],0
 jne cw_call_bad
 mov eax,[r14+16]
 cmp eax,8
 ja cw_call_bad
 test eax,eax
 jz cw_call_args_ok
 test r13,r13
 jz cw_call_bad
 test r13b,7
 jnz cw_call_bad
 mov rcx,r13
 mov edx,eax
 shl edx,3
 mov r8,rbx
 mov r9d,65536
 call cw_disjoint
 test eax,eax
 jz cw_call_bad
cw_call_args_ok:
 mov DWORD PTR [rbx+28],1
 mov DWORD PTR [rbx+128],0
 mov edi,[r14+12]
 cmp DWORD PTR [rbx+12],6
 je cw_op_state
 cmp edi,1
 je cw_op_init
 cmp edi,2
 je cw_op_open
 cmp edi,3
 je cw_op_ready
 cmp edi,4
 je cw_op_new_callback
 cmp edi,5
 je cw_op_set_callback
 cmp edi,6
 je cw_op_free_callback
 cmp edi,7
 je cw_op_poll
 cmp edi,8
 je cw_op_drain
 cmp edi,9
 je cw_op_geometry
 cmp edi,10
 je cw_op_should_close
 cmp edi,11
 je cw_op_set_close
 cmp edi,12
 je cw_op_title
 cmp edi,13
 je cw_op_time
 cmp edi,14
 je cw_op_close
 cmp edi,15
 je cw_op_terminate
 cmp edi,22
 je cw_op_abandon
 jmp cw_op_unsupported
cw_op_init:
 cmp DWORD PTR [r14+16],0
 jne cw_op_bad
 mov eax,1
 jmp cw_op_leave
cw_op_ready:
 cmp DWORD PTR [r14+16],1
 jne cw_op_bad
 mov rdx,[r13]
 call cw_window_token
 test eax,eax
 jz cw_op_bad
 mov eax,1
 jmp cw_op_leave
cw_op_new_callback:
 cmp DWORD PTR [r14+16],2
 jne cw_op_bad
 mov r10,[r13+8]
 dec r10
 cmp r10,13
 jae cw_op_bad
 mov eax,[r12+108]
 bt eax,r10d
 jnc cw_op_unsupported
 mov eax,r10d
 shl eax,5
 mov rdx,[r12+56]
 lea rsi,[rdx+rax]
 cmp DWORD PTR [rsi+4],1
 jne cw_op_unsupported
 cmp QWORD PTR [rsi+16],0
 je cw_op_unsupported
 cmp QWORD PTR [rsi+24],0
 je cw_op_unsupported
 mov edx,[r13+8]
 cmp [rsi],edx
 jne cw_op_bad
 mov eax,[rsi+8]
 cmp eax,[r12+96]
 jae cw_op_bad
 imul rax,48
 mov rdx,[r12+32]
 mov rdx,[rdx+24]
 test rdx,rdx
 jz cw_op_bad
 mov rdx,[rdx+rax]
 cmp rdx,[rsi+16]
 jne cw_op_bad
 cmp DWORD PTR [rdx+8],2
 jne cw_op_bad
 mov rcx,[r12+16]
 mov rcx,[rcx]
 mov rdx,[r13]
 call boom_heap_contains
 test eax,eax
 jz cw_op_bad
 mov rcx,[r13]
 mov rdx,[r12+24]
 mov r8,[rsi+16]
 mov r9,r15
 call boom_runtime_instanceof
 test eax,eax
 jz cw_op_bad
 mov r14d,[r13+8]
 mov r13,[r13]
 call cw_callback_create
 jmp cw_op_leave
cw_op_set_callback:
 cmp DWORD PTR [r14+16],3
 jne cw_op_bad
 mov rdx,[r13]
 call cw_window_token
 test eax,eax
 jz cw_op_bad
 mov rax,[r13+8]
 dec rax
 cmp rax,13
 jae cw_op_bad
 mov edi,eax
 mov eax,[r12+108]
 bt eax,edi
 jnc cw_op_unsupported
 xor esi,esi
 mov rdx,[r13+16]
 test rdx,rdx
 jz cw_set_valid
 call cw_token
 test rax,rax
 jz cw_op_bad
 lea edx,[rdi+1]
 cmp [rax+4],edx
 jne cw_op_bad
 mov rsi,rax
cw_set_valid:
 lea rcx,[rbx+224]
 call AcquireSRWLockExclusive
 mov r14,[rbx+rdi*8+256]
 mov rdx,r14
 test rdx,rdx
 jz cw_set_commit
 call cw_token
 test rax,rax
 jz cw_set_corrupt
 dec DWORD PTR [rax+40]
cw_set_commit:
 test rsi,rsi
 jz cw_set_clear
 inc DWORD PTR [rsi+40]
 mov rax,[rsi+16]
 jmp cw_set_store
cw_set_clear:
 xor eax,eax
cw_set_store:
 mov [rbx+rdi*8+256],rax
 lea rcx,[rbx+224]
 call ReleaseSRWLockExclusive
 mov rax,r14
 jmp cw_op_leave
cw_set_corrupt:
 lea rcx,[rbx+224]
 call ReleaseSRWLockExclusive
 jmp cw_op_bad
cw_op_free_callback:
 cmp DWORD PTR [r14+16],1
 jne cw_op_bad
 mov rdx,[r13]
 call cw_token
 test rax,rax
 jz cw_op_bad
 mov rsi,rax
 cmp DWORD PTR [rsi+40],0
 jne cw_op_busy
 cmp DWORD PTR [rsi+44],0
 jne cw_op_busy
 lea rcx,[rbx+224]
 call AcquireSRWLockExclusive
 mov eax,[rsi+24]
 lea rdx,boom_client_window_callback_roots
 mov QWORD PTR [rdx+rax*8],0
 mov rdi,rsi
 xor eax,eax
 mov ecx,8
 rep stosq
 lea rcx,[rbx+224]
 call ReleaseSRWLockExclusive
 mov eax,1
 jmp cw_op_leave
cw_op_should_close:
 cmp DWORD PTR [r14+16],1
 jne cw_op_bad
 mov rdx,[r13]
 call cw_window_token
 test eax,eax
 jz cw_op_bad
 mov eax,[rbx+136]
 or eax,[rbx+6072]
 setnz al
 movzx eax,al
 jmp cw_op_leave
cw_op_set_close:
 cmp DWORD PTR [r14+16],2
 jne cw_op_bad
 mov rdx,[r13]
 call cw_window_token
 test eax,eax
 jz cw_op_bad
 mov rax,[r13+8]
 cmp rax,1
 ja cw_op_bad
 test eax,eax
 jnz cw_set_own_close
 cmp DWORD PTR [rbx+6072],0
 jne cw_op_unsupported
cw_set_own_close:
 mov [rbx+136],eax
 mov eax,1
 jmp cw_op_leave
cw_op_time:
 cmp DWORD PTR [r14+16],0
 jne cw_op_bad
 lea rcx,[rsp+128]
 call QueryPerformanceFrequency
 test eax,eax
 jz cw_op_OS_error
 cmp QWORD PTR [rsp+128],0
 je cw_op_OS_error
 lea rcx,[rsp+136]
 call QueryPerformanceCounter
 test eax,eax
 jz cw_op_OS_error
 cvtsi2sd xmm0,QWORD PTR [rsp+136]
 cvtsi2sd xmm1,QWORD PTR [rsp+128]
 divsd xmm0,xmm1
 movq rax,xmm0
 jmp cw_op_leave
cw_op_geometry:
 cmp DWORD PTR [r14+16],2
 jne cw_op_bad
 mov rdx,[r13]
 call cw_window_token
 test eax,eax
 jz cw_op_bad
 mov rsi,[r13+8]
 test rsi,rsi
 jz cw_op_bad
 test sil,7
 jnz cw_op_bad
 mov rcx,rsi
 mov edx,32
 mov r8,rbx
 mov r9d,65536
 call cw_disjoint
 test eax,eax
 jz cw_op_bad
 mov rcx,rsi
 mov edx,32
 lea r8,boom_client_window_callback_roots
 mov r9d,1040
 call cw_disjoint
 test eax,eax
 jz cw_op_bad
 mov rcx,rsi
 mov edx,32
 mov r8,r15
 mov r9d,32
 call cw_disjoint
 test eax,eax
 jz cw_op_bad
 mov rcx,[rbx+88]
 lea rdx,[rsp+128]
 call GetClientRect
 test eax,eax
 jz cw_op_OS_error
 mov rcx,[rbx+88]
 lea rdx,[rsp+144]
 call GetWindowRect
 test eax,eax
 jz cw_op_OS_error
 mov rax,[rsp+128]
 mov [rsi],rax
 mov rax,[rsp+136]
 mov [rsi+8],rax
 mov rax,[rsp+144]
 mov [rsi+16],rax
 mov rax,[rsp+152]
 mov [rsi+24],rax
 mov eax,1
 jmp cw_op_leave
cw_op_title:
 ; Native UTF16 span is an explicit source-facade input, not an unchecked
 ; Java pointer or user-supplied function address. It remains valid for call.
 cmp DWORD PTR [r14+16],3
 jne cw_op_bad
 mov rdx,[r13]
 call cw_window_token
 test eax,eax
 jz cw_op_bad
 cmp QWORD PTR [r13+16],255
 ja cw_op_bad
 mov rdx,[r13+8]
 test rdx,rdx
 jz cw_op_bad
 mov eax,[r13+16]
 cmp WORD PTR [rdx+rax*2],0
 jne cw_op_bad
 mov rcx,[rbx+88]
 call SetWindowTextW
 test eax,eax
 jz cw_op_OS_error
 mov eax,1
 jmp cw_op_leave
cw_op_open:
 cmp DWORD PTR [r14+16],1
 jne cw_op_bad
 cmp DWORD PTR [rbx+104],0
 jne cw_op_busy
 cmp DWORD PTR [rbx+120],0
 jne cw_op_busy
 cmp DWORD PTR [rbx+12],1
 je cw_open_state
 cmp DWORD PTR [rbx+12],4
 jne cw_op_busy
cw_open_state:
 mov eax,0FFFFFFFFh
 cmp QWORD PTR [rbx+160],rax
 jae cw_op_unsupported
 mov DWORD PTR [rbx+12],2
 lea rcx,[rbx+4096]
 mov rdx,[r13]
 call boom_vulkan_render_owner_open
 test eax,eax
 jnz cw_open_failed
 mov rax,[rbx+6048]
 test rax,rax
 jz cw_open_corrupt
 mov [rbx+88],rax
 mov rcx,rax
 call GetDpiForWindow
 cmp eax,96
 jne cw_open_DPI_unsupported
 mov rcx,[rbx+88]
 lea rdx,boom_client_window_subclass
 mov r8,rbx
 lea r9,[rsp+128]
 call GetWindowSubclass
 test eax,eax
 jnz cw_open_corrupt
 mov rcx,[rbx+88]
 lea rdx,boom_client_window_subclass
 mov r8,rbx
 mov r9,rbx
 call SetWindowSubclass
 test eax,eax
 jz cw_open_OS_failed
 mov DWORD PTR [rbx+96],1
 mov rax,[rbx+160]
 inc QWORD PTR [rbx+160]
 shl rax,16
 mov rdx,05700000000000001h
 or rax,rdx
 mov [rbx+80],rax
 mov DWORD PTR [rbx+136],0
 mov DWORD PTR [rbx+140],0
 mov DWORD PTR [rbx+12],3
 jmp cw_op_leave
cw_open_corrupt:
 mov DWORD PTR [rbx+128],13
 jmp cw_open_rollback
cw_open_DPI_unsupported:
 mov DWORD PTR [rbx+128],50
 jmp cw_open_rollback
cw_open_OS_failed:
 mov DWORD PTR [rbx+128],31
cw_open_rollback:
 lea rcx,[rbx+4096]
 call boom_vulkan_render_owner_close
 test eax,eax
 jnz cw_open_cleanup_failed
 mov QWORD PTR [rbx+88],0
 mov DWORD PTR [rbx+12],4
 xor eax,eax
 jmp cw_op_leave
cw_open_failed:
 mov [rbx+128],eax
 cmp DWORD PTR [rbx+4108],5
 je cw_open_cleanup_failed
 mov DWORD PTR [rbx+12],4
 xor eax,eax
 jmp cw_op_leave
cw_open_cleanup_failed:
 mov DWORD PTR [rbx+12],5
 xor eax,eax
 jmp cw_op_leave
cw_op_poll:
 cmp DWORD PTR [r14+16],2
 jne cw_op_bad
 mov rdx,[r13]
 call cw_window_token
 test eax,eax
 jz cw_op_bad
 cmp DWORD PTR [rbx+104],0
 jne cw_op_busy
 mov r8,[r13+8]
 test r8,r8
 jz cw_op_bad
 cmp r8,256
 ja cw_op_bad
 mov rcx,r15
 mov rdx,rbx
 call cw_poll
 jmp cw_op_leave
cw_op_drain:
 cmp DWORD PTR [r14+16],1
 jne cw_op_bad
 cmp DWORD PTR [rbx+104],0
 jne cw_op_busy
 mov r8,[r13]
 test r8,r8
 jz cw_op_bad
 cmp r8,256
 ja cw_op_bad
 mov rcx,r15
 mov rdx,rbx
 call cw_drain
 jmp cw_op_leave
cw_op_close:
 cmp DWORD PTR [r14+16],1
 jne cw_op_bad
 cmp DWORD PTR [rbx+104],0
 jne cw_op_busy
 cmp DWORD PTR [rbx+100],0
 jne cw_op_busy
 cmp DWORD PTR [rbx+120],0
 jne cw_op_busy
 mov rax,[r13]
 cmp rax,[rbx+80]
 jne cw_op_bad
 cmp DWORD PTR [rbx+12],4
 je cw_close_already
 cmp DWORD PTR [rbx+12],3
 je cw_close_state
 cmp DWORD PTR [rbx+12],5
 jne cw_op_bad
cw_close_state:
 cmp DWORD PTR [rbx+96],0
 je cw_close_Vulkan
 mov rcx,[rbx+88]
 lea rdx,boom_client_window_subclass
 mov r8,rbx
 lea r9,[rsp+128]
 call GetWindowSubclass
 test eax,eax
 jz cw_close_failed
 cmp [rsp+128],rbx
 jne cw_close_failed
 mov rcx,[rbx+88]
 lea rdx,boom_client_window_subclass
 mov r8,rbx
 call RemoveWindowSubclass
 test eax,eax
 jz cw_close_failed
 mov DWORD PTR [rbx+96],0
cw_close_Vulkan:
 lea rcx,[rbx+4096]
 call boom_vulkan_render_owner_close
 test eax,eax
 jnz cw_close_failed
 ; Only OUR slot/record state changes. Original inner Win32 state is opaque.
 lea rcx,[rbx+224]
 call AcquireSRWLockExclusive
 mov edi,2
cw_close_slots:
 mov rdx,[rbx+rdi*8+256]
 test rdx,rdx
 jz cw_close_next_slot
 call cw_token
 test rax,rax
 jz cw_close_next_slot
 dec DWORD PTR [rax+40]
 mov QWORD PTR [rbx+rdi*8+256],0
cw_close_next_slot:
 inc edi
 cmp edi,13
 jb cw_close_slots
 lea rcx,[rbx+224]
 call ReleaseSRWLockExclusive
 mov DWORD PTR [rbx+12],4
 mov QWORD PTR [rbx+88],0
cw_close_already:
 mov eax,1
 jmp cw_op_leave
cw_close_failed:
 mov DWORD PTR [rbx+12],5
 jmp cw_op_OS_error
cw_op_terminate:
 cmp DWORD PTR [r14+16],0
 jne cw_op_bad
 cmp DWORD PTR [rbx+104],0
 jne cw_op_busy
 cmp DWORD PTR [rbx+96],0
 jne cw_op_busy
 cmp DWORD PTR [rbx+120],0
 jne cw_op_busy
 cmp QWORD PTR [rbx+88],0
 jne cw_op_busy
 cmp DWORD PTR [rbx+12],1
 je cw_terminate_scan
 cmp DWORD PTR [rbx+12],4
 jne cw_op_busy
cw_terminate_scan:
 lea rsi,boom_client_window_callback_roots
 mov ecx,130
cw_terminate_cell:
 cmp QWORD PTR [rsi],0
 jne cw_op_busy
 add rsi,8
 dec ecx
 jnz cw_terminate_cell
 mov DWORD PTR [rbx+12],6
 mov eax,1
 jmp cw_op_leave
cw_op_abandon:
 ; Internal error-abort acknowledgement, not a GLFW "events processed" success.
 cmp DWORD PTR [r14+16],2
 jne cw_op_bad
 cmp DWORD PTR [rbx+104],0
 jne cw_op_busy
 mov rdx,[r13]
 call cw_window_token
 test eax,eax
 jz cw_op_bad
 mov eax,[rbx+140]
 test eax,eax
 jz cw_op_bad
 cmp [r13+8],rax
 jne cw_op_bad
 mov ecx,2
cw_abandon_slots:
 cmp QWORD PTR [rbx+rcx*8+256],0
 jne cw_op_busy
 inc ecx
 cmp ecx,13
 jb cw_abandon_slots
 mov eax,[rbx+120]
 mov DWORD PTR [rbx+112],0
 mov DWORD PTR [rbx+116],0
 mov DWORD PTR [rbx+120],0
 mov edx,[rbx+140]
 mov [rbx+128],edx
 jmp cw_op_leave
cw_op_state:
 mov DWORD PTR [rbx+128],5023
 xor eax,eax
 jmp cw_op_leave
cw_op_unsupported:
 mov DWORD PTR [rbx+128],50
 xor eax,eax
 jmp cw_op_leave
cw_op_bad:
 mov DWORD PTR [rbx+128],87
 xor eax,eax
 jmp cw_op_leave
cw_op_busy:
 mov DWORD PTR [rbx+128],170
 xor eax,eax
 jmp cw_op_leave
cw_op_OS_error:
 mov DWORD PTR [rbx+128],31
 xor eax,eax
cw_op_leave:
 mov DWORD PTR [rbx+28],0
 jmp cw_call_done
cw_call_bad:
 mov DWORD PTR [rbx+128],87
 xor eax,eax
 jmp cw_call_done
cw_call_thread:
 mov DWORD PTR [rbx+128],1444
 xor eax,eax
 jmp cw_call_done
cw_call_busy:
 mov DWORD PTR [rbx+128],170
 xor eax,eax
 jmp cw_call_done
cw_call_unbound:
 mov DWORD PTR [boom_client_window_gateway_owner+128],13
 xor eax,eax
cw_call_done:
 CW_RETURN boom_client_window_gateway_call,288

; No Java oops in this queue. Only implemented scalar Windows event kinds3..6.
; RCX owner, EDX kind, R8/R9 scalar data; return1 queued/0 unsubscribed or error.
cw_enqueue PROC PRIVATE
 xor eax,eax
 mov r10d,edx
 dec r10d
 cmp r10d,13
 jae cw_queue_bad
 cmp QWORD PTR [rcx+r10*8+256],0
 je cw_queue_done
 cmp DWORD PTR [rcx+140],0
 jne cw_queue_done
 cmp DWORD PTR [rcx+120],256
 jae cw_queue_full
 mov eax,[rcx+116]
 cmp eax,256
 jae cw_queue_bad
 shl eax,7
 lea r11,[rcx+rax+16384]
 mov [r11],edx
 mov DWORD PTR [r11+4],3
 cmp edx,6
 jne cw_queue_argc
 mov DWORD PTR [r11+4],2
cw_queue_argc:
 mov rax,[rcx+80]
 mov [r11+8],rax
 mov [r11+32],rax
 mov rax,[rcx+176]
 inc QWORD PTR [rcx+176]
 mov [r11+16],rax
 mov QWORD PTR [r11+24],0
 mov [r11+40],r8
 mov [r11+48],r9
 mov QWORD PTR [r11+56],0
 mov QWORD PTR [r11+64],0
 mov QWORD PTR [r11+72],0
 mov QWORD PTR [r11+80],0
 mov QWORD PTR [r11+88],0
 mov QWORD PTR [r11+96],0
 mov QWORD PTR [r11+104],0
 mov QWORD PTR [r11+112],0
 mov QWORD PTR [r11+120],0
 inc DWORD PTR [rcx+116]
 and DWORD PTR [rcx+116],255
 inc DWORD PTR [rcx+120]
 mov eax,1
 ret
cw_queue_full:
 mov DWORD PTR [rcx+140],122
 mov DWORD PTR [rcx+128],122
 xor eax,eax
 ret
cw_queue_bad:
 mov DWORD PTR [rcx+140],13
 mov DWORD PTR [rcx+128],13
 xor eax,eax
cw_queue_done:
 ret
cw_enqueue ENDP

PUBLIC boom_client_window_subclass
CW_FRAME boom_client_window_subclass,160,PUBLIC
 mov r12,rcx
 mov r13d,edx
 mov r14,r8
 mov r15,r9
 mov rbx,[rsp+264]
 lea rax,boom_client_window_gateway_owner
 cmp rbx,rax
 jne cw_sub_default
 cmp [rsp+256],rbx
 jne cw_sub_default
 mov rcx,rbx
 call cw_owner
 test rax,rax
 jz cw_sub_default
 call GetCurrentThreadId
 cmp eax,[rbx+24]
 jne cw_sub_default
 cmp [rbx+88],r12
 jne cw_sub_default
 cmp DWORD PTR [rbx+96],1
 jne cw_sub_default
 inc DWORD PTR [rbx+100]
 cmp r13d,5
 je cw_sub_size
 cmp r13d,3
 je cw_sub_position
 cmp r13d,7
 je cw_sub_focus_yes
 cmp r13d,8
 je cw_sub_focus_no
 cmp r13d,082h
 je cw_sub_unexpected_destroy
 jmp cw_sub_owned_default
cw_sub_size:
 ; WM_SIZE can produce two source callbacks. Reserve capacity for BOTH before
 ; publishing either; overflow is sticky and reported to the native caller.
 xor ecx,ecx
 cmp QWORD PTR [rbx+280],0
 je cw_size_one
 inc ecx
cw_size_one:
 cmp QWORD PTR [rbx+288],0
 je cw_size_capacity
 inc ecx
cw_size_capacity:
 add ecx,[rbx+120]
 cmp ecx,256
 ja cw_sub_overflow
 mov rcx,rbx
 mov edx,4
 movzx r8d,r15w
 mov r9,r15
 shr r9,16
 and r9d,0FFFFh
 call cw_enqueue
 mov rcx,rbx
 mov edx,5
 movzx r8d,r15w
 mov r9,r15
 shr r9,16
 and r9d,0FFFFh
 call cw_enqueue
 jmp cw_sub_owned_default
cw_sub_position:
 mov rcx,rbx
 mov edx,3
 movsx r8,r15w
 mov r9,r15
 sar r9,16
 movsx r9,r9w
 call cw_enqueue
 jmp cw_sub_owned_default
cw_sub_focus_yes:
 mov r8d,1
 jmp cw_sub_focus
cw_sub_focus_no:
 xor r8d,r8d
cw_sub_focus:
 mov rcx,rbx
 mov edx,6
 xor r9d,r9d
 call cw_enqueue
 jmp cw_sub_owned_default
cw_sub_overflow:
 mov DWORD PTR [rbx+140],122
 mov DWORD PTR [rbx+128],122
 jmp cw_sub_owned_default
cw_sub_unexpected_destroy:
 ; An externally destroyed native window is not a successful Vulkan teardown.
 mov DWORD PTR [rbx+140],5023
 mov DWORD PTR [rbx+12],5
cw_sub_owned_default:
 mov rcx,r12
 mov edx,r13d
 mov r8,r14
 mov r9,r15
 call DefSubclassProc
 dec DWORD PTR [rbx+100]
 jmp cw_sub_done
cw_sub_default:
 mov rcx,r12
 mov edx,r13d
 mov r8,r14
 mov r9,r15
 call DefSubclassProc
cw_sub_done:
 CW_RETURN boom_client_window_subclass,160

; Both callback return and a foreign roots_end may arrive here. A speculative
; pending observation is not ownership: claim it only under the exclusive lock.
; No Java or Windows message callback runs while that lock is held.
CW_FRAME cw_finish_dispatch,32
 mov rbx,rcx
 call GetCurrentThreadId
 cmp [rbx+108],eax
 je cw_finish_busy
 cmp DWORD PTR [rbx+108],0
 jne cw_finish_busy
 lea rcx,[rbx+224]
 call AcquireSRWLockExclusive
 cmp DWORD PTR [rbx+208],1
 jne cw_finish_unlock
 mov DWORD PTR [rbx+208],0
 lea rax,boom_client_window_callback_roots
 mov QWORD PTR [rax+1024],0
 mov rax,[rbx+216]
 test rax,rax
 jz cw_finish_empty
 dec DWORD PTR [rax+44]
cw_finish_empty:
 mov QWORD PTR [rbx+216],0
 dec DWORD PTR [rbx+104]
cw_finish_unlock:
 lea rcx,[rbx+224]
 call ReleaseSRWLockExclusive
 xor eax,eax
 jmp cw_finish_done
cw_finish_busy:
 mov eax,170
cw_finish_done:
 CW_RETURN cw_finish_dispatch,32

; Context RCX, owner RDX, limit R8D. All callbacks returnvoid as originalCIF.
CW_FRAME cw_drain,192
 mov r15,rcx
 mov rbx,rdx
 mov r12d,r8d
 xor r14d,r14d
cw_drain_loop:
 cmp DWORD PTR [r15],0
 jne cw_drain_done
 cmp QWORD PTR [r15+16],0
 jne cw_drain_done
 cmp DWORD PTR [rbx+108],0
 jne cw_drain_busy
 mov eax,[rbx+140]
 test eax,eax
 jnz cw_drain_error
 cmp DWORD PTR [rbx+120],0
 je cw_drain_done
 cmp DWORD PTR [rbx+120],256
 ja cw_drain_bad
 cmp r14d,r12d
 jae cw_drain_done
 mov eax,[rbx+112]
 cmp eax,256
 jae cw_drain_bad
 shl eax,7
 lea rsi,[rbx+rax+16384]
 mov rdx,[rsi+8]
 cmp rdx,[rbx+80]
 jne cw_drain_bad
 mov edi,[rsi]
 dec edi
 cmp edi,13
 jae cw_drain_bad
 mov rdx,[rbx+rdi*8+256]
 test rdx,rdx
 jz cw_drain_consume_unsubscribed
 call cw_token
 test rax,rax
 jz cw_drain_bad
 mov r13,rax
 lea edx,[rdi+1]
 cmp [r13+4],edx
 jne cw_drain_bad
 mov edi,[rsi+4]
 cmp edi,8
 ja cw_drain_bad
 cmp QWORD PTR [r13+32],0
 je cw_drain_bad
 lea rcx,[rbx+224]
 call AcquireSRWLockExclusive
 lea rdx,boom_client_window_callback_roots
 mov eax,[r13+24]
 mov rax,[rdx+rax*8]
 mov [rdx+1024],rax
 mov [rsp+96],rax
 inc DWORD PTR [r13+44]
 inc DWORD PTR [rbx+104]
 mov [rbx+216],r13
 lea rcx,[rbx+224]
 call ReleaseSRWLockExclusive
 lea rdx,[rsi+32]
 lea r8,[rsp+104]
 mov ecx,edi
cw_drain_args:
 test ecx,ecx
 jz cw_drain_invoke
 mov rax,[rdx]
 mov [r8],rax
 add rdx,8
 add r8,8
 dec ecx
 jmp cw_drain_args
cw_drain_invoke:
 ; Commit this event exactly once before invoking Java. A thrown callback is
 ; not retried; remaining events stay queued and the full Context32 is kept.
 inc DWORD PTR [rbx+112]
 and DWORD PTR [rbx+112],255
 dec DWORD PTR [rbx+120]
 mov DWORD PTR [rbx+28],0
 mov rcx,r15
 lea rdx,[rsp+96]
 call QWORD PTR [r13+32]
 mov DWORD PTR [rbx+28],1
 mov DWORD PTR [rbx+208],1
 mov rcx,rbx
 call cw_finish_dispatch
 test eax,eax
 jnz cw_drain_error
 inc r14d
 jmp cw_drain_loop
cw_drain_consume_unsubscribed:
 inc DWORD PTR [rbx+112]
 and DWORD PTR [rbx+112],255
 dec DWORD PTR [rbx+120]
 inc r14d
 jmp cw_drain_loop
cw_drain_bad:
 mov eax,13
 jmp cw_drain_error
cw_drain_busy:
 mov eax,170
cw_drain_error:
 mov [rbx+128],eax
cw_drain_done:
 mov eax,r14d
 CW_RETURN cw_drain,192

CW_FRAME cw_poll,176
 mov r15,rcx
 mov rbx,rdx
 mov r12d,r8d
 mov rcx,r15
 mov rdx,rbx
 mov r8d,256
 call cw_drain
 cmp DWORD PTR [rbx+128],0
 jne cw_poll_done
cw_poll_next:
 cmp DWORD PTR [r15],0
 jne cw_poll_done
 cmp QWORD PTR [r15+16],0
 jne cw_poll_done
 test r12d,r12d
 jz cw_poll_done
 lea rcx,[rsp+80]
 mov rdx,[rbx+88]
 xor r8d,r8d
 xor r9d,r9d
 mov QWORD PTR [rsp+32],1
 call PeekMessageW
 test eax,eax
 jz cw_poll_done
 cmp DWORD PTR [rsp+88],012h
 je cw_poll_quit
 mov rax,[rbx+88]
 cmp [rsp+80],rax
 jne cw_poll_bad
 lea rcx,[rsp+80]
 call TranslateMessage
 lea rcx,[rsp+80]
 call DispatchMessageW
 mov rcx,r15
 mov rdx,rbx
 mov r8d,256
 call cw_drain
 cmp DWORD PTR [rbx+128],0
 jne cw_poll_done
 dec r12d
 jmp cw_poll_next
cw_poll_quit:
 mov ecx,[rsp+96]
 call PostQuitMessage
 jmp cw_poll_done
cw_poll_bad:
 mov DWORD PTR [rbx+128],13
cw_poll_done:
 xor eax,eax
 CW_RETURN cw_poll,176
