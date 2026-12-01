option casemap:none
EXTERN boom_class_ensure32:PROC
EXTERN boom_object_new:PROC
EXTERN boom_java_property_copy:PROC
EXTERN boom_java_string_intern:PROC
EXTERN boom_java_string_intern_pool:BYTE
EXTERN AcquireSRWLockExclusive:PROC
EXTERN GetCurrentThreadId:PROC
EXTERN ReleaseSRWLockExclusive:PROC
EXTERN boom_heap_contains:PROC
EXTERN boom_java_class_load:PROC
EXTERN boom_runtime_type:PROC
EXTERN boom_threads_current:PROC
EXTERN boom_trace_head:PROC
EXTERN boom_type_assignable:PROC
SW_SUPPORTED_MODE EQU 0
SW_BUFFER_START EQU 2
SW_NATIVE_FIRST EQU 43032
SW_NATIVE_FETCH EQU 43033
; Original Class-only getCallerClass protocol, Context32 + actual TracePool3.
; V2: Context.kind OR Context.pending is an error. Preserve every source
; Context32 byte on incoming/callback error; no change to SWCP144 or GC.
SWV2_ERROR_IF_CLEAR MACRO errorKind
 LOCAL already_pending
 cmp DWORD PTR [rbx],0
 jne already_pending
 cmp QWORD PTR [rbx+16],0
 jne already_pending
 mov DWORD PTR [rbx],errorKind
already_pending:
ENDM
; SWCP144/1: constantsAgree8,maxNodes12,heapCell16,trace24,JCLS32,
; registryCell40,typeMap48,walkerType56,ClassArrayType64,skipIds72,count80,
; threadFMAP88,modeFMAP96,scopeFMAP104,continuationFMAP112,doStackWalk120,
; BaseVirtualThreadType128,CallerClassFinderType136.
; Active record128 lives on its owning native stack, never at a caller address:
; next0,generation8,OSid16,Context24,receiver32,mode40,originalBuffer48,
; Thread56,cursor64,nativeHead72,currentBuffer80,busy88,hops92,
; skip96,count100,start104,end108,pool112,JavaResult120.
; No lock is held while filling mirrors or calling intact original Java.
.data
ALIGN 8
swg_lock QWORD 0
swg_head QWORD 0
swg_generation QWORD 1
PUBLIC boom_stack_walk_general_active_count
boom_stack_walk_general_active_count QWORD 0
PUBLIC boom_stack_walk_general_counters
; checks0,firstCalls8,fetchCalls16,ClassMirrors24,unsupported32,badToken40,
; cleaned48,maximumActive56. These are observations, never Java success counts.
boom_stack_walk_general_counters QWORD 8 DUP(0)
.code

; Private convention: RBX Context, RSI pool, R12 active record.
swg_valid PROC PRIVATE
 test rsi,rsi
 jz swg_valid_bad
 cmp DWORD PTR [rsi],053574750h
 jne swg_valid_bad
 cmp DWORD PTR [rsi+4],1
 jne swg_valid_bad
 cmp DWORD PTR [rsi+8],1
 jne swg_valid_bad
 cmp DWORD PTR [rsi+12],128
 jne swg_valid_bad
 cmp DWORD PTR [rsi+84],0
 jne swg_valid_bad
 mov eax,DWORD PTR [rsi+80]
 dec eax
 cmp eax,63
 ja swg_valid_bad
 mov eax,16
swg_valid_pointer:
 cmp QWORD PTR [rsi+rax],0
 je swg_valid_bad
 add eax,8
 cmp eax,80
 jb swg_valid_pointer
 mov eax,88
swg_valid_field:
 cmp QWORD PTR [rsi+rax],0
 je swg_valid_bad
 add eax,8
 cmp eax,144
 jb swg_valid_field
 mov eax,144
swg_valid_extension:
 cmp QWORD PTR [rsi+rax],0
 je swg_valid_bad
 add eax,8
 cmp eax,192
 jb swg_valid_extension
 cmp QWORD PTR [rsi+192],0
 je swg_valid_bad
 cmp DWORD PTR [rsi+200],4096
 jne swg_valid_bad
 cmp DWORD PTR [rsi+204],16384
 jne swg_valid_bad
 cmp QWORD PTR [rsi+208],0
 je swg_valid_bad
 cmp QWORD PTR [rsi+216],0
 jne swg_valid_bad
 mov eax,1
 ret
swg_valid_bad:
 SWV2_ERROR_IF_CLEAR 7
 xor eax,eax
 ret
swg_valid ENDP

; Validate normal CallerClassFinder and its read-only inherited FMAPs.
; RCX receiver -> real current Thread, saved to record56. No Java fields written.
swg_receiver PROC PRIVATE FRAME
 push rdi
 .pushreg rdi
 push r13
 .pushreg r13
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rdi,rcx
 mov rcx,QWORD PTR [rsi+16]
 mov rcx,QWORD PTR [rcx]
 mov rdx,rdi
 call boom_heap_contains
 test eax,eax
 jz swg_receiver_bad
 mov rcx,rdi
 mov rdx,QWORD PTR [rsi+48]
 mov r8,rbx
 call boom_runtime_type
 cmp DWORD PTR [rbx],0
 jne swg_receiver_done
 cmp QWORD PTR [rbx+16],0
 jne swg_receiver_done
 test rax,rax
 jz swg_receiver_done
 cmp rax,QWORD PTR [rsi+136]
 jne swg_receiver_unsupported
 mov rcx,rdi
 mov rdx,rbx
 call QWORD PTR [rsi+88]
 cmp DWORD PTR [rbx],0
 jne swg_receiver_done
 cmp QWORD PTR [rbx+16],0
 jne swg_receiver_done
 test rax,rax
 jz swg_receiver_done
 mov r13,QWORD PTR [rax]
 mov rcx,QWORD PTR [rsi+40]
 mov rcx,QWORD PTR [rcx]
 call boom_threads_current
 test rax,rax
 jz swg_receiver_unsupported
 cmp rax,r13
 jne swg_receiver_bad
 mov QWORD PTR [r12+56],rax
 mov rcx,rax
 mov rdx,QWORD PTR [rsi+48]
 mov r8,rbx
 call boom_runtime_type
 cmp DWORD PTR [rbx],0
 jne swg_receiver_done
 cmp QWORD PTR [rbx+16],0
 jne swg_receiver_done
 test rax,rax
 jz swg_receiver_done
 mov rcx,rax
 mov rdx,QWORD PTR [rsi+128]
 call boom_type_assignable
 test eax,eax
 jnz swg_receiver_unsupported
 mov rcx,rdi
 mov rdx,rbx
 call QWORD PTR [rsi+96]
 cmp DWORD PTR [rbx],0
 jne swg_receiver_done
 cmp QWORD PTR [rbx+16],0
 jne swg_receiver_done
 test rax,rax
 jz swg_receiver_done
 cmp QWORD PTR [rax],SW_SUPPORTED_MODE
 jne swg_receiver_unsupported
 mov rcx,rdi
 mov rdx,rbx
 call QWORD PTR [rsi+104]
 cmp DWORD PTR [rbx],0
 jne swg_receiver_done
 cmp QWORD PTR [rbx+16],0
 jne swg_receiver_done
 test rax,rax
 jz swg_receiver_done
 cmp QWORD PTR [rax],0
 jne swg_receiver_unsupported
 mov rcx,rdi
 mov rdx,rbx
 call QWORD PTR [rsi+112]
 cmp DWORD PTR [rbx],0
 jne swg_receiver_done
 cmp QWORD PTR [rbx+16],0
 jne swg_receiver_done
 test rax,rax
 jz swg_receiver_done
 cmp QWORD PTR [rax],0
 jne swg_receiver_unsupported
 mov eax,1
 jmp swg_receiver_done
swg_receiver_bad:
 SWV2_ERROR_IF_CLEAR 7
 xor eax,eax
 jmp swg_receiver_done
swg_receiver_unsupported:
 SWV2_ERROR_IF_CLEAR 20
 lock inc QWORD PTR [boom_stack_walk_general_counters+32]
 xor eax,eax
swg_receiver_done:
 add rsp,40
 pop r13
 pop rdi
 ret
swg_receiver ENDP

; (Class[] RCX, signed count EDX, start R8D) -> valid. Preserve slot0/slot1.
swg_buffer PROC PRIVATE FRAME
 push rdi
 .pushreg rdi
 push r13
 .pushreg r13
 push r14
 .pushreg r14
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rdi,rcx
 mov r13d,edx
 mov r14d,r8d
 cmp r14d,SW_BUFFER_START
 jl swg_buffer_bad
 cmp r13d,1048576
 jg swg_buffer_bad
 mov rcx,QWORD PTR [rsi+16]
 mov rcx,QWORD PTR [rcx]
 mov rdx,rdi
 call boom_heap_contains
 test eax,eax
 jz swg_buffer_bad
 mov rcx,rdi
 mov rdx,QWORD PTR [rsi+48]
 mov r8,rbx
 call boom_runtime_type
 cmp DWORD PTR [rbx],0
 jne swg_buffer_done
 cmp QWORD PTR [rbx+16],0
 jne swg_buffer_done
 test rax,rax
 jz swg_buffer_done
 cmp rax,QWORD PTR [rsi+64]
 jne swg_buffer_unsupported
 mov rax,QWORD PTR [rdi-16]
 test al,7
 jnz swg_buffer_bad
 shr rax,3
 cmp eax,DWORD PTR [rdi-20]
 jne swg_buffer_bad
 cmp r14,rax
 ja swg_buffer_bad
 test r13d,r13d
 jle swg_buffer_good
 mov edx,r13d
 add rdx,r14
 cmp rdx,rax
 ja swg_buffer_bad
swg_buffer_good:
 mov eax,1
 jmp swg_buffer_done
swg_buffer_unsupported:
 SWV2_ERROR_IF_CLEAR 20
 lock inc QWORD PTR [boom_stack_walk_general_counters+32]
 xor eax,eax
 jmp swg_buffer_done
swg_buffer_bad:
 SWV2_ERROR_IF_CLEAR 7
 xor eax,eax
swg_buffer_done:
 add rsp,32
 pop r14
 pop r13
 pop rdi
 ret
swg_buffer ENDP

; RDI Node -> validated MethodRow or0. Other Contexts delimit an embedding.
swg_node PROC PRIVATE
 test rdi,rdi
 jz swg_node_none
 cmp DWORD PTR [rdi],04652414Dh
 jne swg_node_bad
 cmp DWORD PTR [rdi+4],2
 jne swg_node_bad
 mov r10,QWORD PTR [rsi+24]
 cmp QWORD PTR [rdi+40],r10
 jne swg_node_bad
 cmp QWORD PTR [rdi+32],rbx
 jne swg_node_none
 test DWORD PTR [rdi+28],0FFFFFFFEh
 jnz swg_node_bad
 mov rax,QWORD PTR [rdi+16]
 mov r11,rax
 sub r11,QWORD PTR [r10+24]
 jc swg_node_bad
 test r11b,31
 jnz swg_node_bad
 shr r11,5
 mov edx,DWORD PTR [r10+16]
 cmp r11,rdx
 jae swg_node_bad
 test DWORD PTR [rax+4],0FFFFFF00h
 jnz swg_node_bad
 cmp QWORD PTR [rax+24],0
 jne swg_node_bad
 test DWORD PTR [rax+4],128
 jnz swg_node_unsupported
 mov r10,QWORD PTR [rsi+32]
 mov r11d,DWORD PTR [rax+20]
 cmp r11d,DWORD PTR [r10+12]
 jae swg_node_bad
 imul r11,48
 add r11,QWORD PTR [r10+24]
 mov rdx,QWORD PTR [rax+8]
 test rdx,rdx
 jz swg_node_bad
 cmp QWORD PTR [r11],rdx
 jne swg_node_bad
 test DWORD PTR [rax+4],32
 jnz swg_node_native
 mov edx,DWORD PTR [rax+16]
 dec edx
 cmp edx,65534
 ja swg_node_bad
 inc edx
 cmp DWORD PTR [rdi+24],edx
 jae swg_node_bad
 ret
swg_node_native:
 cmp DWORD PTR [rax+16],0
 jne swg_node_bad
 cmp DWORD PTR [rdi+24],0
 jne swg_node_bad
 ret
swg_node_unsupported:
 SWV2_ERROR_IF_CLEAR 20
 lock inc QWORD PTR [boom_stack_walk_general_counters+32]
 jmp swg_node_none
swg_node_bad:
 SWV2_ERROR_IF_CLEAR 7
swg_node_none:
 xor eax,eax
 ret
swg_node ENDP

; Advance the last decoded node exactly once. Never follow a cycle indefinitely.
swg_advance PROC PRIVATE
 cmp DWORD PTR [r12+92],128
 jae swg_advance_limit
 inc DWORD PTR [r12+92]
 mov rdi,QWORD PTR [rdi+8]
 ret
swg_advance_limit:
 SWV2_ERROR_IF_CLEAR 20
 lock inc QWORD PTR [boom_stack_walk_general_counters+32]
 xor edi,edi
 ret
swg_advance ENDP

; Fill Class mirrors, leaving cursor on the final decoded frame for next batch.
swg_fill PROC PRIVATE FRAME
 push rdi
 .pushreg rdi
 push r13
 .pushreg r13
 push r14
 .pushreg r14
 push r15
 .pushreg r15
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rdi,QWORD PTR [r12+64]
 mov r13,QWORD PTR [r12+80]
 mov r14d,DWORD PTR [r12+100]
 mov r15d,DWORD PTR [r12+104]
swg_fill_loop:
 call swg_node
 test rax,rax
 jz swg_fill_end
 test DWORD PTR [rax+4],16
 jnz swg_fill_hidden
 test DWORD PTR [rax+4],4
 jnz swg_fill_sensitive
swg_fill_class:
 mov rcx,QWORD PTR [r13+r15*8]
 call swg_fill_frame
 cmp DWORD PTR [rbx],0
 jne swg_fill_end
 cmp QWORD PTR [rbx+16],0
 jne swg_fill_end
 test eax,eax
 jz swg_fill_bad
 lock inc QWORD PTR [boom_stack_walk_general_counters+24]
 inc r15d
 dec r14d
 jz swg_fill_done
swg_fill_hidden:
 call swg_advance
 cmp DWORD PTR [rbx],0
 jne swg_fill_end
 cmp QWORD PTR [rbx+16],0
 jne swg_fill_end
 jmp swg_fill_loop
swg_fill_sensitive:
 SWV2_ERROR_IF_CLEAR 20
 lock inc QWORD PTR [boom_stack_walk_general_counters+32]
 jmp swg_fill_end
swg_fill_bad:
 SWV2_ERROR_IF_CLEAR 7
swg_fill_end:
 xor edi,edi
swg_fill_done:
 mov QWORD PTR [r12+64],rdi
 mov DWORD PTR [r12+108],r15d
 mov eax,r15d
 add rsp,40
 pop r15
 pop r14
 pop r13
 pop rdi
 ret
swg_fill ENDP

; Publish an owned opaque generation, never interpret an untrusted anchor pointer.
swg_link PROC PRIVATE FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 call GetCurrentThreadId
 mov DWORD PTR [r12+16],eax
 lea rcx,swg_lock
 call AcquireSRWLockExclusive
 mov rax,QWORD PTR [swg_generation]
 test rax,rax
 jle swg_link_exhausted
 mov QWORD PTR [r12+8],rax
 inc QWORD PTR [swg_generation]
 mov rax,QWORD PTR [swg_head]
 mov QWORD PTR [r12],rax
 mov QWORD PTR [swg_head],r12
 inc QWORD PTR [boom_stack_walk_general_active_count]
 mov rax,QWORD PTR [boom_stack_walk_general_active_count]
 cmp rax,QWORD PTR [boom_stack_walk_general_counters+56]
 jbe swg_link_release
 mov QWORD PTR [boom_stack_walk_general_counters+56],rax
 jmp swg_link_release
swg_link_exhausted:
 SWV2_ERROR_IF_CLEAR 20
 lock inc QWORD PTR [boom_stack_walk_general_counters+32]
swg_link_release:
 lea rcx,swg_lock
 call ReleaseSRWLockExclusive
 add rsp,40
 ret
swg_link ENDP

; Invalidate on all callback paths, including a pending source Throwable/stop.
swg_unlink PROC PRIVATE FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 lea rcx,swg_lock
 call AcquireSRWLockExclusive
 lea rax,swg_head
swg_unlink_find:
 mov rdx,QWORD PTR [rax]
 test rdx,rdx
 jz swg_unlink_missing
 cmp rdx,r12
 je swg_unlink_found
 mov rax,rdx
 jmp swg_unlink_find
swg_unlink_found:
 mov rdx,QWORD PTR [r12]
 mov QWORD PTR [rax],rdx
 dec QWORD PTR [boom_stack_walk_general_active_count]
 inc QWORD PTR [boom_stack_walk_general_counters+48]
 mov QWORD PTR [r12+8],0
 jmp swg_unlink_release
swg_unlink_missing:
 cmp DWORD PTR [rbx],0
 jne swg_unlink_release
 cmp QWORD PTR [rbx+16],0
 jne swg_unlink_release
 SWV2_ERROR_IF_CLEAR 7
swg_unlink_release:
 lea rcx,swg_lock
 call ReleaseSRWLockExclusive
 mov rax,QWORD PTR [r12+48]
 mov rdx,QWORD PTR [r12+56]
 cmp QWORD PTR [rax],rdx
 je swg_unlink_clear
 cmp DWORD PTR [rbx],0
 jne swg_unlink_clear
 cmp QWORD PTR [rbx+16],0
 jne swg_unlink_clear
 SWV2_ERROR_IF_CLEAR 7
swg_unlink_clear:
 mov QWORD PTR [rax],0
 add rsp,40
 ret
swg_unlink ENDP

PUBLIC boom_provider_stack_walk_general_service
boom_provider_stack_walk_general_service PROC FRAME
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
 sub rsp,288
 .allocstack 288
 .endprolog
 mov rbx,rcx
 mov rdi,rdx
 mov rsi,r8
 mov r13d,r9d
 mov DWORD PTR [rsp+112],0
 test rbx,rbx
 jz swg_service_zero
 cmp DWORD PTR [rbx],0
 jne swg_service_zero
 cmp QWORD PTR [rbx+16],0
 jne swg_service_zero
 lock inc QWORD PTR [swg_service_inflight]
 mov DWORD PTR [rsp+112],1
 call swg_valid
 test eax,eax
 jz swg_service_zero
 test r13d,r13d
 jz swg_service_check
 cmp r13d,2
 ja swg_service_bad
 test rdi,rdi
 jz swg_service_bad
 lea r12,[rsp+128]
 pxor xmm0,xmm0
 movdqu XMMWORD PTR [r12],xmm0
 movdqu XMMWORD PTR [r12+16],xmm0
 movdqu XMMWORD PTR [r12+32],xmm0
 movdqu XMMWORD PTR [r12+48],xmm0
 movdqu XMMWORD PTR [r12+64],xmm0
 movdqu XMMWORD PTR [r12+80],xmm0
 movdqu XMMWORD PTR [r12+96],xmm0
 movdqu XMMWORD PTR [r12+112],xmm0
 mov QWORD PTR [r12+24],rbx
 mov QWORD PTR [r12+112],rsi
 cmp QWORD PTR [rdi+8],SW_SUPPORTED_MODE
 jne swg_service_unsupported
 mov QWORD PTR [r12+40],SW_SUPPORTED_MODE
 mov rcx,QWORD PTR [rdi]
 mov QWORD PTR [r12+32],rcx
 call swg_receiver
 cmp DWORD PTR [rbx],0
 jne swg_service_zero
 cmp QWORD PTR [rbx+16],0
 jne swg_service_zero
 test eax,eax
 jz swg_service_bad
 cmp r13d,2
 je swg_service_fetch

 ; callStackWalk(receiver,mode,skip,scope,cont,count,start,Class[]).
 cmp QWORD PTR [rdi+24],0
 jne swg_service_unsupported
 cmp QWORD PTR [rdi+32],0
 jne swg_service_unsupported
 mov eax,DWORD PTR [rdi+16]
 test eax,eax
 js swg_service_bad
 mov DWORD PTR [r12+96],eax
 mov edx,DWORD PTR [rdi+40]
 test edx,edx
 jle swg_service_bad
 mov DWORD PTR [r12+100],edx
 mov r8d,DWORD PTR [rdi+48]
 mov DWORD PTR [r12+104],r8d
 mov rcx,QWORD PTR [rdi+56]
 mov QWORD PTR [r12+48],rcx
 mov QWORD PTR [r12+80],rcx
 call swg_buffer
 cmp DWORD PTR [rbx],0
 jne swg_service_zero
 cmp QWORD PTR [rbx+16],0
 jne swg_service_zero
 mov rax,QWORD PTR [r12+48]
 cmp QWORD PTR [rax],0
 jne swg_service_bad
 mov rcx,QWORD PTR [rsi+24]
 mov rdx,rbx
 call boom_trace_head
 cmp DWORD PTR [rbx],0
 jne swg_service_zero
 cmp QWORD PTR [rbx+16],0
 jne swg_service_zero
 mov rdi,rax
 mov QWORD PTR [r12+72],rax
 call swg_node
 test rax,rax
 jz swg_service_bad
 cmp DWORD PTR [rax],SW_NATIVE_FIRST
 jne swg_service_bad
swg_service_skip_prefix:
 call swg_node
 test rax,rax
 jz swg_service_prefix_end
 mov edx,DWORD PTR [rax+20]
 xor ecx,ecx
 mov r10,QWORD PTR [rsi+72]
swg_service_skip_type:
 cmp ecx,DWORD PTR [rsi+80]
 jae swg_service_skip_frames
 cmp edx,DWORD PTR [r10+rcx*4]
 je swg_service_skip_one
 inc ecx
 jmp swg_service_skip_type
swg_service_skip_one:
 call swg_advance
 cmp DWORD PTR [rbx],0
 jne swg_service_zero
 cmp QWORD PTR [rbx+16],0
 jne swg_service_zero
 jmp swg_service_skip_prefix
swg_service_prefix_end:
 cmp DWORD PTR [rbx],0
 jne swg_service_zero
 cmp QWORD PTR [rbx+16],0
 jne swg_service_zero
 xor edi,edi
swg_service_skip_frames:
 mov r14d,DWORD PTR [r12+96]
swg_service_skip_loop:
 test rdi,rdi
 jz swg_service_first_fill
 test r14d,r14d
 jz swg_service_first_fill
 call swg_node
 test rax,rax
 jz swg_service_skip_end
 call swg_advance
 cmp DWORD PTR [rbx],0
 jne swg_service_zero
 cmp QWORD PTR [rbx+16],0
 jne swg_service_zero
 dec r14d
 jmp swg_service_skip_loop
swg_service_skip_end:
 cmp DWORD PTR [rbx],0
 jne swg_service_zero
 cmp QWORD PTR [rbx+16],0
 jne swg_service_zero
 xor edi,edi
swg_service_first_fill:
 mov QWORD PTR [r12+64],rdi
 mov r14,rdi
 call swg_fill
 cmp DWORD PTR [rbx],0
 jne swg_service_zero
 cmp QWORD PTR [rbx+16],0
 jne swg_service_zero
 test r14,r14
 jz swg_service_first_ready
 cmp eax,DWORD PTR [r12+104]
 je swg_service_unsupported
swg_service_first_ready:
 call swg_link
 ; Generation is published only after the owned record is linked.
 cmp QWORD PTR [r12+8],0
 je swg_service_zero
 cmp DWORD PTR [rbx],0
 jne swg_service_linked_finally
 cmp QWORD PTR [rbx+16],0
 jne swg_service_linked_finally
 mov rax,QWORD PTR [r12+56]
 mov rdx,QWORD PTR [r12+48]
 mov QWORD PTR [rdx],rax
 mov rax,QWORD PTR [r12+32]
 mov QWORD PTR [rsp+32],rax
 mov rax,QWORD PTR [r12+8]
 mov QWORD PTR [rsp+40],rax
 mov eax,DWORD PTR [r12+96]
 mov QWORD PTR [rsp+48],rax
 mov eax,DWORD PTR [r12+100]
 mov QWORD PTR [rsp+56],rax
 mov eax,DWORD PTR [r12+104]
 mov QWORD PTR [rsp+64],rax
 mov eax,DWORD PTR [r12+108]
 mov QWORD PTR [rsp+72],rax
 lock inc QWORD PTR [boom_stack_walk_general_counters+8]
 mov rcx,rbx
 lea rdx,[rsp+32]
 call QWORD PTR [rsi+120]
 mov QWORD PTR [r12+120],rax
swg_service_linked_finally:
 call swg_unlink
 cmp DWORD PTR [rbx],0
 jne swg_service_zero
 cmp QWORD PTR [rbx+16],0
 jne swg_service_zero
 mov rax,QWORD PTR [r12+120]
 jmp swg_service_done

swg_service_fetch:
 ; Private fetch(receiver,mode,opaque anchor,count,start,Class[]).
 mov r14,rdi
 mov rcx,QWORD PTR [rsi+24]
 mov rdx,rbx
 call boom_trace_head
 cmp DWORD PTR [rbx],0
 jne swg_service_zero
 cmp QWORD PTR [rbx+16],0
 jne swg_service_zero
 mov rdi,rax
 call swg_node
 test rax,rax
 jz swg_service_bad
 cmp DWORD PTR [rax],SW_NATIVE_FETCH
 jne swg_service_bad
 call GetCurrentThreadId
 mov r15d,eax
 lea rcx,swg_lock
 call AcquireSRWLockExclusive
 mov rdi,QWORD PTR [swg_head]
swg_service_find_token:
 test rdi,rdi
 jz swg_service_bad_token
 mov rax,QWORD PTR [r14+16]
 cmp QWORD PTR [rdi+8],rax
 jne swg_service_next_token
 cmp DWORD PTR [rdi+16],r15d
 jne swg_service_bad_token
 cmp QWORD PTR [rdi+24],rbx
 jne swg_service_bad_token
 cmp QWORD PTR [rdi+112],rsi
 jne swg_service_bad_token
 mov rax,QWORD PTR [r14]
 cmp QWORD PTR [rdi+32],rax
 jne swg_service_bad_token
 mov rax,QWORD PTR [r12+56]
 cmp QWORD PTR [rdi+56],rax
 jne swg_service_bad_token
 cmp QWORD PTR [rdi+40],SW_SUPPORTED_MODE
 jne swg_service_bad_token
 cmp DWORD PTR [rdi+88],0
 jne swg_service_bad_token
 mov DWORD PTR [rdi+88],1
 mov r12,rdi
 lea rcx,swg_lock
 call ReleaseSRWLockExclusive
 mov edx,DWORD PTR [r14+24]
 mov r8d,DWORD PTR [r14+32]
 mov rcx,QWORD PTR [r14+40]
 mov QWORD PTR [rsp+88],rcx
 call swg_buffer
 cmp DWORD PTR [rbx],0
 jne swg_service_fetch_finish
 cmp QWORD PTR [rbx+16],0
 jne swg_service_fetch_finish
 mov rax,QWORD PTR [rsp+88]
 mov rdx,QWORD PTR [r12+56]
 cmp QWORD PTR [rax],rdx
 jne swg_service_fetch_bad
 mov QWORD PTR [r12+80],rax
 mov eax,DWORD PTR [r14+32]
 mov DWORD PTR [r12+104],eax
 mov DWORD PTR [r12+108],eax
 mov edx,DWORD PTR [r14+24]
 mov DWORD PTR [r12+100],edx
 test edx,edx
 jle swg_service_fetch_finish
 mov rdi,QWORD PTR [r12+64]
 test rdi,rdi
 jz swg_service_fetch_finish
 call swg_advance
 mov QWORD PTR [r12+64],rdi
 cmp DWORD PTR [rbx],0
 jne swg_service_fetch_finish
 cmp QWORD PTR [rbx+16],0
 jne swg_service_fetch_finish
 call swg_fill
 jmp swg_service_fetch_finish
swg_service_fetch_bad:
 SWV2_ERROR_IF_CLEAR 7
swg_service_fetch_finish:
 lock inc QWORD PTR [boom_stack_walk_general_counters+16]
 mov DWORD PTR [r12+88],0
 cmp DWORD PTR [rbx],0
 jne swg_service_zero
 cmp QWORD PTR [rbx+16],0
 jne swg_service_zero
 mov eax,DWORD PTR [r12+108]
 jmp swg_service_done
swg_service_next_token:
 mov rdi,QWORD PTR [rdi]
 jmp swg_service_find_token
swg_service_bad_token:
 lea rcx,swg_lock
 call ReleaseSRWLockExclusive
 lock inc QWORD PTR [boom_stack_walk_general_counters+40]
 jmp swg_service_bad
swg_service_check:
 lock inc QWORD PTR [boom_stack_walk_general_counters]
 mov eax,1
 jmp swg_service_done
swg_service_unsupported:
 SWV2_ERROR_IF_CLEAR 20
 lock inc QWORD PTR [boom_stack_walk_general_counters+32]
 jmp swg_service_zero
swg_service_bad:
 cmp DWORD PTR [rbx],0
 jne swg_service_zero
 cmp QWORD PTR [rbx+16],0
 jne swg_service_zero
 SWV2_ERROR_IF_CLEAR 7
swg_service_zero:
 xor eax,eax
swg_service_done:
 cmp DWORD PTR [rsp+112],0
 je swg_service_epilogue
 lock dec QWORD PTR [swg_service_inflight]
swg_service_epilogue:
 add rsp,288
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_provider_stack_walk_general_service ENDP
; Separate trace identity, never a callable MHRO static/constructor record.
; Immutable SFM64/Row24 metadata has been joined to actual TracePool3 Source.
; Every persistent oop is in one explicitly declared strong bank. No GC entry.
.data
ALIGN 8
swg_identity_lock QWORD 0
swg_identity_heap QWORD 0
swg_service_inflight QWORD 0
swg_identity_entries BYTE 131072 DUP(0)
.data?
ALIGN 8
PUBLIC boom_stack_walk_general_identity_roots
boom_stack_walk_general_identity_roots QWORD 16384 DUP (?)
.code

; RBX Context,RSI SWGP,RDI actual TraceNode; return SFM Row24 or NULL.
swg_frame_metadata PROC PRIVATE
 mov r10,QWORD PTR [rsi+144]
 cmp DWORD PTR [r10],04D465753h
 jne swg_meta_bad
 cmp DWORD PTR [r10+4],1
 jne swg_meta_bad
 cmp DWORD PTR [r10+8],24
 jne swg_meta_bad
 cmp DWORD PTR [r10+12],536845
 jne swg_meta_bad
 cmp DWORD PTR [r10+36],112009
 jne swg_meta_bad
 mov rax,QWORD PTR [rsi+192]
 cmp QWORD PTR [r10+40],rax
 jne swg_meta_bad
 cmp QWORD PTR [r10+48],0
 jne swg_meta_bad
 cmp QWORD PTR [r10+56],0
 jne swg_meta_bad
 mov r11,QWORD PTR [rdi+16]
 mov eax,DWORD PTR [r11]
 cmp eax,DWORD PTR [r10+12]
 jae swg_meta_bad
 imul rax,24
 add rax,QWORD PTR [r10+16]
 cmp DWORD PTR [rax],-1
 je swg_meta_unsupported
 mov edx,DWORD PTR [r11+20]
 cmp DWORD PTR [rax],edx
 jne swg_meta_bad
 movzx edx,WORD PTR [rax+20]
 cmp edx,DWORD PTR [r11+16]
 jne swg_meta_bad
 movzx edx,WORD PTR [rax+22]
 cmp edx,DWORD PTR [r11+4]
 jne swg_meta_bad
 mov ecx,DWORD PTR [rax+8]
 movzx edx,WORD PTR [rax+16]
 lea rcx,[rcx+rdx*2]
 ; D32 is UTF16 byte count followed by typecap, so compare its DWORD only.
 mov edx,DWORD PTR [r10+32]
 cmp rcx,rdx
 ja swg_meta_bad
 mov ecx,DWORD PTR [rax+12]
 movzx edx,WORD PTR [rax+18]
 lea rcx,[rcx+rdx*2]
 mov edx,DWORD PTR [r10+32]
 cmp rcx,rdx
 ja swg_meta_bad
 mov r9,QWORD PTR [rsi+208]
 cmp DWORD PTR [r9],04D48524Dh
 jne swg_meta_bad
 cmp DWORD PTR [r9+4],1
 jne swg_meta_bad
 cmp DWORD PTR [r9+8],512
 jne swg_meta_bad
 cmp DWORD PTR [r9+208],112009
 jne swg_meta_bad
 cmp DWORD PTR [r9+212],536845
 jne swg_meta_bad
 mov edx,DWORD PTR [rax]
 cmp edx,DWORD PTR [r9+208]
 jae swg_meta_bad
 mov r9,QWORD PTR [r9+88]
 mov ecx,DWORD PTR [r11]
 sub ecx,DWORD PTR [r9+rdx*8]
 jc swg_meta_bad
 cmp ecx,DWORD PTR [r9+rdx*8+4]
 jae swg_meta_bad
 ret
swg_meta_unsupported:
 SWV2_ERROR_IF_CLEAR 20
 xor eax,eax
 ret
swg_meta_bad:
 SWV2_ERROR_IF_CLEAR 7
 xor eax,eax
 ret
swg_frame_metadata ENDP

; RDI TraceNode; return native root quad {RMN,holder,name,descriptor}.
; Only immutable Source identity is cached. Allocators/intern are ASM and do
; not invoke Java or automatic collection. RMN class ensure precedes the lock.
swg_frame_identity PROC PRIVATE FRAME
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
 sub rsp,48
 .allocstack 48
 .endprolog
 call swg_frame_metadata
 test rax,rax
 jz swg_identity_zero
 mov r12,rax
 mov rcx,QWORD PTR [rsi+160]
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz swg_identity_zero
 cmp DWORD PTR [rbx],0
 jne swg_identity_zero
 cmp QWORD PTR [rbx+16],0
 jne swg_identity_zero
 lea rcx,swg_identity_lock
 call AcquireSRWLockExclusive
 mov rax,QWORD PTR [rsi+16]
 mov rax,QWORD PTR [rax]
 test rax,rax
 jz swg_identity_bad_locked
 cmp QWORD PTR [swg_identity_heap],0
 jne swg_identity_heap_bound
 mov QWORD PTR [swg_identity_heap],rax
swg_identity_heap_bound:
 cmp QWORD PTR [swg_identity_heap],rax
 jne swg_identity_unsupported_locked
 mov rax,QWORD PTR [rdi+16]
 mov eax,DWORD PTR [rax]
 inc eax
 mov DWORD PTR [rsp+32],eax
 xor r13d,r13d
 mov r14d,-1
 lea r15,swg_identity_entries
swg_identity_scan:
 cmp r13d,4096
 jae swg_identity_scanned
 mov r10d,r13d
 shl r10,5
 add r10,r15
 cmp DWORD PTR [r10],0
 jne swg_identity_compare
 cmp r14d,-1
 jne swg_identity_next
 mov r14d,r13d
 jmp swg_identity_next
swg_identity_compare:
 mov eax,DWORD PTR [rsp+32]
 cmp DWORD PTR [r10],eax
 jne swg_identity_next
 mov r14d,r13d
 mov rax,QWORD PTR [rsi+192]
 cmp QWORD PTR [r10+16],rax
 jne swg_identity_bad_locked
 cmp QWORD PTR [r10+8],r12
 jne swg_identity_bad_locked
 mov eax,DWORD PTR [r12+4]
 cmp DWORD PTR [r10+4],eax
 jne swg_identity_bad_locked
 cmp QWORD PTR [r10+24],0
 jne swg_identity_bad_locked
 lea r15,boom_stack_walk_general_identity_roots
 mov eax,r14d
 shl rax,5
 add r15,rax
 cmp QWORD PTR [r15],0
 je swg_identity_bad_locked
 cmp QWORD PTR [r15+8],0
 je swg_identity_bad_locked
 cmp QWORD PTR [r15+16],0
 je swg_identity_bad_locked
 cmp QWORD PTR [r15+24],0
 je swg_identity_bad_locked
 jmp swg_identity_success_locked
swg_identity_next:
 inc r13d
 jmp swg_identity_scan
swg_identity_scanned:
 cmp r14d,-1
 je swg_identity_unsupported_locked
 lea r15,boom_stack_walk_general_identity_roots
 mov eax,r14d
 shl rax,5
 add r15,rax
 cmp QWORD PTR [r15],0
 jne swg_identity_bad_locked
 cmp QWORD PTR [r15+8],0
 jne swg_identity_bad_locked
 cmp QWORD PTR [r15+16],0
 jne swg_identity_bad_locked
 cmp QWORD PTR [r15+24],0
 jne swg_identity_bad_locked
 mov rcx,QWORD PTR [rsi+16]
 mov rcx,QWORD PTR [rcx]
 mov rdx,QWORD PTR [rsi+168]
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz swg_identity_failed_locked
 mov QWORD PTR [r15],rax
 mov rcx,rbx
 mov rdx,QWORD PTR [rsi+32]
 mov r8d,DWORD PTR [r12]
 call boom_java_class_load
 test rax,rax
 jz swg_identity_failed_locked
 cmp DWORD PTR [rbx],0
 jne swg_identity_failed_locked
 cmp QWORD PTR [rbx+16],0
 jne swg_identity_failed_locked
 mov QWORD PTR [r15+8],rax
 mov r10,QWORD PTR [rsi+144]
 mov r8d,DWORD PTR [r12+8]
 add r8,QWORD PTR [r10+24]
 movzx r9d,WORD PTR [r12+16]
 mov rcx,rbx
 mov rdx,QWORD PTR [rsi+152]
 call boom_java_property_copy
 test rax,rax
 jz swg_identity_failed_locked
 mov QWORD PTR [r15+16],rax
 mov QWORD PTR [rsp+40],rax
 mov rcx,rbx
 lea rdx,[rsp+40]
 lea r8,boom_java_string_intern_pool
 call boom_java_string_intern
 test rax,rax
 jz swg_identity_failed_locked
 mov QWORD PTR [r15+16],rax
 mov r10,QWORD PTR [rsi+144]
 mov r8d,DWORD PTR [r12+12]
 add r8,QWORD PTR [r10+24]
 movzx r9d,WORD PTR [r12+18]
 mov rcx,rbx
 mov rdx,QWORD PTR [rsi+152]
 call boom_java_property_copy
 test rax,rax
 jz swg_identity_failed_locked
 mov QWORD PTR [r15+24],rax
 mov QWORD PTR [rsp+40],rax
 mov rcx,rbx
 lea rdx,[rsp+40]
 lea r8,boom_java_string_intern_pool
 call boom_java_string_intern
 test rax,rax
 jz swg_identity_failed_locked
 mov QWORD PTR [r15+24],rax
 cmp DWORD PTR [rbx],0
 jne swg_identity_failed_locked
 cmp QWORD PTR [rbx+16],0
 jne swg_identity_failed_locked
 mov eax,r14d
 shl rax,5
 lea r10,swg_identity_entries
 add r10,rax
 mov eax,DWORD PTR [r12+4]
 mov DWORD PTR [r10+4],eax
 mov QWORD PTR [r10+8],r12
 mov rax,QWORD PTR [rsi+192]
 mov QWORD PTR [r10+16],rax
 mov DWORD PTR [r10+24],0
 mov DWORD PTR [r10+28],0
 mov eax,DWORD PTR [rsp+32]
 mov DWORD PTR [r10],eax
swg_identity_success_locked:
 lea rcx,swg_identity_lock
 call ReleaseSRWLockExclusive
 mov rax,r15
 jmp swg_identity_done
swg_identity_failed_locked:
 mov QWORD PTR [r15],0
 mov QWORD PTR [r15+8],0
 mov QWORD PTR [r15+16],0
 mov QWORD PTR [r15+24],0
 cmp DWORD PTR [rbx],0
 jne swg_identity_unlock_zero
 cmp QWORD PTR [rbx+16],0
 jne swg_identity_unlock_zero
 SWV2_ERROR_IF_CLEAR 20
 jmp swg_identity_unlock_zero
swg_identity_unsupported_locked:
 SWV2_ERROR_IF_CLEAR 20
 jmp swg_identity_unlock_zero
swg_identity_bad_locked:
 SWV2_ERROR_IF_CLEAR 7
swg_identity_unlock_zero:
 lea rcx,swg_identity_lock
 call ReleaseSRWLockExclusive
swg_identity_zero:
 xor eax,eax
swg_identity_done:
 add rsp,48
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 ret
swg_frame_identity ENDP

; RDI TraceNode,RCX one original pre-created StackFrameInfo -> EAX1/0.
swg_fill_frame PROC PRIVATE FRAME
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
 sub rsp,32
 .allocstack 32
 .endprolog
 mov r13,rcx
 mov rcx,QWORD PTR [rsi+16]
 mov rcx,QWORD PTR [rcx]
 mov rdx,r13
 call boom_heap_contains
 test eax,eax
 jz swg_frame_bad
 mov rcx,r13
 mov rdx,QWORD PTR [rsi+48]
 mov r8,rbx
 call boom_runtime_type
 test rax,rax
 jz swg_frame_zero
 cmp rax,QWORD PTR [rsi+176]
 jne swg_frame_bad
 cmp QWORD PTR [r13-16],29
 jne swg_frame_bad
 cmp DWORD PTR [r13-20],3
 jne swg_frame_bad
 cmp BYTE PTR [r13+28],1
 ja swg_frame_bad
 cmp QWORD PTR [r13+8],0
 jne swg_frame_unsupported
 cmp QWORD PTR [r13+16],0
 jne swg_frame_unsupported
 mov r14,QWORD PTR [r13]
 mov rcx,QWORD PTR [rsi+16]
 mov rcx,QWORD PTR [rcx]
 mov rdx,r14
 call boom_heap_contains
 test eax,eax
 jz swg_frame_bad
 mov rcx,r14
 mov rdx,QWORD PTR [rsi+48]
 mov r8,rbx
 call boom_runtime_type
 test rax,rax
 jz swg_frame_zero
 cmp rax,QWORD PTR [rsi+184]
 jne swg_frame_bad
 cmp QWORD PTR [r14-16],44
 jne swg_frame_bad
 cmp DWORD PTR [r14-20],5
 jne swg_frame_bad
 xor ecx,ecx
swg_frame_empty_member:
 cmp QWORD PTR [r14+rcx],0
 jne swg_frame_unsupported
 add ecx,8
 cmp ecx,40
 jb swg_frame_empty_member
 cmp DWORD PTR [r14+40],0
 jne swg_frame_unsupported
 call swg_frame_metadata
 test rax,rax
 jz swg_frame_zero
 mov r15,rax
 call swg_frame_identity
 test rax,rax
 jz swg_frame_zero
 cmp DWORD PTR [rbx],0
 jne swg_frame_zero
 cmp QWORD PTR [rbx+16],0
 jne swg_frame_zero
 ; Commit only validated original fields after every identity allocation.
 mov rdx,QWORD PTR [rax+8]
 mov QWORD PTR [r14],rdx
 mov rdx,QWORD PTR [rax+16]
 mov QWORD PTR [r14+8],rdx
 mov rdx,QWORD PTR [rax+24]
 mov QWORD PTR [r14+16],rdx
 mov rdx,QWORD PTR [rax]
 mov QWORD PTR [r14+24],rdx
 mov edx,DWORD PTR [r15+4]
 mov DWORD PTR [r14+40],edx
 mov edx,DWORD PTR [rdi+24]
 mov DWORD PTR [r13+24],edx
 ; contScope remains NULL for this exact platform-thread-only protocol.
 ; retainClassRef and ste are the untouched original Java constructor values.
 mov eax,1
 jmp swg_frame_done
swg_frame_unsupported:
 SWV2_ERROR_IF_CLEAR 20
 jmp swg_frame_zero
swg_frame_bad:
 SWV2_ERROR_IF_CLEAR 7
swg_frame_zero:
 xor eax,eax
swg_frame_done:
 add rsp,32
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 ret
swg_fill_frame ENDP

; Root owner teardown only after Java/thread quiescence. 87 preserves all state.
PUBLIC boom_stack_walk_general_identity_close
boom_stack_walk_general_identity_close PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 cmp QWORD PTR [swg_service_inflight],0
 jne swg_identity_close_busy
 cmp QWORD PTR [boom_stack_walk_general_active_count],0
 jne swg_identity_close_busy
 lea rcx,swg_identity_lock
 call AcquireSRWLockExclusive
 cmp QWORD PTR [swg_service_inflight],0
 jne swg_identity_close_unlock_busy
 cmp QWORD PTR [boom_stack_walk_general_active_count],0
 jne swg_identity_close_unlock_busy
 lea r10,swg_identity_entries
 lea r11,boom_stack_walk_general_identity_roots
 xor ecx,ecx
swg_identity_close_zero:
 mov QWORD PTR [r10+rcx],0
 mov QWORD PTR [r11+rcx],0
 add ecx,8
 cmp ecx,131072
 jb swg_identity_close_zero
 mov QWORD PTR [swg_identity_heap],0
 lea rcx,swg_identity_lock
 call ReleaseSRWLockExclusive
 xor eax,eax
 jmp swg_identity_close_done
swg_identity_close_unlock_busy:
 lea rcx,swg_identity_lock
 call ReleaseSRWLockExclusive
swg_identity_close_busy:
 mov eax,87
swg_identity_close_done:
 add rsp,40
 ret
boom_stack_walk_general_identity_close ENDP

END
