; 661 candidate: canonical coordinator + immutable-source record-only child.
; Only coordinator begin/finish/abort owns the lower Frame lifecycle.
; Coordinator holds the complete653 Guard192 until it seals command recording.
; No callback, OS pump, Java call, queue operation or descriptor update here.
EXTERN boom_vulkan_frame_owner_begin:PROC
EXTERN boom_vulkan_frame_owner_end:PROC
EXTERN boom_vulkan_frame_owner_abort:PROC
EXTERN boom_vulkan_frame_record_acquire:PROC
EXTERN boom_vulkan_frame_record_release:PROC

BR_FRAME MACRO fn, space, visibility:=<PRIVATE>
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
BR_RETURN MACRO fn, space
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
BR_ZERO MACRO off, bytes
 lea r10,[rsp+off]
 mov r11d,bytes/8
@@:
 mov QWORD PTR [r10],0
 add r10,8
 dec r11d
 jnz @B
ENDM

; Both public owners are fixed-address native storage,16384 bytes each.
BC_SNAPSHOT EQU 512
BC_STATUS EQU 1280
BC_FRAME EQU 2048
BC_GUARD EQU 2176
BC_REGISTRY EQU 4096
BC_REGISTRY_STRIDE EQU 128
BC_REGISTRY_COUNT EQU 16
BC_JOURNAL EQU 8192
BC_JOURNAL_STRIDE EQU 96
BC_JOURNAL_COUNT EQU 64
BR_RESOURCE EQU 4096
BR_GUARD EQU 3072
BR_FRAME_VIEW EQU 3136
BR_TICKETS EQU 8192
BR_TICKET_STRIDE EQU 256
BR_TICKET_COUNT EQU 16

.const
bc_barrier_name BYTE 'vkCmdPipelineBarrier',0
bc_clear_name BYTE 'vkCmdClearColorImage',0
bc_float255 REAL4 255.0
.code

bc_header PROC PRIVATE
 xor eax,eax
 test rcx,rcx
 jz bc_header_done
 test cl,7
 jnz bc_header_done
 cmp DWORD PTR [rcx],031435242h
 jne bc_header_done
 cmp DWORD PTR [rcx+4],1
 jne bc_header_done
 cmp DWORD PTR [rcx+8],16384
 jne bc_header_done
 cmp [rcx+48],rcx
 jne bc_header_done
 cmp DWORD PTR [rcx+12],1
 jb bc_header_done
 cmp DWORD PTR [rcx+12],6
 ja bc_header_done
 mov eax,1
bc_header_done:
 ret
bc_header ENDP

BR_FRAME bc_enter,32
 mov rbx,rcx
 call bc_header
 test eax,eax
 jz bc_enter_bad
 call GetCurrentThreadId
 cmp eax,[rbx+16]
 jne bc_enter_thread
 xor eax,eax
 mov edx,1
 lock cmpxchg DWORD PTR [rbx+20],edx
 jnz bc_enter_busy
 xor eax,eax
 jmp bc_enter_done
bc_enter_bad:
 mov eax,13
 jmp bc_enter_done
bc_enter_thread:
 mov eax,1444
 jmp bc_enter_done
bc_enter_busy:
 mov eax,170
bc_enter_done:
 BR_RETURN bc_enter,32

; Only called after this invocation successfully owns the corresponding CAS.
bc_leave PROC PRIVATE
 mov [rcx+24],eax
 test eax,eax
 jz bc_leave_unlock
 cmp DWORD PTR [rcx+36],0
 jne bc_leave_unlock
 mov [rcx+36],eax
bc_leave_unlock:
 mov DWORD PTR [rcx+20],0
 ret
bc_leave ENDP

; Copy-free public status/realm validation; no private lower memory access.
BR_FRAME bc_current,32
 mov rbx,rcx
 mov rcx,[rbx+56]
 lea rdx,[rbx+BC_STATUS]
 mov r8d,128
 call boom_vulkan_frame_owner_status
 test eax,eax
 jnz bc_current_done
 cmp DWORD PTR [rbx+BC_STATUS],032514B56h
 jne bc_current_bad
 cmp DWORD PTR [rbx+BC_STATUS+4],2
 jne bc_current_bad
 cmp DWORD PTR [rbx+BC_STATUS+8],128
 jne bc_current_bad
 cmp QWORD PTR [rbx+72],0
 je bc_current_good
 mov eax,[rbx+BC_STATUS+12]
 cmp eax,2
 je bc_current_attached
 cmp eax,3
 je bc_current_attached
 cmp eax,5
 jne bc_current_bad
bc_current_attached:
 mov rax,[rbx+80]
 cmp [rbx+BC_STATUS+64],rax
 jne bc_current_bad
 mov rax,[rbx+88]
 cmp [rbx+BC_STATUS+112],rax
 jne bc_current_bad
bc_current_good:
 mov eax,[rbx+BC_STATUS+36]
 or [rbx+44],eax
 xor eax,eax
 jmp bc_current_done
bc_current_bad:
 mov eax,13
bc_current_done:
 BR_RETURN bc_current,32

; Same-epoch quiescence permits destruction; it is not execution evidence.
BR_FRAME bc_idle,32
 mov rbx,rcx
 call bc_current
 test eax,eax
 jnz bc_idle_done
 cmp QWORD PTR [rbx+BC_STATUS+72],0
 jne bc_idle_busy
 cmp QWORD PTR [rbx+BC_STATUS+80],0
 jne bc_idle_busy
 cmp DWORD PTR [rbx+BC_STATUS+44],0
 je bc_idle_good
 cmp DWORD PTR [rbx+BC_STATUS+36],1
 jne bc_idle_busy
 cmp DWORD PTR [rbx+BC_STATUS+44],10
 jne bc_idle_busy
bc_idle_good:
 xor eax,eax
 jmp bc_idle_done
bc_idle_busy:
 mov eax,170
bc_idle_done:
 BR_RETURN bc_idle,32

; Exact retained frame/child admission, including zero-token failed-begin case.
BR_FRAME bc_pending,32
 mov rbx,rcx
 call bc_current
 test eax,eax
 jnz bc_pending_done
 mov rax,[rbx+72]
 cmp [rbx+BC_STATUS+72],rax
 jne bc_pending_bad
 mov rax,[rbx+144]
 cmp [rbx+BC_STATUS+80],rax
 jne bc_pending_bad
 xor eax,eax
 jmp bc_pending_done
bc_pending_bad:
 mov eax,13
bc_pending_done:
 BR_RETURN bc_pending,32

; Prove recording from coordinator-owned Guard and journal, not caller flags.
BR_FRAME bc_recording,32
 mov rbx,rcx
 cmp DWORD PTR [rbx+12],3
 jne bc_recording_state
 cmp DWORD PTR [rbx+128],1
 jne bc_recording_state
 cmp DWORD PTR [rbx+132],0
 jne bc_recording_state
 cmp DWORD PTR [rbx+136],0
 jne bc_recording_state
 call bc_pending
 test eax,eax
 jnz bc_recording_done
 cmp DWORD PTR [rbx+BC_STATUS+44],3
 jne bc_recording_state
 cmp DWORD PTR [rbx+BC_STATUS+36],0
 jne bc_recording_state
 cmp DWORD PTR [rbx+BC_GUARD],031475256h
 jne bc_recording_bad
 cmp DWORD PTR [rbx+BC_GUARD+4],1
 jne bc_recording_bad
 cmp DWORD PTR [rbx+BC_GUARD+8],192
 jne bc_recording_bad
 cmp DWORD PTR [rbx+BC_GUARD+12],1
 jne bc_recording_bad
 mov rax,[rbx+56]
 cmp [rbx+BC_GUARD+16],rax
 jne bc_recording_bad
 mov rax,[rbx+80]
 cmp [rbx+BC_GUARD+32],rax
 jne bc_recording_bad
 mov rax,[rbx+88]
 cmp [rbx+BC_GUARD+40],rax
 jne bc_recording_bad
 mov eax,[rbx+16]
 cmp [rbx+BC_GUARD+48],eax
 jne bc_recording_bad
 cmp DWORD PTR [rbx+BC_GUARD+52],1
 jne bc_recording_bad
 cmp QWORD PTR [rbx+BC_GUARD+56],0
 jne bc_recording_bad
 lea rsi,[rbx+BC_GUARD+64]
 lea rdi,[rbx+BC_FRAME]
 mov ecx,16
 repe cmpsq
 jne bc_recording_bad
 xor eax,eax
 jmp bc_recording_done
bc_recording_bad:
 mov eax,13
 jmp bc_recording_done
bc_recording_state:
 mov eax,5023
bc_recording_done:
 BR_RETURN bc_recording,32

; Coordinator span admission. Sidecar and Base addresses are opaque; Base is
; supplied at init only for full-span exclusion, never read by this provider.
BR_FRAME bc_span,32
 mov rbx,rcx
 mov r12,rdx
 mov r13,r8
 test r12,r12
 jz bc_span_bad
 test r12b,7
 jnz bc_span_bad
 mov rcx,r12
 mov rdx,r13
 mov r8,rbx
 mov r9d,16384
 call brs_disjoint
 test eax,eax
 jz bc_span_bad
 mov rcx,r12
 mov rdx,r13
 mov r8,[rbx+56]
 mov r9d,2048
 call brs_disjoint
 test eax,eax
 jz bc_span_bad
 mov rcx,r12
 mov rdx,r13
 mov r8,[rbx+64]
 mov r9d,4096
 call brs_disjoint
 test eax,eax
 jz bc_span_bad
 xor esi,esi
bc_span_registry:
 imul eax,esi,BC_REGISTRY_STRIDE
 lea rdi,[rbx+rax+BC_REGISTRY]
 cmp DWORD PTR [rdi],1
 jne bc_span_next
 mov rcx,r12
 mov rdx,r13
 mov r8,[rdi+8]
 mov r9d,16384
 call brs_disjoint
 test eax,eax
 jz bc_span_bad
bc_span_next:
 inc esi
 cmp esi,BC_REGISTRY_COUNT
 jb bc_span_registry
 xor eax,eax
 jmp bc_span_done
bc_span_bad:
 mov eax,87
bc_span_done:
 BR_RETURN bc_span,32

PUBLIC boom_vulkan_record_coordinator_init
BR_FRAME boom_vulkan_record_coordinator_init,32,PUBLIC
 mov rbx,rcx
 mov r12,rdx
 mov r13,r8
 mov eax,87
 test rbx,rbx
 jz bc_init_done
 test bl,7
 jnz bc_init_done
 test r12,r12
 jz bc_init_done
 test r12b,7
 jnz bc_init_done
 test r13,r13
 jz bc_init_done
 test r13b,7
 jnz bc_init_done
 mov rcx,rbx
 mov edx,16384
 mov r8,r12
 mov r9d,2048
 call brs_disjoint
 test eax,eax
 jz bc_init_args
 mov rcx,rbx
 mov edx,16384
 mov r8,r13
 mov r9d,4096
 call brs_disjoint
 test eax,eax
 jz bc_init_args
 xor esi,esi
bc_init_zero:
 cmp QWORD PTR [rbx+rsi*8],0
 jne bc_init_state
 inc esi
 cmp esi,2048
 jb bc_init_zero
 call GetCurrentThreadId
 mov DWORD PTR [rbx],031435242h
 mov DWORD PTR [rbx+4],1
 mov DWORD PTR [rbx+8],16384
 mov DWORD PTR [rbx+12],1
 mov [rbx+16],eax
 mov [rbx+48],rbx
 mov [rbx+56],r12
 mov [rbx+64],r13
 mov QWORD PTR [rbx+104],1
 xor eax,eax
 jmp bc_init_done
bc_init_args:
 mov eax,87
 jmp bc_init_done
bc_init_state:
 mov eax,5023
bc_init_done:
 BR_RETURN boom_vulkan_record_coordinator_init,32

PUBLIC boom_vulkan_record_coordinator_open
BR_FRAME boom_vulkan_record_coordinator_open,32,PUBLIC
 mov rbx,rcx
 call bc_enter
 test eax,eax
 jnz bc_open_done
 cmp DWORD PTR [rbx+12],1
 je bc_open_acquire
 cmp DWORD PTR [rbx+12],6
 jne bc_open_state
bc_open_acquire:
 mov rcx,[rbx+56]
 lea rdx,[rbx+BC_SNAPSHOT]
 mov r8d,768
 call boom_vulkan_frame_owner_child_acquire
 test eax,eax
 jnz bc_open_leave
 mov rax,[rbx+BC_SNAPSHOT+24]
 mov [rbx+72],rax
 mov rax,[rbx+BC_SNAPSHOT+104]
 mov [rbx+80],rax
 mov rax,[rbx+BC_SNAPSHOT+112]
 mov [rbx+88],rax
 mov rax,[rbx+BC_SNAPSHOT+48]
 mov [rbx+96],rax
 mov DWORD PTR [rbx+12],5
 mov rcx,rbx
 call bc_current
 test eax,eax
 jnz bc_open_leave
 mov ecx,[rbx+BC_SNAPSHOT+76]
 cmp ecx,37
 je bc_open_functions
 cmp ecx,44
 jne bc_open_unsupported
bc_open_functions:
 mov rcx,[rbx+96]
 lea rdx,bc_barrier_name
 call QWORD PTR [rbx+BC_SNAPSHOT+56]
 test rax,rax
 jz bc_open_unsupported
 mov [rbx+176],rax
 mov rcx,[rbx+96]
 lea rdx,bc_clear_name
 call QWORD PTR [rbx+BC_SNAPSHOT+56]
 test rax,rax
 jz bc_open_unsupported
 mov [rbx+184],rax
 mov DWORD PTR [rbx+12],2
 xor eax,eax
 jmp bc_open_leave
bc_open_unsupported:
 mov eax,50
 jmp bc_open_leave
bc_open_state:
 mov eax,5023
bc_open_leave:
 mov rcx,rbx
 call bc_leave
bc_open_done:
 BR_RETURN boom_vulkan_record_coordinator_open,32

PUBLIC boom_vulkan_record_coordinator_begin
BR_FRAME boom_vulkan_record_coordinator_begin,32,PUBLIC
 mov rbx,rcx
 mov r12,rdx
 mov r13d,r8d
 call bc_enter
 test eax,eax
 jnz bc_begin_done
 cmp DWORD PTR [rbx+12],2
 jne bc_begin_state
 cmp r13d,128
 jne bc_begin_args
 mov rcx,rbx
 mov rdx,r12
 mov r8d,128
 call bc_span
 test eax,eax
 jnz bc_begin_leave
 mov rcx,rbx
 call bc_idle
 test eax,eax
 jnz bc_begin_leave
 cmp QWORD PTR [rbx+104],0
 je bc_begin_exhausted
 cmp QWORD PTR [rbx+104],-1
 je bc_begin_exhausted
 mov rax,[rbx+104]
 mov [rbx+112],rax
 inc QWORD PTR [rbx+104]
 mov DWORD PTR [rbx+12],4
 mov DWORD PTR [rbx+128],0
 mov DWORD PTR [rbx+132],0
 mov DWORD PTR [rbx+136],0
 mov DWORD PTR [rbx+140],0
 mov QWORD PTR [rbx+144],0
 mov DWORD PTR [rbx+160],0
 mov rcx,[rbx+56]
 mov rdx,[rbx+72]
 lea r8,[rbx+BC_FRAME]
 mov r9d,128
 call boom_vulkan_frame_owner_begin
 test eax,eax
 jnz bc_begin_leave
 mov rax,[rbx+BC_FRAME+24]
 mov [rbx+144],rax
 mov rcx,[rbx+56]
 lea rdx,[rbx+BC_FRAME]
 lea r8,[rbx+BC_GUARD]
 mov r9d,192
 call boom_vulkan_frame_record_acquire
 test eax,eax
 jnz bc_begin_leave
 mov DWORD PTR [rbx+128],1
 mov DWORD PTR [rbx+12],3
 lea rsi,[rbx+BC_GUARD+64]
 mov rdi,r12
 mov ecx,16
 rep movsq
 xor eax,eax
 jmp bc_begin_leave
bc_begin_exhausted:
 mov eax,534
 jmp bc_begin_leave
bc_begin_args:
 mov eax,87
 jmp bc_begin_leave
bc_begin_state:
 mov eax,5023
bc_begin_leave:
 mov rcx,rbx
 call bc_leave
bc_begin_done:
 BR_RETURN boom_vulkan_record_coordinator_begin,32

; Seed is a distinct explicit coordinator command. It is never part of blit.
; It establishes all RGBA pixels with actual commands + dependency, not a bool.
PUBLIC boom_vulkan_record_coordinator_seed_rgba
BR_FRAME boom_vulkan_record_coordinator_seed_rgba,240,PUBLIC
 mov rbx,rcx
 mov r12d,edx
 call bc_enter
 test eax,eax
 jnz bc_seed_done
 mov rcx,rbx
 call bc_recording
 test eax,eax
 jnz bc_seed_leave
 cmp DWORD PTR [rbx+140],0
 jne bc_seed_state
 cmp DWORD PTR [rbx+160],0
 jne bc_seed_state
 ; Publish intent before first void command. No admission after partial intent.
 mov DWORD PTR [rbx+140],2
 BR_ZERO 112,72
 mov DWORD PTR [rsp+112],45
 mov DWORD PTR [rsp+128],0100h
 mov DWORD PTR [rsp+132],01000h
 mov DWORD PTR [rsp+136],2
 mov DWORD PTR [rsp+140],7
 mov DWORD PTR [rsp+144],-1
 mov DWORD PTR [rsp+148],-1
 mov rax,[rbx+BC_FRAME+48]
 mov [rsp+152],rax
 mov DWORD PTR [rsp+160],1
 mov DWORD PTR [rsp+168],1
 mov DWORD PTR [rsp+176],1
 mov rcx,[rbx+BC_FRAME+40]
 mov edx,0400h
 mov r8d,01000h
 xor r9d,r9d
 mov QWORD PTR [rsp+32],0
 mov QWORD PTR [rsp+40],0
 mov QWORD PTR [rsp+48],0
 mov QWORD PTR [rsp+56],0
 mov QWORD PTR [rsp+64],1
 lea rax,[rsp+112]
 mov [rsp+72],rax
 call QWORD PTR [rbx+176]
 mov esi,r12d
 xor edi,edi
bc_seed_color:
 mov eax,esi
 and eax,255
 cvtsi2ss xmm0,eax
 divss xmm0,DWORD PTR bc_float255
 movss DWORD PTR [rsp+rdi*4+192],xmm0
 shr esi,8
 inc edi
 cmp edi,4
 jb bc_seed_color
 mov DWORD PTR [rsp+208],1
 mov DWORD PTR [rsp+212],0
 mov DWORD PTR [rsp+216],1
 mov DWORD PTR [rsp+220],0
 mov DWORD PTR [rsp+224],1
 mov rcx,[rbx+BC_FRAME+40]
 mov rdx,[rbx+BC_FRAME+48]
 mov r8d,7
 lea r9,[rsp+192]
 mov QWORD PTR [rsp+32],1
 lea rax,[rsp+208]
 mov [rsp+40],rax
 call QWORD PTR [rbx+184]
 mov DWORD PTR [rsp+128],01000h
 mov DWORD PTR [rsp+132],0180h
 mov DWORD PTR [rsp+136],7
 mov DWORD PTR [rsp+140],2
 mov rcx,[rbx+BC_FRAME+40]
 mov edx,01000h
 mov r8d,0400h
 xor r9d,r9d
 mov QWORD PTR [rsp+32],0
 mov QWORD PTR [rsp+40],0
 mov QWORD PTR [rsp+48],0
 mov QWORD PTR [rsp+56],0
 mov QWORD PTR [rsp+64],1
 lea rax,[rsp+112]
 mov [rsp+72],rax
 call QWORD PTR [rbx+176]
 mov DWORD PTR [rbx+140],1
 mov [rbx+168],r12d
 xor eax,eax
 jmp bc_seed_leave
bc_seed_state:
 mov eax,5023
bc_seed_leave:
 mov rcx,rbx
 call bc_leave
bc_seed_done:
 BR_RETURN boom_vulkan_record_coordinator_seed_rgba,240

; Called only with coordinator CAS held. Seal BEFORE release; no later draw.
BR_FRAME bc_release_locked,32
 mov rbx,rcx
 mov DWORD PTR [rbx+12],4
 cmp DWORD PTR [rbx+128],0
 je bc_release_good
 mov rcx,[rbx+56]
 lea rdx,[rbx+BC_GUARD]
 call boom_vulkan_frame_record_release
 test eax,eax
 jnz bc_release_failed
 mov DWORD PTR [rbx+128],0
 mov DWORD PTR [rbx+132],0
bc_release_good:
 xor eax,eax
 jmp bc_release_done
bc_release_failed:
 mov DWORD PTR [rbx+132],1
 mov [rbx+40],eax
bc_release_done:
 BR_RETURN bc_release_locked,32

PUBLIC boom_vulkan_record_coordinator_retry_release
BR_FRAME boom_vulkan_record_coordinator_retry_release,32,PUBLIC
 mov rbx,rcx
 call bc_enter
 test eax,eax
 jnz bc_retry_done
 cmp DWORD PTR [rbx+12],4
 jne bc_retry_state
 cmp DWORD PTR [rbx+128],1
 jne bc_retry_state
 cmp DWORD PTR [rbx+132],1
 jne bc_retry_state
 mov rcx,rbx
 call bc_release_locked
 jmp bc_retry_leave
bc_retry_state:
 mov eax,5023
bc_retry_leave:
 mov rcx,rbx
 call bc_leave
bc_retry_done:
 BR_RETURN boom_vulkan_record_coordinator_retry_release,32

; edx1 only after exact synchronous lower end succeeds; edx0 poisons pending
; uploads. Never infer committed source layout from generic idle or abort.
BR_FRAME bc_retire,32
 mov rbx,rcx
 mov r12d,edx
 xor esi,esi
bc_retire_journal:
 cmp esi,[rbx+160]
 jae bc_retire_sources
 imul eax,esi,BC_JOURNAL_STRIDE
 lea rdi,[rbx+rax+BC_JOURNAL]
 mov rax,[rdi+16]
 mov edx,5
 test r12d,r12d
 jz bc_retire_ticket
 mov edx,4
bc_retire_ticket:
 mov [rax],edx
 mov [rdi],edx
 inc esi
 jmp bc_retire_journal
bc_retire_sources:
 xor esi,esi
bc_retire_source_loop:
 imul eax,esi,BC_REGISTRY_STRIDE
 lea rdi,[rbx+rax+BC_REGISTRY]
 cmp DWORD PTR [rdi],1
 jne bc_retire_next
 mov DWORD PTR [rdi+92],0
 cmp DWORD PTR [rdi+88],2
 jne bc_retire_next
 mov rax,[rbx+112]
 cmp [rdi+96],rax
 jne bc_retire_poison
 test r12d,r12d
 jz bc_retire_poison
 mov DWORD PTR [rdi+88],1
 jmp bc_retire_next
bc_retire_poison:
 mov DWORD PTR [rdi+88],3
bc_retire_next:
 inc esi
 cmp esi,BC_REGISTRY_COUNT
 jb bc_retire_source_loop
 mov rax,[rbx+144]
 mov [rbx+192],rax
 mov rax,[rbx+112]
 mov [rbx+200],rax
 mov [rbx+208],r12d
 mov QWORD PTR [rbx+144],0
 mov DWORD PTR [rbx+140],0
 mov DWORD PTR [rbx+160],0
 mov DWORD PTR [rbx+136],0
 mov DWORD PTR [rbx+12],2
 xor eax,eax
 BR_RETURN bc_retire,32

PUBLIC boom_vulkan_record_coordinator_finish
BR_FRAME boom_vulkan_record_coordinator_finish,32,PUBLIC
 mov rbx,rcx
 call bc_enter
 test eax,eax
 jnz bc_finish_done
 cmp DWORD PTR [rbx+12],3
 je bc_finish_check
 cmp DWORD PTR [rbx+12],4
 jne bc_finish_state
bc_finish_check:
 cmp DWORD PTR [rbx+136],0
 jne bc_finish_state
 cmp QWORD PTR [rbx+144],0
 je bc_finish_state
 mov rcx,rbx
 call bc_pending
 test eax,eax
 jnz bc_finish_leave
 mov rcx,rbx
 call bc_release_locked
 test eax,eax
 jnz bc_finish_leave
 mov rcx,[rbx+56]
 mov rdx,[rbx+144]
 call boom_vulkan_frame_owner_end
 mov r12d,eax
 mov rcx,rbx
 call bc_current
 test eax,eax
 jnz bc_finish_metadata_error
 mov eax,[rbx+BC_STATUS+24]
 mov [rbx+32],eax
 test r12d,r12d
 jnz bc_finish_original_error
 ; Success must also have consumed this exact operation's frame/child.
 cmp QWORD PTR [rbx+BC_STATUS+72],0
 jne bc_finish_bad
 cmp QWORD PTR [rbx+BC_STATUS+80],0
 jne bc_finish_bad
 cmp DWORD PTR [rbx+BC_STATUS+44],0
 jne bc_finish_bad
 cmp DWORD PTR [rbx+BC_STATUS+36],0
 jne bc_finish_bad
 mov rcx,rbx
 mov edx,1
 call bc_retire
 jmp bc_finish_leave
bc_finish_metadata_error:
 test r12d,r12d
 jz bc_finish_leave
bc_finish_original_error:
 mov eax,r12d
 jmp bc_finish_leave
bc_finish_bad:
 mov eax,13
 jmp bc_finish_leave
bc_finish_state:
 mov eax,5023
bc_finish_leave:
 mov rcx,rbx
 call bc_leave
bc_finish_done:
 BR_RETURN boom_vulkan_record_coordinator_finish,32

PUBLIC boom_vulkan_record_coordinator_abort
BR_FRAME boom_vulkan_record_coordinator_abort,32,PUBLIC
 mov rbx,rcx
 call bc_enter
 test eax,eax
 jnz bc_abort_done
 cmp DWORD PTR [rbx+12],3
 je bc_abort_check
 cmp DWORD PTR [rbx+12],4
 jne bc_abort_state
bc_abort_check:
 cmp DWORD PTR [rbx+136],0
 jne bc_abort_state
 mov rcx,rbx
 call bc_release_locked
 test eax,eax
 jnz bc_abort_leave
 mov rcx,rbx
 call bc_pending
 test eax,eax
 jnz bc_abort_unknown
 mov rcx,[rbx+56]
 mov rdx,[rbx+72]
 call boom_vulkan_frame_owner_abort
 test eax,eax
 jnz bc_abort_leave
 mov rcx,rbx
 call bc_idle
 test eax,eax
 jnz bc_abort_leave
 mov rcx,rbx
 xor edx,edx
 call bc_retire
 jmp bc_abort_leave
bc_abort_unknown:
 mov r12d,eax
 ; Never consume a newer/foreign frame. Same-epoch idle only retires refs;
 ; no successful contents or frame outcome is attributed to this recording.
 mov rcx,rbx
 call bc_idle
 test eax,eax
 jnz bc_abort_original_error
 mov rcx,rbx
 xor edx,edx
 call bc_retire
bc_abort_original_error:
 mov eax,r12d
 jmp bc_abort_leave
bc_abort_state:
 mov eax,5023
bc_abort_leave:
 mov rcx,rbx
 call bc_leave
bc_abort_done:
 BR_RETURN boom_vulkan_record_coordinator_abort,32

PUBLIC boom_vulkan_record_coordinator_close
BR_FRAME boom_vulkan_record_coordinator_close,32,PUBLIC
 mov rbx,rcx
 call bc_enter
 test eax,eax
 jnz bc_close_done
 cmp DWORD PTR [rbx+12],6
 je bc_close_good
 cmp DWORD PTR [rbx+12],3
 je bc_close_busy
 cmp DWORD PTR [rbx+12],4
 je bc_close_busy
 cmp DWORD PTR [rbx+152],0
 jne bc_close_busy
 cmp DWORD PTR [rbx+128],0
 jne bc_close_busy
 cmp QWORD PTR [rbx+72],0
 je bc_close_mark
 mov rcx,rbx
 call bc_idle
 test eax,eax
 jnz bc_close_leave
 mov rcx,[rbx+56]
 mov rdx,[rbx+72]
 call boom_vulkan_frame_owner_child_release
 test eax,eax
 jnz bc_close_leave
 mov QWORD PTR [rbx+72],0
 mov QWORD PTR [rbx+96],0
bc_close_mark:
 mov DWORD PTR [rbx+12],6
bc_close_good:
 xor eax,eax
 jmp bc_close_leave
bc_close_busy:
 mov eax,170
bc_close_leave:
 mov rcx,rbx
 call bc_leave
bc_close_done:
 BR_RETURN boom_vulkan_record_coordinator_close,32

brr_header PROC PRIVATE
 xor eax,eax
 test rcx,rcx
 jz brr_header_done
 test cl,7
 jnz brr_header_done
 cmp DWORD PTR [rcx],031525242h
 jne brr_header_done
 cmp DWORD PTR [rcx+4],1
 jne brr_header_done
 cmp DWORD PTR [rcx+8],16384
 jne brr_header_done
 cmp [rcx+48],rcx
 jne brr_header_done
 cmp DWORD PTR [rcx+12],1
 jb brr_header_done
 cmp DWORD PTR [rcx+12],5
 ja brr_header_done
 mov eax,1
brr_header_done:
 ret
brr_header ENDP

; Lock order is renderer CAS, coordinator CAS. Failed entry owns neither.
BR_FRAME brr_enter_recovery,32
 mov rbx,rcx
 call brr_header
 test eax,eax
 jz brr_enter_bad
 call GetCurrentThreadId
 cmp eax,[rbx+16]
 jne brr_enter_thread
 xor eax,eax
 mov edx,1
 lock cmpxchg DWORD PTR [rbx+20],edx
 jnz brr_enter_busy
 mov rcx,[rbx+56]
 call bc_enter
 test eax,eax
 jz brr_enter_done
 mov DWORD PTR [rbx+20],0
 jmp brr_enter_done
brr_enter_bad:
 mov eax,13
 jmp brr_enter_done
brr_enter_thread:
 mov eax,1444
 jmp brr_enter_done
brr_enter_busy:
 mov eax,170
brr_enter_done:
 BR_RETURN brr_enter_recovery,32

BR_FRAME brr_enter,32
 mov rbx,rcx
 call brr_enter_recovery
 test eax,eax
 jnz brr_enter_normal_done
 mov rax,[rbx+56]
 cmp DWORD PTR [rax+132],0
 jne brr_enter_pending
 xor eax,eax
 jmp brr_enter_normal_done
brr_enter_pending:
 mov rcx,[rbx+56]
 mov eax,170
 call bc_leave
 mov DWORD PTR [rbx+20],0
brr_enter_normal_done:
 BR_RETURN brr_enter,32

; Both locks were obtained by this call. Never used on failed CAS path.
BR_FRAME brr_leave,32
 mov rbx,rcx
 mov r12d,eax
 mov rcx,[rbx+56]
 call bc_leave
 mov eax,r12d
 mov rcx,rbx
 call bc_leave
 BR_RETURN brr_leave,32

BR_FRAME brr_span,32
 mov rbx,rcx
 mov r12,rdx
 mov r13,r8
 test r12,r12
 jz brr_span_bad
 test r12b,7
 jnz brr_span_bad
 mov rcx,r12
 mov rdx,r13
 mov r8,rbx
 mov r9d,16384
 call brs_disjoint
 test eax,eax
 jz brr_span_bad
 mov rcx,[rbx+56]
 mov rdx,r12
 mov r8,r13
 call bc_span
 jmp brr_span_done
brr_span_bad:
 mov eax,87
brr_span_done:
 BR_RETURN brr_span,32

PUBLIC boom_vulkan_blit_record_init
BR_FRAME boom_vulkan_blit_record_init,32,PUBLIC
 mov rbx,rcx
 mov r12,rdx
 mov r13,r8
 mov eax,87
 test rbx,rbx
 jz brr_init_done
 test bl,7
 jnz brr_init_done
 mov rcx,r12
 call bc_header
 test eax,eax
 jz brr_init_bad
 mov rcx,r13
 call brs_pool
 test eax,eax
 jz brr_init_bad
 mov rcx,r12
 mov rdx,rbx
 mov r8d,16384
 call bc_span
 test eax,eax
 jnz brr_init_done
 xor esi,esi
brr_init_zero:
 cmp QWORD PTR [rbx+rsi*8],0
 jne brr_init_state
 inc esi
 cmp esi,2048
 jb brr_init_zero
 call GetCurrentThreadId
 cmp eax,[r12+16]
 jne brr_init_thread
 lea rcx,[rbx+BR_RESOURCE]
 mov rdx,[r12+56]
 mov r8,r13
 call brs_owner_init
 test eax,eax
 jnz brr_init_done
 mov DWORD PTR [rbx],031525242h
 mov DWORD PTR [rbx+4],1
 mov DWORD PTR [rbx+8],16384
 mov DWORD PTR [rbx+12],1
 mov eax,[r12+16]
 mov [rbx+16],eax
 mov [rbx+48],rbx
 mov [rbx+56],r12
 mov QWORD PTR [rbx+144],1
 mov QWORD PTR [rbx+152],1
 xor eax,eax
 jmp brr_init_done
brr_init_state:
 mov eax,5023
 jmp brr_init_done
brr_init_thread:
 mov eax,1444
 jmp brr_init_done
brr_init_bad:
 mov eax,13
brr_init_done:
 BR_RETURN boom_vulkan_blit_record_init,32

; Open prepares native immutable source+descriptor+original pipeline. It can
; run only while coordinator AND public lower are idle, before any frame.
PUBLIC boom_vulkan_blit_record_open
BR_FRAME boom_vulkan_blit_record_open,32,PUBLIC
 mov rbx,rcx
 mov r12,rdx
 call brr_enter
 test eax,eax
 jnz brr_open_done
 cmp DWORD PTR [rbx+12],1
 je brr_open_idle
 cmp DWORD PTR [rbx+12],4
 jne brr_open_state
brr_open_idle:
 mov r14,[rbx+56]
 cmp DWORD PTR [r14+12],2
 jne brr_open_state
 mov rcx,r14
 call bc_idle
 test eax,eax
 jnz brr_open_leave
 ; Other renderers may have registered since this owner's init. Revalidate
 ; the COMPLETE owner span now, before any resource acquisition/registration.
 mov rcx,r14
 mov rdx,rbx
 mov r8d,16384
 call bc_span
 test eax,eax
 jnz brr_open_leave
 ; A pre-registration overlapping initializer could already have written into
 ; this owner's unissued ticket storage. Never interpret those bytes as refs.
 xor esi,esi
brr_open_ticket_zero:
 cmp QWORD PTR [rbx+rsi*8+BR_TICKETS],0
 jne brr_open_bad
 inc esi
 cmp esi,BR_TICKET_COUNT*BR_TICKET_STRIDE/8
 jb brr_open_ticket_zero
 mov rcx,rbx
 mov rdx,r12
 mov r8d,64
 call brr_span
 test eax,eax
 jnz brr_open_leave
 mov rcx,rbx
 mov rdx,[r12+32]
 mov r8,[r12+40]
 call brr_span
 test eax,eax
 jnz brr_open_leave
 cmp QWORD PTR [rbx+152],0
 je brr_open_exhausted
 cmp QWORD PTR [rbx+152],-1
 je brr_open_exhausted
 xor esi,esi
brr_open_find_slot:
 imul eax,esi,BC_REGISTRY_STRIDE
 lea r15,[r14+rax+BC_REGISTRY]
 cmp DWORD PTR [r15],0
 je brr_open_resources
 inc esi
 cmp esi,BC_REGISTRY_COUNT
 jb brr_open_find_slot
 mov eax,170
 jmp brr_open_leave
brr_open_resources:
 ; No caller handles/functions enter the registry. Only successful private
 ; resource outputs obtained through canonical public Snapshot dispatch.
 inc QWORD PTR [rbx+152]
 mov DWORD PTR [rbx+12],5
 lea rcx,[rbx+BR_RESOURCE]
 mov rdx,r12
 call brs_owner_open
 test eax,eax
 jnz brr_open_leave
 lea r13,[rbx+BR_RESOURCE]
 mov rax,[r13+80]
 cmp [r14+80],rax
 jne brr_open_bad
 mov rax,[r13+88]
 cmp [r14+88],rax
 jne brr_open_bad
 mov rax,[r13+96]
 cmp [r14+96],rax
 jne brr_open_bad
 mov [r15+8],rbx
 mov rax,[rbx+152]
 mov [r15+16],rax
 mov rax,[r13+72]
 mov [r15+24],rax
 mov rax,[r13+96]
 mov [r15+32],rax
 mov rax,[r13+80]
 mov [r15+40],rax
 mov rax,[r13+88]
 mov [r15+48],rax
 mov rax,[r13+104]
 mov [r15+56],rax
 mov rax,[r13+112]
 mov [r15+64],rax
 mov rax,[r13+168]
 mov [r15+72],rax
 mov rax,[r13+120]
 mov [r15+80],rax
 mov DWORD PTR [r15+88],0
 mov DWORD PTR [r15+92],0
 mov QWORD PTR [r15+96],0
 mov [r15+104],r14
 mov DWORD PTR [r15],1
 mov [rbx+80],r15
 inc DWORD PTR [r14+152]
 mov DWORD PTR [rbx+12],2
 xor eax,eax
 jmp brr_open_leave
brr_open_bad:
 mov eax,13
 jmp brr_open_leave
brr_open_exhausted:
 mov eax,534
 jmp brr_open_leave
brr_open_state:
 mov eax,5023
brr_open_leave:
 mov rcx,rbx
 call brr_leave
brr_open_done:
 BR_RETURN boom_vulkan_blit_record_open,32

; Authenticate every retained resource realm/handle against its real issuer.
; Registry address is computed in the coordinator's fixed table, never trusted
; as a caller pointer. Separate vkAllocateMemory allocation owns source memory;
; WSI owns swap allocation, so source cannot share that allocation.
BR_FRAME brr_registry,32
 mov rbx,rcx
 mov r12,[rbx+56]
 mov r13,[rbx+80]
 lea rax,[r12+BC_REGISTRY]
 cmp r13,rax
 jb brr_registry_bad
 lea rdx,[r12+BC_REGISTRY+BC_REGISTRY_COUNT*BC_REGISTRY_STRIDE]
 cmp r13,rdx
 jae brr_registry_bad
 mov rdx,r13
 sub rdx,rax
 test edx,BC_REGISTRY_STRIDE-1
 jnz brr_registry_bad
 cmp DWORD PTR [r13],1
 jne brr_registry_bad
 cmp [r13+8],rbx
 jne brr_registry_bad
 cmp [r13+104],r12
 jne brr_registry_bad
 mov rax,[rbx+152]
 cmp [r13+16],rax
 jne brr_registry_bad
 lea rdi,[rbx+BR_RESOURCE]
 mov rax,[rdi+72]
 test rax,rax
 jz brr_registry_bad
 cmp [r13+24],rax
 jne brr_registry_bad
 mov rax,[r12+96]
 cmp [r13+32],rax
 jne brr_registry_bad
 cmp [rdi+96],rax
 jne brr_registry_bad
 mov rax,[r12+80]
 cmp [r13+40],rax
 jne brr_registry_bad
 cmp [rdi+80],rax
 jne brr_registry_bad
 mov rax,[r12+88]
 cmp [r13+48],rax
 jne brr_registry_bad
 cmp [rdi+88],rax
 jne brr_registry_bad
 mov rax,[rdi+104]
 test rax,rax
 jz brr_registry_bad
 cmp [r13+56],rax
 jne brr_registry_bad
 cmp [r12+BC_FRAME+48],rax
 je brr_registry_bad
 mov rax,[rdi+112]
 test rax,rax
 jz brr_registry_bad
 cmp [r13+64],rax
 jne brr_registry_bad
 mov rax,[rdi+168]
 test rax,rax
 jz brr_registry_bad
 cmp [r13+72],rax
 jne brr_registry_bad
 mov rax,[rdi+120]
 test rax,rax
 jz brr_registry_bad
 cmp [r13+80],rax
 jne brr_registry_bad
 cmp DWORD PTR [r13+88],3
 ja brr_registry_bad
 cmp DWORD PTR [r13+88],2
 jne brr_registry_good
 mov rax,[r12+112]
 cmp [r13+96],rax
 jne brr_registry_bad
brr_registry_good:
 xor eax,eax
 jmp brr_registry_done
brr_registry_bad:
 mov eax,13
 jmp brr_registry_done
brr_registry_done:
 BR_RETURN brr_registry,32

; Validate entire external Frame packet against current canonical Guard.Frame.
BR_FRAME brr_expected,32
 mov rbx,rcx
 mov r12,rdx
 mov rcx,rbx
 mov rdx,r12
 mov r8d,128
 call brr_span
 test eax,eax
 jnz brr_expected_done
 mov rcx,[rbx+56]
 call bc_recording
 test eax,eax
 jnz brr_expected_done
 mov rax,[rbx+56]
 lea rsi,[rax+BC_GUARD+64]
 mov rdi,r12
 mov ecx,16
 repe cmpsq
 jne brr_expected_bad
 xor eax,eax
 jmp brr_expected_done
brr_expected_bad:
 mov eax,13
brr_expected_done:
 BR_RETURN brr_expected,32

; Issuer builds DrawRequest128, with zero reserved bytes and a monotonic
; sequence. No public entry accepts a content/visibility/pass-state boolean.
PUBLIC boom_vulkan_blit_record_prepare
BR_FRAME boom_vulkan_blit_record_prepare,32,PUBLIC
 mov rbx,rcx
 mov r12,rdx
 mov r13,r8
 mov r14d,r9d
 call brr_enter
 test eax,eax
 jnz brr_prepare_done
 cmp DWORD PTR [rbx+12],2
 jne brr_prepare_state
 cmp r14d,128
 jne brr_prepare_args
 mov rcx,rbx
 mov rdx,r13
 mov r8d,128
 call brr_span
 test eax,eax
 jnz brr_prepare_leave
 mov rcx,rbx
 mov rdx,r12
 call brr_expected
 test eax,eax
 jnz brr_prepare_leave
 mov rcx,r12
 mov edx,128
 mov r8,r13
 mov r9d,128
 call brs_disjoint
 test eax,eax
 jz brr_prepare_args
 mov rcx,rbx
 call brr_registry
 test eax,eax
 jnz brr_prepare_leave
 mov rax,[rbx+80]
 cmp DWORD PTR [rax+88],3
 je brr_prepare_state
 mov r15,[rbx+56]
 cmp DWORD PTR [r15+140],1
 jne brr_prepare_state
 cmp DWORD PTR [r15+160],BC_JOURNAL_COUNT
 jae brr_prepare_busy
 cmp QWORD PTR [rbx+144],0
 je brr_prepare_exhausted
 mov eax,0FFFFFFFEh
 cmp [rbx+144],rax
 ja brr_prepare_exhausted
 xor esi,esi
brr_prepare_slot:
 mov eax,esi
 shl eax,8
 lea r14,[rbx+rax+BR_TICKETS]
 cmp DWORD PTR [r14],0
 je brr_prepare_issue
 inc esi
 cmp esi,BR_TICKET_COUNT
 jb brr_prepare_slot
brr_prepare_busy:
 mov eax,170
 jmp brr_prepare_leave
brr_prepare_issue:
 mov rcx,r14
 mov edx,BR_TICKET_STRIDE
 call brs_zero
 mov rax,[rbx+144]
 shl rax,16
 mov rdx,0B100000000000001h
 or rax,rdx
 mov [r14+8],rax
 inc QWORD PTR [rbx+144]
 mov DWORD PTR [r14+4],1
 mov rax,[r15+144]
 mov [r14+16],rax
 mov rax,[r15+72]
 mov [r14+24],rax
 lea rdi,[r14+128]
 mov DWORD PTR [rdi],031545242h
 mov DWORD PTR [rdi+4],1
 mov DWORD PTR [rdi+8],128
 mov DWORD PTR [rdi+12],07Fh
 mov [rdi+16],rbx
 mov rax,[rbx+152]
 mov [rdi+24],rax
 mov [rdi+32],r15
 mov rax,[r15+112]
 mov [rdi+40],rax
 mov rax,[r15+144]
 mov [rdi+48],rax
 mov rax,[r14+8]
 mov [rdi+56],rax
 mov rax,[r15+72]
 mov [rdi+64],rax
 mov rax,[rbx+BR_RESOURCE+72]
 mov [rdi+72],rax
 mov rax,[r15+80]
 mov [rdi+80],rax
 mov rax,[r15+88]
 mov [rdi+88],rax
 mov rax,[r15+BC_FRAME+64]
 mov [rdi+96],rax
 mov rax,[rbx+152]
 mov [rdi+104],rax
 mov DWORD PTR [r14],1
 mov rsi,rdi
 mov rdi,r13
 mov ecx,16
 rep movsq
 xor eax,eax
 jmp brr_prepare_leave
brr_prepare_exhausted:
 mov eax,534
 jmp brr_prepare_leave
brr_prepare_args:
 mov eax,87
 jmp brr_prepare_leave
brr_prepare_state:
 mov eax,5023
brr_prepare_leave:
 mov rcx,rbx
 call brr_leave
brr_prepare_done:
 BR_RETURN boom_vulkan_blit_record_prepare,32

; All spans and their pairwise exclusions precede dereferencing request data.
; Issued requests are full-packet compared; a copied numeric token is not proof.
BR_FRAME brr_validate_inputs,32
 mov rbx,rcx
 mov r12,rdx
 mov r13,r8
 mov r14,r9
 mov QWORD PTR [rbx+104],0
 cmp DWORD PTR [rbx+12],2
 jne brr_validate_state
 mov rcx,rbx
 mov rdx,r13
 mov r8d,128
 call brr_span
 test eax,eax
 jnz brr_validate_done
 mov rcx,rbx
 mov rdx,r14
 mov r8d,96
 call brr_span
 test eax,eax
 jnz brr_validate_done
 mov rcx,rbx
 mov rdx,r12
 call brr_expected
 test eax,eax
 jnz brr_validate_done
 mov rcx,r12
 mov edx,128
 mov r8,r13
 mov r9d,128
 call brs_disjoint
 test eax,eax
 jz brr_validate_args
 mov rcx,r12
 mov edx,128
 mov r8,r14
 mov r9d,96
 call brs_disjoint
 test eax,eax
 jz brr_validate_args
 mov rcx,r13
 mov edx,128
 mov r8,r14
 mov r9d,96
 call brs_disjoint
 test eax,eax
 jz brr_validate_args
 xor r15d,r15d
brr_validate_find:
 mov eax,r15d
 shl eax,8
 lea r14,[rbx+rax+BR_TICKETS]
 cmp DWORD PTR [r14],1
 jne brr_validate_next
 mov rax,[r13+56]
 cmp [r14+8],rax
 jne brr_validate_next
 lea rsi,[r14+128]
 mov rdi,r13
 mov ecx,16
 repe cmpsq
 jne brr_validate_bad
 mov [rbx+104],r14
 xor eax,eax
 jmp brr_validate_done
brr_validate_next:
 inc r15d
 cmp r15d,BR_TICKET_COUNT
 jb brr_validate_find
brr_validate_bad:
 mov eax,13
 jmp brr_validate_done
brr_validate_args:
 mov eax,87
 jmp brr_validate_done
brr_validate_state:
 mov eax,5023
brr_validate_done:
 BR_RETURN brr_validate_inputs,32

; This is the canonical issuer admission. Seed/journal/pass/source state are
; read from this provider's own completed command paths, not request booleans.
BR_FRAME brr_bind_prepared_ticket,32
 mov rbx,rcx
 call brr_registry
 test eax,eax
 jnz brr_bind_done
 mov r12,[rbx+56]
 mov r13,[rbx+104]
 mov r14,[rbx+80]
 cmp DWORD PTR [r14+88],3
 je brr_bind_state
 cmp DWORD PTR [r12+140],1
 jne brr_bind_state
 cmp DWORD PTR [r12+136],0
 jne brr_bind_state
 cmp DWORD PTR [r12+160],BC_JOURNAL_COUNT
 jae brr_bind_busy
 mov rax,[rbx+152]
 cmp [r13+128+24],rax
 jne brr_bind_bad
 mov rax,[r12+112]
 cmp [r13+128+40],rax
 jne brr_bind_bad
 mov rax,[r12+144]
 cmp [r13+128+48],rax
 jne brr_bind_bad
 cmp [r13+16],rax
 jne brr_bind_bad
 mov rax,[r12+72]
 cmp [r13+128+64],rax
 jne brr_bind_bad
 mov rax,[rbx+BR_RESOURCE+72]
 cmp [r13+128+72],rax
 jne brr_bind_bad
 mov rax,[r12+80]
 cmp [r13+128+80],rax
 jne brr_bind_bad
 mov rax,[r12+88]
 cmp [r13+128+88],rax
 jne brr_bind_bad
 mov rax,[r12+BC_FRAME+64]
 cmp [r13+128+96],rax
 jne brr_bind_bad
 lea rsi,[r12+BC_GUARD]
 lea rdi,[rbx+BR_GUARD]
 mov ecx,24
 rep movsq
 lea rsi,[rbx+BR_FRAME_VIEW]
 lea rdi,[rbx+BR_RESOURCE+1792]
 mov ecx,16
 rep movsq
 mov rax,[rbx+BR_RESOURCE+168]
 mov [r13+32],rax
 mov rax,[rbx+BR_RESOURCE+184]
 mov [r13+56],rax
 mov rax,[rbx+BR_RESOURCE+192]
 mov [r13+64],rax
 mov rax,[rbx+BR_RESOURCE+176]
 mov [r13+72],rax
 mov rax,[rbx+BR_RESOURCE+248]
 mov [r13+80],rax
 mov rax,[r14+56]
 mov [r13+88],rax
 mov rax,[r14+80]
 mov [r13+96],rax
 mov [r13+104],r14
 mov rax,[r12+112]
 mov [r13+112],rax
 xor eax,eax
 jmp brr_bind_done
brr_bind_busy:
 mov eax,170
 jmp brr_bind_done
brr_bind_state:
 mov eax,5023
 jmp brr_bind_done
brr_bind_bad:
 mov eax,13
brr_bind_done:
 BR_RETURN brr_bind_prepared_ticket,32

; All fallible target resources precede the first command. brs_view and
; brs_framebuffer use LOCAL error outputs, publishing handles only on VkSuccess.
BR_FRAME brr_prepare_target,48
 mov rbx,rcx
 mov r12,rdx
 lea rcx,[rbx+BR_RESOURCE]
 mov rdx,[rbx+BR_FRAME_VIEW+48]
 mov r8d,[rbx+BR_FRAME_VIEW+60]
 lea r9,[r12+40]
 call brs_view
 test eax,eax
 jnz brr_target_vk
 lea rcx,[rbx+BR_RESOURCE]
 mov rdx,[r12+56]
 mov r8,[r12+40]
 mov r9,[rbx+BR_FRAME_VIEW+64]
 lea rax,[r12+48]
 mov [rsp+32],rax
 call brs_framebuffer
 test eax,eax
 jnz brr_target_vk
 xor eax,eax
 jmp brr_target_done
brr_target_vk:
 mov edx,eax
 lea rcx,[rbx+BR_RESOURCE]
 call brs_vk_error
brr_target_done:
 BR_RETURN brr_prepare_target,48

; Private per-ticket teardown. Call only before recording, or after authenticated
; coordinator retirement and same-epoch public idle. Framebuffer before view.
BR_FRAME brr_ticket_destroy,32
 mov rbx,rcx
 mov r12,rdx
 mov rdx,[r12+48]
 test rdx,rdx
 jz brr_destroy_view
 mov rcx,[rbx+BR_RESOURCE+96]
 xor r8d,r8d
 call QWORD PTR [rbx+BR_RESOURCE+RF_DestroyFramebuffer]
 mov QWORD PTR [r12+48],0
brr_destroy_view:
 mov rdx,[r12+40]
 test rdx,rdx
 jz brr_destroy_done
 mov rcx,[rbx+BR_RESOURCE+96]
 xor r8d,r8d
 call QWORD PTR [rbx+BR_RESOURCE+RF_DestroyImageView]
 mov QWORD PTR [r12+40],0
brr_destroy_done:
 mov rcx,r12
 mov edx,BR_TICKET_STRIDE
 call brs_zero
 xor eax,eax
 BR_RETURN brr_ticket_destroy,32

BR_FRAME brr_rollback_unrecorded,32
 mov rbx,rcx
 mov r12,[rbx+104]
 test r12,r12
 jz brr_rollback_good
 cmp DWORD PTR [r12],1
 jne brr_rollback_good
 mov rcx,rbx
 mov rdx,r12
 call brr_ticket_destroy
brr_rollback_good:
 xor eax,eax
 BR_RETURN brr_rollback_unrecorded,32

; Non-failing stores into prevalidated output. Recording never claims GPU work
; executed, presented or pixels available. Coordinator still owns the Guard.
brr_publish_recorded_receipt PROC PRIVATE
 mov DWORD PTR [r8],031525242h
 mov DWORD PTR [r8+4],1
 mov DWORD PTR [r8+8],96
 mov DWORD PTR [r8+12],1
 mov [r8+16],rcx
 mov rax,[rdx+8]
 mov [r8+24],rax
 mov rax,[rcx+56]
 mov [r8+32],rax
 mov r9,[rax+112]
 mov [r8+40],r9
 mov r9,[rax+144]
 mov [r8+48],r9
 mov r9,[rcx+BR_RESOURCE+72]
 mov [r8+56],r9
 mov r9,[rax+80]
 mov [r8+64],r9
 mov r9,[rax+88]
 mov [r8+72],r9
 mov r9d,[rax+160]
 mov [r8+80],r9
 mov DWORD PTR [r8+88],1
 mov DWORD PTR [r8+92],0
 xor eax,eax
 ret
brr_publish_recorded_receipt ENDP

PUBLIC boom_vulkan_blit_record_draw
BR_FRAME boom_vulkan_blit_record_draw,48,PUBLIC
 mov rbx,rcx
 mov r12,rdx
 mov r13,r8
 mov r14,r9
 call brr_enter
 test eax,eax
 jnz brr_draw_done
 mov DWORD PTR [rbx+132],0
 mov rcx,rbx
 mov rdx,r12
 mov r8,r13
 mov r9,r14
 call brr_validate_inputs
 test eax,eax
 jnz brr_draw_leave
 mov rcx,rbx
 call brr_bind_prepared_ticket
 test eax,eax
 jnz brr_draw_rollback
 mov r15,[rbx+104]
 mov rcx,rbx
 mov rdx,r15
 call brr_prepare_target
 test eax,eax
 jnz brr_draw_rollback
 mov r12,[rbx+56]
 mov r13,[rbx+80]
 mov eax,[r12+160]
 imul eax,eax,BC_JOURNAL_STRIDE
 lea rsi,[r12+rax+BC_JOURNAL]
 mov rcx,rsi
 mov edx,BC_JOURNAL_STRIDE
 call brs_zero
 mov [rsi+8],rbx
 mov [rsi+16],r15
 mov rax,[rbx+152]
 mov [rsi+24],rax
 mov [rsi+32],r13
 mov rax,[r12+144]
 mov [rsi+40],rax
 mov rax,[r12+112]
 mov [rsi+48],rax
 mov rax,[r12+80]
 mov [rsi+56],rax
 mov rax,[r12+88]
 mov [rsi+64],rax
 mov rax,[r15+32]
 mov [rsi+72],rax
 mov rax,[r13+56]
 mov [rsi+80],rax
 mov [r15+120],rsi
 inc DWORD PTR [r12+160]
 mov eax,[r12+160]
 mov [rsi+4],eax
 ; At-most-once and references are published BEFORE the first void command.
 mov DWORD PTR [rsi],2
 mov DWORD PTR [r15],2
 inc DWORD PTR [r13+92]
 mov DWORD PTR [rbx+132],1
 cmp DWORD PTR [r13+88],0
 jne brr_draw_source_ready
 mov DWORD PTR [r13+88],2
 mov rax,[r12+112]
 mov [r13+96],rax
 mov rcx,rbx
 call brr_source_upload
brr_draw_source_ready:
 mov DWORD PTR [r12+136],1
 mov rcx,rbx
 mov rdx,[r15+56]
 mov r8,[r15+48]
 mov r9,[r15+64]
 mov rax,[rbx+BR_FRAME_VIEW+64]
 mov [rsp+32],rax
 call brr_draw_load_template
 mov DWORD PTR [r12+136],0
 mov DWORD PTR [r15],3
 mov DWORD PTR [rsi],3
 mov rcx,rbx
 mov rdx,r15
 mov r8,r14
 call brr_publish_recorded_receipt
 jmp brr_draw_leave
brr_draw_rollback:
 mov r12d,eax
 mov rcx,rbx
 call brr_rollback_unrecorded
 mov eax,r12d
brr_draw_leave:
 mov rcx,rbx
 call brr_leave
brr_draw_done:
 BR_RETURN boom_vulkan_blit_record_draw,48

; Compatibility convenience: explicit release recovery, no draw/frame operation.
PUBLIC boom_vulkan_blit_record_retry_release
BR_FRAME boom_vulkan_blit_record_retry_release,32,PUBLIC
 mov rbx,rcx
 call brr_enter_recovery
 test eax,eax
 jnz brr_retry_done
 mov r12,[rbx+56]
 cmp DWORD PTR [r12+12],4
 jne brr_retry_state
 cmp DWORD PTR [r12+128],1
 jne brr_retry_state
 cmp DWORD PTR [r12+132],1
 jne brr_retry_state
 mov rcx,r12
 call bc_release_locked
 jmp brr_retry_leave
brr_retry_state:
 mov eax,5023
brr_retry_leave:
 mov rcx,rbx
 call brr_leave
brr_retry_done:
 BR_RETURN boom_vulkan_blit_record_retry_release,32

BR_FRAME brr_collect_locked,32
 mov rbx,rcx
 mov r12,[rbx+56]
 cmp DWORD PTR [r12+12],2
 jne brr_collect_busy
 mov rcx,r12
 call bc_idle
 test eax,eax
 jnz brr_collect_done
 xor r13d,r13d
brr_collect_loop:
 mov eax,r13d
 shl eax,8
 lea r14,[rbx+rax+BR_TICKETS]
 cmp DWORD PTR [r14],0
 je brr_collect_next
 cmp DWORD PTR [r14],2
 je brr_collect_bad
 cmp DWORD PTR [r14],3
 je brr_collect_bad
 cmp DWORD PTR [r14],1
 je brr_collect_allowed
 cmp DWORD PTR [r14],4
 je brr_collect_allowed
 cmp DWORD PTR [r14],5
 jne brr_collect_bad
brr_collect_allowed:
 mov rcx,rbx
 mov rdx,r14
 call brr_ticket_destroy
brr_collect_next:
 inc r13d
 cmp r13d,BR_TICKET_COUNT
 jb brr_collect_loop
 mov QWORD PTR [rbx+104],0
 xor eax,eax
 jmp brr_collect_done
brr_collect_bad:
 mov eax,13
 jmp brr_collect_done
brr_collect_busy:
 mov eax,170
brr_collect_done:
 BR_RETURN brr_collect_locked,32

PUBLIC boom_vulkan_blit_record_collect
BR_FRAME boom_vulkan_blit_record_collect,32,PUBLIC
 mov rbx,rcx
 call brr_enter
 test eax,eax
 jnz brr_collect_public_done
 mov rcx,rbx
 call brr_collect_locked
 mov rcx,rbx
 call brr_leave
brr_collect_public_done:
 BR_RETURN boom_vulkan_blit_record_collect,32

PUBLIC boom_vulkan_blit_record_close
BR_FRAME boom_vulkan_blit_record_close,32,PUBLIC
 mov rbx,rcx
 call brr_enter
 test eax,eax
 jnz brr_close_done
 cmp DWORD PTR [rbx+12],4
 je brr_close_good
 mov rcx,rbx
 call brr_collect_locked
 test eax,eax
 jnz brr_close_leave
 cmp QWORD PTR [rbx+80],0
 je brr_close_resources
 mov rcx,rbx
 call brr_registry
 test eax,eax
 jnz brr_close_leave
 mov r12,[rbx+80]
 cmp DWORD PTR [r12+92],0
 jne brr_close_busy
brr_close_resources:
 lea rcx,[rbx+BR_RESOURCE]
 call brs_owner_close
 test eax,eax
 jnz brr_close_leave
 mov r12,[rbx+80]
 test r12,r12
 jz brr_close_mark
 mov rcx,r12
 mov edx,BC_REGISTRY_STRIDE
 call brs_zero
 mov rax,[rbx+56]
 dec DWORD PTR [rax+152]
 mov QWORD PTR [rbx+80],0
brr_close_mark:
 mov DWORD PTR [rbx+12],4
brr_close_good:
 xor eax,eax
 jmp brr_close_leave
brr_close_busy:
 mov eax,170
brr_close_leave:
 mov rcx,rbx
 call brr_leave
brr_close_done:
 BR_RETURN boom_vulkan_blit_record_close,32

PUBLIC boom_vulkan_record_coordinator_status
BR_FRAME boom_vulkan_record_coordinator_status,32,PUBLIC
 mov rbx,rcx
 mov r12,rdx
 mov r13d,r8d
 call bc_enter
 test eax,eax
 jnz bc_status_done
 cmp r13d,128
 jne bc_status_args
 mov rcx,rbx
 mov rdx,r12
 mov r8d,128
 call bc_span
 test eax,eax
 jnz bc_status_leave
 mov rcx,r12
 mov edx,128
 call brs_zero
 mov rsi,rbx
 mov rdi,r12
 mov ecx,6
 rep movsq
 mov DWORD PTR [r12],031514342h
 mov DWORD PTR [r12+8],128
 mov [r12+48],rbx
 mov rax,[rbx+56]
 mov [r12+56],rax
 mov rax,[rbx+80]
 mov [r12+64],rax
 mov rax,[rbx+88]
 mov [r12+72],rax
 mov rax,[rbx+144]
 mov [r12+80],rax
 mov rax,[rbx+112]
 mov [r12+88],rax
 mov rax,[rbx+72]
 mov [r12+96],rax
 mov rax,[rbx+BC_GUARD+24]
 mov [r12+104],rax
 mov eax,[rbx+152]
 mov [r12+112],eax
 mov eax,[rbx+160]
 mov [r12+116],eax
 mov eax,[rbx+128]
 mov [r12+120],eax
 mov eax,[rbx+140]
 mov [r12+124],eax
 xor eax,eax
 jmp bc_status_leave
bc_status_args:
 mov eax,87
bc_status_leave:
 mov rcx,rbx
 call bc_leave
bc_status_done:
 BR_RETURN boom_vulkan_record_coordinator_status,32

PUBLIC boom_vulkan_blit_record_status
BR_FRAME boom_vulkan_blit_record_status,32,PUBLIC
 mov rbx,rcx
 mov r12,rdx
 mov r13d,r8d
 call brr_enter_recovery
 test eax,eax
 jnz brr_status_done
 cmp r13d,128
 jne brr_status_args
 mov rcx,rbx
 mov rdx,r12
 mov r8d,128
 call brr_span
 test eax,eax
 jnz brr_status_leave
 mov rcx,r12
 mov edx,128
 call brs_zero
 mov rsi,rbx
 mov rdi,r12
 mov ecx,6
 rep movsq
 mov DWORD PTR [r12],031515242h
 mov DWORD PTR [r12+8],128
 mov [r12+48],rbx
 mov r14,[rbx+56]
 mov [r12+56],r14
 mov rax,[rbx+BR_RESOURCE+80]
 mov [r12+64],rax
 mov rax,[rbx+BR_RESOURCE+88]
 mov [r12+72],rax
 mov rax,[rbx+80]
 mov [r12+80],rax
 mov rax,[rbx+152]
 mov [r12+88],rax
 mov rax,[rbx+BR_RESOURCE+72]
 mov [r12+96],rax
 mov rax,[r14+BC_GUARD+24]
 mov [r12+104],rax
 mov rax,[rbx+80]
 test rax,rax
 jz brr_status_tail
 mov edx,[rax+92]
 mov [r12+112],edx
 mov edx,[rax+88]
 mov [r12+116],edx
brr_status_tail:
 mov eax,[r14+128]
 mov [r12+120],eax
 mov eax,[rbx+132]
 mov [r12+124],eax
 xor eax,eax
 jmp brr_status_leave
brr_status_args:
 mov eax,87
brr_status_leave:
 mov rcx,rbx
 call brr_leave
brr_status_done:
 BR_RETURN boom_vulkan_blit_record_status,32
