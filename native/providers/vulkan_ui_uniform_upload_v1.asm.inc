; Immutable program1 UBO resource owner. Source-only687 candidate.
; Public lower control only; no opaque Base/Sidecar dereference, commands or queue.
option casemap:none
EXTERN GetCurrentThreadId:PROC
EXTERN boom_vulkan_frame_owner_child_acquire:PROC
EXTERN boom_vulkan_frame_owner_child_release:PROC
EXTERN boom_vulkan_frame_owner_status:PROC
EXTERN boom_ui_uniform_snapshot_acquire_v1:PROC

UU_FRAME MACRO fn,space,visibility:=<PRIVATE>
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
UU_RETURN MACRO fn,space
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
UU_ZERO MACRO off,bytes
 lea r10,[rsp+off]
 mov r11d,bytes/8
@@:
 mov QWORD PTR [r10],0
 add r10,8
 dec r11d
 jnz @B
ENDM
UF_CreateBuffer EQU 256
UF_DestroyBuffer EQU 264
UF_GetBufferMemoryRequirements EQU 272
UF_AllocateMemory EQU 280
UF_FreeMemory EQU 288
UF_BindBufferMemory EQU 296
UF_MapMemory EQU 304
UF_UnmapMemory EQU 312
UU_SNAPSHOT EQU 512
UU_STATUS EQU 1280
UU_VIEW EQU 1408
UU_PAYLOAD EQU 1536
UI_UPLOAD_TAG EQU 0EEC1EA81A28DDAF0h
.const
uu_n0 BYTE 'vkCreateBuffer',0
uu_n1 BYTE 'vkDestroyBuffer',0
uu_n2 BYTE 'vkGetBufferMemoryRequirements',0
uu_n3 BYTE 'vkAllocateMemory',0
uu_n4 BYTE 'vkFreeMemory',0
uu_n5 BYTE 'vkBindBufferMemory',0
uu_n6 BYTE 'vkMapMemory',0
uu_n7 BYTE 'vkUnmapMemory',0
uu_properties_name BYTE 'vkGetPhysicalDeviceProperties',0
ALIGN 8
uu_names QWORD uu_n0,uu_n1,uu_n2,uu_n3,uu_n4,uu_n5,uu_n6,uu_n7
.code

; Native typed-memory numerical guard. Not a readable-pointer probe.
uu_range PROC PRIVATE
 xor eax,eax
 test rcx,rcx
 jz uu_range_done
 test rcx,7
 jnz uu_range_done
 test rdx,rdx
 jz uu_range_done
 mov r10,rcx
 add r10,rdx
 jc uu_range_done
 mov r11,00007FFFFFFFFFFFh
 cmp r10,r11
 ja uu_range_done
 mov eax,1
uu_range_done:
 ret
uu_range ENDP

; Two complete, checked end-exclusive native spans. No memory dereference.
uu_disjoint PROC PRIVATE
 xor eax,eax
 test rcx,rcx
 jz uu_disjoint_done
 test r8,r8
 jz uu_disjoint_done
 mov r10,rcx
 add r10,rdx
 jc uu_disjoint_done
 mov r11,r8
 add r11,r9
 jc uu_disjoint_done
 cmp r10,r8
 jbe uu_disjoint_yes
 cmp r11,rcx
 jbe uu_disjoint_yes
 jmp uu_disjoint_done
uu_disjoint_yes:
 mov eax,1
uu_disjoint_done:
 ret
uu_disjoint ENDP

uu_zero PROC PRIVATE
 xor eax,eax
 shr edx,3
uu_zero_loop:
 test edx,edx
 jz uu_zero_done
 mov [rcx],rax
 add rcx,8
 dec edx
 jmp uu_zero_loop
uu_zero_done:
 ret
uu_zero ENDP

uu_header PROC PRIVATE
 xor eax,eax
 test rcx,rcx
 jz uu_header_done
 test rcx,7
 jnz uu_header_done
 mov r10,rcx
 add r10,2048
 jc uu_header_done
 mov r11,00007FFFFFFFFFFFh
 cmp r10,r11
 ja uu_header_done
 cmp DWORD PTR [rcx],031425556h
 jne uu_header_done
 cmp DWORD PTR [rcx+4],1
 jne uu_header_done
 cmp DWORD PTR [rcx+8],2048
 jne uu_header_done
 cmp [rcx+48],rcx
 jne uu_header_done
 mov r11,UI_UPLOAD_TAG
 cmp [rcx+208],r11
 jne uu_header_done
 mov eax,1
uu_header_done:
 ret
uu_header ENDP

UU_FRAME uu_enter,32
 mov rbx,rcx
 call uu_header
 test eax,eax
 jz uu_enter_bad
 call GetCurrentThreadId
 cmp eax,[rbx+16]
 jne uu_enter_thread
 xor eax,eax
 mov edx,1
 lock cmpxchg DWORD PTR [rbx+20],edx
 jnz uu_enter_busy
 xor eax,eax
 jmp uu_enter_done
uu_enter_bad:
 mov eax,13
 jmp uu_enter_done
uu_enter_thread:
 mov eax,1444
 jmp uu_enter_done
uu_enter_busy:
 mov eax,170
uu_enter_done:
 UU_RETURN uu_enter,32

; RCX owner,RDX external span,R8 length. Exclude all complete control blocks.
UU_FRAME uu_span,32
 mov rbx,rcx
 mov r12,rdx
 mov r13,r8
 mov rcx,r12
 mov rdx,r13
 call uu_range
 test eax,eax
 jz uu_span_done
 mov rcx,r12
 mov rdx,r13
 mov r8,rbx
 mov r9d,2048
 call uu_disjoint
 test eax,eax
 jz uu_span_done
 mov rcx,r12
 mov rdx,r13
 mov r8,[rbx+56]
 mov r9d,2048
 call uu_disjoint
 test eax,eax
 jz uu_span_done
 mov rcx,r12
 mov rdx,r13
 mov r8,[rbx+64]
 mov r9d,4096
 call uu_disjoint
uu_span_done:
 UU_RETURN uu_span,32

; Read only public Status128. Reject unknown epoch before touching old device.
UU_FRAME uu_current,32
 mov rbx,rcx
 mov rcx,[rbx+56]
 lea rdx,[rbx+UU_STATUS]
 mov r8d,128
 call boom_vulkan_frame_owner_status
 test eax,eax
 jnz uu_current_done
 cmp DWORD PTR [rbx+UU_STATUS],032514B56h
 jne uu_current_bad
 cmp DWORD PTR [rbx+UU_STATUS+4],2
 jne uu_current_bad
 cmp DWORD PTR [rbx+UU_STATUS+8],128
 jne uu_current_bad
 mov rax,[rbx+80]
 cmp rax,[rbx+UU_STATUS+64]
 jne uu_current_bad
 mov rax,[rbx+88]
 cmp rax,[rbx+UU_STATUS+112]
 jne uu_current_bad
 ; Active lower/OS dispatch cannot be used as teardown authority.
 test DWORD PTR [rbx+UU_STATUS+124],3
 jnz uu_current_busy
 xor eax,eax
 jmp uu_current_done
uu_current_bad:
 mov eax,13
 jmp uu_current_done
uu_current_busy:
 mov eax,170
uu_current_done:
 UU_RETURN uu_current,32

; Same-epoch settled state,not total registered child count.
UU_FRAME uu_settled,32
 mov rbx,rcx
 call uu_current
 test eax,eax
 jnz uu_settled_done
 cmp QWORD PTR [rbx+UU_STATUS+72],0
 jne uu_settled_busy
 cmp QWORD PTR [rbx+UU_STATUS+80],0
 jne uu_settled_busy
 cmp DWORD PTR [rbx+UU_STATUS+36],0
 jne uu_settled_lost
 cmp DWORD PTR [rbx+UU_STATUS+12],2
 jne uu_settled_state
 cmp DWORD PTR [rbx+UU_STATUS+44],0
 jne uu_settled_busy
 test DWORD PTR [rbx+UU_STATUS+124],4
 jz uu_settled_state
 xor eax,eax
 jmp uu_settled_done
uu_settled_lost:
 ; Explicit public terminal phase10 with no frame/child. Never publish data.
 cmp DWORD PTR [rbx+UU_STATUS+44],10
 jne uu_settled_busy
 mov DWORD PTR [rbx+44],1
 xor eax,eax
 jmp uu_settled_done
uu_settled_busy:
 mov eax,170
 jmp uu_settled_done
uu_settled_state:
 mov eax,5023
uu_settled_done:
 UU_RETURN uu_settled,32

; EDx signed VkResult. Preserve first error. Caller owns short call guard.
uu_vk_error PROC PRIVATE
 mov [rcx+32],edx
 cmp edx,-4
 jne uu_vk_not_lost
 mov DWORD PTR [rcx+44],1
uu_vk_not_lost:
 cmp DWORD PTR [rcx+36],0
 jne uu_vk_first_kept
 mov DWORD PTR [rcx+36],31
uu_vk_first_kept:
 mov eax,31
 ret
uu_vk_error ENDP

; BEGIN PROJECTED MEMORY HELPER
; @MEMORY_HELPER@
; END PROJECTED MEMORY HELPER
; BEGIN PROJECTED BUFFER HELPER
; @BUFFER_HELPER@
; END PROJECTED BUFFER HELPER

; Fresh native owner. R8 opaqueBase is retained ONLY for span exclusions.
PUBLIC boom_ui_uniform_upload_init_v1
UU_FRAME boom_ui_uniform_upload_init_v1,32,PUBLIC
 mov rbx,rcx
 mov r12,rdx
 mov r13,r8
 mov edx,2048
 call uu_range
 test eax,eax
 jz uu_init_args
 mov rcx,r12
 mov edx,2048
 call uu_range
 test eax,eax
 jz uu_init_args
 mov rcx,r13
 mov edx,4096
 call uu_range
 test eax,eax
 jz uu_init_args
 mov rcx,rbx
 mov edx,2048
 mov r8,r12
 mov r9d,2048
 call uu_disjoint
 test eax,eax
 jz uu_init_args
 mov rcx,rbx
 mov edx,2048
 mov r8,r13
 mov r9d,4096
 call uu_disjoint
 test eax,eax
 jz uu_init_args
 mov rcx,r12
 mov edx,2048
 mov r8,r13
 mov r9d,4096
 call uu_disjoint
 test eax,eax
 jz uu_init_args
 xor esi,esi
uu_init_zero:
 cmp QWORD PTR [rbx+rsi],0
 jne uu_init_state
 add esi,8
 cmp esi,2048
 jb uu_init_zero
 call GetCurrentThreadId
 mov [rbx+16],eax
 mov DWORD PTR [rbx],031425556h
 mov DWORD PTR [rbx+4],1
 mov DWORD PTR [rbx+8],2048
 mov DWORD PTR [rbx+12],1
 mov [rbx+48],rbx
 mov [rbx+56],r12
 mov [rbx+64],r13
 mov QWORD PTR [rbx+136],1
 mov QWORD PTR [rbx+152],1
 mov rax,UI_UPLOAD_TAG
 mov [rbx+208],rax
 xor eax,eax
 jmp uu_init_done
uu_init_args:
 mov eax,87
 jmp uu_init_done
uu_init_state:
 mov eax,5023
uu_init_done:
 UU_RETURN boom_ui_uniform_upload_init_v1,32

; Ready176 snapshot -> captured144 bytes -> one immutable uniform|copy buffer.
PUBLIC boom_ui_uniform_upload_open_v1
UU_FRAME boom_ui_uniform_upload_open_v1,1280,PUBLIC
 mov rbx,rcx
 mov r12,rdx
 mov r13,r8
 call uu_enter
 test eax,eax
 jnz uu_open_done
 cmp DWORD PTR [rbx+12],1
 je uu_open_initial
 cmp DWORD PTR [rbx+12],4
 jne uu_open_state
uu_open_initial:
 cmp r13,176
 jne uu_open_args
 mov ecx,0FFFFFFFEh
 cmp [rbx+136],rcx
 ja uu_open_state
 cmp QWORD PTR [rbx+136],0
 je uu_open_state
 mov rcx,rbx
 mov rdx,r12
 mov r8d,176
 call uu_span
 test eax,eax
 jz uu_open_args
 mov rcx,r12
 mov edx,176
 mov r8d,1
 call boom_ui_uniform_snapshot_acquire_v1
 test rax,rax
 jz uu_open_data
 mov rsi,rax
 lea rdi,[rsp+64]
 mov ecx,18
 rep movsq
 ; All source validation/capture precedes child/Vulkan resource acquisition.
 mov DWORD PTR [rbx+28],1
 mov rcx,[rbx+56]
 lea rdx,[rbx+UU_SNAPSHOT]
 mov r8d,768
 call boom_vulkan_frame_owner_child_acquire
 test eax,eax
 jnz uu_open_leave
 ; Track borrowed child immediately even if later public fields reject.
 mov rax,[rbx+UU_SNAPSHOT+24]
 mov [rbx+72],rax
 mov rax,[rbx+UU_SNAPSHOT+104]
 mov [rbx+80],rax
 mov rax,[rbx+UU_SNAPSHOT+112]
 mov [rbx+88],rax
 mov rax,[rbx+UU_SNAPSHOT+48]
 mov [rbx+96],rax
 mov DWORD PTR [rbx+12],3
 cmp DWORD PTR [rbx+UU_SNAPSHOT],032444B56h
 jne uu_open_data
 cmp DWORD PTR [rbx+UU_SNAPSHOT+4],2
 jne uu_open_data
 cmp DWORD PTR [rbx+UU_SNAPSHOT+8],768
 jne uu_open_data
 mov rax,[rbx+56]
 cmp rax,[rbx+UU_SNAPSHOT+16]
 jne uu_open_data
 cmp QWORD PTR [rbx+72],0
 je uu_open_data
 cmp QWORD PTR [rbx+96],0
 je uu_open_data
 cmp QWORD PTR [rbx+80],0
 je uu_open_data
 cmp QWORD PTR [rbx+88],0
 je uu_open_data
 cmp QWORD PTR [rbx+UU_SNAPSHOT+56],0
 je uu_open_data
 cmp QWORD PTR [rbx+UU_SNAPSHOT+64],0
 je uu_open_data
 ; D44 classifies this newly validated borrowed session,not ever-lost history.
 mov DWORD PTR [rbx+44],0
 mov DWORD PTR [rbx+32],0
 mov DWORD PTR [rbx+28],2
 mov rcx,[rbx+UU_SNAPSHOT+32]
 lea rdx,uu_properties_name
 call QWORD PTR [rbx+UU_SNAPSHOT+64]
 test rax,rax
 jz uu_open_unsupported
 mov r14,rax
 lea rcx,[rsp+224]
 mov edx,832
 call uu_zero
 mov rcx,[rbx+UU_SNAPSHOT+40]
 lea rdx,[rsp+224]
 call r14
 ; Pinned x64 VkPhysicalDeviceProperties.limits.maxUniformBufferRange at320.
 mov eax,[rsp+544]
 mov [rbx+188],eax
 cmp eax,144
 jb uu_open_unsupported
 mov DWORD PTR [rbx+28],3
 lea r15,uu_names
 xor esi,esi
uu_open_dispatch:
 mov rcx,[rbx+96]
 mov rdx,[r15+rsi*8]
 call QWORD PTR [rbx+UU_SNAPSHOT+56]
 test rax,rax
 jz uu_open_unsupported
 mov [rbx+rsi*8+256],rax
 inc esi
 cmp esi,8
 jb uu_open_dispatch
 mov DWORD PTR [rbx+28],4
 mov rcx,rbx
 mov edx,144
 mov r8d,011h
 lea r9,[rbx+104]
 call uu_buffer
 test eax,eax
 jz uu_open_buffer_ready
 cmp eax,-8
 je uu_open_unsupported
 jmp uu_open_vk
uu_open_buffer_ready:
 mov DWORD PTR [rbx+28],5
 mov rcx,[rbx+96]
 mov rdx,[rbx+112]
 xor r8d,r8d
 mov r9d,144
 mov QWORD PTR [rsp+32],0
 mov QWORD PTR [rsp+48],0
 lea rax,[rsp+48]
 mov [rsp+40],rax
 call QWORD PTR [rbx+UF_MapMemory]
 test eax,eax
 jnz uu_open_vk
 mov rax,[rsp+48]
 mov [rbx+120],rax
 mov rdi,rax
 lea rsi,[rsp+64]
 mov ecx,18
 rep movsq
 mov rcx,[rbx+96]
 mov rdx,[rbx+112]
 call QWORD PTR [rbx+UF_UnmapMemory]
 mov QWORD PTR [rbx+120],0
 ; Retain independent captured bytes for ownership audit,not as a GPU mapping.
 lea rdi,[rbx+UU_PAYLOAD]
 lea rsi,[rsp+64]
 mov ecx,18
 rep movsq
 mov rax,[rbx+136]
 mov [rbx+144],rax
 inc QWORD PTR [rbx+136]
 mov DWORD PTR [rbx+12],2
 xor eax,eax
 jmp uu_open_leave
uu_open_vk:
 mov edx,eax
 mov rcx,rbx
 call uu_vk_error
 jmp uu_open_leave
uu_open_unsupported:
 mov eax,50
 jmp uu_open_leave
uu_open_args:
 mov eax,87
 jmp uu_open_leave
uu_open_state:
 mov eax,5023
 jmp uu_open_leave
uu_open_data:
 mov eax,13
uu_open_leave:
 mov [rbx+24],eax
 mov DWORD PTR [rbx+20],0
uu_open_done:
 UU_RETURN boom_ui_uniform_upload_open_v1,1280

PUBLIC boom_ui_uniform_upload_view_acquire_v1
UU_FRAME boom_ui_uniform_upload_view_acquire_v1,32,PUBLIC
 mov rbx,rcx
 mov r12,rdx
 mov r13d,r8d
 call uu_enter
 test eax,eax
 jnz uu_va_done
 cmp DWORD PTR [rbx+12],2
 jne uu_va_state
 cmp QWORD PTR [rbx+160],0
 jne uu_va_busy
 cmp r13d,128
 jne uu_va_args
 mov rcx,rbx
 mov rdx,r12
 mov r8d,128
 call uu_span
 test eax,eax
 jz uu_va_args
 mov rcx,rbx
 call uu_current
 test eax,eax
 jnz uu_va_leave
 cmp DWORD PTR [rbx+UU_STATUS+36],0
 jne uu_va_state
 test DWORD PTR [rbx+UU_STATUS+124],4
 jz uu_va_state
 mov ecx,0FFFFFFFEh
 cmp [rbx+152],rcx
 ja uu_va_state
 cmp QWORD PTR [rbx+152],0
 je uu_va_state
 lea rcx,[rbx+UU_VIEW]
 mov edx,128
 call uu_zero
 mov rax,[rbx+152]
 inc QWORD PTR [rbx+152]
 shl rax,16
 mov rdx,0AC00000000000001h
 or rax,rdx
 mov [rbx+160],rax
 lea rdi,[rbx+UU_VIEW]
 mov DWORD PTR [rdi],031565555h
 mov DWORD PTR [rdi+4],1
 mov DWORD PTR [rdi+8],128
 mov DWORD PTR [rdi+12],1
 mov [rdi+16],rbx
 mov [rdi+24],rax
 mov rax,[rbx+56]
 mov [rdi+32],rax
 mov rax,[rbx+72]
 mov [rdi+40],rax
 mov rax,[rbx+96]
 mov [rdi+48],rax
 mov rax,[rbx+80]
 mov [rdi+56],rax
 mov rax,[rbx+88]
 mov [rdi+64],rax
 mov rax,[rbx+104]
 mov [rdi+72],rax
 mov QWORD PTR [rdi+88],144
 mov rax,[rbx+144]
 mov [rdi+96],rax
 mov rax,UI_UPLOAD_TAG
 mov [rdi+104],rax
 mov DWORD PTR [rdi+112],1
 mov DWORD PTR [rdi+116],011h
 mov DWORD PTR [rdi+120],6
 mov rsi,rdi
 mov rdi,r12
 mov ecx,16
 rep movsq
 xor eax,eax
 jmp uu_va_leave
uu_va_args:
 mov eax,87
 jmp uu_va_leave
uu_va_busy:
 mov eax,170
 jmp uu_va_leave
uu_va_state:
 mov eax,5023
uu_va_leave:
 mov [rbx+24],eax
 mov DWORD PTR [rbx+20],0
uu_va_done:
 UU_RETURN boom_ui_uniform_upload_view_acquire_v1,32

PUBLIC boom_ui_uniform_upload_view_release_v1
UU_FRAME boom_ui_uniform_upload_view_release_v1,32,PUBLIC
 mov rbx,rcx
 mov r12,rdx
 call uu_enter
 test eax,eax
 jnz uu_vr_done
 cmp DWORD PTR [rbx+12],2
 jne uu_vr_state
 cmp QWORD PTR [rbx+160],0
 je uu_vr_data
 mov rcx,rbx
 mov rdx,r12
 mov r8d,128
 call uu_span
 test eax,eax
 jz uu_vr_args
 lea rsi,[rbx+UU_VIEW]
 mov rdi,r12
 mov ecx,16
 repe cmpsq
 jne uu_vr_data
 mov rcx,rbx
 call uu_settled
 test eax,eax
 jnz uu_vr_leave
 mov QWORD PTR [rbx+160],0
 lea rcx,[rbx+UU_VIEW]
 mov edx,128
 call uu_zero
 xor eax,eax
 jmp uu_vr_leave
uu_vr_args:
 mov eax,87
 jmp uu_vr_leave
uu_vr_data:
 mov eax,13
 jmp uu_vr_leave
uu_vr_state:
 mov eax,5023
uu_vr_leave:
 mov [rbx+24],eax
 mov DWORD PTR [rbx+20],0
uu_vr_done:
 UU_RETURN boom_ui_uniform_upload_view_release_v1,32

PUBLIC boom_ui_uniform_upload_close_v1
UU_FRAME boom_ui_uniform_upload_close_v1,32,PUBLIC
 mov rbx,rcx
 call uu_enter
 test eax,eax
 jnz uu_close_done
 cmp DWORD PTR [rbx+12],1
 je uu_close_empty
 cmp DWORD PTR [rbx+12],4
 je uu_close_empty
 cmp DWORD PTR [rbx+12],2
 je uu_close_check
 cmp DWORD PTR [rbx+12],3
 jne uu_close_state
uu_close_check:
 cmp QWORD PTR [rbx+160],0
 jne uu_close_busy
 cmp QWORD PTR [rbx+72],0
 je uu_close_data
 mov rcx,rbx
 call uu_settled
 test eax,eax
 jnz uu_close_leave
 mov DWORD PTR [rbx+28],6
 mov rdx,[rbx+120]
 test rdx,rdx
 jz uu_close_buffer
 mov rcx,[rbx+96]
 mov rdx,[rbx+112]
 call QWORD PTR [rbx+UF_UnmapMemory]
 mov QWORD PTR [rbx+120],0
uu_close_buffer:
 mov rdx,[rbx+104]
 test rdx,rdx
 jz uu_close_memory
 mov rcx,[rbx+96]
 xor r8d,r8d
 call QWORD PTR [rbx+UF_DestroyBuffer]
 mov QWORD PTR [rbx+104],0
uu_close_memory:
 mov rdx,[rbx+112]
 test rdx,rdx
 jz uu_close_child
 mov rcx,[rbx+96]
 xor r8d,r8d
 call QWORD PTR [rbx+UF_FreeMemory]
 mov QWORD PTR [rbx+112],0
uu_close_child:
 mov rcx,[rbx+56]
 mov rdx,[rbx+72]
 call boom_vulkan_frame_owner_child_release
 test eax,eax
 jnz uu_close_leave
 mov QWORD PTR [rbx+72],0
 mov QWORD PTR [rbx+96],0
 mov QWORD PTR [rbx+144],0
uu_close_empty:
 mov DWORD PTR [rbx+12],4
 xor eax,eax
 jmp uu_close_leave
uu_close_busy:
 mov eax,170
 jmp uu_close_leave
uu_close_data:
 mov eax,13
 jmp uu_close_leave
uu_close_state:
 mov eax,5023
uu_close_leave:
 mov [rbx+24],eax
 test eax,eax
 jz uu_close_clear
 mov [rbx+40],eax
uu_close_clear:
 mov DWORD PTR [rbx+20],0
uu_close_done:
 UU_RETURN boom_ui_uniform_upload_close_v1,32

PUBLIC boom_ui_uniform_upload_status_v1
UU_FRAME boom_ui_uniform_upload_status_v1,32,PUBLIC
 mov rbx,rcx
 mov r12,rdx
 mov r13d,r8d
 call uu_header
 test eax,eax
 jz uu_status_bad
 call GetCurrentThreadId
 cmp eax,[rbx+16]
 jne uu_status_thread
 cmp r13d,128
 jne uu_status_args
 mov rcx,rbx
 mov rdx,r12
 mov r8d,128
 call uu_span
 test eax,eax
 jz uu_status_args
 mov rcx,r12
 mov edx,128
 call uu_zero
 mov DWORD PTR [r12],031535556h
 mov DWORD PTR [r12+4],1
 mov DWORD PTR [r12+8],128
 mov eax,[rbx+12]
 mov [r12+12],eax
 mov rax,[rbx+24]
 mov [r12+16],rax
 mov rax,[rbx+32]
 mov [r12+24],rax
 mov rax,[rbx+40]
 mov [r12+32],rax
 mov rax,[rbx+72]
 mov [r12+40],rax
 mov rax,[rbx+80]
 mov [r12+48],rax
 mov rax,[rbx+88]
 mov [r12+56],rax
 mov rax,[rbx+104]
 mov [r12+64],rax
 mov rax,[rbx+128]
 mov [r12+72],rax
 mov rax,[rbx+144]
 mov [r12+80],rax
 mov rax,[rbx+160]
 mov [r12+88],rax
 mov eax,[rbx+188]
 mov [r12+96],eax
 mov eax,[rbx+184]
 mov [r12+100],eax
 mov DWORD PTR [r12+104],144
 mov DWORD PTR [r12+108],011h
 mov eax,[rbx+20]
 mov [r12+112],eax
 mov DWORD PTR [r12+116],6
 mov rax,UI_UPLOAD_TAG
 mov [r12+120],rax
 xor eax,eax
 jmp uu_status_done
uu_status_args:
 mov eax,87
 jmp uu_status_done
uu_status_thread:
 mov eax,1444
 jmp uu_status_done
uu_status_bad:
 mov eax,13
uu_status_done:
 UU_RETURN boom_ui_uniform_upload_status_v1,32
END
