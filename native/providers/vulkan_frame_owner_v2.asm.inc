; V2 extension follows the mechanically versioned/private635 source prefix.
; No module-global mutable state. All UI/GPU state belongs to the fixed-address
; Sidecar2048 and explicitly new ABI2 Base4096. No Java oops or callbacks.
VF_FRAME MACRO fn, space, visibility:=<PRIVATE>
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
VF_RETURN MACRO fn, space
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
VF_BASE MACRO failure
 mov rcx,rbx
 call vf_base
 mov r12,rax
 test r12,r12
 jz failure
ENDM
.const
vf_release_name BYTE 'vkReleaseSwapchainImagesEXT',0
.code
; The following base exports are explicitly V2, never635's object or instances.
PUBLIC boom_vulkan_frame_base_init,boom_vulkan_frame_base_open
PUBLIC boom_vulkan_frame_base_close,boom_vulkan_frame_base_clear_read
PUBLIC boom_vulkan_frame_base_present
boom_vulkan_frame_base_init PROC
 jmp vkf_legacy_init
boom_vulkan_frame_base_init ENDP
boom_vulkan_frame_base_open PROC
 jmp vkf_legacy_open
boom_vulkan_frame_base_open ENDP
boom_vulkan_frame_base_close PROC
 jmp vkf_legacy_close
boom_vulkan_frame_base_close ENDP
boom_vulkan_frame_base_clear_read PROC
 jmp vkf_legacy_clear_read
boom_vulkan_frame_base_clear_read ENDP
boom_vulkan_frame_base_present PROC
 jmp vkf_legacy_present
boom_vulkan_frame_base_present ENDP

vf_header PROC PRIVATE
 xor eax,eax
 test rcx,rcx
 jz vf_header_done
 test cl,7
 jnz vf_header_done
 cmp DWORD PTR [rcx],032465256h
 jne vf_header_done
 cmp DWORD PTR [rcx+4],2
 jne vf_header_done
 cmp DWORD PTR [rcx+8],2048
 jne vf_header_done
 cmp DWORD PTR [rcx+12],1
 jb vf_header_done
 cmp DWORD PTR [rcx+12],5
 ja vf_header_done
 cmp [rcx+48],rcx
 jne vf_header_done
 cmp DWORD PTR [rcx+100],16
 jne vf_header_done
 cmp QWORD PTR [rcx+56],0
 je vf_header_done
 mov eax,1
vf_header_done:
 ret
vf_header ENDP
; Return exact base pointer, validating attachment/session while attached.
vf_base PROC PRIVATE
 xor eax,eax
 mov r10,[rcx+56]
 test r10,r10
 jz vf_base_done
 test r10b,7
 jnz vf_base_done
 cmp DWORD PTR [r10],04F524B56h
 jne vf_base_done
 cmp DWORD PTR [r10+4],2
 jne vf_base_done
 cmp DWORD PTR [r10+8],4096
 jne vf_base_done
 cmp [r10+48],r10
 jne vf_base_done
 mov r11d,[rcx+16]
 cmp [r10+16],r11d
 jne vf_base_done
 cmp DWORD PTR [rcx+12],1
 je vf_base_good
 cmp DWORD PTR [rcx+12],4
 je vf_base_good
 cmp [r10+2432],rcx
 jne vf_base_done
 mov r11,[rcx+72]
 cmp [r10+2440],r11
 jne vf_base_done
 mov r11,[rcx+64]
 cmp [r10+280],r11
 jne vf_base_done
 cmp DWORD PTR [r10+20],1
 jne vf_base_done
vf_base_good:
 mov rax,r10
vf_base_done:
 ret
vf_base ENDP
VF_FRAME vf_enter,32
 mov rbx,rcx
 call vf_header
 test eax,eax
 jz vf_enter_bad
 call GetCurrentThreadId
 cmp eax,[rbx+16]
 jne vf_enter_thread
 cmp DWORD PTR [rbx+168],0
 jne vf_enter_busy
 xor eax,eax
 mov edx,1
 lock cmpxchg DWORD PTR [rbx+20],edx
 jnz vf_enter_busy
 xor eax,eax
 jmp vf_enter_done
vf_enter_bad:
 mov eax,13
 jmp vf_enter_done
vf_enter_thread:
 mov eax,1444
 jmp vf_enter_done
vf_enter_busy:
 mov eax,170
vf_enter_done:
 VF_RETURN vf_enter,32

; Zero/copy bounded, eight-byte-aligned native structures only.
vf_zero PROC PRIVATE
 xor eax,eax
 mov r10,rcx
 shr edx,3
vf_zero_loop:
 test edx,edx
 jz vf_zero_done
 mov [r10],rax
 add r10,8
 dec edx
 jmp vf_zero_loop
vf_zero_done:
 ret
vf_zero ENDP
vf_copy PROC PRIVATE
 mov r10,rcx
 mov r11,rdx
 shr r8d,3
vf_copy_loop:
 test r8d,r8d
 jz vf_copy_done
 mov rax,[r11]
 mov [r10],rax
 add r10,8
 add r11,8
 dec r8d
 jmp vf_copy_loop
vf_copy_done:
 ret
vf_copy ENDP
vf_disjoint PROC PRIVATE
 mov r10,rcx
 add r10,rdx
 jc vf_disjoint_bad
 mov r11,r8
 add r11,r9
 jc vf_disjoint_bad
 cmp r10,r8
 jbe vf_disjoint_good
 cmp rcx,r11
 jb vf_disjoint_bad
vf_disjoint_good:
 mov eax,1
 ret
vf_disjoint_bad:
 xor eax,eax
 ret
vf_disjoint ENDP
VF_FRAME vf_output,32
 mov rbx,rcx
 mov rsi,rdx
 mov rdi,r8
 test rsi,rsi
 jz vf_output_bad
 test sil,7
 jnz vf_output_bad
 mov rcx,rsi
 mov rdx,rdi
 mov r8,rbx
 mov r9d,2048
 call vf_disjoint
 test eax,eax
 jz vf_output_bad
 mov rcx,rsi
 mov rdx,rdi
 mov r8,[rbx+56]
 mov r9d,4096
 call vf_disjoint
 jmp vf_output_done
vf_output_bad:
 xor eax,eax
vf_output_done:
 VF_RETURN vf_output,32

; Source tokens are native context-scoped pairs(Sidecar,token), never Java IDs.
vf_child PROC PRIVATE
 xor eax,eax
 mov r10,rdx
 shr r10,56
 cmp r10d,0D6h
 jne vf_child_done
 movzx r10d,dx
 dec r10d
 cmp r10d,16
 jae vf_child_done
 shl r10d,5
 lea r10,[rcx+r10+1024]
 cmp DWORD PTR [r10],1
 jne vf_child_done
 cmp [r10+16],rdx
 jne vf_child_done
 mov r11,[rcx+72]
 cmp [r10+24],r11
 jne vf_child_done
 mov rax,r10
vf_child_done:
 ret
vf_child ENDP
; Record actual GPU result, leaving exact semaphore/fence phase retryable.
vf_vk_error PROC PRIVATE
 mov [rcx+32],edx
 mov r10,[rcx+56]
 mov [r10+32],edx
 mov eax,31
 cmp edx,2
 jne vf_error_not_timeout
 mov eax,1460
vf_error_not_timeout:
 cmp edx,-1000001004
 je vf_error_retired_wsi
 cmp edx,-1000000000
 jne vf_error_check_lost
vf_error_retired_wsi:
 mov DWORD PTR [rcx+156],1
vf_error_check_lost:
 cmp edx,-4
 jne vf_error_not_lost
 mov DWORD PTR [r10+44],1
 mov DWORD PTR [rcx+44],1
 mov DWORD PTR [rcx+156],1
 mov DWORD PTR [rcx+104],10
vf_error_not_lost:
 mov DWORD PTR [rcx+12],5
 cmp DWORD PTR [rcx+36],0
 jne vf_error_done
 mov [rcx+36],eax
vf_error_done:
 ret
vf_vk_error ENDP
vf_sync_error PROC PRIVATE
 mov r10,[rcx+56]
 mov edx,[r10+32]
 jmp vf_vk_error
vf_sync_error ENDP

PUBLIC boom_vulkan_frame_owner_init
VF_FRAME boom_vulkan_frame_owner_init,32,PUBLIC
 mov rbx,rcx
 mov r12,rdx
 mov eax,87
 test rbx,rbx
 jz vf_init_done
 test bl,7
 jnz vf_init_done
 test r12,r12
 jz vf_init_done
 test r12b,7
 jnz vf_init_done
 mov rcx,rbx
 mov edx,2048
 mov r8,r12
 mov r9d,4096
 call vf_disjoint
 test eax,eax
 jz vf_init_args
 mov rsi,rbx
 mov ecx,256
vf_init_zero_check:
 cmp QWORD PTR [rsi],0
 jne vf_init_state
 add rsi,8
 dec ecx
 jnz vf_init_zero_check
 cmp DWORD PTR [r12],04F524B56h
 jne vf_init_bad
 cmp DWORD PTR [r12+4],2
 jne vf_init_bad
 cmp DWORD PTR [r12+8],4096
 jne vf_init_bad
 cmp [r12+48],r12
 jne vf_init_bad
 call GetCurrentThreadId
 cmp eax,[r12+16]
 jne vf_init_thread
 mov DWORD PTR [rbx],032465256h
 mov DWORD PTR [rbx+4],2
 mov DWORD PTR [rbx+8],2048
 mov DWORD PTR [rbx+12],1
 mov [rbx+16],eax
 mov [rbx+48],rbx
 mov [rbx+56],r12
 mov QWORD PTR [rbx+80],1
 mov QWORD PTR [rbx+88],1
 mov DWORD PTR [rbx+100],16
 mov DWORD PTR [rbx+108],-1
 xor eax,eax
 jmp vf_init_done
vf_init_bad:
 mov eax,13
 jmp vf_init_done
vf_init_args:
 mov eax,87
 jmp vf_init_done
vf_init_state:
 mov eax,5023
 jmp vf_init_done
vf_init_thread:
 mov eax,1444
vf_init_done:
 VF_RETURN boom_vulkan_frame_owner_init,32

PUBLIC boom_vulkan_frame_owner_attach
VF_FRAME boom_vulkan_frame_owner_attach,48,PUBLIC
 mov rbx,rcx
 mov DWORD PTR [rsp+32],0
 call vf_enter
 test eax,eax
 jnz vf_attach_done
 VF_BASE vf_attach_bad
 cmp DWORD PTR [rbx+12],1
 je vf_attach_state_ok
 cmp DWORD PTR [rbx+12],4
 jne vf_attach_state
vf_attach_state_ok:
 mov DWORD PTR [rbx+28],1
 cmp DWORD PTR [rbx+96],0
 jne vf_attach_busy
 cmp QWORD PTR [rbx+128],0
 jne vf_attach_busy
 cmp DWORD PTR [r12+12],2
 jne vf_attach_state
 cmp DWORD PTR [r12+44],0
 jne vf_attach_state
 cmp QWORD PTR [r12+2432],0
 jne vf_attach_bad
 cmp QWORD PTR [r12+2440],0
 jne vf_attach_bad
 xor eax,eax
 mov edx,1
 lock cmpxchg DWORD PTR [r12+20],edx
 jnz vf_attach_busy
 mov DWORD PTR [rsp+32],1
 cmp DWORD PTR [r12+256],0
 jne vf_attach_busy
 cmp DWORD PTR [r12+228],1
 jne vf_attach_unsupported
 cmp DWORD PTR [r12+2448],012h
 jne vf_attach_bad
 test DWORD PTR [r12+2452],080h
 jz vf_attach_unsupported
 cmp QWORD PTR [r12+280],0
 je vf_attach_bad
 cmp QWORD PTR [rbx+72],-1
 je vf_attach_bad
 mov eax,[r12+248]
 dec eax
 cmp eax,16
 jae vf_attach_bad
 xor esi,esi
vf_attach_images:
 cmp QWORD PTR [r12+rsi*8+1080],0
 je vf_attach_bad
 cmp QWORD PTR [r12+rsi*8+2112],0
 je vf_attach_bad
 cmp QWORD PTR [r12+rsi*8+2240],0
 je vf_attach_bad
 cmp DWORD PTR [r12+rsi*4+2368],0
 jne vf_attach_busy
 inc esi
 cmp esi,[r12+248]
 jb vf_attach_images
 mov rcx,[r12+96]
 lea rdx,vf_release_name
 call QWORD PTR [r12+1280+152]
 test rax,rax
 jz vf_attach_unsupported
 mov [rbx+160],rax
 inc QWORD PTR [rbx+72]
 mov rax,[r12+280]
 mov [rbx+64],rax
 mov [r12+2432],rbx
 mov rax,[rbx+72]
 mov [r12+2440],rax
 ; Device-loss classification belongs to this newly admitted device session.
 ; The lifetime first/cleanup errors remain retained separately at36/40.
 mov eax,[r12+44]
 mov [rbx+44],eax
 mov DWORD PTR [rbx+12],2
 mov DWORD PTR [rbx+104],0
 mov DWORD PTR [rbx+108],-1
 mov DWORD PTR [rbx+112],0
 mov DWORD PTR [rbx+116],0
 mov DWORD PTR [rbx+156],0
 mov DWORD PTR [rbx+172],0
 lea rcx,[rbx+256]
 mov edx,128
 call vf_zero
 mov DWORD PTR [rsp+32],0
 xor eax,eax
 jmp vf_attach_leave
vf_attach_bad:
 mov eax,13
 jmp vf_attach_leave
vf_attach_state:
 mov eax,5023
 jmp vf_attach_leave
vf_attach_busy:
 mov eax,170
 jmp vf_attach_leave
vf_attach_unsupported:
 mov eax,50
vf_attach_leave:
 cmp DWORD PTR [rsp+32],0
 je vf_attach_leave_own
 mov DWORD PTR [r12+20],0
vf_attach_leave_own:
 mov [rbx+24],eax
 mov DWORD PTR [rbx+20],0
vf_attach_done:
 VF_RETURN boom_vulkan_frame_owner_attach,48

PUBLIC boom_vulkan_frame_owner_child_acquire
VF_FRAME boom_vulkan_frame_owner_child_acquire,32,PUBLIC
 mov rbx,rcx
 mov r13,rdx
 mov r14d,r8d
 call vf_enter
 test eax,eax
 jnz vf_ca_done
 VF_BASE vf_ca_bad
 cmp DWORD PTR [rbx+12],2
 jne vf_ca_state
 cmp DWORD PTR [rbx+104],0
 jne vf_ca_busy
 cmp DWORD PTR [r12+44],0
 jne vf_ca_state
 cmp DWORD PTR [rbx+156],0
 jne vf_ca_state
 mov DWORD PTR [rbx+28],2
 cmp r14d,768
 jne vf_ca_args
 mov rcx,rbx
 mov rdx,r13
 mov r8d,768
 call vf_output
 test eax,eax
 jz vf_ca_args
 mov eax,0FFFFFFFFh
 cmp [rbx+80],rax
 jae vf_ca_bad
 xor edi,edi
vf_ca_slot:
 cmp edi,16
 jae vf_ca_busy
 mov eax,edi
 shl eax,5
 lea rsi,[rbx+rax+1024]
 cmp DWORD PTR [rsi],0
 je vf_ca_found
 inc edi
 jmp vf_ca_slot
vf_ca_found:
 mov r14,[rbx+80]
 inc QWORD PTR [rbx+80]
 mov r15,r14
 shl r15,16
 lea eax,[rdi+1]
 or r15,rax
 mov rax,0D600000000000000h
 or r15,rax
 mov DWORD PTR [rsi],1
 mov [rsi+8],r14
 mov [rsi+16],r15
 mov rax,[rbx+72]
 mov [rsi+24],rax
 inc DWORD PTR [rbx+96]
 mov rcx,r13
 mov edx,768
 call vf_zero
 mov DWORD PTR [r13],032444B56h
 mov DWORD PTR [r13+4],2
 mov DWORD PTR [r13+8],768
 mov [r13+16],rbx
 mov [r13+24],r15
 mov rax,[r12+80]
 mov [r13+32],rax
 mov rax,[r12+88]
 mov [r13+40],rax
 mov rax,[r12+96]
 mov [r13+48],rax
 mov rax,[r12+1280+152]
 mov [r13+56],rax
 mov rax,[r12+1280]
 mov [r13+64],rax
 mov eax,[r12+216]
 mov [r13+72],eax
 mov eax,[r12+240]
 mov [r13+76],eax
 mov eax,[r12+244]
 mov [r13+80],eax
 mov rax,[r12+232]
 mov [r13+84],rax
 mov eax,[r12+288]
 mov [r13+92],eax
 mov eax,[r12+300]
 mov [r13+96],eax
 mov DWORD PTR [r13+100],1
 mov rax,[rbx+72]
 mov [r13+104],rax
 mov rax,[rbx+64]
 mov [r13+112],rax
 lea rcx,[r13+128]
 lea rdx,[r12+560]
 mov r8d,520
 call vf_copy
 xor eax,eax
 jmp vf_ca_leave
vf_ca_bad:
 mov eax,13
 jmp vf_ca_leave
vf_ca_state:
 mov eax,5023
 jmp vf_ca_leave
vf_ca_args:
 mov eax,87
 jmp vf_ca_leave
vf_ca_busy:
 mov eax,170
vf_ca_leave:
 mov [rbx+24],eax
 mov DWORD PTR [rbx+20],0
vf_ca_done:
 VF_RETURN boom_vulkan_frame_owner_child_acquire,32

PUBLIC boom_vulkan_frame_owner_child_release
VF_FRAME boom_vulkan_frame_owner_child_release,32,PUBLIC
 mov rbx,rcx
 mov r13,rdx
 call vf_enter
 test eax,eax
 jnz vf_cr_done
 VF_BASE vf_cr_bad
 mov rcx,rbx
 mov rdx,r13
 call vf_child
 test rax,rax
 jz vf_cr_args
 mov rsi,rax
 cmp QWORD PTR [rbx+128],0
 jne vf_cr_busy
 mov DWORD PTR [rbx+28],3
 cmp DWORD PTR [rbx+104],0
 je vf_cr_phase_ok
 cmp DWORD PTR [rbx+104],10
 jne vf_cr_busy
vf_cr_phase_ok:
 cmp DWORD PTR [r12+44],0
 jne vf_cr_clear
 test DWORD PTR [r12+256],7
 jnz vf_cr_busy
vf_cr_clear:
 mov rcx,rsi
 mov edx,32
 call vf_zero
 dec DWORD PTR [rbx+96]
 xor eax,eax
 jmp vf_cr_leave
vf_cr_bad:
 mov eax,13
 jmp vf_cr_leave
vf_cr_args:
 mov eax,87
 jmp vf_cr_leave
vf_cr_busy:
 mov eax,170
vf_cr_leave:
 mov [rbx+24],eax
 mov DWORD PTR [rbx+20],0
vf_cr_done:
 VF_RETURN boom_vulkan_frame_owner_child_release,32

PUBLIC boom_vulkan_frame_owner_close
VF_FRAME boom_vulkan_frame_owner_close,32,PUBLIC
 mov rbx,rcx
 call vf_enter
 test eax,eax
 jnz vf_close_done
 VF_BASE vf_close_bad
 cmp DWORD PTR [rbx+12],1
 je vf_close_detached
 cmp DWORD PTR [rbx+12],4
 je vf_close_detached
 cmp DWORD PTR [rbx+96],0
 jne vf_close_busy
 cmp QWORD PTR [rbx+128],0
 jne vf_close_busy
 cmp DWORD PTR [r12+44],0
 jne vf_close_release
 test DWORD PTR [r12+256],7
 jnz vf_close_busy
 test DWORD PTR [r12+256],8
 jz vf_close_release
 cmp DWORD PTR [rbx+156],1
 jne vf_close_busy
vf_close_release:
 mov DWORD PTR [rbx+28],40
 cmp DWORD PTR [rbx+156],0
 je vf_close_base_ready
 mov DWORD PTR [r12+12],5
vf_close_base_ready:
 mov QWORD PTR [r12+2432],0
 mov QWORD PTR [r12+2440],0
 mov DWORD PTR [r12+20],0
vf_close_detached:
 mov DWORD PTR [rbx+12],4
 mov DWORD PTR [rbx+104],0
 mov QWORD PTR [rbx+120],0
 mov QWORD PTR [rbx+128],0
 xor eax,eax
 jmp vf_close_leave
vf_close_bad:
 mov eax,13
 jmp vf_close_leave
vf_close_busy:
 mov eax,170
vf_close_leave:
 mov [rbx+24],eax
 mov DWORD PTR [rbx+20],0
vf_close_done:
 VF_RETURN boom_vulkan_frame_owner_close,32

; Read-only status is permitted on reentrant USER32 stacks; no GPU call/lock.
PUBLIC boom_vulkan_frame_owner_status
VF_FRAME boom_vulkan_frame_owner_status,32,PUBLIC
 mov rbx,rcx
 mov r13,rdx
 mov r14d,r8d
 call vf_header
 test eax,eax
 jz vf_status_bad
 call GetCurrentThreadId
 cmp eax,[rbx+16]
 jne vf_status_thread
 VF_BASE vf_status_bad
 cmp r14d,128
 jne vf_status_args
 mov rcx,rbx
 mov rdx,r13
 mov r8d,128
 call vf_output
 test eax,eax
 jz vf_status_args
 mov rcx,r13
 mov edx,128
 call vf_zero
 mov DWORD PTR [r13],032514B56h
 mov DWORD PTR [r13+4],2
 mov DWORD PTR [r13+8],128
 mov eax,[rbx+12]
 mov [r13+12],eax
 lea rcx,[r13+16]
 lea rdx,[rbx+24]
 mov r8d,24
 call vf_copy
 mov eax,[rbx+96]
 mov [r13+40],eax
 mov eax,[rbx+104]
 mov [r13+44],eax
 mov eax,[rbx+108]
 mov [r13+48],eax
 mov eax,[rbx+156]
 mov [r13+52],eax
 mov rax,[rbx+112]
 mov [r13+56],rax
 mov rax,[rbx+72]
 mov [r13+64],rax
 lea rcx,[r13+72]
 lea rdx,[rbx+120]
 mov r8d,32
 call vf_copy
 mov rax,[r12+1952]
 mov [r13+104],rax
 mov rax,[rbx+64]
 mov [r13+112],rax
 mov eax,[rbx+172]
 mov [r13+120],eax
 xor eax,eax
 cmp DWORD PTR [rbx+20],0
 setne al
 cmp DWORD PTR [rbx+168],0
 je vf_status_flags
 or eax,2
vf_status_flags:
 cmp DWORD PTR [r12+12],2
 jne vf_status_frame_flag
 cmp DWORD PTR [r12+44],0
 jne vf_status_frame_flag
 cmp DWORD PTR [rbx+156],0
 jne vf_status_frame_flag
 cmp DWORD PTR [rbx+12],2
 je vf_status_ready_flag
 cmp DWORD PTR [rbx+12],3
 jne vf_status_frame_flag
vf_status_ready_flag:
 or eax,4
vf_status_frame_flag:
 cmp QWORD PTR [rbx+128],0
 je vf_status_store_flags
 or eax,8
vf_status_store_flags:
 mov [r13+124],eax
 xor eax,eax
 jmp vf_status_done
vf_status_bad:
 mov eax,13
 jmp vf_status_done
vf_status_args:
 mov eax,87
 jmp vf_status_done
vf_status_thread:
 mov eax,1444
vf_status_done:
 VF_RETURN boom_vulkan_frame_owner_status,32

PUBLIC boom_vulkan_frame_owner_pump
VF_FRAME boom_vulkan_frame_owner_pump,32,PUBLIC
 mov rbx,rcx
 mov r13d,edx
 call vf_enter
 test eax,eax
 jnz vf_pump_done
 VF_BASE vf_pump_bad
 cmp DWORD PTR [rbx+12],2
 jne vf_pump_state
 cmp DWORD PTR [rbx+104],0
 jne vf_pump_busy
 test r13d,r13d
 jz vf_pump_args
 cmp r13d,256
 ja vf_pump_args
 mov DWORD PTR [rbx+28],50
 mov DWORD PTR [rbx+168],1
 mov DWORD PTR [rbx+20],0
 lea rcx,[r12+1920]
 mov edx,r13d
 call boom_win32_window_owner_pump
 ; Every mutator rejects dispatch_depth before taking active. Only read-only
 ; status can reenter, so reacquiring this same-thread guard cannot block.
 mov DWORD PTR [rbx+20],1
 mov DWORD PTR [rbx+168],0
 jmp vf_pump_leave
vf_pump_bad:
 mov eax,13
 jmp vf_pump_leave
vf_pump_state:
 mov eax,5023
 jmp vf_pump_leave
vf_pump_args:
 mov eax,87
 jmp vf_pump_leave
vf_pump_busy:
 mov eax,170
vf_pump_leave:
 mov [rbx+24],eax
 mov DWORD PTR [rbx+20],0
vf_pump_done:
 VF_RETURN boom_vulkan_frame_owner_pump,32

; Explicit old-signature pump route, not a silent bypass of GPU ownership.
PUBLIC boom_vulkan_frame_base_pump
VF_FRAME boom_vulkan_frame_base_pump,32,PUBLIC
 mov rbx,rcx
 mov r13d,edx
 mov eax,13
 test rbx,rbx
 jz vf_bp_done
 test bl,7
 jnz vf_bp_done
 cmp DWORD PTR [rbx],04F524B56h
 jne vf_bp_done
 cmp DWORD PTR [rbx+4],2
 jne vf_bp_done
 cmp DWORD PTR [rbx+8],4096
 jne vf_bp_done
 cmp [rbx+48],rbx
 jne vf_bp_done
 mov r12,[rbx+2432]
 test r12,r12
 jz vf_bp_unattached
 mov rcx,r12
 call vf_header
 test eax,eax
 jz vf_bp_bad
 cmp [r12+56],rbx
 jne vf_bp_bad
 mov rax,[r12+72]
 cmp [rbx+2440],rax
 jne vf_bp_bad
 mov rcx,r12
 mov edx,r13d
 call boom_vulkan_frame_owner_pump
 jmp vf_bp_done
vf_bp_unattached:
 mov rcx,rbx
 mov edx,r13d
 call vkf_legacy_pump
 jmp vf_bp_done
vf_bp_bad:
 mov eax,13
vf_bp_done:
 VF_RETURN boom_vulkan_frame_base_pump,32

; GPU frame helpers/frontdoors follow in this same versioned unit.
VF_FRAME vf_idle,32
 mov rbx,rcx
 mov DWORD PTR [rbx+12],2
 mov DWORD PTR [rbx+104],0
 mov DWORD PTR [rbx+108],-1
 mov DWORD PTR [rbx+112],0
 mov DWORD PTR [rbx+116],0
 mov QWORD PTR [rbx+120],0
 mov QWORD PTR [rbx+128],0
 lea rcx,[rbx+256]
 mov edx,128
 call vf_zero
 xor eax,eax
 VF_RETURN vf_idle,32
VF_FRAME vf_retire,32
 mov rbx,rcx
 mov r13d,edx
 mov DWORD PTR [rbx+12],5
 mov DWORD PTR [rbx+104],10
 mov DWORD PTR [rbx+156],1
 mov QWORD PTR [rbx+120],0
 mov QWORD PTR [rbx+128],0
 mov [rbx+172],r13d
 lea rcx,[rbx+256]
 mov edx,128
 call vf_zero
 xor eax,eax
 VF_RETURN vf_retire,32

; Base RCX,image RDX,old R8D,new R9D. Only COLOR/PRESENT frame layouts;
; acquire synchronization supplies the external presentation dependency.
VF_FRAME vf_color_barrier,208
 mov rbx,rcx
 mov r12,rdx
 mov r13d,r8d
 mov r14d,r9d
 lea rcx,[rsp+112]
 mov edx,72
 call vf_zero
 mov DWORD PTR [rsp+112],45
 mov [rsp+136],r13d
 mov [rsp+140],r14d
 mov DWORD PTR [rsp+144],-1
 mov DWORD PTR [rsp+148],-1
 mov [rsp+152],r12
 mov DWORD PTR [rsp+160],1
 mov DWORD PTR [rsp+168],1
 mov DWORD PTR [rsp+176],1
 mov edx,1
 cmp r13d,2
 jne vf_barrier_dst
 mov DWORD PTR [rsp+128],0100h
 mov edx,0400h
vf_barrier_dst:
 mov r8d,02000h
 cmp r14d,2
 jne vf_barrier_emit
 mov DWORD PTR [rsp+132],0180h
 mov r8d,0400h
vf_barrier_emit:
 mov rcx,[rbx+136]
 xor r9d,r9d
 mov QWORD PTR [rsp+32],0
 mov QWORD PTR [rsp+40],0
 mov QWORD PTR [rsp+48],0
 mov QWORD PTR [rsp+56],0
 mov QWORD PTR [rsp+64],1
 lea rax,[rsp+112]
 mov [rsp+72],rax
 call QWORD PTR [rbx+1280+232]
 VF_RETURN vf_color_barrier,208

; Queue only. Mode0=render,1=consume acquire,2=consume render semaphore.
; No caller can reset an in-use submit fence or queue the same phase twice.
VF_FRAME vf_submit,192
 mov rbx,rcx
 mov r13d,edx
 mov r12,[rbx+56]
 mov eax,170
 test DWORD PTR [r12+256],1
 jnz vf_submit_done
 mov rcx,[r12+96]
 mov edx,1
 lea r8,[r12+184]
 call QWORD PTR [r12+1280+368]
 test eax,eax
 jnz vf_submit_error
 lea rcx,[rsp+64]
 mov edx,72
 call vf_zero
 mov DWORD PTR [rsp+64],4
 mov DWORD PTR [rsp+80],1
 lea rax,[r12+200]
 cmp r13d,2
 jne vf_submit_wait_selected
 mov eax,[rbx+108]
 lea rax,[r12+rax*8+2112]
vf_submit_wait_selected:
 mov [rsp+88],rax
 mov DWORD PTR [rsp+144],010000h
 lea rax,[rsp+144]
 mov [rsp+96],rax
 test r13d,r13d
 jnz vf_submit_queue
 mov DWORD PTR [rsp+104],1
 lea rax,[r12+136]
 mov [rsp+112],rax
 mov DWORD PTR [rsp+120],1
 mov eax,[rbx+108]
 lea rax,[r12+rax*8+2112]
 mov [rsp+128],rax
vf_submit_queue:
 mov rcx,[r12+104]
 mov edx,1
 lea r8,[rsp+64]
 mov r9,[r12+184]
 call QWORD PTR [r12+1280+384]
 test eax,eax
 jnz vf_submit_error
 or DWORD PTR [r12+256],1
 cmp r13d,2
 je vf_submit_drain_render
 mov DWORD PTR [rbx+112],3
 test r13d,r13d
 jnz vf_submit_drain_acquire
 mov DWORD PTR [rbx+116],1
 mov DWORD PTR [rbx+104],4
 jmp vf_submit_success
vf_submit_drain_acquire:
 mov DWORD PTR [rbx+104],7
 jmp vf_submit_success
vf_submit_drain_render:
 mov DWORD PTR [rbx+116],4
 mov DWORD PTR [rbx+104],8
vf_submit_success:
 xor eax,eax
 jmp vf_submit_done
vf_submit_error:
 mov edx,eax
 mov rcx,rbx
 call vf_vk_error
vf_submit_done:
 VF_RETURN vf_submit,192

VF_FRAME vf_complete_submit,32
 mov rbx,rcx
 mov r12,[rbx+56]
 mov r13d,[rbx+104]
 mov rcx,r12
 lea rdx,[r12+184]
 call vkf_base_wait_one
 test eax,eax
 jnz vf_cs_error
 and DWORD PTR [r12+256],NOT 1
 cmp r13d,4
 jne vf_cs_drain
 mov DWORD PTR [rbx+112],4
 mov DWORD PTR [rbx+116],2
 mov DWORD PTR [rbx+104],5
 mov eax,[rbx+108]
 mov DWORD PTR [r12+rax*4+1208],1000001002
 xor eax,eax
 jmp vf_cs_done
vf_cs_drain:
 cmp r13d,7
 jne vf_cs_render
 mov DWORD PTR [rbx+112],4
 jmp vf_cs_released_signal
vf_cs_render:
 mov DWORD PTR [rbx+116],5
vf_cs_released_signal:
 mov DWORD PTR [rbx+104],9
 xor eax,eax
 jmp vf_cs_done
vf_cs_error:
 mov rcx,rbx
 call vf_sync_error
vf_cs_done:
 VF_RETURN vf_complete_submit,32

VF_FRAME vf_present,256
 mov rbx,rcx
 mov r12,[rbx+56]
 mov esi,[rbx+108]
 mov eax,170
 cmp DWORD PTR [r12+rsi*4+2368],0
 jne vf_present_done
 mov rcx,[r12+96]
 mov edx,1
 lea r8,[r12+rsi*8+2240]
 call QWORD PTR [r12+1280+368]
 test eax,eax
 jnz vf_present_error
 lea rcx,[rsp+112]
 mov edx,32
 call vf_zero
 mov DWORD PTR [rsp+112],1000275001
 mov DWORD PTR [rsp+128],1
 lea rax,[r12+rsi*8+2240]
 mov [rsp+136],rax
 lea rcx,[rsp+160]
 mov edx,64
 call vf_zero
 mov DWORD PTR [rsp+160],1000001001
 lea rax,[rsp+112]
 mov [rsp+168],rax
 mov DWORD PTR [rsp+176],1
 lea rax,[r12+rsi*8+2112]
 mov [rsp+184],rax
 mov DWORD PTR [rsp+192],1
 lea rax,[r12+120]
 mov [rsp+200],rax
 lea rax,[r12+260]
 mov [rsp+208],rax
 mov rcx,[r12+104]
 lea rdx,[rsp+160]
 call QWORD PTR [r12+1280+440]
 mov [rbx+152],eax
 cmp eax,-1
 je vf_present_error
 cmp eax,-2
 je vf_present_error
 cmp eax,-4
 je vf_present_error
 ; All actual enqueued results retain the maintenance fence obligation.
 mov DWORD PTR [r12+rsi*4+2368],1
 or DWORD PTR [r12+256],4
 mov DWORD PTR [rbx+116],3
 mov DWORD PTR [rbx+104],6
 test eax,eax
 jz vf_present_success
 cmp eax,1000001003
 je vf_present_success
 mov DWORD PTR [rbx+156],1
 jmp vf_present_error
vf_present_success:
 xor eax,eax
 jmp vf_present_done
vf_present_error:
 mov edx,eax
 mov rcx,rbx
 call vf_vk_error
vf_present_done:
 VF_RETURN vf_present,256

; Completed present fence proves resource release, not a displayed image.
VF_FRAME vf_complete_present,32
 mov rbx,rcx
 mov r12,[rbx+56]
 mov esi,[rbx+108]
 mov rcx,r12
 lea rdx,[r12+rsi*8+2240]
 call vkf_base_wait_one
 test eax,eax
 jnz vf_cp_error
 mov DWORD PTR [r12+rsi*4+2368],0
 and DWORD PTR [r12+256],NOT 4
 mov DWORD PTR [rbx+116],5
 cmp DWORD PTR [rbx+152],0
 je vf_cp_success
 cmp DWORD PTR [rbx+152],1000001003
 jne vf_cp_retired
vf_cp_success:
 and DWORD PTR [r12+256],NOT 8
 inc QWORD PTR [r12+272]
 inc QWORD PTR [rbx+136]
 mov rcx,rbx
 call vf_idle
 xor eax,eax
 jmp vf_cp_done
vf_cp_retired:
 mov DWORD PTR [rbx+156],1
 mov DWORD PTR [rbx+104],10
 mov DWORD PTR [rbx+12],5
 mov eax,31
 jmp vf_cp_done
vf_cp_error:
 mov rcx,rbx
 call vf_sync_error
vf_cp_done:
 VF_RETURN vf_complete_present,32

PUBLIC boom_vulkan_frame_owner_begin
VF_FRAME boom_vulkan_frame_owner_begin,96,PUBLIC
 mov rbx,rcx
 mov r13,rdx
 mov r14,r8
 mov r15d,r9d
 call vf_enter
 test eax,eax
 jnz vf_begin_done
 VF_BASE vf_begin_bad
 cmp DWORD PTR [r12+44],0
 jne vf_begin_state
 cmp DWORD PTR [rbx+156],0
 jne vf_begin_state
 cmp DWORD PTR [r12+12],2
 jne vf_begin_state
 cmp r15d,128
 jne vf_begin_args
 mov rcx,rbx
 mov rdx,r14
 mov r8d,128
 call vf_output
 test eax,eax
 jz vf_begin_args
 mov rcx,rbx
 mov rdx,r13
 call vf_child
 test rax,rax
 jz vf_begin_args
 cmp DWORD PTR [rbx+104],0
 je vf_begin_new
 cmp [rbx+120],r13
 jne vf_begin_busy
 cmp DWORD PTR [rbx+104],1
 je vf_begin_wait_acquire
 cmp DWORD PTR [rbx+104],2
 je vf_begin_command
 jmp vf_begin_busy
vf_begin_new:
 cmp DWORD PTR [r12+256],0
 jne vf_begin_busy
 mov eax,0FFFFFFFFh
 cmp [rbx+88],rax
 jae vf_begin_bad
 mov rax,[rbx+88]
 inc QWORD PTR [rbx+88]
 shl rax,16
 or rax,1
 mov rdx,0F600000000000000h
 or rax,rdx
 mov [rbx+128],rax
 mov [rbx+120],r13
 mov DWORD PTR [rbx+172],0
 mov DWORD PTR [rbx+28],10
 mov rcx,[r12+96]
 mov edx,1
 lea r8,[r12+192]
 call QWORD PTR [r12+1280+368]
 test eax,eax
 jnz vf_begin_no_acquire_error
 mov DWORD PTR [rbx+28],11
 mov rcx,[r12+96]
 mov rdx,[r12+120]
 mov r8,5000000000
 mov r9,[r12+200]
 mov rax,[r12+192]
 mov [rsp+32],rax
 lea rax,[r12+260]
 mov [rsp+40],rax
 call QWORD PTR [r12+1280+432]
 test eax,eax
 jz vf_begin_acquired
 cmp eax,1000001003
 jne vf_begin_no_acquire_error
vf_begin_acquired:
 or DWORD PTR [r12+256],10
 mov DWORD PTR [rbx+112],1
 mov DWORD PTR [rbx+116],0
 mov DWORD PTR [rbx+104],1
vf_begin_wait_acquire:
 mov DWORD PTR [rbx+28],12
 mov rcx,r12
 lea rdx,[r12+192]
 call vkf_base_wait_one
 test eax,eax
 jnz vf_begin_sync_error
 and DWORD PTR [r12+256],NOT 2
 mov DWORD PTR [rbx+112],2
 mov DWORD PTR [rbx+104],2
 mov eax,[r12+260]
 cmp eax,[r12+248]
 jae vf_begin_retired_bad
 cmp eax,16
 jae vf_begin_retired_bad
 mov [rbx+108],eax
 cmp DWORD PTR [r12+rax*4+2368],0
 jne vf_begin_retired_bad
vf_begin_command:
 mov esi,[rbx+108]
 mov eax,[r12+rsi*4+1208]
 test eax,eax
 jz vf_begin_layout_ok
 cmp eax,1000001002
 jne vf_begin_retired_bad
vf_begin_layout_ok:
 mov DWORD PTR [rbx+28],13
 mov rcx,r12
 call vkf_base_begin
 test eax,eax
 jnz vf_begin_sync_error
 mov DWORD PTR [rbx+28],14
 mov rcx,r12
 mov rdx,[r12+rsi*8+1080]
 mov r8d,[r12+rsi*4+1208]
 mov r9d,2
 call vf_color_barrier
 lea rcx,[rbx+256]
 mov edx,128
 call vf_zero
 mov DWORD PTR [rbx+256],032464B56h
 mov DWORD PTR [rbx+260],2
 mov DWORD PTR [rbx+264],128
 mov DWORD PTR [rbx+268],1
 mov [rbx+272],rbx
 mov rax,[rbx+128]
 mov [rbx+280],rax
 mov [rbx+288],r13
 mov rax,[r12+136]
 mov [rbx+296],rax
 mov rax,[r12+rsi*8+1080]
 mov [rbx+304],rax
 mov [rbx+312],esi
 mov eax,[r12+240]
 mov [rbx+316],eax
 mov rax,[r12+232]
 mov [rbx+320],rax
 mov DWORD PTR [rbx+328],2
 mov DWORD PTR [rbx+332],2
 mov rax,[rbx+72]
 mov [rbx+336],rax
 mov rax,[r12+96]
 mov [rbx+344],rax
 mov DWORD PTR [rbx+12],3
 mov DWORD PTR [rbx+104],3
 mov DWORD PTR [rbx+28],15
 mov rcx,r14
 lea rdx,[rbx+256]
 mov r8d,128
 call vf_copy
 xor eax,eax
 jmp vf_begin_leave
vf_begin_no_acquire_error:
 mov edx,eax
 mov rcx,rbx
 call vf_vk_error
 mov r15d,eax
 cmp DWORD PTR [r12+44],0
 jne vf_begin_no_acquire_lost
 cmp DWORD PTR [rbx+156],0
 jne vf_begin_no_acquire_retired
 mov rcx,rbx
 call vf_idle
 jmp vf_begin_no_acquire_return
vf_begin_no_acquire_retired:
 mov rcx,rbx
 mov edx,3
 call vf_retire
 jmp vf_begin_no_acquire_return
vf_begin_no_acquire_lost:
 mov rcx,rbx
 mov edx,4
 call vf_retire
vf_begin_no_acquire_return:
 mov eax,r15d
 jmp vf_begin_leave
vf_begin_sync_error:
 mov rcx,rbx
 call vf_sync_error
 jmp vf_begin_leave
vf_begin_retired_bad:
 mov DWORD PTR [rbx+156],1
 mov DWORD PTR [rbx+104],10
 mov DWORD PTR [rbx+12],5
vf_begin_bad:
 mov eax,13
 jmp vf_begin_leave
vf_begin_args:
 mov eax,87
 jmp vf_begin_leave
vf_begin_state:
 mov eax,5023
 jmp vf_begin_leave
vf_begin_busy:
 mov eax,170
vf_begin_leave:
 mov [rbx+24],eax
 mov DWORD PTR [rbx+20],0
vf_begin_done:
 VF_RETURN boom_vulkan_frame_owner_begin,96

PUBLIC boom_vulkan_frame_owner_end
VF_FRAME boom_vulkan_frame_owner_end,48,PUBLIC
 mov rbx,rcx
 mov r13,rdx
 call vf_enter
 test eax,eax
 jnz vf_end_done
 VF_BASE vf_end_bad
 test r13,r13
 jz vf_end_args
 cmp [rbx+128],r13
 jne vf_end_args
 mov rcx,rbx
 mov rdx,[rbx+120]
 call vf_child
 test rax,rax
 jz vf_end_args
 cmp DWORD PTR [r12+44],0
 jne vf_end_state
 cmp DWORD PTR [rbx+104],3
 je vf_end_record
 cmp DWORD PTR [rbx+104],11
 je vf_end_submit
 cmp DWORD PTR [rbx+104],4
 je vf_end_submit_wait
 cmp DWORD PTR [rbx+104],5
 je vf_end_present
 cmp DWORD PTR [rbx+104],6
 je vf_end_present_wait
 jmp vf_end_state
vf_end_record:
 mov DWORD PTR [rbx+28],20
 mov esi,[rbx+108]
 mov rcx,r12
 mov rdx,[r12+rsi*8+1080]
 mov r8d,2
 mov r9d,1000001002
 call vf_color_barrier
 mov rcx,[r12+136]
 call QWORD PTR [r12+1280+224]
 test eax,eax
 jnz vf_end_record_failed
 ; This phase is separate from recording and queued work: retrying after
 ; reset/submit failure must never emit a second barrier/EndCommandBuffer.
 mov DWORD PTR [rbx+104],11
vf_end_submit:
 mov DWORD PTR [rbx+28],21
 mov rcx,rbx
 xor edx,edx
 call vf_submit
 test eax,eax
 jnz vf_end_leave
vf_end_submit_wait:
 mov DWORD PTR [rbx+28],22
 mov rcx,rbx
 call vf_complete_submit
 test eax,eax
 jnz vf_end_leave
vf_end_present:
 mov DWORD PTR [rbx+28],23
 mov rcx,rbx
 call vf_present
 test eax,eax
 jnz vf_end_leave
vf_end_present_wait:
 mov DWORD PTR [rbx+28],24
 mov rcx,rbx
 call vf_complete_present
 jmp vf_end_leave
vf_end_record_failed:
 mov DWORD PTR [rbx+104],12
 mov edx,eax
 mov rcx,rbx
 call vf_vk_error
 jmp vf_end_leave
vf_end_bad:
 mov eax,13
 jmp vf_end_leave
vf_end_args:
 mov eax,87
 jmp vf_end_leave
vf_end_state:
 mov eax,5023
vf_end_leave:
 mov [rbx+24],eax
 mov DWORD PTR [rbx+20],0
vf_end_done:
 VF_RETURN boom_vulkan_frame_owner_end,48

PUBLIC boom_vulkan_frame_owner_abort
VF_FRAME boom_vulkan_frame_owner_abort,112,PUBLIC
 mov rbx,rcx
 mov r13,rdx
 mov DWORD PTR [rsp+32],0
 call vf_enter
 test eax,eax
 jnz vf_abort_done
 VF_BASE vf_abort_bad
 mov rcx,rbx
 mov rdx,r13
 call vf_child
 test rax,rax
 jz vf_abort_args
 cmp QWORD PTR [rbx+128],0
 je vf_abort_no_frame
 cmp [rbx+120],r13
 jne vf_abort_args
 mov DWORD PTR [rsp+32],1
vf_abort_phase:
 cmp DWORD PTR [r12+44],0
 jne vf_abort_lost
 mov eax,[rbx+104]
 cmp DWORD PTR [rbx+156],0
 je vf_abort_phase_normal
 cmp eax,9
 je vf_abort_retired
vf_abort_phase_normal:
 cmp eax,1
 je vf_abort_acquire_wait
 cmp eax,2
 je vf_abort_drain_acquire
 cmp eax,3
 je vf_abort_drain_acquire
 cmp eax,11
 je vf_abort_drain_acquire
 cmp eax,12
 je vf_abort_drain_acquire
 cmp eax,4
 je vf_abort_submit_wait
 cmp eax,5
 je vf_abort_drain_render
 cmp eax,6
 je vf_abort_present_wait
 cmp eax,7
 je vf_abort_submit_wait
 cmp eax,8
 je vf_abort_submit_wait
 cmp eax,9
 je vf_abort_release
 cmp eax,10
 je vf_abort_retired
 jmp vf_abort_bad
vf_abort_acquire_wait:
 mov DWORD PTR [rbx+28],25
 mov rcx,r12
 lea rdx,[r12+192]
 call vkf_base_wait_one
 test eax,eax
 jnz vf_abort_sync_error
 and DWORD PTR [r12+256],NOT 2
 mov DWORD PTR [rbx+112],2
 mov DWORD PTR [rbx+104],2
 mov eax,[r12+260]
 cmp eax,[r12+248]
 jae vf_abort_invalid_image
 cmp eax,16
 jae vf_abort_invalid_image
 mov [rbx+108],eax
 jmp vf_abort_phase
vf_abort_drain_acquire:
 mov DWORD PTR [rbx+28],26
 cmp DWORD PTR [rbx+112],2
 jne vf_abort_bad
 cmp DWORD PTR [rbx+116],0
 jne vf_abort_bad
 mov rcx,rbx
 mov edx,1
 call vf_submit
 test eax,eax
 jnz vf_abort_leave
 jmp vf_abort_phase
vf_abort_submit_wait:
 mov DWORD PTR [rbx+28],27
 mov rcx,rbx
 call vf_complete_submit
 test eax,eax
 jnz vf_abort_leave
 jmp vf_abort_phase
vf_abort_drain_render:
 mov DWORD PTR [rbx+28],28
 cmp DWORD PTR [rbx+116],2
 jne vf_abort_bad
 mov rcx,rbx
 mov edx,2
 call vf_submit
 test eax,eax
 jnz vf_abort_leave
 jmp vf_abort_phase
vf_abort_present_wait:
 mov DWORD PTR [rbx+28],29
 mov rcx,rbx
 call vf_complete_present
 test eax,eax
 jnz vf_abort_present_failed
 ; A successful already-enqueued present cannot be cancelled. Settle it,
 ; count its actual resource completion, and report outcome2, not an abort.
 mov DWORD PTR [rbx+172],2
 xor eax,eax
 jmp vf_abort_leave
vf_abort_present_failed:
 cmp DWORD PTR [rbx+104],10
 je vf_abort_retired
 jmp vf_abort_leave
vf_abort_release:
 mov DWORD PTR [rbx+28],30
 test DWORD PTR [r12+256],7
 jnz vf_abort_busy
 test DWORD PTR [r12+256],8
 jz vf_abort_bad
 lea rcx,[rsp+48]
 mov edx,40
 call vf_zero
 mov DWORD PTR [rsp+48],1000275005
 mov rax,[r12+120]
 mov [rsp+64],rax
 mov DWORD PTR [rsp+72],1
 lea rax,[rbx+108]
 mov [rsp+80],rax
 mov rcx,[r12+96]
 lea rdx,[rsp+48]
 call QWORD PTR [rbx+160]
 test eax,eax
 jnz vf_abort_vk_error
 and DWORD PTR [r12+256],NOT 8
 inc QWORD PTR [rbx+144]
 mov DWORD PTR [rbx+172],1
 mov rcx,rbx
 call vf_idle
 xor eax,eax
 jmp vf_abort_leave
vf_abort_retired:
 test DWORD PTR [r12+256],7
 jnz vf_abort_busy
 mov rcx,rbx
 mov edx,3
 call vf_retire
 jmp vf_abort_leave
vf_abort_lost:
 mov rcx,rbx
 mov edx,4
 call vf_retire
 jmp vf_abort_leave
vf_abort_invalid_image:
 mov DWORD PTR [rbx+156],1
 mov DWORD PTR [rbx+104],10
 mov DWORD PTR [rbx+12],5
 jmp vf_abort_retired
vf_abort_vk_error:
 mov edx,eax
 mov rcx,rbx
 call vf_vk_error
 jmp vf_abort_leave
vf_abort_sync_error:
 mov rcx,rbx
 call vf_sync_error
 jmp vf_abort_leave
vf_abort_no_frame:
 xor eax,eax
 jmp vf_abort_leave
vf_abort_bad:
 mov eax,13
 jmp vf_abort_leave
vf_abort_args:
 mov eax,87
 jmp vf_abort_leave
vf_abort_busy:
 mov eax,170
vf_abort_leave:
 cmp DWORD PTR [rsp+32],0
 je vf_abort_leave_status
 mov [rbx+40],eax
vf_abort_leave_status:
 mov [rbx+24],eax
 mov DWORD PTR [rbx+20],0
vf_abort_done:
 VF_RETURN boom_vulkan_frame_owner_abort,112
