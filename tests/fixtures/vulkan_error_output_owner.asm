; Isolated Native fixture only. Production OBJ instructions/dispatch are unchanged.
; GetProcAddress is an explicit link-time import provider, configured with the
; real system function; GIPA/GDPA return guarded delegates below.
option casemap:none
VO_FRAME MACRO fn, space
fn PROC PRIVATE FRAME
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
VO_RETURN MACRO fn, space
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
VO_MATCH MACRO index, miss
 cmp DWORD PTR [fixture_vo_state],index+1
 jne miss
 inc DWORD PTR [fixture_vo_state+8]
 mov eax,DWORD PTR [fixture_vo_state+8]
 cmp eax,DWORD PTR [fixture_vo_state+4]
 jne miss
 inc DWORD PTR [fixture_vo_state+12]
 mov DWORD PTR [fixture_vo_state],0
ENDM
VO_ERRORQ MACRO index, outreg, miss
 VO_MATCH index,miss
 mov r10,outreg
 mov QWORD PTR [fixture_vo_state+64],r10
 mov DWORD PTR [fixture_vo_state+56],8
 mov rax,0DEADF00D0BADCAFEh
 mov [r10],rax
 mov QWORD PTR [fixture_vo_state+72],rax
 mov eax,DWORD PTR [fixture_vo_state+84]
 ret
ENDM

.const
vo_gipa_name BYTE 'vkGetInstanceProcAddr',0
vo_gdpa_name BYTE 'vkGetDeviceProcAddr',0
vo_n0 BYTE 'vkCreateInstance',0
vo_n1 BYTE 'vkDestroyInstance',0
vo_n2 BYTE 'vkCreateWin32SurfaceKHR',0
vo_n3 BYTE 'vkDestroySurfaceKHR',0
vo_n4 BYTE 'vkCreateDevice',0
vo_n5 BYTE 'vkDestroyDevice',0
vo_n6 BYTE 'vkCreateCommandPool',0
vo_n7 BYTE 'vkDestroyCommandPool',0
vo_n8 BYTE 'vkAllocateCommandBuffers',0
vo_n9 BYTE 'vkCreateImage',0
vo_n10 BYTE 'vkDestroyImage',0
vo_n11 BYTE 'vkAllocateMemory',0
vo_n12 BYTE 'vkFreeMemory',0
vo_n13 BYTE 'vkCreateBuffer',0
vo_n14 BYTE 'vkDestroyBuffer',0
vo_n15 BYTE 'vkCreateFence',0
vo_n16 BYTE 'vkDestroyFence',0
vo_n17 BYTE 'vkCreateSemaphore',0
vo_n18 BYTE 'vkDestroySemaphore',0
vo_n19 BYTE 'vkCreateSwapchainKHR',0
vo_n20 BYTE 'vkDestroySwapchainKHR',0
vo_n21 BYTE 'vkMapMemory',0
vo_n22 BYTE 'vkUnmapMemory',0
vo_n23 BYTE 'vkGetSwapchainImagesKHR',0
vo_n24 BYTE 'vkAcquireNextImageKHR',0
vo_n25 BYTE 'vkDeviceWaitIdle',0
vo_n26 BYTE 'vkQueueSubmit',0
vo_n27 BYTE 'vkQueuePresentKHR',0
vo_n28 BYTE 'vkReleaseSwapchainImagesEXT',0
vo_n29 BYTE 'vkWaitForFences',0
vo_names QWORD vo_n0,vo_n1,vo_n2,vo_n3,vo_n4,vo_n5,vo_n6,vo_n7,vo_n8,vo_n9
 QWORD vo_n10,vo_n11,vo_n12,vo_n13,vo_n14,vo_n15,vo_n16,vo_n17,vo_n18,vo_n19
 QWORD vo_n20,vo_n21,vo_n22,vo_n23,vo_n24,vo_n25,vo_n26,vo_n27,vo_n28,vo_n29
vo_handlers QWORD vo_instance,vo_destroy_instance,vo_surface,vo_destroy_surface,vo_device,vo_destroy_device
 QWORD vo_command_pool,vo_destroy_command_pool,vo_command_buffers,vo_image,vo_destroy_image,vo_memory,vo_free_memory
 QWORD vo_buffer,vo_destroy_buffer,vo_fence,vo_destroy_fence,vo_semaphore,vo_destroy_semaphore,vo_swapchain,vo_destroy_swapchain
 QWORD vo_map,vo_unmap,vo_images,vo_acquire,vo_idle,vo_submit,vo_present,vo_release_images,vo_wait
.data
ALIGN 8
PUBLIC fixture_vo_state
fixture_vo_state BYTE 512 DUP(0)
vo_real_GetProcAddress QWORD 0
vo_real_gipa QWORD 0
vo_real_gdpa QWORD 0
vo_real_functions QWORD 30 DUP(0)
; Resource records {kind64,handle64}. Command buffers belong to command pool.
vo_resources QWORD 512 DUP(0)
vo_mappings QWORD 128 DUP(0)
.code
PUBLIC fixture_vo_configure,fixture_vo_fault,GetProcAddress
fixture_vo_configure PROC
 mov vo_real_GetProcAddress,rcx
 ret
fixture_vo_configure ENDP
; Target=table index+1; nth>=1; result is command-permitted; mode2 queries a
; real partial image list, mode0 leaves acquire output untouched on timeout.
; Never clear permanent invalid-release evidence or actual live resource counts.
fixture_vo_fault PROC
 mov DWORD PTR [fixture_vo_state],ecx
 mov DWORD PTR [fixture_vo_state+4],edx
 mov DWORD PTR [fixture_vo_state+8],0
 mov DWORD PTR [fixture_vo_state+12],0
 mov QWORD PTR [fixture_vo_state+64],0
 mov QWORD PTR [fixture_vo_state+72],0
 mov QWORD PTR [fixture_vo_state+80],0
 mov DWORD PTR [fixture_vo_state+84],r8d
 mov DWORD PTR [fixture_vo_state+88],r9d
 ret
fixture_vo_fault ENDP
vo_equal PROC PRIVATE
 xor r8d,r8d
vo_equal_loop:
 cmp r8d,128
 jae vo_equal_no
 mov al,[rcx+r8]
 cmp al,[rdx+r8]
 jne vo_equal_no
 test al,al
 jz vo_equal_yes
 inc r8d
 jmp vo_equal_loop
vo_equal_yes:
 mov eax,1
 ret
vo_equal_no:
 xor eax,eax
 ret
vo_equal ENDP
VO_FRAME vo_resolve,32
 mov r13,rcx
 mov r12,rdx
 test r12,r12
 jz vo_resolve_real
 lea rdx,vo_gipa_name
 call vo_equal
 test eax,eax
 jz vo_resolve_gdpa
 mov vo_real_gipa,r12
 lea rax,vo_gipa
 jmp vo_resolve_done
vo_resolve_gdpa:
 mov rcx,r13
 lea rdx,vo_gdpa_name
 call vo_equal
 test eax,eax
 jz vo_resolve_list
 mov vo_real_gdpa,r12
 lea rax,vo_gdpa
 jmp vo_resolve_done
vo_resolve_list:
 xor r14d,r14d
vo_resolve_loop:
 mov rcx,r13
 lea rax,vo_names
 mov rdx,[rax+r14*8]
 call vo_equal
 test eax,eax
 jnz vo_resolve_found
 inc r14d
 cmp r14d,30
 jb vo_resolve_loop
vo_resolve_real:
 mov rax,r12
 jmp vo_resolve_done
vo_resolve_found:
 lea rax,vo_real_functions
 mov [rax+r14*8],r12
 lea rax,vo_handlers
 mov rax,[rax+r14*8]
vo_resolve_done:
 VO_RETURN vo_resolve,32

; These three entry points have identical two-argument signatures.
VO_LOADER MACRO fn, target, visibility:=<PRIVATE>
fn PROC visibility FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rdx
 call QWORD PTR target
 mov rdx,rax
 mov rcx,rbx
 call vo_resolve
 add rsp,32
 pop rbx
 ret
fn ENDP
ENDM
VO_LOADER GetProcAddress,vo_real_GetProcAddress,PUBLIC
VO_LOADER vo_gipa,vo_real_gipa
VO_LOADER vo_gdpa,vo_real_gdpa

; ECX kind,RDX successful handle. No OS/Vulkan calls from ledger helpers.
vo_add PROC PRIVATE
 lea r10,vo_resources
 mov r11d,256
vo_add_loop:
 cmp QWORD PTR [r10],0
 je vo_add_here
 add r10,16
 dec r11d
 jnz vo_add_loop
 inc DWORD PTR [fixture_vo_state+36]
 ret
vo_add_here:
 mov [r10],rcx
 mov [r10+8],rdx
 inc DWORD PTR [fixture_vo_state+28]
 ret
vo_add ENDP
vo_take PROC PRIVATE
 lea r10,vo_resources
 mov r11d,256
vo_take_loop:
 cmp [r10],rcx
 jne vo_take_next
 cmp [r10+8],rdx
 je vo_take_here
vo_take_next:
 add r10,16
 dec r11d
 jnz vo_take_loop
 inc DWORD PTR [fixture_vo_state+16]
 xor eax,eax
 ret
vo_take_here:
 mov QWORD PTR [r10],0
 mov QWORD PTR [r10+8],0
 dec DWORD PTR [fixture_vo_state+28]
 mov eax,1
 ret
vo_take ENDP
; RCX memory, RDX mapped address.
vo_map_add PROC PRIVATE
 lea r10,vo_mappings
 mov r11d,64
vo_map_add_loop:
 cmp QWORD PTR [r10],0
 je vo_map_add_here
 add r10,16
 dec r11d
 jnz vo_map_add_loop
 inc DWORD PTR [fixture_vo_state+36]
 ret
vo_map_add_here:
 mov [r10],rcx
 mov [r10+8],rdx
 inc DWORD PTR [fixture_vo_state+32]
 ret
vo_map_add ENDP
; RCX memory; optional removes an implicit mapping on FreeMemory.
vo_map_take PROC PRIVATE
 lea r10,vo_mappings
 mov r11d,64
vo_map_take_loop:
 cmp [r10],rcx
 je vo_map_take_here
 add r10,16
 dec r11d
 jnz vo_map_take_loop
 xor eax,eax
 ret
vo_map_take_here:
 mov QWORD PTR [r10],0
 mov QWORD PTR [r10+8],0
 dec DWORD PTR [fixture_vo_state+32]
 mov eax,1
 ret
vo_map_take ENDP

VO_CREATE4 MACRO fn, realfn, index, kind
fn PROC PRIVATE
 VO_ERRORQ index,r9,realfn
 jmp realfn
fn ENDP
VO_FRAME realfn,32
 mov r12,r9
 call QWORD PTR [vo_real_functions+index*8]
 test eax,eax
 jnz @F
 mov ecx,kind
 mov rdx,[r12]
 call vo_add
 xor eax,eax
@@:
 VO_RETURN realfn,32
ENDM
VO_CREATE4 vo_surface,vo_surface_real,2,2
VO_CREATE4 vo_device,vo_device_real,4,3
VO_CREATE4 vo_command_pool,vo_command_pool_real,6,4
VO_CREATE4 vo_image,vo_image_real,9,5
VO_CREATE4 vo_memory,vo_memory_real,11,6
VO_CREATE4 vo_buffer,vo_buffer_real,13,7
VO_CREATE4 vo_fence,vo_fence_real,15,8
VO_CREATE4 vo_semaphore,vo_semaphore_real,17,9
VO_CREATE4 vo_swapchain,vo_swapchain_real,19,10
vo_instance PROC PRIVATE
 VO_ERRORQ 0,r8,vo_instance_real
 jmp vo_instance_real
vo_instance ENDP
VO_FRAME vo_instance_real,32
 mov r12,r8
 call QWORD PTR [vo_real_functions]
 test eax,eax
 jnz @F
 mov ecx,1
 mov rdx,[r12]
 call vo_add
 xor eax,eax
@@:
 VO_RETURN vo_instance_real,32

; Command buffer failure is all NULL, never arbitrary poison.
vo_command_buffers PROC PRIVATE
 VO_MATCH 8,vo_command_buffers_real
 mov r10,r8
 mov QWORD PTR [fixture_vo_state+64],r10
 mov QWORD PTR [fixture_vo_state+72],0
 mov ecx,[rdx+28]
 mov eax,ecx
 shl eax,3
 mov DWORD PTR [fixture_vo_state+56],eax
vo_command_buffers_zero:
 test ecx,ecx
 jz vo_command_buffers_failed
 mov QWORD PTR [r10],0
 add r10,8
 dec ecx
 jmp vo_command_buffers_zero
vo_command_buffers_failed:
 mov eax,DWORD PTR [fixture_vo_state+84]
 ret
vo_command_buffers_real:
 jmp QWORD PTR [vo_real_functions+8*8]
vo_command_buffers ENDP

VO_DESTROY MACRO fn, index, kind, first
VO_FRAME fn,32
 mov r12,rcx
 mov r13,rdx
 mov r14,r8
 IF first
  mov rdx,r12
 ELSE
  mov rdx,r13
 ENDIF
 test rdx,rdx
 jz @F
 mov ecx,kind
 call vo_take
 test eax,eax
 jz @F
 IF kind EQ 6
  mov rcx,r13
  call vo_map_take
 ENDIF
 mov rcx,r12
 mov rdx,r13
 mov r8,r14
 call QWORD PTR [vo_real_functions+index*8]
@@:
 VO_RETURN fn,32
ENDM
VO_DESTROY vo_destroy_instance,1,1,1
VO_DESTROY vo_destroy_surface,3,2,0
VO_DESTROY vo_destroy_device,5,3,1
VO_DESTROY vo_destroy_command_pool,7,4,0
VO_DESTROY vo_destroy_image,10,5,0
VO_DESTROY vo_free_memory,12,6,0
VO_DESTROY vo_destroy_buffer,14,7,0
VO_DESTROY vo_destroy_fence,16,8,0
VO_DESTROY vo_destroy_semaphore,18,9,0
VO_DESTROY vo_destroy_swapchain,20,10,0

vo_map PROC PRIVATE
 VO_MATCH 21,vo_map_real
 mov r10,[rsp+48]
 mov QWORD PTR [fixture_vo_state+64],r10
 mov DWORD PTR [fixture_vo_state+56],8
 mov rax,0DEADF00D0BADCAFEh
 mov [r10],rax
 mov QWORD PTR [fixture_vo_state+72],rax
 mov eax,DWORD PTR [fixture_vo_state+84]
 ret
vo_map ENDP
VO_FRAME vo_map_real,64
 mov r12,[rsp+168]
 mov r13,rdx
 mov rax,[rsp+160]
 mov [rsp+32],rax
 mov [rsp+40],r12
 call QWORD PTR [vo_real_functions+21*8]
 test eax,eax
 jnz @F
 mov rcx,r13
 mov rdx,[r12]
 call vo_map_add
 xor eax,eax
@@:
 VO_RETURN vo_map_real,64
VO_FRAME vo_unmap,32
 mov r12,rcx
 mov r13,rdx
 mov rcx,rdx
 call vo_map_take
 test eax,eax
 jnz vo_unmap_real
 inc DWORD PTR [fixture_vo_state+20]
 jmp vo_unmap_done
vo_unmap_real:
 mov rcx,r12
 mov rdx,r13
 call QWORD PTR [vo_real_functions+22*8]
vo_unmap_done:
 VO_RETURN vo_unmap,32

vo_images PROC PRIVATE
 VO_MATCH 23,vo_images_real
 mov QWORD PTR [fixture_vo_state+80],r8
 mov QWORD PTR [fixture_vo_state+64],r9
 cmp DWORD PTR [fixture_vo_state+88],2
 je vo_images_partial
 mov r11d,[r8]
 mov DWORD PTR [r8],0BADC0DEh
 test r9,r9
 jz vo_images_failed
 test r11d,r11d
 jz vo_images_failed
 mov rax,0DEADF00D0BADCAFEh
 mov [r9],rax
 mov QWORD PTR [fixture_vo_state+72],rax
vo_images_failed:
 mov eax,DWORD PTR [fixture_vo_state+84]
 ret
vo_images_partial:
 mov DWORD PTR [r8],1
vo_images_real:
 jmp QWORD PTR [vo_real_functions+23*8]
vo_images ENDP
vo_acquire PROC PRIVATE
 VO_MATCH 24,vo_acquire_real
 mov r10,[rsp+48]
 mov QWORD PTR [fixture_vo_state+64],r10
 mov DWORD PTR [fixture_vo_state+56],4
 cmp DWORD PTR [fixture_vo_state+88],0
 je vo_acquire_failed
 mov DWORD PTR [r10],0BADC0DEh
 mov QWORD PTR [fixture_vo_state+72],0BADC0DEh
vo_acquire_failed:
 mov eax,DWORD PTR [fixture_vo_state+84]
 ret
vo_acquire_real:
 jmp QWORD PTR [vo_real_functions+24*8]
vo_acquire ENDP
vo_idle PROC PRIVATE
 mov r10,0DEADF00D0BADCAFEh
 cmp rcx,r10
 jne vo_idle_real
 inc DWORD PTR [fixture_vo_state+24]
 mov eax,-4
 ret
vo_idle_real:
 jmp QWORD PTR [vo_real_functions+25*8]
vo_idle ENDP
vo_submit PROC PRIVATE
 inc DWORD PTR [fixture_vo_state+40]
 jmp QWORD PTR [vo_real_functions+26*8]
vo_submit ENDP
vo_present PROC PRIVATE
 inc DWORD PTR [fixture_vo_state+44]
 jmp QWORD PTR [vo_real_functions+27*8]
vo_present ENDP
vo_release_images PROC PRIVATE
 inc DWORD PTR [fixture_vo_state+48]
 jmp QWORD PTR [vo_real_functions+28*8]
vo_release_images ENDP
vo_wait PROC PRIVATE
 inc DWORD PTR [fixture_vo_state+52]
 jmp QWORD PTR [vo_real_functions+29*8]
vo_wait ENDP
END
