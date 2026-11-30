; Native-only Vulkan 1.2 owner. System loader/ICD are the only graphics runtime.
; Owner4096 is opaque, fixed-address and confined to its creating OS thread.
; Every public call owns active until return; nested window dispatch cannot enter it.
EXTERN boom_win32_window_owner_init:PROC
EXTERN boom_win32_window_owner_open:PROC
EXTERN boom_win32_window_owner_pump:PROC
EXTERN boom_win32_window_owner_close:PROC
EXTERN GetCurrentThreadId:PROC
EXTERN LoadLibraryExW:PROC
EXTERN GetProcAddress:PROC
EXTERN FreeLibrary:PROC
EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC
EXTERN GetClientRect:PROC

VKR_FRAME MACRO fn, bytes, visibility:=<PRIVATE>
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
 sub rsp, bytes
 .allocstack bytes
 .endprolog
ENDM
VKR_RETURN MACRO fn, bytes
 add rsp, bytes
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
; Zero only a caller-owned stack structure; does not change nonvolatile registers.
VKR_ZERO MACRO off, bytes
 lea r10, [rsp+off]
 mov r11d, bytes/8
@@:
 mov QWORD PTR [r10], 0
 add r10, 8
 dec r11d
 jnz @B
ENDM
; Nonzero VkResult -> common local failure label, preserving the actual result.
VKR_RESULT MACRO failure
 test eax,eax
 jnz failure
ENDM
VKR_DISPATCH EQU 1280

.const
vkr_loader WORD 118,117,108,107,97,110,45,49,46,100,108,108,0
vkr_app BYTE 'Boom ASM Vulkan owner',0
vkr_surface BYTE 'VK_KHR_surface',0
vkr_win32_surface BYTE 'VK_KHR_win32_surface',0
vkr_surface_caps2 BYTE 'VK_KHR_get_surface_capabilities2',0
vkr_surface_maintenance BYTE 'VK_EXT_surface_maintenance1',0
vkr_swapchain BYTE 'VK_KHR_swapchain',0
vkr_swapchain_maintenance BYTE 'VK_EXT_swapchain_maintenance1',0
vkr_instance_extensions QWORD vkr_surface,vkr_win32_surface,vkr_surface_caps2,vkr_surface_maintenance
vkr_device_extensions QWORD vkr_swapchain,vkr_swapchain_maintenance
vkr_float_one REAL4 1.0
vkr_float_255 REAL4 255.0
; Index is part of the source ABI. The table is immutable and contains no pointers
; supplied by callers. Instance resolution precedes all device allocation.
vkr_n0 BYTE 'vkGetInstanceProcAddr',0
vkr_n1 BYTE 'vkEnumerateInstanceVersion',0
vkr_n2 BYTE 'vkCreateInstance',0
vkr_n3 BYTE 'vkDestroyInstance',0
vkr_n4 BYTE 'vkEnumeratePhysicalDevices',0
vkr_n5 BYTE 'vkGetPhysicalDeviceProperties',0
vkr_n6 BYTE 'vkGetPhysicalDeviceMemoryProperties',0
vkr_n7 BYTE 'vkGetPhysicalDeviceQueueFamilyProperties',0
vkr_n8 BYTE 'vkGetPhysicalDeviceFormatProperties',0
vkr_n9 BYTE 'vkEnumerateDeviceExtensionProperties',0
vkr_n10 BYTE 'vkGetPhysicalDeviceWin32PresentationSupportKHR',0
vkr_n11 BYTE 'vkCreateWin32SurfaceKHR',0
vkr_n12 BYTE 'vkDestroySurfaceKHR',0
vkr_n13 BYTE 'vkGetPhysicalDeviceSurfaceSupportKHR',0
vkr_n14 BYTE 'vkGetPhysicalDeviceSurfaceCapabilitiesKHR',0
vkr_n15 BYTE 'vkGetPhysicalDeviceSurfaceFormatsKHR',0
vkr_n16 BYTE 'vkGetPhysicalDeviceSurfacePresentModesKHR',0
vkr_n17 BYTE 'vkCreateDevice',0
vkr_n18 BYTE 'vkDestroyDevice',0
vkr_n19 BYTE 'vkGetDeviceProcAddr',0
vkr_n20 BYTE 'vkGetDeviceQueue',0
vkr_n21 BYTE 'vkDeviceWaitIdle',0
vkr_n22 BYTE 'vkQueueWaitIdle',0
vkr_n23 BYTE 'vkCreateCommandPool',0
vkr_n24 BYTE 'vkDestroyCommandPool',0
vkr_n25 BYTE 'vkAllocateCommandBuffers',0
vkr_n26 BYTE 'vkResetCommandBuffer',0
vkr_n27 BYTE 'vkBeginCommandBuffer',0
vkr_n28 BYTE 'vkEndCommandBuffer',0
vkr_n29 BYTE 'vkCmdPipelineBarrier',0
vkr_n30 BYTE 'vkCmdClearColorImage',0
vkr_n31 BYTE 'vkCmdCopyImageToBuffer',0
vkr_n32 BYTE 'vkCreateImage',0
vkr_n33 BYTE 'vkDestroyImage',0
vkr_n34 BYTE 'vkGetImageMemoryRequirements',0
vkr_n35 BYTE 'vkAllocateMemory',0
vkr_n36 BYTE 'vkFreeMemory',0
vkr_n37 BYTE 'vkBindImageMemory',0
vkr_n38 BYTE 'vkCreateBuffer',0
vkr_n39 BYTE 'vkDestroyBuffer',0
vkr_n40 BYTE 'vkGetBufferMemoryRequirements',0
vkr_n41 BYTE 'vkBindBufferMemory',0
vkr_n42 BYTE 'vkMapMemory',0
vkr_n43 BYTE 'vkUnmapMemory',0
vkr_n44 BYTE 'vkCreateFence',0
vkr_n45 BYTE 'vkDestroyFence',0
vkr_n46 BYTE 'vkResetFences',0
vkr_n47 BYTE 'vkWaitForFences',0
vkr_n48 BYTE 'vkQueueSubmit',0
vkr_n49 BYTE 'vkCreateSemaphore',0
vkr_n50 BYTE 'vkDestroySemaphore',0
vkr_n51 BYTE 'vkCreateSwapchainKHR',0
vkr_n52 BYTE 'vkDestroySwapchainKHR',0
vkr_n53 BYTE 'vkGetSwapchainImagesKHR',0
vkr_n54 BYTE 'vkAcquireNextImageKHR',0
vkr_n55 BYTE 'vkQueuePresentKHR',0
vkr_n56 BYTE 'vkEnumerateInstanceExtensionProperties',0
vkr_n57 BYTE 'vkGetPhysicalDeviceFeatures2',0
vkr_names QWORD vkr_n0,vkr_n1,vkr_n2,vkr_n3,vkr_n4,vkr_n5,vkr_n6,vkr_n7,vkr_n8,vkr_n9
 QWORD vkr_n10,vkr_n11,vkr_n12,vkr_n13,vkr_n14,vkr_n15,vkr_n16,vkr_n17,vkr_n18,vkr_n19
 QWORD vkr_n20,vkr_n21,vkr_n22,vkr_n23,vkr_n24,vkr_n25,vkr_n26,vkr_n27,vkr_n28,vkr_n29
 QWORD vkr_n30,vkr_n31,vkr_n32,vkr_n33,vkr_n34,vkr_n35,vkr_n36,vkr_n37,vkr_n38,vkr_n39
 QWORD vkr_n40,vkr_n41,vkr_n42,vkr_n43,vkr_n44,vkr_n45,vkr_n46,vkr_n47,vkr_n48,vkr_n49
 QWORD vkr_n50,vkr_n51,vkr_n52,vkr_n53,vkr_n54,vkr_n55,vkr_n56,vkr_n57

.code
; RCX owner. Does not read outside the declared Owner4096 contract.
VKR_FRAME vkr_enter,32
 mov rbx,rcx
 mov eax,87
 test rbx,rbx
 jz vkr_enter_done
 test bl,7
 jnz vkr_enter_done
 mov eax,13
 cmp DWORD PTR [rbx],04F524B56h
 jne vkr_enter_done
 cmp DWORD PTR [rbx+4],1
 jne vkr_enter_done
 cmp DWORD PTR [rbx+8],4096
 jne vkr_enter_done
 cmp QWORD PTR [rbx+48],rbx
 jne vkr_enter_done
 call GetCurrentThreadId
 cmp eax,[rbx+16]
 mov eax,1444
 jne vkr_enter_done
 xor eax,eax
 mov edx,1
 lock cmpxchg DWORD PTR [rbx+20],edx
 mov eax,170
 jnz vkr_enter_done
 xor eax,eax
vkr_enter_done:
 VKR_RETURN vkr_enter,32

PUBLIC boom_vulkan_render_owner_init
VKR_FRAME boom_vulkan_render_owner_init,32,PUBLIC
 mov rbx,rcx
 mov eax,87
 test rbx,rbx
 jz vkr_init_done
 test bl,7
 jnz vkr_init_done
 mov rsi,rbx
 mov ecx,512
vkr_init_check:
 cmp QWORD PTR [rsi],0
 jne vkr_init_state
 add rsi,8
 dec ecx
 jnz vkr_init_check
 mov DWORD PTR [rbx],04F524B56h
 mov DWORD PTR [rbx+4],1
 mov DWORD PTR [rbx+8],4096
 mov [rbx+48],rbx
 call GetCurrentThreadId
 mov [rbx+16],eax
 lea rcx,[rbx+1920]
 call boom_win32_window_owner_init
 jmp vkr_init_done
vkr_init_state:
 mov eax,5023
vkr_init_done:
 VKR_RETURN boom_vulkan_render_owner_init,32

; Exact bounded extension-name equality. Returns 1 iff the complete NUL string
; appears in the enumerated ExtensionProperties[count], never a prefix match.
; RCX rows, EDX count<=512, R8 required string (private immutable source string).
vkr_has_extension PROC PRIVATE
 xor eax,eax
 cmp edx,512
 ja vkr_ext_done
vkr_ext_row:
 test edx,edx
 jz vkr_ext_done
 xor r9d,r9d
vkr_ext_byte:
 cmp r9d,256
 jae vkr_ext_next
 mov r10b,[r8+r9]
 cmp r10b,[rcx+r9]
 jne vkr_ext_next
 test r10b,r10b
 jz vkr_ext_yes
 inc r9d
 jmp vkr_ext_byte
vkr_ext_next:
 add rcx,260
 dec edx
 jmp vkr_ext_row
vkr_ext_yes:
 mov eax,1
vkr_ext_done:
 ret
vkr_has_extension ENDP

; RCX owner, EDX memoryTypeBits, R8D required flags -> type index or FFFFFFFF.
vkr_memory_type PROC PRIVATE
 mov r9d,[rcx+560]
 cmp r9d,32
 ja vkr_memory_none
 xor eax,eax
vkr_memory_loop:
 cmp eax,r9d
 jae vkr_memory_none
 bt edx,eax
 jnc vkr_memory_next
 mov r10d,[rcx+rax*8+564]
 and r10d,r8d
 cmp r10d,r8d
 je vkr_memory_done
vkr_memory_next:
 inc eax
 jmp vkr_memory_loop
vkr_memory_none:
 mov eax,-1
vkr_memory_done:
 ret
vkr_memory_type ENDP

; RCX input start, RDX input byte span, R8 opaque Owner4096. No dereference.
vkr_disjoint PROC PRIVATE
 mov rax,rcx
 add rax,rdx
 jc vkr_disjoint_bad
 lea r9,[r8+4096]
 cmp r9,r8
 jb vkr_disjoint_bad
 cmp rax,r8
 jbe vkr_disjoint_good
 cmp rcx,r9
 jb vkr_disjoint_bad
vkr_disjoint_good:
 xor eax,eax
 ret
vkr_disjoint_bad:
 mov eax,87
 ret
vkr_disjoint ENDP

; RBX owner. Result classifier used only after actual Vulkan calls.
vkr_vk_failure PROC PRIVATE
 mov [rbx+32],eax
 cmp eax,-4
 jne vkr_vk_not_lost
 mov DWORD PTR [rbx+44],1
vkr_vk_not_lost:
 cmp eax,2
 mov eax,31
 jne vkr_vk_classified
 mov eax,1460
vkr_vk_classified:
 ret
vkr_vk_failure ENDP

PUBLIC boom_vulkan_render_owner_open
VKR_FRAME boom_vulkan_render_owner_open,512,PUBLIC
 mov rbx,rcx
 mov r12,rdx
 call vkr_enter
 test eax,eax
 jnz vkr_open_done
 mov eax,5023
 cmp DWORD PTR [rbx+12],0
 je vkr_open_config
 cmp DWORD PTR [rbx+12],4
 jne vkr_open_leave
vkr_open_config:
 mov eax,87
 test r12,r12
 jz vkr_open_leave
 test r12b,7
 jnz vkr_open_leave
 mov rcx,r12
 mov edx,64
 mov r8,rbx
 call vkr_disjoint
 test eax,eax
 jnz vkr_open_leave
 mov eax,87
 cmp DWORD PTR [r12],046434B56h
 jne vkr_open_leave
 cmp DWORD PTR [r12+4],1
 jne vkr_open_leave
 cmp DWORD PTR [r12+8],64
 jne vkr_open_leave
 cmp DWORD PTR [r12+12],0
 jne vkr_open_leave
 cmp QWORD PTR [r12+16],0
 je vkr_open_leave
 cmp DWORD PTR [r12+24],00402000h
 jne vkr_open_leave
 cmp DWORD PTR [r12+28],2
 jne vkr_open_leave
 cmp DWORD PTR [r12+32],2
 jne vkr_open_leave
 cmp DWORD PTR [r12+36],1
 jne vkr_open_leave
 cmp DWORD PTR [r12+40],6
 jne vkr_open_leave
 cmp DWORD PTR [r12+44],0
 jne vkr_open_leave
 cmp QWORD PTR [r12+48],0
 jne vkr_open_leave
 cmp QWORD PTR [r12+56],0
 jne vkr_open_leave
 mov r13,[r12+16]
 test r13b,7
 jnz vkr_open_leave
 mov rcx,r13
 mov edx,64
 mov r8,rbx
 call vkr_disjoint
 test eax,eax
 jnz vkr_open_leave
 mov eax,87
 cmp DWORD PTR [r13+24],255
 ja vkr_open_leave
 cmp DWORD PTR [r13+40],255
 ja vkr_open_leave
 mov rcx,[r13+16]
 mov edx,[r13+24]
 lea edx,[rdx*2+2]
 mov r8,rbx
 call vkr_disjoint
 test eax,eax
 jnz vkr_open_leave
 mov rcx,[r13+32]
 mov edx,[r13+40]
 lea edx,[rdx*2+2]
 mov r8,rbx
 call vkr_disjoint
 test eax,eax
 jnz vkr_open_leave
 ; The immutable original Win32 owner accepts open only in state0. A closed
 ; inner owner can be reinitialized only after the complete outer cleanup.
 cmp DWORD PTR [rbx+12],4
 jne vkr_open_begin
 lea rdi,[rbx+1920]
 xor eax,eax
 mov ecx,24
 rep stosq
 lea rcx,[rbx+1920]
 call boom_win32_window_owner_init
 test eax,eax
 jnz vkr_open_leave
vkr_open_begin:
 mov DWORD PTR [rbx+12],1
 mov DWORD PTR [rbx+28],1
 mov DWORD PTR [rbx+32],0
 mov DWORD PTR [rbx+36],0
 mov DWORD PTR [rbx+40],0
 mov DWORD PTR [rbx+44],0
 lea rcx,[rbx+1920]
 mov rdx,[r12+16]
 call boom_win32_window_owner_open
 test eax,eax
 jnz vkr_open_failure
 mov DWORD PTR [rbx+28],2
 lea rcx,vkr_loader
 xor edx,edx
 mov r8d,0800h
 call LoadLibraryExW
 mov [rbx+56],rax
 test rax,rax
 jz vkr_open_OS_error
 call GetProcessHeap
 mov [rbx+64],rax
 test rax,rax
 jz vkr_open_OS_error
 mov rcx,rax
 mov edx,8
 mov r8d,262144
 call HeapAlloc
 mov [rbx+72],rax
 test rax,rax
 jz vkr_open_OS_error
 mov r15,rax
 lea r13,vkr_names
 xor r14d,r14d
vkr_global_load:
 mov rcx,[rbx+56]
 mov rdx,[r13+r14*8]
 call GetProcAddress
 test rax,rax
 jz vkr_open_unsupported
 mov [rbx+r14*8+VKR_DISPATCH],rax
 inc r14d
 cmp r14d,4
 jb vkr_global_load
 mov DWORD PTR [rsp+96],0
 lea rcx,[rsp+96]
 call QWORD PTR [rbx+VKR_DISPATCH+8]
 VKR_RESULT vkr_open_vk_error
 cmp DWORD PTR [rsp+96],00402000h
 jb vkr_open_unsupported
 VKR_ZERO 128,48
 mov DWORD PTR [rsp+128],0
 lea rax,vkr_app
 mov [rsp+144],rax
 mov [rsp+160],rax
 mov DWORD PTR [rsp+172],00402000h
 VKR_ZERO 192,64
 mov DWORD PTR [rsp+192],1
 lea rax,[rsp+128]
 mov [rsp+216],rax
 mov DWORD PTR [rsp+240],4
 lea rax,vkr_instance_extensions
 mov [rsp+248],rax
 mov DWORD PTR [rbx+28],3
 lea rcx,[rsp+192]
 xor edx,edx
 lea r8,[rbx+80]
 call QWORD PTR [rbx+VKR_DISPATCH+16]
 VKR_RESULT vkr_open_vk_error
 ; Resolve instance and device-scope fallbacks before device allocation. Skip
 ; global-only index56; all device pointers are rebound through GDPA afterwards.
 mov r14d,4
vkr_instance_load:
 cmp r14d,56
 je vkr_instance_skip
 mov rcx,[rbx+80]
 mov rdx,[r13+r14*8]
 call QWORD PTR [rbx+VKR_DISPATCH]
 test rax,rax
 jz vkr_open_unsupported
 mov [rbx+r14*8+VKR_DISPATCH],rax
vkr_instance_skip:
 inc r14d
 cmp r14d,58
 jb vkr_instance_load
 VKR_ZERO 128,40
 mov DWORD PTR [rsp+128],1000009000
 mov rax,[rbx+1960]
 mov [rsp+152],rax
 mov rax,[rbx+1952]
 mov [rsp+160],rax
 mov rcx,[rbx+80]
 lea rdx,[rsp+128]
 xor r8d,r8d
 lea r9,[rbx+112]
 call QWORD PTR [rbx+VKR_DISPATCH+88]
 VKR_RESULT vkr_open_vk_error
 mov DWORD PTR [rbx+28],4
 mov rcx,rbx
 call vkr_select_device
 test eax,eax
 jnz vkr_open_failure
 mov DWORD PTR [rbx+28],5
 mov rcx,rbx
 call vkr_create_transfer
 test eax,eax
 jnz vkr_open_failure
 mov DWORD PTR [rbx+28],6
 mov rcx,rbx
 call vkr_create_swapchain
 test eax,eax
 jnz vkr_open_failure
 inc QWORD PTR [rbx+280]
 mov DWORD PTR [rbx+12],2
 xor eax,eax
 jmp vkr_open_leave
vkr_open_unsupported:
 mov eax,50
 jmp vkr_open_failure
vkr_open_OS_error:
 mov eax,31
 jmp vkr_open_failure
vkr_open_vk_error:
 call vkr_vk_failure
vkr_open_failure:
 mov [rbx+36],eax
 mov r12d,eax
 mov rcx,rbx
 call vkr_cleanup
 mov eax,r12d
vkr_open_leave:
 mov [rbx+24],eax
 mov DWORD PTR [rbx+20],0
vkr_open_done:
 VKR_RETURN boom_vulkan_render_owner_open,512

; Bounded GPU selection, not a software fallback. A qualifying GPU must expose
; graphics+Win32 surface present, transfer RGBA8, coherent host memory and the
; maintenance1 feature. No queue/device is created for an unqualified candidate.
VKR_FRAME vkr_select_device,768
 mov rbx,rcx
 mov r15,[rbx+72]
 mov DWORD PTR [rsp+96],16
 mov rcx,[rbx+80]
 lea rdx,[rsp+96]
 lea r8,[r15+139264]
 call QWORD PTR [rbx+VKR_DISPATCH+32]
 VKR_RESULT vkr_select_vk_error
 mov eax,[rsp+96]
 test eax,eax
 jz vkr_select_unsupported
 cmp eax,16
 ja vkr_select_unsupported
 mov [rsp+100],eax
 xor r14d,r14d
vkr_device_candidate:
 mov r12,[r15+r14*8+139264]
 mov rcx,r12
 lea rdx,[r15+143360]
 call QWORD PTR [rbx+VKR_DISPATCH+40]
 cmp DWORD PTR [r15+143360],00402000h
 jb vkr_candidate_next
 mov eax,[r15+143376]
 cmp eax,1
 je vkr_candidate_hw
 cmp eax,2
 jne vkr_candidate_next
vkr_candidate_hw:
 mov rcx,r12
 mov edx,37
 lea r8,[rsp+104]
 call QWORD PTR [rbx+VKR_DISPATCH+64]
 mov eax,[rsp+108]
 and eax,0C000h
 cmp eax,0C000h
 jne vkr_candidate_next
 ; Enumerate extension rows into the owned 262144-byte native workspace.
 mov DWORD PTR [rsp+112],512
 mov rcx,r12
 xor edx,edx
 lea r8,[rsp+112]
 mov r9,r15
 call QWORD PTR [rbx+VKR_DISPATCH+72]
 test eax,eax
 jnz vkr_candidate_next
 mov rcx,r15
 mov edx,[rsp+112]
 lea r8,vkr_swapchain
 call vkr_has_extension
 test eax,eax
 jz vkr_candidate_next
 mov rcx,r15
 mov edx,[rsp+112]
 lea r8,vkr_swapchain_maintenance
 call vkr_has_extension
 test eax,eax
 jz vkr_candidate_next
 VKR_ZERO 128,240
 VKR_ZERO 384,24
 mov DWORD PTR [rsp+128],1000059000
 lea rax,[rsp+384]
 mov [rsp+136],rax
 mov DWORD PTR [rsp+384],1000275000
 mov rcx,r12
 lea rdx,[rsp+128]
 call QWORD PTR [rbx+VKR_DISPATCH+456]
 cmp DWORD PTR [rsp+400],1
 jne vkr_candidate_next
 mov DWORD PTR [rsp+116],64
 mov rcx,r12
 lea rdx,[rsp+116]
 lea r8,[r15+135168]
 call QWORD PTR [rbx+VKR_DISPATCH+56]
 cmp DWORD PTR [rsp+116],64
 ja vkr_candidate_next
 xor r13d,r13d
vkr_queue_candidate:
 cmp r13d,[rsp+116]
 jae vkr_candidate_next
 imul eax,r13d,24
 test DWORD PTR [r15+rax+135168],1
 jz vkr_queue_next
 cmp DWORD PTR [r15+rax+135172],0
 je vkr_queue_next
 mov rcx,r12
 mov edx,r13d
 call QWORD PTR [rbx+VKR_DISPATCH+80]
 test eax,eax
 jz vkr_queue_next
 mov DWORD PTR [rsp+120],0
 mov rcx,r12
 mov edx,r13d
 mov r8,[rbx+112]
 lea r9,[rsp+120]
 call QWORD PTR [rbx+VKR_DISPATCH+104]
 test eax,eax
 jnz vkr_queue_next
 cmp DWORD PTR [rsp+120],1
 je vkr_device_chosen
vkr_queue_next:
 inc r13d
 jmp vkr_queue_candidate
vkr_candidate_next:
 inc r14d
 cmp r14d,[rsp+100]
 jb vkr_device_candidate
 jmp vkr_select_unsupported
vkr_device_chosen:
 mov [rbx+88],r12
 mov [rbx+216],r13d
 mov DWORD PTR [rbx+228],1
 lea rsi,[r15+143360]
 lea rdi,[rbx+288]
 mov eax,[rsi]
 mov [rdi],eax
 mov rax,[rsi+8]
 mov [rdi+4],rax
 mov eax,[rsi+16]
 mov [rdi+12],eax
 add rsi,20
 lea rdi,[rbx+304]
 mov ecx,32
 rep movsq
 mov rcx,r12
 lea rdx,[rbx+560]
 call QWORD PTR [rbx+VKR_DISPATCH+48]
 mov rcx,rbx
 mov edx,-1
 mov r8d,6
 call vkr_memory_type
 cmp eax,-1
 je vkr_select_unsupported
 VKR_ZERO 128,40
 mov DWORD PTR [rsp+128],2
 mov [rsp+148],r13d
 mov DWORD PTR [rsp+152],1
 lea rax,vkr_float_one
 mov [rsp+160],rax
 VKR_ZERO 192,72
 mov DWORD PTR [rsp+192],3
 lea rax,[rsp+384]
 mov [rsp+200],rax
 mov DWORD PTR [rsp+212],1
 lea rax,[rsp+128]
 mov [rsp+216],rax
 mov DWORD PTR [rsp+240],2
 lea rax,vkr_device_extensions
 mov [rsp+248],rax
 mov rcx,r12
 lea rdx,[rsp+192]
 xor r8d,r8d
 lea r9,[rbx+96]
 call QWORD PTR [rbx+VKR_DISPATCH+136]
 VKR_RESULT vkr_select_vk_error
 lea r13,vkr_names
 mov r14d,18
vkr_device_load:
 cmp r14d,19
 je vkr_device_load_next
 mov rcx,[rbx+96]
 mov rdx,[r13+r14*8]
 call QWORD PTR [rbx+VKR_DISPATCH+152]
 test rax,rax
 jz vkr_select_unsupported
 mov [rbx+r14*8+VKR_DISPATCH],rax
vkr_device_load_next:
 inc r14d
 cmp r14d,56
 jb vkr_device_load
 mov rcx,[rbx+96]
 mov edx,[rbx+216]
 xor r8d,r8d
 lea r9,[rbx+104]
 call QWORD PTR [rbx+VKR_DISPATCH+160]
 cmp QWORD PTR [rbx+104],0
 je vkr_select_unsupported
 xor eax,eax
 jmp vkr_select_done
vkr_select_vk_error:
 call vkr_vk_failure
 jmp vkr_select_done
vkr_select_unsupported:
 mov eax,50
vkr_select_done:
 VKR_RETURN vkr_select_device,768

VKR_FRAME vkr_create_transfer,512
 mov rbx,rcx
 VKR_ZERO 128,24
 mov DWORD PTR [rsp+128],39
 mov DWORD PTR [rsp+144],2
 mov eax,[rbx+216]
 mov [rsp+148],eax
 mov rcx,[rbx+96]
 lea rdx,[rsp+128]
 xor r8d,r8d
 lea r9,[rbx+128]
 call QWORD PTR [rbx+VKR_DISPATCH+184]
 VKR_RESULT vkr_transfer_vk_error
 VKR_ZERO 128,32
 mov DWORD PTR [rsp+128],40
 mov rax,[rbx+128]
 mov [rsp+144],rax
 mov DWORD PTR [rsp+156],1
 mov rcx,[rbx+96]
 lea rdx,[rsp+128]
 lea r8,[rbx+136]
 call QWORD PTR [rbx+VKR_DISPATCH+200]
 VKR_RESULT vkr_transfer_vk_error
 VKR_ZERO 128,88
 mov DWORD PTR [rsp+128],14
 mov DWORD PTR [rsp+148],1
 mov DWORD PTR [rsp+152],37
 mov DWORD PTR [rsp+156],2
 mov DWORD PTR [rsp+160],2
 mov DWORD PTR [rsp+164],1
 mov DWORD PTR [rsp+168],1
 mov DWORD PTR [rsp+172],1
 mov DWORD PTR [rsp+176],1
 mov DWORD PTR [rsp+184],3
 mov rcx,[rbx+96]
 lea rdx,[rsp+128]
 xor r8d,r8d
 lea r9,[rbx+144]
 call QWORD PTR [rbx+VKR_DISPATCH+256]
 VKR_RESULT vkr_transfer_vk_error
 mov rcx,[rbx+96]
 mov rdx,[rbx+144]
 lea r8,[rsp+224]
 call QWORD PTR [rbx+VKR_DISPATCH+272]
 mov rcx,rbx
 mov edx,[rsp+240]
 mov r8d,1
 call vkr_memory_type
 cmp eax,-1
 je vkr_transfer_unsupported
 mov [rbx+220],eax
 VKR_ZERO 128,32
 mov DWORD PTR [rsp+128],5
 mov [rsp+152],eax
 mov rax,[rsp+224]
 test rax,rax
 jz vkr_transfer_unsupported
 mov [rsp+144],rax
 mov rcx,[rbx+96]
 lea rdx,[rsp+128]
 xor r8d,r8d
 lea r9,[rbx+152]
 call QWORD PTR [rbx+VKR_DISPATCH+280]
 VKR_RESULT vkr_transfer_vk_error
 mov rcx,[rbx+96]
 mov rdx,[rbx+144]
 mov r8,[rbx+152]
 xor r9d,r9d
 call QWORD PTR [rbx+VKR_DISPATCH+296]
 VKR_RESULT vkr_transfer_vk_error
 VKR_ZERO 128,56
 mov DWORD PTR [rsp+128],12
 mov QWORD PTR [rsp+152],16
 mov DWORD PTR [rsp+160],2
 mov rcx,[rbx+96]
 lea rdx,[rsp+128]
 xor r8d,r8d
 lea r9,[rbx+160]
 call QWORD PTR [rbx+VKR_DISPATCH+304]
 VKR_RESULT vkr_transfer_vk_error
 mov rcx,[rbx+96]
 mov rdx,[rbx+160]
 lea r8,[rsp+224]
 call QWORD PTR [rbx+VKR_DISPATCH+320]
 mov rcx,rbx
 mov edx,[rsp+240]
 mov r8d,6
 call vkr_memory_type
 cmp eax,-1
 je vkr_transfer_unsupported
 mov [rbx+224],eax
 VKR_ZERO 128,32
 mov DWORD PTR [rsp+128],5
 mov [rsp+152],eax
 mov rax,[rsp+224]
 cmp rax,16
 jb vkr_transfer_unsupported
 mov [rsp+144],rax
 mov rcx,[rbx+96]
 lea rdx,[rsp+128]
 xor r8d,r8d
 lea r9,[rbx+168]
 call QWORD PTR [rbx+VKR_DISPATCH+280]
 VKR_RESULT vkr_transfer_vk_error
 mov rcx,[rbx+96]
 mov rdx,[rbx+160]
 mov r8,[rbx+168]
 xor r9d,r9d
 call QWORD PTR [rbx+VKR_DISPATCH+328]
 VKR_RESULT vkr_transfer_vk_error
 VKR_ZERO 128,24
 mov DWORD PTR [rsp+128],8
 mov rcx,[rbx+96]
 lea rdx,[rsp+128]
 xor r8d,r8d
 lea r9,[rbx+184]
 call QWORD PTR [rbx+VKR_DISPATCH+352]
 VKR_RESULT vkr_transfer_vk_error
 mov rcx,[rbx+96]
 lea rdx,[rsp+128]
 xor r8d,r8d
 lea r9,[rbx+192]
 call QWORD PTR [rbx+VKR_DISPATCH+352]
 VKR_RESULT vkr_transfer_vk_error
 mov DWORD PTR [rsp+128],9
 mov rcx,[rbx+96]
 lea rdx,[rsp+128]
 xor r8d,r8d
 lea r9,[rbx+200]
 call QWORD PTR [rbx+VKR_DISPATCH+392]
 VKR_RESULT vkr_transfer_vk_error
 xor eax,eax
 jmp vkr_transfer_done
vkr_transfer_vk_error:
 call vkr_vk_failure
 jmp vkr_transfer_done
vkr_transfer_unsupported:
 mov eax,50
vkr_transfer_done:
 VKR_RETURN vkr_create_transfer,512

; RCX owner, RDX pointer to one owned fence. Timeout retains resources for retry.
VKR_FRAME vkr_wait_one,48
 mov rbx,rcx
 mov r8,rdx
 mov rcx,[rbx+96]
 mov edx,1
 mov r9d,1
 mov rax,5000000000
 mov [rsp+32],rax
 call QWORD PTR [rbx+VKR_DISPATCH+376]
 test eax,eax
 jz vkr_wait_done
 call vkr_vk_failure
vkr_wait_done:
 VKR_RETURN vkr_wait_one,48

; Internal rollback/close. Handles are removed only after release. In particular
; unextended Queue/DeviceWaitIdle is NEVER used as presentation completion proof.
VKR_FRAME vkr_cleanup,64
 mov rbx,rcx
 mov DWORD PTR [rbx+12],3
 cmp QWORD PTR [rbx+96],0
 je vkr_cleanup_surface
 cmp DWORD PTR [rbx+44],0
 jne vkr_cleanup_destroy
 test DWORD PTR [rbx+256],2
 jz vkr_cleanup_presents
 mov rcx,rbx
 lea rdx,[rbx+192]
 call vkr_wait_one
 test eax,eax
 jnz vkr_cleanup_wait_error
 and DWORD PTR [rbx+256],NOT 2
vkr_cleanup_presents:
 xor r12d,r12d
vkr_cleanup_present_loop:
 cmp DWORD PTR [rbx+r12*4+2368],0
 je vkr_cleanup_present_next
 mov rcx,rbx
 lea rdx,[rbx+r12*8+2240]
 call vkr_wait_one
 test eax,eax
 jnz vkr_cleanup_wait_error
 mov DWORD PTR [rbx+r12*4+2368],0
vkr_cleanup_present_next:
 inc r12d
 cmp r12d,16
 jb vkr_cleanup_present_loop
 mov rcx,[rbx+96]
 call QWORD PTR [rbx+VKR_DISPATCH+168]
 test eax,eax
 jz vkr_cleanup_destroy
 call vkr_vk_failure
vkr_cleanup_wait_error:
 cmp DWORD PTR [rbx+44],0
 je vkr_cleanup_retry
 ; Lost-device rules permit destroying children despite former in-use state.
 ; Preserve device_lost and last_VkResult; mapped readback is never published.
vkr_cleanup_destroy:
 cmp QWORD PTR [rbx+176],0
 je vkr_cleanup_sync
 mov rcx,[rbx+96]
 mov rdx,[rbx+168]
 call QWORD PTR [rbx+VKR_DISPATCH+344]
 mov QWORD PTR [rbx+176],0
vkr_cleanup_sync:
 xor r12d,r12d
vkr_cleanup_sync_loop:
 mov rdx,[rbx+r12*8+2112]
 test rdx,rdx
 jz vkr_cleanup_pf
 mov rcx,[rbx+96]
 xor r8d,r8d
 call QWORD PTR [rbx+VKR_DISPATCH+400]
 mov QWORD PTR [rbx+r12*8+2112],0
vkr_cleanup_pf:
 mov rdx,[rbx+r12*8+2240]
 test rdx,rdx
 jz vkr_cleanup_sync_next
 mov rcx,[rbx+96]
 xor r8d,r8d
 call QWORD PTR [rbx+VKR_DISPATCH+360]
 mov QWORD PTR [rbx+r12*8+2240],0
vkr_cleanup_sync_next:
 mov DWORD PTR [rbx+r12*4+2368],0
 inc r12d
 cmp r12d,16
 jb vkr_cleanup_sync_loop
 mov rdx,[rbx+200]
 test rdx,rdx
 jz vkr_cleanup_sf
 mov rcx,[rbx+96]
 xor r8d,r8d
 call QWORD PTR [rbx+VKR_DISPATCH+400]
 mov QWORD PTR [rbx+200],0
vkr_cleanup_sf:
 mov rdx,[rbx+184]
 test rdx,rdx
 jz vkr_cleanup_af
 mov rcx,[rbx+96]
 xor r8d,r8d
 call QWORD PTR [rbx+VKR_DISPATCH+360]
 mov QWORD PTR [rbx+184],0
vkr_cleanup_af:
 mov rdx,[rbx+192]
 test rdx,rdx
 jz vkr_cleanup_cp
 mov rcx,[rbx+96]
 xor r8d,r8d
 call QWORD PTR [rbx+VKR_DISPATCH+360]
 mov QWORD PTR [rbx+192],0
vkr_cleanup_cp:
 mov rdx,[rbx+128]
 test rdx,rdx
 jz vkr_cleanup_sc
 mov rcx,[rbx+96]
 xor r8d,r8d
 call QWORD PTR [rbx+VKR_DISPATCH+192]
 mov QWORD PTR [rbx+128],0
 mov QWORD PTR [rbx+136],0
vkr_cleanup_sc:
 mov rdx,[rbx+120]
 test rdx,rdx
 jz vkr_cleanup_buffer
 mov rcx,[rbx+96]
 xor r8d,r8d
 call QWORD PTR [rbx+VKR_DISPATCH+416]
 mov QWORD PTR [rbx+120],0
 mov DWORD PTR [rbx+248],0
vkr_cleanup_buffer:
 mov rdx,[rbx+160]
 test rdx,rdx
 jz vkr_cleanup_bm
 mov rcx,[rbx+96]
 xor r8d,r8d
 call QWORD PTR [rbx+VKR_DISPATCH+312]
 mov QWORD PTR [rbx+160],0
vkr_cleanup_bm:
 mov rdx,[rbx+168]
 test rdx,rdx
 jz vkr_cleanup_image
 mov rcx,[rbx+96]
 xor r8d,r8d
 call QWORD PTR [rbx+VKR_DISPATCH+288]
 mov QWORD PTR [rbx+168],0
vkr_cleanup_image:
 mov rdx,[rbx+144]
 test rdx,rdx
 jz vkr_cleanup_im
 mov rcx,[rbx+96]
 xor r8d,r8d
 call QWORD PTR [rbx+VKR_DISPATCH+264]
 mov QWORD PTR [rbx+144],0
vkr_cleanup_im:
 mov rdx,[rbx+152]
 test rdx,rdx
 jz vkr_cleanup_device
 mov rcx,[rbx+96]
 xor r8d,r8d
 call QWORD PTR [rbx+VKR_DISPATCH+288]
 mov QWORD PTR [rbx+152],0
vkr_cleanup_device:
 mov rcx,[rbx+96]
 xor edx,edx
 call QWORD PTR [rbx+VKR_DISPATCH+144]
 mov QWORD PTR [rbx+96],0
 mov QWORD PTR [rbx+104],0
 mov DWORD PTR [rbx+252],0
 mov DWORD PTR [rbx+256],0
vkr_cleanup_surface:
 mov rdx,[rbx+112]
 test rdx,rdx
 jz vkr_cleanup_instance
 mov rcx,[rbx+80]
 xor r8d,r8d
 call QWORD PTR [rbx+VKR_DISPATCH+96]
 mov QWORD PTR [rbx+112],0
vkr_cleanup_instance:
 mov rcx,[rbx+80]
 test rcx,rcx
 jz vkr_cleanup_loader
 xor edx,edx
 call QWORD PTR [rbx+VKR_DISPATCH+24]
 mov QWORD PTR [rbx+80],0
 mov QWORD PTR [rbx+88],0
vkr_cleanup_loader:
 mov rcx,[rbx+56]
 test rcx,rcx
 jz vkr_cleanup_workspace
 call FreeLibrary
 test eax,eax
 jz vkr_cleanup_OS_error
 mov QWORD PTR [rbx+56],0
vkr_cleanup_workspace:
 mov r8,[rbx+72]
 test r8,r8
 jz vkr_cleanup_window
 mov rcx,[rbx+64]
 xor edx,edx
 call HeapFree
 test eax,eax
 jz vkr_cleanup_OS_error
 mov QWORD PTR [rbx+72],0
vkr_cleanup_window:
 lea rcx,[rbx+1920]
 call boom_win32_window_owner_close
 test eax,eax
 jnz vkr_cleanup_retry
 mov DWORD PTR [rbx+12],4
 mov DWORD PTR [rbx+40],0
 xor eax,eax
 jmp vkr_cleanup_done
vkr_cleanup_OS_error:
 mov eax,31
vkr_cleanup_retry:
 mov DWORD PTR [rbx+12],5
 mov [rbx+40],eax
vkr_cleanup_done:
 VKR_RETURN vkr_cleanup,64

PUBLIC boom_vulkan_render_owner_close
VKR_FRAME boom_vulkan_render_owner_close,32,PUBLIC
 mov rbx,rcx
 call vkr_enter
 test eax,eax
 jnz vkr_close_done
 mov eax,5023
 cmp DWORD PTR [rbx+12],1
 je vkr_close_leave
 cmp DWORD PTR [rbx+12],3
 je vkr_close_leave
 mov rcx,rbx
 call vkr_cleanup
vkr_close_leave:
 mov [rbx+24],eax
 mov DWORD PTR [rbx+20],0
vkr_close_done:
 VKR_RETURN boom_vulkan_render_owner_close,32

PUBLIC boom_vulkan_render_owner_pump
VKR_FRAME boom_vulkan_render_owner_pump,32,PUBLIC
 mov rbx,rcx
 mov r12d,edx
 call vkr_enter
 test eax,eax
 jnz vkr_pump_done
 mov eax,5023
 cmp DWORD PTR [rbx+12],2
 jne vkr_pump_leave
 lea rcx,[rbx+1920]
 mov edx,r12d
 call boom_win32_window_owner_pump
vkr_pump_leave:
 mov [rbx+24],eax
 mov DWORD PTR [rbx+20],0
vkr_pump_done:
 VKR_RETURN boom_vulkan_render_owner_pump,32

VKR_FRAME vkr_create_swapchain,512
 mov rbx,rcx
 mov r15,[rbx+72]
 mov rcx,[rbx+88]
 mov rdx,[rbx+112]
 lea r8,[r15+149504]
 call QWORD PTR [rbx+VKR_DISPATCH+112]
 VKR_RESULT vkr_swapchain_vk_error
 test DWORD PTR [r15+149552],2
 jz vkr_swapchain_unsupported
 cmp DWORD PTR [r15+149536],1
 jb vkr_swapchain_unsupported
 mov DWORD PTR [rsp+96],64
 mov rcx,[rbx+88]
 mov rdx,[rbx+112]
 lea r8,[rsp+96]
 lea r9,[r15+147456]
 call QWORD PTR [rbx+VKR_DISPATCH+120]
 VKR_RESULT vkr_swapchain_vk_error
 mov ecx,[rsp+96]
 test ecx,ecx
 jz vkr_swapchain_unsupported
 cmp ecx,64
 ja vkr_swapchain_unsupported
 xor edx,edx
vkr_format_loop:
 cmp DWORD PTR [r15+rdx*8+147460],0
 jne vkr_format_next
 mov eax,[r15+rdx*8+147456]
 test eax,eax
 jz vkr_format_unspecified
 cmp eax,44
 je vkr_format_chosen
 cmp eax,37
 je vkr_format_chosen
vkr_format_next:
 inc edx
 cmp edx,ecx
 jb vkr_format_loop
 jmp vkr_swapchain_unsupported
vkr_format_unspecified:
 mov eax,44
vkr_format_chosen:
 mov [rbx+240],eax
 mov DWORD PTR [rbx+244],0
 mov DWORD PTR [rsp+96],64
 mov rcx,[rbx+88]
 mov rdx,[rbx+112]
 lea r8,[rsp+96]
 lea r9,[r15+148480]
 call QWORD PTR [rbx+VKR_DISPATCH+128]
 VKR_RESULT vkr_swapchain_vk_error
 mov ecx,[rsp+96]
 cmp ecx,64
 ja vkr_swapchain_unsupported
 xor edx,edx
vkr_present_mode_loop:
 cmp edx,ecx
 jae vkr_swapchain_unsupported
 cmp DWORD PTR [r15+rdx*4+148480],2
 je vkr_present_mode_chosen
 inc edx
 jmp vkr_present_mode_loop
vkr_present_mode_chosen:
 mov eax,[r15+149512]
 mov edx,[r15+149516]
 cmp eax,-1
 jne vkr_extent_chosen
 mov rcx,[rbx+1952]
 lea rdx,[rsp+112]
 call GetClientRect
 test eax,eax
 jz vkr_swapchain_OS_error
 mov eax,[rsp+120]
 sub eax,[rsp+112]
 mov edx,[rsp+124]
 sub edx,[rsp+116]
 cmp eax,[r15+149520]
 cmovb eax,[r15+149520]
 cmp eax,[r15+149528]
 cmova eax,[r15+149528]
 cmp edx,[r15+149524]
 cmovb edx,[r15+149524]
 cmp edx,[r15+149532]
 cmova edx,[r15+149532]
vkr_extent_chosen:
 test eax,eax
 jz vkr_swapchain_unsupported
 test edx,edx
 jz vkr_swapchain_unsupported
 mov [rbx+232],eax
 mov [rbx+236],edx
 mov eax,[r15+149504]
 cmp eax,16
 jae vkr_swapchain_unsupported
 inc eax
 mov ecx,[r15+149508]
 test ecx,ecx
 jz vkr_image_count_chosen
 cmp eax,ecx
 cmova eax,ecx
vkr_image_count_chosen:
 test eax,eax
 jz vkr_swapchain_unsupported
 mov r12d,eax
 VKR_ZERO 128,104
 mov DWORD PTR [rsp+128],1000001000
 mov rax,[rbx+112]
 mov [rsp+152],rax
 mov [rsp+160],r12d
 mov eax,[rbx+240]
 mov [rsp+164],eax
 mov rax,[rbx+232]
 mov [rsp+172],rax
 mov DWORD PTR [rsp+180],1
 mov DWORD PTR [rsp+184],2
 mov eax,[r15+149544]
 mov [rsp+208],eax
 mov eax,[r15+149548]
 test eax,eax
 jz vkr_swapchain_unsupported
 mov edx,eax
 neg edx
 and eax,edx
 mov [rsp+212],eax
 mov DWORD PTR [rsp+216],2
 mov DWORD PTR [rsp+220],1
 mov rcx,[rbx+96]
 lea rdx,[rsp+128]
 xor r8d,r8d
 lea r9,[rbx+120]
 call QWORD PTR [rbx+VKR_DISPATCH+408]
 VKR_RESULT vkr_swapchain_vk_error
 mov DWORD PTR [rbx+248],16
 mov rcx,[rbx+96]
 mov rdx,[rbx+120]
 lea r8,[rbx+248]
 lea r9,[rbx+1080]
 call QWORD PTR [rbx+VKR_DISPATCH+424]
 VKR_RESULT vkr_swapchain_vk_error
 cmp DWORD PTR [rbx+248],16
 ja vkr_swapchain_unsupported
 cmp DWORD PTR [rbx+248],0
 je vkr_swapchain_unsupported
 VKR_ZERO 128,24
 mov DWORD PTR [rsp+128],9
 VKR_ZERO 160,24
 mov DWORD PTR [rsp+160],8
 xor r12d,r12d
vkr_present_sync_create:
 mov rcx,[rbx+96]
 lea rdx,[rsp+128]
 xor r8d,r8d
 lea r9,[rbx+r12*8+2112]
 call QWORD PTR [rbx+VKR_DISPATCH+392]
 VKR_RESULT vkr_swapchain_vk_error
 mov rcx,[rbx+96]
 lea rdx,[rsp+160]
 xor r8d,r8d
 lea r9,[rbx+r12*8+2240]
 call QWORD PTR [rbx+VKR_DISPATCH+352]
 VKR_RESULT vkr_swapchain_vk_error
 mov DWORD PTR [rbx+r12*4+1208],0
 inc r12d
 cmp r12d,[rbx+248]
 jb vkr_present_sync_create
 xor eax,eax
 jmp vkr_swapchain_done
vkr_swapchain_OS_error:
 mov eax,31
 jmp vkr_swapchain_done
vkr_swapchain_unsupported:
 mov eax,50
 jmp vkr_swapchain_done
vkr_swapchain_vk_error:
 call vkr_vk_failure
vkr_swapchain_done:
 VKR_RETURN vkr_create_swapchain,512

; RCX owner. Command reset is legal only when no submitted work is pending.
VKR_FRAME vkr_begin,128
 mov rbx,rcx
 mov eax,170
 test DWORD PTR [rbx+256],1
 jnz vkr_begin_done
 mov rcx,[rbx+136]
 xor edx,edx
 call QWORD PTR [rbx+VKR_DISPATCH+208]
 VKR_RESULT vkr_begin_vk_error
 VKR_ZERO 64,32
 mov DWORD PTR [rsp+64],42
 mov DWORD PTR [rsp+80],1
 mov rcx,[rbx+136]
 lea rdx,[rsp+64]
 call QWORD PTR [rbx+VKR_DISPATCH+216]
 test eax,eax
 jz vkr_begin_done
vkr_begin_vk_error:
 call vkr_vk_failure
vkr_begin_done:
 VKR_RETURN vkr_begin,128

; RCX owner, RDX image, R8D old layout, R9D new layout. Queue family unchanged.
VKR_FRAME vkr_image_barrier,208
 mov rbx,rcx
 mov r12,rdx
 mov r13d,r8d
 mov r14d,r9d
 VKR_ZERO 112,72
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
 cmp r13d,6
 jne vkr_barrier_src_done
 mov DWORD PTR [rsp+128],0800h
 mov edx,01000h
vkr_barrier_src_done:
 cmp r13d,7
 jne vkr_barrier_dst
 mov DWORD PTR [rsp+128],01000h
 mov edx,01000h
vkr_barrier_dst:
 mov r8d,01000h
 cmp r14d,7
 jne vkr_barrier_to_src
 mov DWORD PTR [rsp+132],01000h
 jmp vkr_barrier_emit
vkr_barrier_to_src:
 cmp r14d,6
 jne vkr_barrier_to_present
 mov DWORD PTR [rsp+132],0800h
 jmp vkr_barrier_emit
vkr_barrier_to_present:
 mov r8d,02000h
vkr_barrier_emit:
 mov rcx,[rbx+136]
 xor r9d,r9d
 mov QWORD PTR [rsp+32],0
 mov QWORD PTR [rsp+40],0
 mov QWORD PTR [rsp+48],0
 mov QWORD PTR [rsp+56],0
 mov QWORD PTR [rsp+64],1
 lea rax,[rsp+112]
 mov [rsp+72],rax
 call QWORD PTR [rbx+VKR_DISPATCH+232]
 VKR_RETURN vkr_image_barrier,208

; RCX owner, RDX image, R8D packed little-endian RGBA8. Clear uses actual GPU floats.
VKR_FRAME vkr_record_clear,144
 mov rbx,rcx
 mov r12,rdx
 mov r13d,r8d
 xor r10d,r10d
vkr_color_component:
 mov eax,r13d
 and eax,255
 cvtsi2ss xmm0,eax
 divss xmm0,DWORD PTR vkr_float_255
 movss DWORD PTR [rsp+r10*4+64],xmm0
 shr r13d,8
 inc r10d
 cmp r10d,4
 jb vkr_color_component
 VKR_ZERO 96,24
 mov DWORD PTR [rsp+96],1
 mov DWORD PTR [rsp+104],1
 mov DWORD PTR [rsp+112],1
 mov rcx,[rbx+136]
 mov rdx,r12
 mov r8d,7
 lea r9,[rsp+64]
 mov QWORD PTR [rsp+32],1
 lea rax,[rsp+96]
 mov [rsp+40],rax
 call QWORD PTR [rbx+VKR_DISPATCH+240]
 VKR_RETURN vkr_record_clear,144

; RCX owner, EDX mode: 0 offscreen, 1 acquire/render present submit.
VKR_FRAME vkr_submit_wait,192
 mov rbx,rcx
 mov r12d,edx
 mov rcx,[rbx+136]
 call QWORD PTR [rbx+VKR_DISPATCH+224]
 VKR_RESULT vkr_submit_vk_error
 mov rcx,[rbx+96]
 mov edx,1
 lea r8,[rbx+184]
 call QWORD PTR [rbx+VKR_DISPATCH+368]
 VKR_RESULT vkr_submit_vk_error
 VKR_ZERO 64,72
 mov DWORD PTR [rsp+64],4
 mov DWORD PTR [rsp+104],1
 lea rax,[rbx+136]
 mov [rsp+112],rax
 test r12d,r12d
 jz vkr_submit_info_ready
 mov DWORD PTR [rsp+80],1
 lea rax,[rbx+200]
 mov [rsp+88],rax
 mov DWORD PTR [rsp+144],01000h
 lea rax,[rsp+144]
 mov [rsp+96],rax
 mov DWORD PTR [rsp+120],1
 mov eax,[rbx+260]
 lea rax,[rbx+rax*8+2112]
 mov [rsp+128],rax
vkr_submit_info_ready:
 mov rcx,[rbx+104]
 mov edx,1
 lea r8,[rsp+64]
 mov r9,[rbx+184]
 call QWORD PTR [rbx+VKR_DISPATCH+384]
 VKR_RESULT vkr_submit_vk_error
 or DWORD PTR [rbx+256],1
 mov rcx,rbx
 lea rdx,[rbx+184]
 call vkr_wait_one
 test eax,eax
 jnz vkr_submit_done
 and DWORD PTR [rbx+256],NOT 1
 jmp vkr_submit_done
vkr_submit_vk_error:
 call vkr_vk_failure
vkr_submit_done:
 VKR_RETURN vkr_submit_wait,192

PUBLIC boom_vulkan_render_owner_clear_read
VKR_FRAME boom_vulkan_render_owner_clear_read,256,PUBLIC
 mov rbx,rcx
 mov r13d,edx
 mov r12,r8
 call vkr_enter
 test eax,eax
 jnz vkr_read_done
 mov eax,5023
 cmp DWORD PTR [rbx+12],2
 jne vkr_read_leave
 cmp DWORD PTR [rbx+44],0
 jne vkr_read_leave
 mov eax,170
 cmp DWORD PTR [rbx+256],0
 jne vkr_read_leave
 mov eax,87
 test r12,r12
 jz vkr_read_leave
 test r12b,7
 jnz vkr_read_leave
 mov rax,r12
 add rax,32
 jc vkr_read_args
 cmp rax,rbx
 jbe vkr_read_args_ok
 lea rdx,[rbx+4096]
 cmp r12,rdx
 jb vkr_read_args
vkr_read_args_ok:
 mov rcx,rbx
 call vkr_begin
 test eax,eax
 jnz vkr_read_leave
 mov rcx,rbx
 mov rdx,[rbx+144]
 mov r8d,[rbx+252]
 mov r9d,7
 call vkr_image_barrier
 mov rcx,rbx
 mov rdx,[rbx+144]
 mov r8d,r13d
 call vkr_record_clear
 mov rcx,rbx
 mov rdx,[rbx+144]
 mov r8d,7
 mov r9d,6
 call vkr_image_barrier
 VKR_ZERO 112,56
 mov DWORD PTR [rsp+128],1
 mov DWORD PTR [rsp+140],1
 mov DWORD PTR [rsp+156],2
 mov DWORD PTR [rsp+160],2
 mov DWORD PTR [rsp+164],1
 mov rcx,[rbx+136]
 mov rdx,[rbx+144]
 mov r8d,6
 mov r9,[rbx+160]
 mov QWORD PTR [rsp+32],1
 lea rax,[rsp+112]
 mov [rsp+40],rax
 call QWORD PTR [rbx+VKR_DISPATCH+248]
 VKR_ZERO 112,56
 mov DWORD PTR [rsp+112],44
 mov DWORD PTR [rsp+128],01000h
 mov DWORD PTR [rsp+132],02000h
 mov DWORD PTR [rsp+136],-1
 mov DWORD PTR [rsp+140],-1
 mov rax,[rbx+160]
 mov [rsp+144],rax
 mov QWORD PTR [rsp+160],16
 mov rcx,[rbx+136]
 mov edx,01000h
 mov r8d,04000h
 xor r9d,r9d
 mov QWORD PTR [rsp+32],0
 mov QWORD PTR [rsp+40],0
 mov QWORD PTR [rsp+48],1
 lea rax,[rsp+112]
 mov [rsp+56],rax
 mov QWORD PTR [rsp+64],0
 mov QWORD PTR [rsp+72],0
 call QWORD PTR [rbx+VKR_DISPATCH+232]
 mov rcx,rbx
 xor edx,edx
 call vkr_submit_wait
 test eax,eax
 jnz vkr_read_leave
 mov DWORD PTR [rbx+252],6
 mov rcx,[rbx+96]
 mov rdx,[rbx+168]
 xor r8d,r8d
 mov r9d,16
 mov QWORD PTR [rsp+32],0
 lea rax,[rbx+176]
 mov [rsp+40],rax
 call QWORD PTR [rbx+VKR_DISPATCH+336]
 VKR_RESULT vkr_read_vk_error
 mov rax,[rbx+176]
 mov r14,[rax]
 mov r15,[rax+8]
 mov rcx,[rbx+96]
 mov rdx,[rbx+168]
 call QWORD PTR [rbx+VKR_DISPATCH+344]
 mov QWORD PTR [rbx+176],0
 mov [r12],r14
 mov [r12+8],r15
 mov DWORD PTR [r12+16],37
 mov DWORD PTR [r12+20],2
 mov DWORD PTR [r12+24],2
 mov DWORD PTR [r12+28],0
 inc QWORD PTR [rbx+264]
 xor eax,eax
 jmp vkr_read_leave
vkr_read_vk_error:
 call vkr_vk_failure
 jmp vkr_read_leave
vkr_read_args:
 mov eax,87
vkr_read_leave:
 mov [rbx+24],eax
 mov DWORD PTR [rbx+20],0
vkr_read_done:
 VKR_RETURN boom_vulkan_render_owner_clear_read,256

PUBLIC boom_vulkan_render_owner_present
VKR_FRAME boom_vulkan_render_owner_present,256,PUBLIC
 mov rbx,rcx
 mov r13d,edx
 call vkr_enter
 test eax,eax
 jnz vkr_present_done
 mov eax,5023
 cmp DWORD PTR [rbx+12],2
 jne vkr_present_leave
 cmp DWORD PTR [rbx+44],0
 jne vkr_present_leave
 mov eax,170
 cmp DWORD PTR [rbx+256],0
 jne vkr_present_leave
 mov eax,13
 cmp DWORD PTR [rbx+228],1
 jne vkr_present_leave
 mov rcx,[rbx+96]
 mov edx,1
 lea r8,[rbx+192]
 call QWORD PTR [rbx+VKR_DISPATCH+368]
 VKR_RESULT vkr_present_vk_error
 mov rcx,[rbx+96]
 mov rdx,[rbx+120]
 mov r8,5000000000
 mov r9,[rbx+200]
 mov rax,[rbx+192]
 mov [rsp+32],rax
 lea rax,[rbx+260]
 mov [rsp+40],rax
 call QWORD PTR [rbx+VKR_DISPATCH+432]
 test eax,eax
 jz vkr_present_acquired
 cmp eax,1000001003
 jne vkr_present_vk_error
vkr_present_acquired:
 or DWORD PTR [rbx+256],10
 mov rcx,rbx
 lea rdx,[rbx+192]
 call vkr_wait_one
 test eax,eax
 jnz vkr_present_leave
 and DWORD PTR [rbx+256],NOT 2
 mov r14d,[rbx+260]
 cmp r14d,[rbx+248]
 jae vkr_present_data
 cmp r14d,16
 jae vkr_present_data
 ; Acquire+wait proves previous present's image semaphore is no longer in use.
 ; Serial present fences below additionally prove strict shutdown is safe.
 cmp DWORD PTR [rbx+r14*4+2368],0
 jne vkr_present_busy
 mov rcx,rbx
 call vkr_begin
 test eax,eax
 jnz vkr_present_leave
 mov rcx,rbx
 mov rdx,[rbx+r14*8+1080]
 mov r8d,[rbx+r14*4+1208]
 mov r9d,7
 call vkr_image_barrier
 mov rcx,rbx
 mov rdx,[rbx+r14*8+1080]
 mov r8d,r13d
 call vkr_record_clear
 mov rcx,rbx
 mov rdx,[rbx+r14*8+1080]
 mov r8d,7
 mov r9d,1000001002
 call vkr_image_barrier
 mov rcx,rbx
 mov edx,1
 call vkr_submit_wait
 test eax,eax
 jnz vkr_present_leave
 mov DWORD PTR [rbx+r14*4+1208],1000001002
 mov rcx,[rbx+96]
 mov edx,1
 lea r8,[rbx+r14*8+2240]
 call QWORD PTR [rbx+VKR_DISPATCH+368]
 VKR_RESULT vkr_present_vk_error
 VKR_ZERO 112,32
 mov DWORD PTR [rsp+112],1000275001
 mov DWORD PTR [rsp+128],1
 lea rax,[rbx+r14*8+2240]
 mov [rsp+136],rax
 VKR_ZERO 160,64
 mov DWORD PTR [rsp+160],1000001001
 lea rax,[rsp+112]
 mov [rsp+168],rax
 mov DWORD PTR [rsp+176],1
 lea rax,[rbx+r14*8+2112]
 mov [rsp+184],rax
 mov DWORD PTR [rsp+192],1
 lea rax,[rbx+120]
 mov [rsp+200],rax
 lea rax,[rbx+260]
 mov [rsp+208],rax
 mov DWORD PTR [rbx+r14*4+2368],1
 or DWORD PTR [rbx+256],4
 mov rcx,[rbx+104]
 lea rdx,[rsp+160]
 call QWORD PTR [rbx+VKR_DISPATCH+440]
 test eax,eax
 jz vkr_present_wait_resource_fence
 cmp eax,1000001003
 je vkr_present_wait_resource_fence
 ; These two results explicitly mean the present could not be enqueued. Its
 ; fence will NOT signal. The image remains acquired; the render semaphore was
 ; signaled by our completed submit but has no pending presentation wait.
 cmp eax,-1
 je vkr_present_not_enqueued
 cmp eax,-2
 jne vkr_present_vk_error
vkr_present_not_enqueued:
 mov DWORD PTR [rbx+r14*4+2368],0
 and DWORD PTR [rbx+256],NOT 4
 jmp vkr_present_vk_error
vkr_present_wait_resource_fence:
 mov rcx,rbx
 lea rdx,[rbx+r14*8+2240]
 call vkr_wait_one
 test eax,eax
 jnz vkr_present_leave
 mov DWORD PTR [rbx+r14*4+2368],0
 and DWORD PTR [rbx+256],NOT 12
 inc QWORD PTR [rbx+272]
 xor eax,eax
 jmp vkr_present_leave
vkr_present_busy:
 mov eax,170
 jmp vkr_present_leave
vkr_present_data:
 mov eax,13
 jmp vkr_present_leave
vkr_present_vk_error:
 call vkr_vk_failure
vkr_present_leave:
 mov [rbx+24],eax
 mov DWORD PTR [rbx+20],0
vkr_present_done:
 VKR_RETURN boom_vulkan_render_owner_present,256
