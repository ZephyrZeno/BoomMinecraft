; Controlled native renderer for the V2 public device/frame capability.
; No access to private Base4096/Sidecar offsets. No original game draw claim.
option casemap:none
CF_FRAME MACRO fn, space
fn PROC FRAME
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
CF_RETURN MACRO fn, space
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
CF_ZERO MACRO off, bytes
 lea r10,[rsp+off]
 mov r11d,bytes/8
@@:
 mov QWORD PTR [r10],0
 add r10,8
 dec r11d
 jnz @B
ENDM
.const
cf_n0 BYTE 'vkCreateImageView',0
cf_n1 BYTE 'vkDestroyImageView',0
cf_n2 BYTE 'vkCreateRenderPass',0
cf_n3 BYTE 'vkDestroyRenderPass',0
cf_n4 BYTE 'vkCreateFramebuffer',0
cf_n5 BYTE 'vkDestroyFramebuffer',0
cf_n6 BYTE 'vkCmdBeginRenderPass',0
cf_n7 BYTE 'vkCmdEndRenderPass',0
cf_n8 BYTE 'vkCreateBuffer',0
cf_n9 BYTE 'vkDestroyBuffer',0
cf_n10 BYTE 'vkGetBufferMemoryRequirements',0
cf_n11 BYTE 'vkAllocateMemory',0
cf_n12 BYTE 'vkFreeMemory',0
cf_n13 BYTE 'vkBindBufferMemory',0
cf_n14 BYTE 'vkCmdCopyImageToBuffer',0
cf_n15 BYTE 'vkCmdPipelineBarrier',0
cf_n16 BYTE 'vkMapMemory',0
cf_n17 BYTE 'vkUnmapMemory',0
cf_n18 BYTE 'vkCreateImage',0
cf_n19 BYTE 'vkDestroyImage',0
cf_n20 BYTE 'vkGetImageMemoryRequirements',0
cf_n21 BYTE 'vkBindImageMemory',0
cf_format_name BYTE 'vkGetPhysicalDeviceFormatProperties',0
cf_names QWORD cf_n0,cf_n1,cf_n2,cf_n3,cf_n4,cf_n5,cf_n6,cf_n7,cf_n8,cf_n9
 QWORD cf_n10,cf_n11,cf_n12,cf_n13,cf_n14,cf_n15,cf_n16,cf_n17,cf_n18,cf_n19,cf_n20,cf_n21
cf_float255 REAL4 255.0
.code
; Snapshot RCX,bits EDX,flags R8D -> actual memory type or FFFFFFFF.
cf_memory_type PROC PRIVATE
 mov r9d,[rcx+128]
 cmp r9d,32
 ja cf_mem_no
 xor eax,eax
cf_mem_loop:
 cmp eax,r9d
 jae cf_mem_no
 bt edx,eax
 jnc cf_mem_next
 mov r10d,[rcx+rax*8+132]
 and r10d,r8d
 cmp r10d,r8d
 je cf_mem_done
cf_mem_next:
 inc eax
 jmp cf_mem_loop
cf_mem_no:
 mov eax,-1
cf_mem_done:
 ret
cf_memory_type ENDP

; Resources RCX,Frame RDX,old R8D,new R9D. Only the fixture-owned image96.
; Swapchain0x12 deliberately lacks TRANSFER_SRC; it is never copied/read back.
CF_FRAME cf_image_barrier,208
 mov rbx,rcx
 mov r12,rdx
 mov r13d,r8d
 mov r14d,r9d
 CF_ZERO 112,72
 mov DWORD PTR [rsp+112],45
 mov [rsp+136],r13d
 mov [rsp+140],r14d
 mov DWORD PTR [rsp+144],-1
 mov DWORD PTR [rsp+148],-1
 mov rax,[rbx+96]
 mov [rsp+152],rax
 mov DWORD PTR [rsp+160],1
 mov DWORD PTR [rsp+168],1
 mov DWORD PTR [rsp+176],1
 mov edx,0400h
 mov DWORD PTR [rsp+128],0100h
 test r13d,r13d
 jnz cf_bar_src_known
 mov edx,1
 mov DWORD PTR [rsp+128],0
cf_bar_src_known:
 cmp r13d,6
 jne cf_bar_dst
 mov edx,01000h
 mov DWORD PTR [rsp+128],0800h
cf_bar_dst:
 mov r8d,0400h
 mov DWORD PTR [rsp+132],0180h
 cmp r14d,6
 jne cf_bar_emit
 mov r8d,01000h
 mov DWORD PTR [rsp+132],0800h
cf_bar_emit:
 mov rcx,[r12+40]
 xor r9d,r9d
 mov QWORD PTR [rsp+32],0
 mov QWORD PTR [rsp+40],0
 mov QWORD PTR [rsp+48],0
 mov QWORD PTR [rsp+56],0
 mov QWORD PTR [rsp+64],1
 lea rax,[rsp+112]
 mov [rsp+72],rax
 call QWORD PTR [rbx+128+120]
 CF_RETURN cf_image_barrier,208

PUBLIC fixture_vf_record
; Frame128,Snapshot768,zero Resources512,packedRGBA -> actual VkResult/status.
; Records a real swapchain renderpass CLEAR and a separate own-image CLEAR /
; readback, never QueueSubmit. Readback is NOT the presented image's pixels.
CF_FRAME fixture_vf_record,1024
 mov r13,rcx
 mov r12,rdx
 mov r14,r8
 mov r15d,r9d
 mov eax,87
 test r13,r13
 jz cf_record_done
 test r12,r12
 jz cf_record_done
 test r14,r14
 jz cf_record_done
 cmp DWORD PTR [r13],032464B56h
 jne cf_record_done
 cmp DWORD PTR [r13+4],2
 jne cf_record_done
 cmp DWORD PTR [r13+8],128
 jne cf_record_done
 cmp DWORD PTR [r13+12],1
 jne cf_record_done
 cmp DWORD PTR [r12],032444B56h
 jne cf_record_done
 cmp DWORD PTR [r12+4],2
 jne cf_record_done
 cmp DWORD PTR [r12+8],768
 jne cf_record_done
 mov rax,[r13+16]
 cmp [r12+16],rax
 jne cf_record_args
 mov rax,[r13+32]
 cmp [r12+24],rax
 jne cf_record_args
 mov rax,[r13+80]
 cmp [r12+104],rax
 jne cf_record_args
 mov rax,[r13+88]
 cmp [r12+48],rax
 jne cf_record_args
 cmp DWORD PTR [r13+64],2
 jb cf_record_args
 cmp DWORD PTR [r13+68],2
 jb cf_record_args
 mov rsi,r14
 mov ecx,64
cf_record_zero:
 cmp QWORD PTR [rsi],0
 jne cf_record_args
 add rsi,8
 dec ecx
 jnz cf_record_zero
 mov DWORD PTR [r14],032465643h
 mov DWORD PTR [r14+4],1
 mov DWORD PTR [r14+8],512
 mov [r14+16],r14
 mov rax,[r12+48]
 mov [r14+24],rax
 mov eax,[r13+60]
 mov [r14+80],eax
 mov DWORD PTR [r14+84],2
 mov DWORD PTR [r14+88],2
 xor esi,esi
cf_record_load:
 mov rcx,[r12+48]
 lea rax,cf_names
 mov rdx,[rax+rsi*8]
 call QWORD PTR [r12+56]
 test rax,rax
 jz cf_record_unsupported
 mov [r14+rsi*8+128],rax
 inc esi
 cmp esi,22
 jb cf_record_load
 mov rcx,[r12+32]
 lea rdx,cf_format_name
 call QWORD PTR [r12+64]
 test rax,rax
 jz cf_record_unsupported
 mov [r14+304],rax
 mov rcx,[r12+40]
 mov edx,[r13+60]
 lea r8,[rsp+1008]
 call rax
 mov eax,[rsp+1012]
 mov [r14+312],eax
 and eax,04080h
 cmp eax,04080h
 jne cf_record_unsupported
 CF_ZERO 896,88
 mov DWORD PTR [rsp+896],14
 mov DWORD PTR [rsp+916],1
 mov eax,[r13+60]
 mov [rsp+920],eax
 mov DWORD PTR [rsp+924],2
 mov DWORD PTR [rsp+928],2
 mov DWORD PTR [rsp+932],1
 mov DWORD PTR [rsp+936],1
 mov DWORD PTR [rsp+940],1
 mov DWORD PTR [rsp+944],1
 mov DWORD PTR [rsp+952],011h
 mov rcx,[r14+24]
 lea rdx,[rsp+896]
 xor r8d,r8d
 lea r9,[r14+96]
 call QWORD PTR [r14+128+144]
 test eax,eax
 jnz cf_record_done
 mov rcx,[r14+24]
 mov rdx,[r14+96]
 lea r8,[rsp+576]
 call QWORD PTR [r14+128+160]
 mov rcx,r12
 mov edx,[rsp+592]
 mov r8d,1
 call cf_memory_type
 cmp eax,-1
 je cf_record_unsupported
 mov esi,eax
 CF_ZERO 608,32
 mov DWORD PTR [rsp+608],5
 mov rax,[rsp+576]
 mov [rsp+624],rax
 mov [rsp+632],esi
 mov rcx,[r14+24]
 lea rdx,[rsp+608]
 xor r8d,r8d
 lea r9,[r14+104]
 call QWORD PTR [r14+128+88]
 test eax,eax
 jnz cf_record_done
 mov rcx,[r14+24]
 mov rdx,[r14+96]
 mov r8,[r14+104]
 xor r9d,r9d
 call QWORD PTR [r14+128+168]
 test eax,eax
 jnz cf_record_done
 xor esi,esi
cf_record_views:
 CF_ZERO 96,80
 mov DWORD PTR [rsp+96],15
 mov rax,[r13+48]
 test esi,esi
 jz cf_record_view_image
 mov rax,[r14+96]
cf_record_view_image:
 mov [rsp+120],rax
 mov DWORD PTR [rsp+128],1
 mov eax,[r13+60]
 mov [rsp+132],eax
 mov DWORD PTR [rsp+152],1
 mov DWORD PTR [rsp+160],1
 mov DWORD PTR [rsp+168],1
 mov rcx,[r14+24]
 lea rdx,[rsp+96]
 xor r8d,r8d
 lea r9,[r14+32]
 test esi,esi
 jz cf_record_view_create
 lea r9,[r14+112]
cf_record_view_create:
 call QWORD PTR [r14+128]
 test eax,eax
 jnz cf_record_done
 inc esi
 cmp esi,2
 jb cf_record_views
 CF_ZERO 192,64
 CF_ZERO 272,40
 CF_ZERO 336,72
 mov DWORD PTR [rsp+192],38
 mov DWORD PTR [rsp+212],1
 lea rax,[rsp+272]
 mov [rsp+216],rax
 mov DWORD PTR [rsp+224],1
 lea rax,[rsp+336]
 mov [rsp+232],rax
 mov eax,[r13+60]
 mov [rsp+276],eax
 mov DWORD PTR [rsp+280],1
 mov DWORD PTR [rsp+284],1
 mov DWORD PTR [rsp+288],0
 mov DWORD PTR [rsp+292],2
 mov DWORD PTR [rsp+296],1
 mov DWORD PTR [rsp+300],2
 mov DWORD PTR [rsp+304],2
 mov DWORD PTR [rsp+320],0
 mov DWORD PTR [rsp+324],2
 mov DWORD PTR [rsp+360],1
 lea rax,[rsp+320]
 mov [rsp+368],rax
 mov rcx,[r14+24]
 lea rdx,[rsp+192]
 xor r8d,r8d
 lea r9,[r14+40]
 call QWORD PTR [r14+128+16]
 test eax,eax
 jnz cf_record_done
 xor esi,esi
cf_record_framebuffers:
 CF_ZERO 432,64
 mov DWORD PTR [rsp+432],37
 mov rax,[r14+40]
 mov [rsp+456],rax
 mov DWORD PTR [rsp+464],1
 lea rax,[r14+32]
 test esi,esi
 jz cf_record_fb_view
 lea rax,[r14+112]
cf_record_fb_view:
 mov [rsp+472],rax
 mov rax,[r13+64]
 test esi,esi
 jz cf_record_fb_extent
 mov rax,0200000002h
cf_record_fb_extent:
 mov [rsp+480],rax
 mov DWORD PTR [rsp+488],1
 mov rcx,[r14+24]
 lea rdx,[rsp+432]
 xor r8d,r8d
 lea r9,[r14+48]
 test esi,esi
 jz cf_record_fb_create
 lea r9,[r14+120]
cf_record_fb_create:
 call QWORD PTR [r14+128+32]
 test eax,eax
 jnz cf_record_done
 inc esi
 cmp esi,2
 jb cf_record_framebuffers
 CF_ZERO 512,56
 mov DWORD PTR [rsp+512],12
 mov QWORD PTR [rsp+536],16
 mov DWORD PTR [rsp+544],2
 mov rcx,[r14+24]
 lea rdx,[rsp+512]
 xor r8d,r8d
 lea r9,[r14+56]
 call QWORD PTR [r14+128+64]
 test eax,eax
 jnz cf_record_done
 mov rcx,[r14+24]
 mov rdx,[r14+56]
 lea r8,[rsp+576]
 call QWORD PTR [r14+128+80]
 mov rcx,r12
 mov edx,[rsp+592]
 mov r8d,6
 call cf_memory_type
 cmp eax,-1
 je cf_record_unsupported
 mov esi,eax
 CF_ZERO 608,32
 mov DWORD PTR [rsp+608],5
 mov rax,[rsp+576]
 mov [rsp+624],rax
 mov [rsp+632],esi
 mov rcx,[r14+24]
 lea rdx,[rsp+608]
 xor r8d,r8d
 lea r9,[r14+64]
 call QWORD PTR [r14+128+88]
 test eax,eax
 jnz cf_record_done
 mov rcx,[r14+24]
 mov rdx,[r14+56]
 mov r8,[r14+64]
 xor r9d,r9d
 call QWORD PTR [r14+128+104]
 test eax,eax
 jnz cf_record_done
 CF_ZERO 656,64
 mov DWORD PTR [rsp+656],43
 mov rax,[r14+40]
 mov [rsp+672],rax
 mov rax,[r14+48]
 mov [rsp+680],rax
 mov rax,[r13+64]
 mov [rsp+696],rax
 mov DWORD PTR [rsp+704],1
 lea rax,[rsp+736]
 mov [rsp+712],rax
 xor esi,esi
cf_record_color:
 mov eax,r15d
 and eax,255
 cvtsi2ss xmm0,eax
 divss xmm0,DWORD PTR cf_float255
 movss DWORD PTR [rsp+rsi*4+736],xmm0
 shr r15d,8
 inc esi
 cmp esi,4
 jb cf_record_color
 mov rcx,[r13+40]
 lea rdx,[rsp+656]
 xor r8d,r8d
 call QWORD PTR [r14+128+48]
 mov rcx,[r13+40]
 call QWORD PTR [r14+128+56]
 mov rcx,r14
 mov rdx,r13
 xor r8d,r8d
 mov r9d,2
 call cf_image_barrier
 mov rax,[r14+120]
 mov [rsp+680],rax
 mov rax,0200000002h
 mov [rsp+696],rax
 mov rcx,[r13+40]
 lea rdx,[rsp+656]
 xor r8d,r8d
 call QWORD PTR [r14+128+48]
 mov rcx,[r13+40]
 call QWORD PTR [r14+128+56]
 mov rcx,r14
 mov rdx,r13
 mov r8d,2
 mov r9d,6
 call cf_image_barrier
 CF_ZERO 768,56
 mov DWORD PTR [rsp+784],1
 mov DWORD PTR [rsp+796],1
 mov DWORD PTR [rsp+812],2
 mov DWORD PTR [rsp+816],2
 mov DWORD PTR [rsp+820],1
 mov rcx,[r13+40]
 mov rdx,[r14+96]
 mov r8d,6
 mov r9,[r14+56]
 mov QWORD PTR [rsp+32],1
 lea rax,[rsp+768]
 mov [rsp+40],rax
 call QWORD PTR [r14+128+112]
 mov rcx,r14
 mov rdx,r13
 mov r8d,6
 mov r9d,2
 call cf_image_barrier
 CF_ZERO 832,56
 mov DWORD PTR [rsp+832],44
 mov DWORD PTR [rsp+848],01000h
 mov DWORD PTR [rsp+852],02000h
 mov DWORD PTR [rsp+856],-1
 mov DWORD PTR [rsp+860],-1
 mov rax,[r14+56]
 mov [rsp+864],rax
 mov QWORD PTR [rsp+880],16
 mov rcx,[r13+40]
 mov edx,01000h
 mov r8d,04000h
 xor r9d,r9d
 mov QWORD PTR [rsp+32],0
 mov QWORD PTR [rsp+40],0
 mov QWORD PTR [rsp+48],1
 lea rax,[rsp+832]
 mov [rsp+56],rax
 mov QWORD PTR [rsp+64],0
 mov QWORD PTR [rsp+72],0
 call QWORD PTR [r14+128+120]
 mov DWORD PTR [r14+12],1
 xor eax,eax
 jmp cf_record_done
cf_record_unsupported:
 mov eax,50
 jmp cf_record_done
cf_record_args:
 mov eax,87
cf_record_done:
 CF_RETURN fixture_vf_record,1024

PUBLIC fixture_vf_read
; Only after lower's real submit/present completion. Output32 raw pixels+format.
CF_FRAME fixture_vf_read,80
 mov rbx,rcx
 mov r12,rdx
 mov eax,87
 test rbx,rbx
 jz cf_read_done
 test r12,r12
 jz cf_read_done
 cmp DWORD PTR [rbx],032465643h
 jne cf_read_done
 cmp [rbx+16],rbx
 jne cf_read_done
 cmp DWORD PTR [rbx+12],1
 jne cf_read_done
 mov rcx,[rbx+24]
 mov rdx,[rbx+64]
 xor r8d,r8d
 mov r9d,16
 mov QWORD PTR [rsp+32],0
 lea rax,[rbx+72]
 mov [rsp+40],rax
 call QWORD PTR [rbx+128+128]
 test eax,eax
 jnz cf_read_done
 mov rsi,[rbx+72]
 mov rax,[rsi]
 mov [rsp+48],rax
 mov rax,[rsi+8]
 mov [rsp+56],rax
 mov rcx,[rbx+24]
 mov rdx,[rbx+64]
 call QWORD PTR [rbx+128+136]
 mov QWORD PTR [rbx+72],0
 mov rax,[rsp+48]
 mov [r12],rax
 mov rax,[rsp+56]
 mov [r12+8],rax
 mov eax,[rbx+80]
 mov [r12+16],eax
 mov DWORD PTR [r12+20],2
 mov DWORD PTR [r12+24],2
 mov DWORD PTR [r12+28],0
 xor eax,eax
cf_read_done:
 CF_RETURN fixture_vf_read,80

PUBLIC fixture_vf_destroy
; Caller already settled/aborted GPU work. Retains incomplete resources on error.
CF_FRAME fixture_vf_destroy,32
 mov rbx,rcx
 mov eax,87
 test rbx,rbx
 jz cf_destroy_done
 cmp DWORD PTR [rbx],032465643h
 jne cf_destroy_done
 cmp [rbx+16],rbx
 jne cf_destroy_done
 cmp QWORD PTR [rbx+72],0
 je cf_destroy_framebuffer
 mov rcx,[rbx+24]
 mov rdx,[rbx+64]
 call QWORD PTR [rbx+128+136]
 mov QWORD PTR [rbx+72],0
cf_destroy_framebuffer:
 mov rdx,[rbx+120]
 test rdx,rdx
 jz cf_destroy_swap_framebuffer
 mov rcx,[rbx+24]
 xor r8d,r8d
 call QWORD PTR [rbx+128+40]
 mov QWORD PTR [rbx+120],0
cf_destroy_swap_framebuffer:
 mov rdx,[rbx+48]
 test rdx,rdx
 jz cf_destroy_renderpass
 mov rcx,[rbx+24]
 xor r8d,r8d
 call QWORD PTR [rbx+128+40]
 mov QWORD PTR [rbx+48],0
cf_destroy_renderpass:
 mov rdx,[rbx+40]
 test rdx,rdx
 jz cf_destroy_view
 mov rcx,[rbx+24]
 xor r8d,r8d
 call QWORD PTR [rbx+128+24]
 mov QWORD PTR [rbx+40],0
cf_destroy_view:
 mov rdx,[rbx+112]
 test rdx,rdx
 jz cf_destroy_swap_view
 mov rcx,[rbx+24]
 xor r8d,r8d
 call QWORD PTR [rbx+128+8]
 mov QWORD PTR [rbx+112],0
cf_destroy_swap_view:
 mov rdx,[rbx+32]
 test rdx,rdx
 jz cf_destroy_image
 mov rcx,[rbx+24]
 xor r8d,r8d
 call QWORD PTR [rbx+128+8]
 mov QWORD PTR [rbx+32],0
cf_destroy_image:
 mov rdx,[rbx+96]
 test rdx,rdx
 jz cf_destroy_image_memory
 mov rcx,[rbx+24]
 xor r8d,r8d
 call QWORD PTR [rbx+128+152]
 mov QWORD PTR [rbx+96],0
cf_destroy_image_memory:
 mov rdx,[rbx+104]
 test rdx,rdx
 jz cf_destroy_buffer
 mov rcx,[rbx+24]
 xor r8d,r8d
 call QWORD PTR [rbx+128+96]
 mov QWORD PTR [rbx+104],0
cf_destroy_buffer:
 mov rdx,[rbx+56]
 test rdx,rdx
 jz cf_destroy_memory
 mov rcx,[rbx+24]
 xor r8d,r8d
 call QWORD PTR [rbx+128+72]
 mov QWORD PTR [rbx+56],0
cf_destroy_memory:
 mov rdx,[rbx+64]
 test rdx,rdx
 jz cf_destroy_success
 mov rcx,[rbx+24]
 xor r8d,r8d
 call QWORD PTR [rbx+128+96]
 mov QWORD PTR [rbx+64],0
cf_destroy_success:
 mov DWORD PTR [rbx+12],0
 xor eax,eax
cf_destroy_done:
 CF_RETURN fixture_vf_destroy,32

; Test-only loader delegates, never linked into the production component.
; Injection occurs before a not-enqueued call or after a real successful wait;
; no private Base/Sidecar dispatch cell is overwritten by the fixture.
.const
cf_name_gipa BYTE 'vkGetInstanceProcAddr',0
cf_name_gdpa BYTE 'vkGetDeviceProcAddr',0
cf_name_wait BYTE 'vkWaitForFences',0
cf_name_acquire BYTE 'vkAcquireNextImageKHR',0
cf_name_submit BYTE 'vkQueueSubmit',0
cf_name_present BYTE 'vkQueuePresentKHR',0
cf_name_release BYTE 'vkReleaseSwapchainImagesEXT',0
cf_name_end BYTE 'vkEndCommandBuffer',0
cf_intercept_names QWORD cf_name_wait,cf_name_acquire,cf_name_submit,cf_name_present,cf_name_release,cf_name_end
cf_intercept_handlers QWORD cf_wait,cf_acquire,cf_submit,cf_present,cf_release,cf_end
.data
cf_real_GetProcAddress QWORD 0
cf_real_gipa QWORD 0
cf_real_gdpa QWORD 0
cf_real_functions QWORD 6 DUP(0)
PUBLIC fixture_vf_fault_mode,fixture_vf_fault_calls,fixture_vf_wait_calls
fixture_vf_fault_mode DWORD 0
fixture_vf_fault_calls DWORD 0
fixture_vf_wait_calls DWORD 0
cf_fault_nth DWORD 1
.code
PUBLIC fixture_vf_configure,fixture_vf_fault,GetProcAddress
fixture_vf_configure PROC
 mov cf_real_GetProcAddress,rcx
 ret
fixture_vf_configure ENDP
fixture_vf_fault PROC
 mov fixture_vf_fault_mode,ecx
 mov cf_fault_nth,edx
 mov fixture_vf_fault_calls,0
 mov fixture_vf_wait_calls,0
 ret
fixture_vf_fault ENDP
cf_equal PROC PRIVATE
 xor r8d,r8d
cf_eq_loop:
 cmp r8d,128
 jae cf_eq_no
 mov al,[rcx+r8]
 cmp al,[rdx+r8]
 jne cf_eq_no
 test al,al
 jz cf_eq_yes
 inc r8d
 jmp cf_eq_loop
cf_eq_yes:
 mov eax,1
 ret
cf_eq_no:
 xor eax,eax
 ret
cf_equal ENDP
GetProcAddress PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rbx,rdx
 call QWORD PTR cf_real_GetProcAddress
 mov rsi,rax
 test rsi,rsi
 jz cf_getproc_done
 mov rcx,rbx
 lea rdx,cf_name_gipa
 call cf_equal
 test eax,eax
 jz cf_getproc_real
 mov cf_real_gipa,rsi
 lea rax,cf_gipa
 jmp cf_getproc_done
cf_getproc_real:
 mov rax,rsi
cf_getproc_done:
 add rsp,40
 pop rsi
 pop rbx
 ret
GetProcAddress ENDP
CF_FRAME cf_gipa,32
 mov rbx,rdx
 call QWORD PTR cf_real_gipa
 mov r12,rax
 test r12,r12
 jz cf_gipa_done
 mov rcx,rbx
 lea rdx,cf_name_gdpa
 call cf_equal
 test eax,eax
 jz cf_gipa_real
 mov cf_real_gdpa,r12
 lea rax,cf_gdpa
 jmp cf_gipa_done
cf_gipa_real:
 mov rax,r12
cf_gipa_done:
 CF_RETURN cf_gipa,32
CF_FRAME cf_gdpa,32
 mov rbx,rdx
 call QWORD PTR cf_real_gdpa
 mov r12,rax
 test r12,r12
 jz cf_gdpa_done
 xor esi,esi
cf_gdpa_find:
 mov rcx,rbx
 lea rax,cf_intercept_names
 mov rdx,[rax+rsi*8]
 call cf_equal
 test eax,eax
 jnz cf_gdpa_override
 inc esi
 cmp esi,6
 jb cf_gdpa_find
 mov rax,r12
 jmp cf_gdpa_done
cf_gdpa_override:
 lea rax,cf_real_functions
 mov [rax+rsi*8],r12
 lea rax,cf_intercept_handlers
 mov rax,[rax+rsi*8]
cf_gdpa_done:
 CF_RETURN cf_gdpa,32

cf_acquire PROC PRIVATE
 cmp fixture_vf_fault_mode,1
 je cf_acquire_timeout
 cmp fixture_vf_fault_mode,2
 je cf_acquire_outdated
 jmp QWORD PTR [cf_real_functions+8]
cf_acquire_timeout:
 mov fixture_vf_fault_mode,0
 inc fixture_vf_fault_calls
 mov eax,2
 ret
cf_acquire_outdated:
 mov fixture_vf_fault_mode,0
 inc fixture_vf_fault_calls
 mov eax,-1000001004
 ret
cf_acquire ENDP
cf_submit PROC PRIVATE
 cmp fixture_vf_fault_mode,3
 je cf_submit_oom
 jmp QWORD PTR [cf_real_functions+16]
cf_submit_oom:
 mov fixture_vf_fault_mode,0
 inc fixture_vf_fault_calls
 mov eax,-1
 ret
cf_submit ENDP
cf_present PROC PRIVATE
 cmp fixture_vf_fault_mode,4
 je cf_present_oom
 jmp QWORD PTR [cf_real_functions+24]
cf_present_oom:
 mov fixture_vf_fault_mode,0
 inc fixture_vf_fault_calls
 mov eax,-1
 ret
cf_present ENDP
cf_release PROC PRIVATE
 cmp fixture_vf_fault_mode,7
 je cf_release_oom
 jmp QWORD PTR [cf_real_functions+32]
cf_release_oom:
 mov fixture_vf_fault_mode,0
 inc fixture_vf_fault_calls
 mov eax,-1
 ret
cf_release ENDP
cf_end PROC PRIVATE
 cmp fixture_vf_fault_mode,8
 je cf_end_oom
 jmp QWORD PTR [cf_real_functions+40]
cf_end_oom:
 mov fixture_vf_fault_mode,0
 inc fixture_vf_fault_calls
 mov eax,-1
 ret
cf_end ENDP
CF_FRAME cf_wait,64
 mov r15,[rsp+160]
 mov [rsp+32],r15
 call QWORD PTR cf_real_functions
 test eax,eax
 jnz cf_wait_done
 inc fixture_vf_wait_calls
 mov edx,fixture_vf_wait_calls
 cmp edx,cf_fault_nth
 jne cf_wait_done
 cmp fixture_vf_fault_mode,5
 je cf_wait_timeout
 cmp fixture_vf_fault_mode,6
 je cf_wait_lost
 jmp cf_wait_done
cf_wait_timeout:
 mov fixture_vf_fault_mode,0
 inc fixture_vf_fault_calls
 mov eax,2
 jmp cf_wait_done
cf_wait_lost:
 mov fixture_vf_fault_mode,0
 inc fixture_vf_fault_calls
 mov eax,-4
cf_wait_done:
 CF_RETURN cf_wait,64

; A real USER32/comctl32 stack exercises the public status/mutator boundary.
; This native fixture subclass only observes; it does not invoke Java or edit
; either opaque owner. The lower must have released its per-call GPU guard.
EXTERN DefSubclassProc:PROC
EXTERN boom_vulkan_frame_owner_status:PROC
EXTERN boom_vulkan_frame_owner_pump:PROC
EXTERN boom_vulkan_frame_owner_child_acquire:PROC
.data
cf_reentry_sidecar QWORD 0
PUBLIC fixture_vf_reentry_calls,fixture_vf_reentry_status
PUBLIC fixture_vf_reentry_pump,fixture_vf_reentry_child,fixture_vf_reentry_flags
fixture_vf_reentry_calls DWORD 0
fixture_vf_reentry_status DWORD 0
fixture_vf_reentry_pump DWORD 0
fixture_vf_reentry_child DWORD 0
fixture_vf_reentry_flags DWORD 0
ALIGN 8
cf_reentry_output QWORD 16 DUP(0)
.code
PUBLIC fixture_vf_reentry_configure,fixture_vf_subclass
fixture_vf_reentry_configure PROC
 mov cf_reentry_sidecar,rcx
 mov fixture_vf_reentry_calls,0
 mov fixture_vf_reentry_status,0
 mov fixture_vf_reentry_pump,0
 mov fixture_vf_reentry_child,0
 mov fixture_vf_reentry_flags,0
 ret
fixture_vf_reentry_configure ENDP
CF_FRAME fixture_vf_subclass,32
 mov rbx,rcx
 mov esi,edx
 mov r12,r8
 mov r13,r9
 cmp esi,08054h
 jne cf_subclass_forward
 cmp QWORD PTR cf_reentry_sidecar,0
 je cf_subclass_forward
 inc fixture_vf_reentry_calls
 mov rcx,cf_reentry_sidecar
 lea rdx,cf_reentry_output
 mov r8d,128
 call boom_vulkan_frame_owner_status
 mov fixture_vf_reentry_status,eax
 mov eax,DWORD PTR [cf_reentry_output+124]
 mov fixture_vf_reentry_flags,eax
 mov rcx,cf_reentry_sidecar
 mov edx,1
 call boom_vulkan_frame_owner_pump
 mov fixture_vf_reentry_pump,eax
 mov rcx,cf_reentry_sidecar
 xor edx,edx
 mov r8d,768
 call boom_vulkan_frame_owner_child_acquire
 mov fixture_vf_reentry_child,eax
cf_subclass_forward:
 mov rcx,rbx
 mov edx,esi
 mov r8,r12
 mov r9,r13
 call DefSubclassProc
 CF_RETURN fixture_vf_subclass,32
END
