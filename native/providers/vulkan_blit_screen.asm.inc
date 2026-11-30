; Independent original blit_screen child. All device/frame/lifetime access is
; through644 PUBLIC Snapshot768/Frame128/Status128 and child/control exports.
; No lower/Base opaque fields, OS window ownership or managed Java references.
EXTERN GetCurrentThreadId:PROC
EXTERN boom_vulkan_frame_owner_status:PROC
EXTERN boom_vulkan_frame_owner_child_acquire:PROC
EXTERN boom_vulkan_frame_owner_child_release:PROC
EXTERN boom_vulkan_frame_owner_begin:PROC
EXTERN boom_vulkan_frame_owner_end:PROC
EXTERN boom_vulkan_frame_owner_abort:PROC
BS_FRAME MACRO fn, space, visibility:=<PRIVATE>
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
BS_RETURN MACRO fn, space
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
BS_ZERO MACRO off, bytes
 lea r10,[rsp+off]
 mov r11d,bytes/8
@@:
 mov QWORD PTR [r10],0
 add r10,8
 dec r11d
 jnz @B
ENDM
; Fixed private renderer dispatch offsets, unrelated to the opaque lower.
BF_CreateImage EQU 512
BF_DestroyImage EQU 520
BF_GetImageMemoryRequirements EQU 528
BF_AllocateMemory EQU 536
BF_FreeMemory EQU 544
BF_BindImageMemory EQU 552
BF_CreateImageView EQU 560
BF_DestroyImageView EQU 568
BF_CreateBuffer EQU 576
BF_DestroyBuffer EQU 584
BF_GetBufferMemoryRequirements EQU 592
BF_BindBufferMemory EQU 600
BF_MapMemory EQU 608
BF_UnmapMemory EQU 616
BF_CreateSampler EQU 624
BF_DestroySampler EQU 632
BF_CreateShaderModule EQU 640
BF_DestroyShaderModule EQU 648
BF_CreateDescriptorSetLayout EQU 656
BF_DestroyDescriptorSetLayout EQU 664
BF_CreateDescriptorPool EQU 672
BF_DestroyDescriptorPool EQU 680
BF_AllocateDescriptorSets EQU 688
BF_UpdateDescriptorSets EQU 696
BF_CreatePipelineLayout EQU 704
BF_DestroyPipelineLayout EQU 712
BF_CreateRenderPass EQU 720
BF_DestroyRenderPass EQU 728
BF_CreateGraphicsPipelines EQU 736
BF_DestroyPipeline EQU 744
BF_CreateFramebuffer EQU 752
BF_DestroyFramebuffer EQU 760
BF_CmdPipelineBarrier EQU 768
BF_CmdCopyBufferToImage EQU 776
BF_CmdClearColorImage EQU 784
BF_CmdBeginRenderPass EQU 792
BF_CmdEndRenderPass EQU 800
BF_CmdBindPipeline EQU 808
BF_CmdBindDescriptorSets EQU 816
BF_CmdBindVertexBuffers EQU 824
BF_CmdBindIndexBuffer EQU 832
BF_CmdSetViewport EQU 840
BF_CmdSetScissor EQU 848
BF_CmdDrawIndexed EQU 856
BF_CmdCopyImageToBuffer EQU 864

.const
bs_main BYTE 'main',0
bs_props_name BYTE 'vkGetPhysicalDeviceProperties',0
bs_format_name BYTE 'vkGetPhysicalDeviceFormatProperties',0
bs_n0 BYTE 'vkCreateImage',0
bs_n1 BYTE 'vkDestroyImage',0
bs_n2 BYTE 'vkGetImageMemoryRequirements',0
bs_n3 BYTE 'vkAllocateMemory',0
bs_n4 BYTE 'vkFreeMemory',0
bs_n5 BYTE 'vkBindImageMemory',0
bs_n6 BYTE 'vkCreateImageView',0
bs_n7 BYTE 'vkDestroyImageView',0
bs_n8 BYTE 'vkCreateBuffer',0
bs_n9 BYTE 'vkDestroyBuffer',0
bs_n10 BYTE 'vkGetBufferMemoryRequirements',0
bs_n11 BYTE 'vkBindBufferMemory',0
bs_n12 BYTE 'vkMapMemory',0
bs_n13 BYTE 'vkUnmapMemory',0
bs_n14 BYTE 'vkCreateSampler',0
bs_n15 BYTE 'vkDestroySampler',0
bs_n16 BYTE 'vkCreateShaderModule',0
bs_n17 BYTE 'vkDestroyShaderModule',0
bs_n18 BYTE 'vkCreateDescriptorSetLayout',0
bs_n19 BYTE 'vkDestroyDescriptorSetLayout',0
bs_n20 BYTE 'vkCreateDescriptorPool',0
bs_n21 BYTE 'vkDestroyDescriptorPool',0
bs_n22 BYTE 'vkAllocateDescriptorSets',0
bs_n23 BYTE 'vkUpdateDescriptorSets',0
bs_n24 BYTE 'vkCreatePipelineLayout',0
bs_n25 BYTE 'vkDestroyPipelineLayout',0
bs_n26 BYTE 'vkCreateRenderPass',0
bs_n27 BYTE 'vkDestroyRenderPass',0
bs_n28 BYTE 'vkCreateGraphicsPipelines',0
bs_n29 BYTE 'vkDestroyPipeline',0
bs_n30 BYTE 'vkCreateFramebuffer',0
bs_n31 BYTE 'vkDestroyFramebuffer',0
bs_n32 BYTE 'vkCmdPipelineBarrier',0
bs_n33 BYTE 'vkCmdCopyBufferToImage',0
bs_n34 BYTE 'vkCmdClearColorImage',0
bs_n35 BYTE 'vkCmdBeginRenderPass',0
bs_n36 BYTE 'vkCmdEndRenderPass',0
bs_n37 BYTE 'vkCmdBindPipeline',0
bs_n38 BYTE 'vkCmdBindDescriptorSets',0
bs_n39 BYTE 'vkCmdBindVertexBuffers',0
bs_n40 BYTE 'vkCmdBindIndexBuffer',0
bs_n41 BYTE 'vkCmdSetViewport',0
bs_n42 BYTE 'vkCmdSetScissor',0
bs_n43 BYTE 'vkCmdDrawIndexed',0
bs_n44 BYTE 'vkCmdCopyImageToBuffer',0
ALIGN 8
bs_names QWORD bs_n0,bs_n1,bs_n2,bs_n3,bs_n4,bs_n5,bs_n6,bs_n7,bs_n8,bs_n9
 QWORD bs_n10,bs_n11,bs_n12,bs_n13,bs_n14,bs_n15,bs_n16,bs_n17,bs_n18,bs_n19
 QWORD bs_n20,bs_n21,bs_n22,bs_n23,bs_n24,bs_n25,bs_n26,bs_n27,bs_n28,bs_n29
 QWORD bs_n30,bs_n31,bs_n32,bs_n33,bs_n34,bs_n35,bs_n36,bs_n37,bs_n38,bs_n39
 QWORD bs_n40,bs_n41,bs_n42,bs_n43,bs_n44
bs_float255 REAL4 255.0
; Immutable graphics state: original POSITION/stride12 and six-index triangles.
ALIGN 8
bs_vertex_binding DWORD 0,12,0
bs_vertex_attribute DWORD 0,0,106,0
ALIGN 8
bs_vertex_input DWORD 19,0
 QWORD 0
 DWORD 0,1
 QWORD bs_vertex_binding
 DWORD 1,0
 QWORD bs_vertex_attribute
bs_assembly DWORD 20,0
 QWORD 0
 DWORD 0,3,0,0
bs_viewport_state DWORD 22,0
 QWORD 0
 DWORD 0,1
 QWORD 0
 DWORD 1,0
 QWORD 0
bs_raster DWORD 23,0
 QWORD 0
 DWORD 0,0,0,0,0,0,0,0,0,0
 REAL4 1.0
 DWORD 0
bs_multisample DWORD 24,0
 QWORD 0
 DWORD 0,1,0,0
 QWORD 0
 DWORD 0,0
bs_depth_stencil DWORD 25,0
 QWORD 0
 DWORD 0,0,0,0,0,0
 DWORD 0,0,0,0,0,0,0
 DWORD 0,0,0,0,0,0,0
 REAL4 0.0,1.0
; 104-byte fixed state; no depth test/write,stencil or depth-bounds operation.
bs_color_attachment DWORD 0,1,0,0,1,0,0,7
bs_color_blend DWORD 26,0
 QWORD 0
 DWORD 0,0,0,1
 QWORD bs_color_attachment
 REAL4 0.0,0.0,0.0,0.0
bs_dynamic_values DWORD 0,1
ALIGN 8
bs_dynamic DWORD 27,0
 QWORD 0
 DWORD 0,2
 QWORD bs_dynamic_values
.code

bs_zero PROC PRIVATE
 xor eax,eax
 shr edx,3
bs_zero_loop:
 test edx,edx
 jz bs_zero_done
 mov [rcx],rax
 add rcx,8
 dec edx
 jmp bs_zero_loop
bs_zero_done:
 ret
bs_zero ENDP
bs_disjoint PROC PRIVATE
 mov r10,rcx
 add r10,rdx
 jc bs_disjoint_no
 mov r11,r8
 add r11,r9
 jc bs_disjoint_no
 cmp r10,r8
 jbe bs_disjoint_yes
 cmp rcx,r11
 jb bs_disjoint_no
bs_disjoint_yes:
 mov eax,1
 ret
bs_disjoint_no:
 xor eax,eax
 ret
bs_disjoint ENDP
bs_pool PROC PRIVATE
 xor eax,eax
 lea r10,boom_vulkan_blit_screen_pool
 cmp rcx,r10
 jne bs_pool_done
 cmp DWORD PTR [rcx],050534C42h
 jne bs_pool_done
 cmp DWORD PTR [rcx+4],1
 jne bs_pool_done
 cmp DWORD PTR [rcx+8],128
 jne bs_pool_done
 cmp DWORD PTR [rcx+12],1
 jne bs_pool_done
 cmp DWORD PTR [rcx+64],4
 jne bs_pool_done
 cmp DWORD PTR [rcx+68],12
 jne bs_pool_done
 cmp DWORD PTR [rcx+72],6
 jne bs_pool_done
 cmp DWORD PTR [rcx+76],0
 jne bs_pool_done
 cmp DWORD PTR [rcx+80],07Fh
 jne bs_pool_done
 cmp DWORD PTR [rcx+84],1
 jne bs_pool_done
 cmp DWORD PTR [rcx+88],37
 jne bs_pool_done
 cmp DWORD PTR [rcx+92],0
 jne bs_pool_done
 mov eax,1
bs_pool_done:
 ret
bs_pool ENDP
bs_header PROC PRIVATE
 xor eax,eax
 test rcx,rcx
 jz bs_header_done
 test cl,7
 jnz bs_header_done
 cmp DWORD PTR [rcx],031534C42h
 jne bs_header_done
 cmp DWORD PTR [rcx+4],1
 jne bs_header_done
 cmp DWORD PTR [rcx+8],4096
 jne bs_header_done
 cmp [rcx+48],rcx
 jne bs_header_done
 cmp DWORD PTR [rcx+12],1
 jb bs_header_done
 cmp DWORD PTR [rcx+12],5
 ja bs_header_done
 mov eax,1
bs_header_done:
 ret
bs_header ENDP
BS_FRAME bs_enter,32
 mov rbx,rcx
 call bs_header
 test eax,eax
 jz bs_enter_bad
 call GetCurrentThreadId
 cmp eax,[rbx+16]
 jne bs_enter_thread
 xor eax,eax
 mov edx,1
 lock cmpxchg DWORD PTR [rbx+20],edx
 jnz bs_enter_busy
 xor eax,eax
 jmp bs_enter_done
bs_enter_bad:
 mov eax,13
 jmp bs_enter_done
bs_enter_thread:
 mov eax,1444
 jmp bs_enter_done
bs_enter_busy:
 mov eax,170
bs_enter_done:
 BS_RETURN bs_enter,32

; R RCX -> public lower status atR1920; no opaque access of any kind.
BS_FRAME bs_current,32
 mov rbx,rcx
 mov rcx,[rbx+56]
 lea rdx,[rbx+1920]
 mov r8d,128
 call boom_vulkan_frame_owner_status
 test eax,eax
 jnz bs_current_done
 cmp DWORD PTR [rbx+1920],032514B56h
 jne bs_current_bad
 cmp DWORD PTR [rbx+1924],2
 jne bs_current_bad
 cmp DWORD PTR [rbx+1928],128
 jne bs_current_bad
 cmp QWORD PTR [rbx+72],0
 je bs_current_good
 ; An externally detached lower can retain its old generation until reopen;
 ; generation equality alone does not prove a borrowed device is still live.
 mov eax,[rbx+1932]
 cmp eax,2
 je bs_current_attached
 cmp eax,3
 je bs_current_attached
 cmp eax,5
 jne bs_current_bad
bs_current_attached:
 mov rax,[rbx+80]
 cmp [rbx+1984],rax
 jne bs_current_bad
 mov rax,[rbx+88]
 cmp [rbx+2032],rax
 jne bs_current_bad
bs_current_good:
 mov eax,[rbx+1956]
 or [rbx+44],eax
 xor eax,eax
 jmp bs_current_done
bs_current_bad:
 mov eax,13
bs_current_done:
 BS_RETURN bs_current,32
bs_vk_error PROC PRIVATE
 mov [rcx+32],edx
 mov eax,31
 cmp edx,2
 jne bs_vk_not_timeout
 mov eax,1460
bs_vk_not_timeout:
 cmp edx,-4
 jne bs_vk_not_lost
 mov DWORD PTR [rcx+44],1
bs_vk_not_lost:
 mov DWORD PTR [rcx+12],5
 cmp DWORD PTR [rcx+36],0
 jne bs_vk_done
 mov [rcx+36],eax
bs_vk_done:
 ret
bs_vk_error ENDP

; Snapshot copy,allowed bits -> memory index orFFFFFFFF. Only public memprops.
bs_memory PROC PRIVATE
 mov r9d,[rcx+1152]
 cmp r9d,32
 ja bs_memory_no
 xor eax,eax
bs_memory_loop:
 cmp eax,r9d
 jae bs_memory_no
 bt edx,eax
 jnc bs_memory_next
 mov r10d,[rcx+rax*8+1156]
 and r10d,r8d
 cmp r10d,r8d
 je bs_memory_done
bs_memory_next:
 inc eax
 jmp bs_memory_loop
bs_memory_no:
 mov eax,-1
bs_memory_done:
 ret
bs_memory ENDP

; R,size,usage,out{buffer,memory} ; host visible+coherent, no GPU queue work.
BS_FRAME bs_buffer,240
 mov rbx,rcx
 mov r12,rdx
 mov r13d,r8d
 mov r14,r9
 BS_ZERO 96,56
 mov DWORD PTR [rsp+96],12
 mov [rsp+120],r12
 mov [rsp+128],r13d
 mov rcx,[rbx+96]
 lea rdx,[rsp+96]
 xor r8d,r8d
 mov QWORD PTR [rsp+224],0
 lea r9,[rsp+224]
 call QWORD PTR [rbx+BF_CreateBuffer]
 test eax,eax
 jnz bs_buffer_done
 mov rax,[rsp+224]
 mov [r14],rax
 mov rcx,[rbx+96]
 mov rdx,[r14]
 lea r8,[rsp+160]
 call QWORD PTR [rbx+BF_GetBufferMemoryRequirements]
 mov rcx,rbx
 mov edx,[rsp+176]
 mov r8d,6
 call bs_memory
 cmp eax,-1
 je bs_buffer_unsupported
 mov esi,eax
 BS_ZERO 192,32
 mov DWORD PTR [rsp+192],5
 mov rax,[rsp+160]
 mov [rsp+208],rax
 mov [rsp+216],esi
 mov rcx,[rbx+96]
 lea rdx,[rsp+192]
 xor r8d,r8d
 mov QWORD PTR [rsp+224],0
 lea r9,[rsp+224]
 call QWORD PTR [rbx+BF_AllocateMemory]
 test eax,eax
 jnz bs_buffer_done
 mov rax,[rsp+224]
 mov [r14+8],rax
 mov rcx,[rbx+96]
 mov rdx,[r14]
 mov r8,[r14+8]
 xor r9d,r9d
 call QWORD PTR [rbx+BF_BindBufferMemory]
 jmp bs_buffer_done
bs_buffer_unsupported:
 mov eax,-8
bs_buffer_done:
 BS_RETURN bs_buffer,240

; R,image,format,outView -> VkResult. All handles originate in public lease.
BS_FRAME bs_view,144
 mov rbx,rcx
 mov r12,rdx
 mov r13d,r8d
 mov r14,r9
 BS_ZERO 48,80
 mov DWORD PTR [rsp+48],15
 mov [rsp+72],r12
 mov DWORD PTR [rsp+80],1
 mov [rsp+84],r13d
 mov DWORD PTR [rsp+104],1
 mov DWORD PTR [rsp+112],1
 mov DWORD PTR [rsp+120],1
 mov rcx,[rbx+96]
 lea rdx,[rsp+48]
 xor r8d,r8d
 mov QWORD PTR [rsp+128],0
 lea r9,[rsp+128]
 call QWORD PTR [rbx+BF_CreateImageView]
 test eax,eax
 jnz bs_view_done
 mov rdx,[rsp+128]
 mov [r14],rdx
bs_view_done:
 BS_RETURN bs_view,144

; R,Spec16{format,w,h,usage},out{image,memory,view} -> VkResult.
BS_FRAME bs_image,256
 mov rbx,rcx
 mov r12,rdx
 mov r13,r8
 BS_ZERO 48,88
 mov DWORD PTR [rsp+48],14
 mov DWORD PTR [rsp+68],1
 mov eax,[r12]
 mov [rsp+72],eax
 mov rax,[r12+4]
 mov [rsp+76],rax
 mov DWORD PTR [rsp+84],1
 mov DWORD PTR [rsp+88],1
 mov DWORD PTR [rsp+92],1
 mov DWORD PTR [rsp+96],1
 mov eax,[r12+12]
 mov [rsp+104],eax
 mov rcx,[rbx+96]
 lea rdx,[rsp+48]
 xor r8d,r8d
 mov QWORD PTR [rsp+224],0
 lea r9,[rsp+224]
 call QWORD PTR [rbx+BF_CreateImage]
 test eax,eax
 jnz bs_image_done
 mov rax,[rsp+224]
 mov [r13],rax
 mov rcx,[rbx+96]
 mov rdx,[r13]
 lea r8,[rsp+144]
 call QWORD PTR [rbx+BF_GetImageMemoryRequirements]
 mov rcx,rbx
 mov edx,[rsp+160]
 mov r8d,1
 call bs_memory
 cmp eax,-1
 je bs_image_unsupported
 mov esi,eax
 BS_ZERO 176,32
 mov DWORD PTR [rsp+176],5
 mov rax,[rsp+144]
 mov [rsp+192],rax
 mov [rsp+200],esi
 mov rcx,[rbx+96]
 lea rdx,[rsp+176]
 xor r8d,r8d
 mov QWORD PTR [rsp+224],0
 lea r9,[rsp+224]
 call QWORD PTR [rbx+BF_AllocateMemory]
 test eax,eax
 jnz bs_image_done
 mov rax,[rsp+224]
 mov [r13+8],rax
 mov rcx,[rbx+96]
 mov rdx,[r13]
 mov r8,[r13+8]
 xor r9d,r9d
 call QWORD PTR [rbx+BF_BindImageMemory]
 test eax,eax
 jnz bs_image_done
 mov rcx,rbx
 mov rdx,[r13]
 mov r8d,[r12]
 lea r9,[r13+16]
 call bs_view
 jmp bs_image_done
bs_image_unsupported:
 mov eax,-8
bs_image_done:
 BS_RETURN bs_image,256

; R,renderPass,view,packedW/H ; fifth arg*outFramebuffer.
BS_FRAME bs_framebuffer,128
 mov rbx,rcx
 mov r12,rdx
 mov r13,r8
 mov r14,r9
 mov r15,[rsp+224]
 BS_ZERO 48,64
 mov DWORD PTR [rsp+48],37
 mov [rsp+72],r12
 mov DWORD PTR [rsp+80],1
 lea rax,[rsp+112]
 mov [rsp+88],rax
 mov [rsp+112],r13
 mov [rsp+96],r14
 mov DWORD PTR [rsp+104],1
 mov rcx,[rbx+96]
 lea rdx,[rsp+48]
 xor r8d,r8d
 mov QWORD PTR [rsp+120],0
 lea r9,[rsp+120]
 call QWORD PTR [rbx+BF_CreateFramebuffer]
 test eax,eax
 jnz bs_framebuffer_done
 mov rdx,[rsp+120]
 mov [r15],rdx
bs_framebuffer_done:
 BS_RETURN bs_framebuffer,128

; R,format,out{renderpass,pipeline} -> VkResult. Original program,finite state.
BS_FRAME bs_pipeline,720
 mov rbx,rcx
 mov r12d,edx
 mov r13,r8
 BS_ZERO 96,64
 BS_ZERO 176,40
 BS_ZERO 240,72
 BS_ZERO 320,32
 mov DWORD PTR [rsp+96],38
 mov DWORD PTR [rsp+116],1
 lea rax,[rsp+176]
 mov [rsp+120],rax
 mov DWORD PTR [rsp+128],1
 lea rax,[rsp+240]
 mov [rsp+136],rax
 mov DWORD PTR [rsp+144],1
 lea rax,[rsp+320]
 mov [rsp+152],rax
 mov [rsp+180],r12d
 mov DWORD PTR [rsp+184],1
 mov DWORD PTR [rsp+196],2
 mov DWORD PTR [rsp+200],1
 mov DWORD PTR [rsp+204],2
 mov DWORD PTR [rsp+208],2
 mov DWORD PTR [rsp+224],0
 mov DWORD PTR [rsp+228],2
 mov DWORD PTR [rsp+264],1
 lea rax,[rsp+224]
 mov [rsp+272],rax
 mov DWORD PTR [rsp+320],-1
 mov DWORD PTR [rsp+324],0
 mov DWORD PTR [rsp+328],01400h
 mov DWORD PTR [rsp+332],0400h
 mov DWORD PTR [rsp+336],01100h
 mov DWORD PTR [rsp+340],0180h
 mov rcx,[rbx+96]
 lea rdx,[rsp+96]
 xor r8d,r8d
 mov QWORD PTR [rsp+640],0
 lea r9,[rsp+640]
 call QWORD PTR [rbx+BF_CreateRenderPass]
 test eax,eax
 jnz bs_pipeline_done
 mov rax,[rsp+640]
 mov [r13],rax
 BS_ZERO 368,144
 BS_ZERO 528,96
 mov DWORD PTR [rsp+368],28
 mov DWORD PTR [rsp+388],2
 lea rax,[rsp+528]
 mov [rsp+392],rax
 lea rax,bs_vertex_input
 mov [rsp+400],rax
 lea rax,bs_assembly
 mov [rsp+408],rax
 lea rax,bs_viewport_state
 mov [rsp+424],rax
 lea rax,bs_raster
 mov [rsp+432],rax
 lea rax,bs_multisample
 mov [rsp+440],rax
 lea rax,bs_depth_stencil
 mov [rsp+448],rax
 lea rax,bs_color_blend
 mov [rsp+456],rax
 lea rax,bs_dynamic
 mov [rsp+464],rax
 mov rax,[rbx+176]
 mov [rsp+472],rax
 mov rax,[r13]
 mov [rsp+480],rax
 mov DWORD PTR [rsp+504],-1
 mov DWORD PTR [rsp+528],18
 mov DWORD PTR [rsp+548],1
 mov rax,[rbx+136]
 mov [rsp+552],rax
 lea rax,bs_main
 mov [rsp+560],rax
 mov DWORD PTR [rsp+576],18
 mov DWORD PTR [rsp+596],16
 mov rax,[rbx+144]
 mov [rsp+600],rax
 lea rax,bs_main
 mov [rsp+608],rax
 mov rcx,[rbx+96]
 xor edx,edx
 mov r8d,1
 lea r9,[rsp+368]
 mov QWORD PTR [rsp+32],0
 ; Count1 pipeline creation has defined NULL-on-failure, not poison. Keep
 ; the output local too; only this component's successful pipeline is owned.
 mov QWORD PTR [rsp+648],0
 lea rax,[rsp+648]
 mov [rsp+40],rax
 call QWORD PTR [rbx+BF_CreateGraphicsPipelines]
 test eax,eax
 jnz bs_pipeline_done
 mov rdx,[rsp+648]
 mov [r13+8],rdx
bs_pipeline_done:
 BS_RETURN bs_pipeline,720

BS_FRAME bs_descriptors,352
 mov rbx,rcx
 BS_ZERO 64,32
 BS_ZERO 112,24
 mov DWORD PTR [rsp+64],32
 mov DWORD PTR [rsp+84],1
 lea rax,[rsp+112]
 mov [rsp+88],rax
 mov DWORD PTR [rsp+116],1
 mov DWORD PTR [rsp+120],1
 mov DWORD PTR [rsp+124],16
 mov rcx,[rbx+96]
 lea rdx,[rsp+64]
 xor r8d,r8d
 mov QWORD PTR [rsp+176],0
 lea r9,[rsp+176]
 call QWORD PTR [rbx+BF_CreateDescriptorSetLayout]
 test eax,eax
 jnz bs_descriptors_done
 mov rax,[rsp+176]
 mov [rbx+152],rax
 BS_ZERO 64,40
 mov DWORD PTR [rsp+64],33
 mov DWORD PTR [rsp+84],1
 mov DWORD PTR [rsp+88],1
 lea rax,[rsp+112]
 mov [rsp+96],rax
 mov DWORD PTR [rsp+112],1
 mov DWORD PTR [rsp+116],1
 mov rcx,[rbx+96]
 lea rdx,[rsp+64]
 xor r8d,r8d
 mov QWORD PTR [rsp+176],0
 lea r9,[rsp+176]
 call QWORD PTR [rbx+BF_CreateDescriptorPool]
 test eax,eax
 jnz bs_descriptors_done
 mov rax,[rsp+176]
 mov [rbx+160],rax
 BS_ZERO 64,40
 mov DWORD PTR [rsp+64],34
 mov rax,[rbx+160]
 mov [rsp+80],rax
 mov DWORD PTR [rsp+88],1
 lea rax,[rbx+152]
 mov [rsp+96],rax
 mov rcx,[rbx+96]
 lea rdx,[rsp+64]
 ; Descriptor allocation failure explicitly returns NULL for every entry.
 mov QWORD PTR [rsp+176],0
 lea r8,[rsp+176]
 call QWORD PTR [rbx+BF_AllocateDescriptorSets]
 test eax,eax
 jnz bs_descriptors_done
 mov rax,[rsp+176]
 mov [rbx+168],rax
 BS_ZERO 64,64
 BS_ZERO 144,24
 mov DWORD PTR [rsp+64],35
 mov rax,[rbx+168]
 mov [rsp+80],rax
 mov DWORD PTR [rsp+96],1
 mov DWORD PTR [rsp+100],1
 lea rax,[rsp+144]
 mov [rsp+104],rax
 mov rax,[rbx+128]
 mov [rsp+144],rax
 mov rax,[rbx+120]
 mov [rsp+152],rax
 mov DWORD PTR [rsp+160],5
 mov rcx,[rbx+96]
 mov edx,1
 lea r8,[rsp+64]
 xor r9d,r9d
 mov QWORD PTR [rsp+32],0
 call QWORD PTR [rbx+BF_UpdateDescriptorSets]
 BS_ZERO 64,48
 mov DWORD PTR [rsp+64],30
 mov DWORD PTR [rsp+84],1
 lea rax,[rbx+152]
 mov [rsp+88],rax
 mov rcx,[rbx+96]
 lea rdx,[rsp+64]
 xor r8d,r8d
 mov QWORD PTR [rsp+176],0
 lea r9,[rsp+176]
 call QWORD PTR [rbx+BF_CreatePipelineLayout]
 test eax,eax
 jnz bs_descriptors_done
 mov rdx,[rsp+176]
 mov [rbx+176],rdx
bs_descriptors_done:
 BS_RETURN bs_descriptors,352

; Actual public physical properties verify image/framebuffer/negative viewport
; dimensions and float bounds. Header offsets are pinned x64 Vulkan properties.
BS_FRAME bs_limits,944
 mov rbx,rcx
 mov rcx,[rbx+1056]
 lea rdx,bs_props_name
 call QWORD PTR [rbx+1088]
 test rax,rax
 jz bs_limits_no
 mov r12,rax
 mov rcx,[rbx+1064]
 lea rdx,[rsp+80]
 call r12
 cmp DWORD PTR [rsp+80],0402000h
 jb bs_limits_no
 mov ecx,[rsp+380]
 cmp [rbx+336],ecx
 ja bs_limits_no
 cmp [rbx+340],ecx
 ja bs_limits_no
 cmp [rbx+328],ecx
 ja bs_limits_no
 cmp [rbx+332],ecx
 ja bs_limits_no
 mov ecx,[rsp+740]
 cmp [rbx+328],ecx
 ja bs_limits_no
 cmp [rbx+1108],ecx
 ja bs_limits_no
 mov ecx,[rsp+744]
 cmp [rbx+332],ecx
 ja bs_limits_no
 cmp [rbx+1112],ecx
 ja bs_limits_no
 mov ecx,[rsp+656]
 cmp [rbx+328],ecx
 ja bs_limits_no
 cmp [rbx+1108],ecx
 ja bs_limits_no
 mov ecx,[rsp+660]
 cmp [rbx+332],ecx
 ja bs_limits_no
 cmp [rbx+1112],ecx
 ja bs_limits_no
 ; viewport origin=(0,H), width=W,height=-H -> both endpoints0..max(W,H).
 xorps xmm0,xmm0
 ucomiss xmm0,DWORD PTR [rsp+664]
 jp bs_limits_no
 jb bs_limits_no
 mov eax,[rbx+328]
 cmp eax,[rbx+332]
 jae bs_limits_dim0
 mov eax,[rbx+332]
bs_limits_dim0:
 cmp eax,[rbx+1108]
 jae bs_limits_dim1
 mov eax,[rbx+1108]
bs_limits_dim1:
 cmp eax,[rbx+1112]
 jae bs_limits_check_float
 mov eax,[rbx+1112]
bs_limits_check_float:
 cvtsi2ss xmm0,eax
 ucomiss xmm0,DWORD PTR [rsp+668]
 jp bs_limits_no
 ja bs_limits_no
 mov rcx,[rbx+1056]
 lea rdx,bs_format_name
 call QWORD PTR [rbx+1088]
 test rax,rax
 jz bs_limits_no
 mov r12,rax
 mov rcx,[rbx+1064]
 mov edx,37
 lea r8,[rsp+48]
 call r12
 mov eax,[rsp+52]
 and eax,0C081h
 cmp eax,0C081h
 jne bs_limits_no
 mov eax,1
 jmp bs_limits_done
bs_limits_no:
 xor eax,eax
bs_limits_done:
 BS_RETURN bs_limits,944

PUBLIC boom_vulkan_blit_screen_init
BS_FRAME boom_vulkan_blit_screen_init,32,PUBLIC
 mov rbx,rcx
 mov r12,rdx
 mov r13,r8
 mov eax,87
 test rbx,rbx
 jz bs_init_done
 test bl,7
 jnz bs_init_done
 test r12,r12
 jz bs_init_done
 test r12b,7
 jnz bs_init_done
 mov rcx,rbx
 mov edx,4096
 mov r8,r12
 mov r9d,2048
 call bs_disjoint
 test eax,eax
 jz bs_init_args
 mov rcx,r13
 call bs_pool
 test eax,eax
 jz bs_init_bad
 xor esi,esi
bs_init_check:
 cmp QWORD PTR [rbx+rsi*8],0
 jne bs_init_state
 inc esi
 cmp esi,512
 jb bs_init_check
 call GetCurrentThreadId
 mov DWORD PTR [rbx],031534C42h
 mov DWORD PTR [rbx+4],1
 mov DWORD PTR [rbx+8],4096
 mov DWORD PTR [rbx+12],1
 mov [rbx+16],eax
 mov [rbx+48],rbx
 mov [rbx+56],r12
 mov [rbx+64],r13
 xor eax,eax
 jmp bs_init_done
bs_init_args:
 mov eax,87
 jmp bs_init_done
bs_init_bad:
 mov eax,13
 jmp bs_init_done
bs_init_state:
 mov eax,5023
bs_init_done:
 BS_RETURN boom_vulkan_blit_screen_init,32

PUBLIC boom_vulkan_blit_screen_open
BS_FRAME boom_vulkan_blit_screen_open,320,PUBLIC
 mov rbx,rcx
 mov r12,rdx
 call bs_enter
 test eax,eax
 jnz bs_open_done
 cmp DWORD PTR [rbx+12],1
 je bs_open_check
 cmp DWORD PTR [rbx+12],4
 jne bs_open_state
bs_open_check:
 mov DWORD PTR [rbx+28],1
 mov rcx,[rbx+64]
 call bs_pool
 test eax,eax
 jz bs_open_bad
 test r12,r12
 jz bs_open_args
 test r12b,7
 jnz bs_open_args
 mov rcx,r12
 mov edx,64
 mov r8,rbx
 mov r9d,4096
 call bs_disjoint
 test eax,eax
 jz bs_open_args
 cmp DWORD PTR [r12],031434242h
 jne bs_open_args
 cmp DWORD PTR [r12+4],1
 jne bs_open_args
 cmp DWORD PTR [r12+8],64
 jne bs_open_args
 cmp DWORD PTR [r12+12],0
 jne bs_open_args
 cmp DWORD PTR [r12+48],07Fh
 jne bs_open_unsupported
 cmp DWORD PTR [r12+52],1
 jne bs_open_unsupported
 cmp QWORD PTR [r12+56],0
 jne bs_open_args
 xor esi,esi
bs_open_dims:
 mov eax,[r12+rsi*4+16]
 dec eax
 cmp eax,4095
 ja bs_open_args
 inc esi
 cmp esi,4
 jb bs_open_dims
 mov eax,[r12+16]
 mov edx,[r12+20]
 imul rax,rdx
 shl rax,2
 cmp [r12+40],rax
 jne bs_open_args
 mov [rsp+64],rax
 mov rcx,[r12+32]
 test rcx,rcx
 jz bs_open_args
 mov rdx,rax
 mov r8,rbx
 mov r9d,4096
 call bs_disjoint
 test eax,eax
 jz bs_open_args
 mov rcx,[r12+32]
 mov rdx,[rsp+64]
 mov r8,[rbx+56]
 mov r9d,2048
 call bs_disjoint
 test eax,eax
 jz bs_open_args
 mov rax,[r12+24]
 mov [rbx+328],rax
 mov rax,[r12+16]
 mov [rbx+336],rax
 mov eax,[r12+24]
 mov edx,[r12+28]
 imul eax,edx
 shl eax,2
 mov [rbx+344],eax
 mov rax,[r12+32]
 mov [rsp+72],rax
 mov rcx,[rbx+56]
 lea rdx,[rbx+1024]
 mov r8d,768
 call boom_vulkan_frame_owner_child_acquire
 test eax,eax
 jnz bs_open_leave
 mov rax,[rbx+1048]
 mov [rbx+72],rax
 mov rax,[rbx+1128]
 mov [rbx+80],rax
 mov rax,[rbx+1136]
 mov [rbx+88],rax
 mov rax,[rbx+1072]
 mov [rbx+96],rax
 ; New child/session admission, before any later resource failure: synchronize
 ; this device's loss state; retain lifetime first/cleanup history separately.
 mov rcx,rbx
 call bs_current
 test eax,eax
 jnz bs_open_owned_error
 mov eax,[rbx+1956]
 mov [rbx+44],eax
 mov eax,[rbx+1944]
 mov [rbx+32],eax
 mov DWORD PTR [rbx+368],0
 cmp DWORD PTR [rbx+1100],37
 je bs_open_format_ok
 cmp DWORD PTR [rbx+1100],44
 jne bs_open_unsupported_owned
bs_open_format_ok:
 mov DWORD PTR [rbx+28],2
 xor esi,esi
bs_open_functions:
 mov rcx,[rbx+96]
 lea rax,bs_names
 mov rdx,[rax+rsi*8]
 call QWORD PTR [rbx+1080]
 test rax,rax
 jz bs_open_unsupported_owned
 mov [rbx+rsi*8+512],rax
 inc esi
 cmp esi,45
 jb bs_open_functions
 mov rcx,rbx
 call bs_limits
 test eax,eax
 jz bs_open_unsupported_owned
 mov DWORD PTR [rbx+28],3
 mov DWORD PTR [rsp+96],37
 mov rax,[rbx+336]
 mov [rsp+100],rax
 mov DWORD PTR [rsp+108],6
 mov rcx,rbx
 lea rdx,[rsp+96]
 lea r8,[rbx+104]
 call bs_image
 test eax,eax
 jnz bs_open_vk
 mov rax,[rbx+328]
 mov [rsp+100],rax
 mov DWORD PTR [rsp+108],013h
 mov rcx,rbx
 lea rdx,[rsp+96]
 lea r8,[rbx+216]
 call bs_image
 test eax,eax
 jnz bs_open_vk
 mov DWORD PTR [rbx+28],4
 mov rcx,rbx
 mov rdx,[rsp+64]
 add rdx,64
 mov r8d,0C1h
 lea r9,[rbx+248]
 call bs_buffer
 test eax,eax
 jnz bs_open_vk
 mov rcx,rbx
 mov edx,[rbx+344]
 mov r8d,2
 lea r9,[rbx+272]
 call bs_buffer
 test eax,eax
 jnz bs_open_vk
 mov rcx,[rbx+96]
 mov rdx,[rbx+256]
 xor r8d,r8d
 mov r9,[rsp+64]
 add r9,64
 mov QWORD PTR [rsp+32],0
 mov QWORD PTR [rsp+288],0
 lea rax,[rsp+288]
 mov [rsp+40],rax
 call QWORD PTR [rbx+BF_MapMemory]
 test eax,eax
 jnz bs_open_vk
 mov rax,[rsp+288]
 mov [rbx+264],rax
 mov r14,[rbx+64]
 mov rsi,[r14+48]
 mov rdi,[rbx+264]
 mov ecx,48
 rep movsb
 mov rsi,[r14+56]
 mov rdi,[rbx+264]
 add rdi,48
 mov ecx,12
 rep movsb
 mov rsi,[rsp+72]
 mov rdi,[rbx+264]
 add rdi,64
 mov rcx,[rsp+64]
 rep movsb
 mov rcx,[rbx+96]
 mov rdx,[rbx+256]
 call QWORD PTR [rbx+BF_UnmapMemory]
 mov QWORD PTR [rbx+264],0
 mov DWORD PTR [rbx+28],5
 BS_ZERO 112,80
 mov DWORD PTR [rsp+112],31
 mov DWORD PTR [rsp+144],2
 mov DWORD PTR [rsp+148],2
 mov DWORD PTR [rsp+152],2
 mov DWORD PTR [rsp+164],03F800000h
 mov rcx,[rbx+96]
 lea rdx,[rsp+112]
 xor r8d,r8d
 mov QWORD PTR [rsp+288],0
 lea r9,[rsp+288]
 call QWORD PTR [rbx+BF_CreateSampler]
 test eax,eax
 jnz bs_open_vk
 mov rax,[rsp+288]
 mov [rbx+128],rax
 xor esi,esi
bs_open_shaders:
 BS_ZERO 112,40
 mov DWORD PTR [rsp+112],16
 mov eax,esi
 shl eax,4
 mov r14,[rbx+64]
 mov rdx,[r14+rax+24]
 mov [rsp+136],rdx
 mov rdx,[r14+rax+16]
 mov [rsp+144],rdx
 mov rcx,[rbx+96]
 lea rdx,[rsp+112]
 xor r8d,r8d
 mov QWORD PTR [rsp+288],0
 lea r9,[rsp+288]
 call QWORD PTR [rbx+BF_CreateShaderModule]
 test eax,eax
 jnz bs_open_vk
 mov rax,[rsp+288]
 mov [rbx+rsi*8+136],rax
 inc esi
 cmp esi,2
 jb bs_open_shaders
 mov rcx,rbx
 call bs_descriptors
 test eax,eax
 jnz bs_open_vk
 mov DWORD PTR [rbx+28],6
 mov rcx,rbx
 mov edx,[rbx+1100]
 lea r8,[rbx+184]
 call bs_pipeline
 test eax,eax
 jnz bs_open_vk
 mov rcx,rbx
 mov edx,37
 lea r8,[rbx+200]
 call bs_pipeline
 test eax,eax
 jnz bs_open_vk
 mov rcx,rbx
 mov rdx,[rbx+200]
 mov r8,[rbx+232]
 mov r9,[rbx+328]
 lea rax,[rbx+240]
 mov [rsp+32],rax
 call bs_framebuffer
 test eax,eax
 jnz bs_open_vk
 mov DWORD PTR [rbx+348],0
 mov DWORD PTR [rbx+352],0
 mov DWORD PTR [rbx+356],0
 mov DWORD PTR [rbx+360],0
 mov DWORD PTR [rbx+364],0
 mov DWORD PTR [rbx+376],0
 mov DWORD PTR [rbx+12],2
 xor eax,eax
 jmp bs_open_leave
bs_open_vk:
 mov edx,eax
 mov rcx,rbx
 call bs_vk_error
 jmp bs_open_leave
bs_open_unsupported_owned:
 mov DWORD PTR [rbx+12],5
bs_open_unsupported:
 mov eax,50
 jmp bs_open_leave
bs_open_owned_error:
 mov DWORD PTR [rbx+12],5
 jmp bs_open_leave
bs_open_bad:
 mov eax,13
 jmp bs_open_leave
bs_open_args:
 mov eax,87
 jmp bs_open_leave
bs_open_state:
 mov eax,5023
bs_open_leave:
 mov [rbx+24],eax
 mov DWORD PTR [rbx+20],0
bs_open_done:
 BS_RETURN boom_vulkan_blit_screen_open,320

; R,image,oldLayout,newLayout. Native image references only, same queue family.
; The explicit transfer-write -> color-read/write dependency makes CLEAR
; contents (including destination alpha) available to the LOAD draw.
BS_FRAME bs_barrier,208
 mov rbx,rcx
 mov r12,rdx
 mov r13d,r8d
 mov r14d,r9d
 BS_ZERO 112,72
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
 test r13d,r13d
 jz bs_bar_src_done
 mov edx,0400h
 mov DWORD PTR [rsp+128],0100h
 cmp r13d,2
 je bs_bar_src_done
 mov edx,080h
 mov DWORD PTR [rsp+128],020h
 cmp r13d,5
 je bs_bar_src_done
 mov edx,01000h
 mov DWORD PTR [rsp+128],0800h
 cmp r13d,6
 je bs_bar_src_done
 mov DWORD PTR [rsp+128],01000h
bs_bar_src_done:
 mov r8d,0400h
 mov DWORD PTR [rsp+132],0180h
 cmp r14d,2
 je bs_bar_dest_done
 mov r8d,080h
 mov DWORD PTR [rsp+132],020h
 cmp r14d,5
 je bs_bar_dest_done
 mov r8d,01000h
 mov DWORD PTR [rsp+132],0800h
 cmp r14d,6
 je bs_bar_dest_done
 mov DWORD PTR [rsp+132],01000h
bs_bar_dest_done:
 mov rcx,[rbx+1832]
 xor r9d,r9d
 mov QWORD PTR [rsp+32],0
 mov QWORD PTR [rsp+40],0
 mov QWORD PTR [rsp+48],0
 mov QWORD PTR [rsp+56],0
 mov QWORD PTR [rsp+64],1
 lea rax,[rsp+112]
 mov [rsp+72],rax
 call QWORD PTR [rbx+BF_CmdPipelineBarrier]
 BS_RETURN bs_barrier,208

BS_FRAME bs_host_upload_barrier,192
 mov rbx,rcx
 BS_ZERO 112,56
 mov DWORD PTR [rsp+112],44
 mov DWORD PTR [rsp+128],04000h
 mov DWORD PTR [rsp+132],0806h
 mov DWORD PTR [rsp+136],-1
 mov DWORD PTR [rsp+140],-1
 mov rax,[rbx+248]
 mov [rsp+144],rax
 mov QWORD PTR [rsp+160],-1
 mov rcx,[rbx+1832]
 mov edx,04000h
 mov r8d,01004h
 xor r9d,r9d
 mov QWORD PTR [rsp+32],0
 mov QWORD PTR [rsp+40],0
 mov QWORD PTR [rsp+48],1
 lea rax,[rsp+112]
 mov [rsp+56],rax
 mov QWORD PTR [rsp+64],0
 mov QWORD PTR [rsp+72],0
 call QWORD PTR [rbx+BF_CmdPipelineBarrier]
 BS_RETURN bs_host_upload_barrier,192

BS_FRAME bs_clear_image,112
 mov rbx,rcx
 mov r12,rdx
 mov esi,[rbx+372]
 xor edi,edi
bs_clear_color:
 mov eax,esi
 and eax,255
 cvtsi2ss xmm0,eax
 divss xmm0,DWORD PTR bs_float255
 movss DWORD PTR [rsp+rdi*4+64],xmm0
 shr esi,8
 inc edi
 cmp edi,4
 jb bs_clear_color
 mov DWORD PTR [rsp+80],1
 mov DWORD PTR [rsp+84],0
 mov DWORD PTR [rsp+88],1
 mov DWORD PTR [rsp+92],0
 mov DWORD PTR [rsp+96],1
 mov rcx,[rbx+1832]
 mov rdx,r12
 mov r8d,7
 lea r9,[rsp+64]
 mov QWORD PTR [rsp+32],1
 lea rax,[rsp+80]
 mov [rsp+40],rax
 call QWORD PTR [rbx+BF_CmdClearColorImage]
 BS_RETURN bs_clear_image,112

; R,renderPass,framebuffer,pipeline,packedW/H -> records only; no submit.
BS_FRAME bs_draw_target,224
 mov rbx,rcx
 mov r12,rdx
 mov r13,r8
 mov r14,r9
 mov r15,[rsp+320]
 BS_ZERO 96,64
 mov DWORD PTR [rsp+96],43
 mov [rsp+112],r12
 mov [rsp+120],r13
 mov [rsp+136],r15
 mov rcx,[rbx+1832]
 lea rdx,[rsp+96]
 xor r8d,r8d
 call QWORD PTR [rbx+BF_CmdBeginRenderPass]
 mov DWORD PTR [rsp+160],0
 mov eax,r15d
 cvtsi2ss xmm0,eax
 movss DWORD PTR [rsp+168],xmm0
 mov rax,r15
 shr rax,32
 cvtsi2ss xmm0,eax
 movss DWORD PTR [rsp+164],xmm0
 movd eax,xmm0
 or eax,080000000h
 mov [rsp+172],eax
 mov DWORD PTR [rsp+176],0
 mov DWORD PTR [rsp+180],03F800000h
 mov rcx,[rbx+1832]
 xor edx,edx
 mov r8d,1
 lea r9,[rsp+160]
 call QWORD PTR [rbx+BF_CmdSetViewport]
 mov QWORD PTR [rsp+192],0
 mov [rsp+200],r15
 mov rcx,[rbx+1832]
 xor edx,edx
 mov r8d,1
 lea r9,[rsp+192]
 call QWORD PTR [rbx+BF_CmdSetScissor]
 mov rcx,[rbx+1832]
 xor edx,edx
 mov r8,r14
 call QWORD PTR [rbx+BF_CmdBindPipeline]
 mov rcx,[rbx+1832]
 xor edx,edx
 mov r8,[rbx+176]
 xor r9d,r9d
 mov QWORD PTR [rsp+32],1
 lea rax,[rbx+168]
 mov [rsp+40],rax
 mov QWORD PTR [rsp+48],0
 mov QWORD PTR [rsp+56],0
 call QWORD PTR [rbx+BF_CmdBindDescriptorSets]
 mov rcx,[rbx+1832]
 xor edx,edx
 mov r8d,1
 lea r9,[rbx+248]
 mov QWORD PTR [rsp+80],0
 lea rax,[rsp+80]
 mov [rsp+32],rax
 call QWORD PTR [rbx+BF_CmdBindVertexBuffers]
 mov rcx,[rbx+1832]
 mov rdx,[rbx+248]
 mov r8d,48
 xor r9d,r9d
 call QWORD PTR [rbx+BF_CmdBindIndexBuffer]
 mov rcx,[rbx+1832]
 mov edx,6
 mov r8d,1
 xor r9d,r9d
 mov QWORD PTR [rsp+32],0
 mov QWORD PTR [rsp+40],0
 call QWORD PTR [rbx+BF_CmdDrawIndexed]
 mov rcx,[rbx+1832]
 call QWORD PTR [rbx+BF_CmdEndRenderPass]
 BS_RETURN bs_draw_target,224

BS_FRAME bs_record,240
 mov rbx,rcx
 mov DWORD PTR [rbx+28],12
 ; Create transient swapchain view/framebuffer before any renderer recording.
 mov rcx,rbx
 mov rdx,[rbx+1840]
 mov r8d,[rbx+1852]
 lea r9,[rbx+296]
 call bs_view
 test eax,eax
 jnz bs_record_done
 mov rcx,rbx
 mov rdx,[rbx+184]
 mov r8,[rbx+296]
 mov r9,[rbx+1856]
 lea rax,[rbx+304]
 mov [rsp+32],rax
 call bs_framebuffer
 test eax,eax
 jnz bs_record_done
 mov rcx,rbx
 call bs_host_upload_barrier
 cmp DWORD PTR [rbx+348],5
 je bs_record_targets
 mov rcx,rbx
 mov rdx,[rbx+104]
 xor r8d,r8d
 mov r9d,7
 call bs_barrier
 BS_ZERO 96,56
 mov QWORD PTR [rsp+96],64
 mov DWORD PTR [rsp+112],1
 mov DWORD PTR [rsp+124],1
 mov rax,[rbx+336]
 mov [rsp+140],rax
 mov DWORD PTR [rsp+148],1
 mov rcx,[rbx+1832]
 mov rdx,[rbx+248]
 mov r8,[rbx+104]
 mov r9d,7
 mov QWORD PTR [rsp+32],1
 lea rax,[rsp+96]
 mov [rsp+40],rax
 call QWORD PTR [rbx+BF_CmdCopyBufferToImage]
 mov rcx,rbx
 mov rdx,[rbx+104]
 mov r8d,7
 mov r9d,5
 call bs_barrier
bs_record_targets:
 ; Destination initialization is EXPLICIT finite caller state, not an
 ; undocumented clear of an arbitrary original framebuffer. LOAD preserves
 ; its known alpha; color mask7 excludes shader texture alpha writes.
 mov rcx,rbx
 mov rdx,[rbx+216]
 mov r8d,[rbx+352]
 mov r9d,7
 call bs_barrier
 mov rcx,rbx
 mov rdx,[rbx+216]
 call bs_clear_image
 mov rcx,rbx
 mov rdx,[rbx+216]
 mov r8d,7
 mov r9d,2
 call bs_barrier
 mov rcx,rbx
 mov rdx,[rbx+200]
 mov r8,[rbx+240]
 mov r9,[rbx+208]
 mov rax,[rbx+328]
 mov [rsp+32],rax
 call bs_draw_target
 mov rcx,rbx
 mov rdx,[rbx+1840]
 mov r8d,2
 mov r9d,7
 call bs_barrier
 mov rcx,rbx
 mov rdx,[rbx+1840]
 call bs_clear_image
 mov rcx,rbx
 mov rdx,[rbx+1840]
 mov r8d,7
 mov r9d,2
 call bs_barrier
 mov rcx,rbx
 mov rdx,[rbx+184]
 mov r8,[rbx+304]
 mov r9,[rbx+192]
 mov rax,[rbx+1856]
 mov [rsp+32],rax
 call bs_draw_target
 ; Read back ONLY the owned0x13 target. Swap0x12 is never a transfer source.
 mov rcx,rbx
 mov rdx,[rbx+216]
 mov r8d,2
 mov r9d,6
 call bs_barrier
 BS_ZERO 96,56
 mov DWORD PTR [rsp+112],1
 mov DWORD PTR [rsp+124],1
 mov rax,[rbx+328]
 mov [rsp+140],rax
 mov DWORD PTR [rsp+148],1
 mov rcx,[rbx+1832]
 mov rdx,[rbx+216]
 mov r8d,6
 mov r9,[rbx+272]
 mov QWORD PTR [rsp+32],1
 lea rax,[rsp+96]
 mov [rsp+40],rax
 call QWORD PTR [rbx+BF_CmdCopyImageToBuffer]
 mov rcx,rbx
 mov rdx,[rbx+216]
 mov r8d,6
 mov r9d,2
 call bs_barrier
 BS_ZERO 112,56
 mov DWORD PTR [rsp+112],44
 mov DWORD PTR [rsp+128],01000h
 mov DWORD PTR [rsp+132],02000h
 mov DWORD PTR [rsp+136],-1
 mov DWORD PTR [rsp+140],-1
 mov rax,[rbx+272]
 mov [rsp+144],rax
 mov eax,[rbx+344]
 mov [rsp+160],rax
 mov rcx,[rbx+1832]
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
 call QWORD PTR [rbx+BF_CmdPipelineBarrier]
 xor eax,eax
bs_record_done:
 BS_RETURN bs_record,240

BS_FRAME bs_transient_close,32
 mov rbx,rcx
 mov rdx,[rbx+304]
 test rdx,rdx
 jz bs_transient_view
 mov rcx,[rbx+96]
 xor r8d,r8d
 call QWORD PTR [rbx+BF_DestroyFramebuffer]
 mov QWORD PTR [rbx+304],0
bs_transient_view:
 mov rdx,[rbx+296]
 test rdx,rdx
 jz bs_transient_done
 mov rcx,[rbx+96]
 xor r8d,r8d
 call QWORD PTR [rbx+BF_DestroyImageView]
 mov QWORD PTR [rbx+296],0
bs_transient_done:
 xor eax,eax
 BS_RETURN bs_transient_close,32

; Validate the EXACT pending lower child/frame before consuming it or trusting
; its phase. An external stale-token consumer cannot lend a newer frame's
; submission evidence to this renderer. Keep resources until same-epoch public
; quiescence permits close; no automatic layout or pixel publication on stale.
BS_FRAME bs_pending,32
 mov rbx,rcx
 call bs_current
 test eax,eax
 jnz bs_pending_done
 cmp DWORD PTR [rbx+368],0
 jne bs_pending_stale
 mov rax,[rbx+72]
 cmp [rbx+1992],rax
 jne bs_pending_stale
 mov rax,[rbx+312]
 test rax,rax
 jz bs_pending_stale
 cmp [rbx+2000],rax
 jne bs_pending_stale
 mov eax,[rbx+1964]
 cmp eax,4
 je bs_pending_graphics
 cmp eax,5
 je bs_pending_graphics
 cmp eax,6
 je bs_pending_graphics
 cmp eax,8
 jne bs_pending_result
bs_pending_graphics:
 ; A submitted lower command buffer proves this renderer's layouts only if
 ; its complete record succeeded. External submission after a failed begin /
 ; resource setup is a different, unknown recording even with the same token.
 cmp DWORD PTR [rbx+360],2
 jne bs_pending_stale
 mov DWORD PTR [rbx+364],1
bs_pending_result:
 xor eax,eax
 jmp bs_pending_done
bs_pending_stale:
 mov DWORD PTR [rbx+368],1
 mov DWORD PTR [rbx+12],5
 mov DWORD PTR [rbx+376],0
 mov eax,13
bs_pending_done:
 BS_RETURN bs_pending,32

; Settled actual end/abort only. EDX1 publishes completed draw/readback,0 abort.
BS_FRAME bs_settled,32
 mov rbx,rcx
 mov r12d,edx
 cmp DWORD PTR [rbx+364],1
 jne bs_settled_no_graphics
 cmp DWORD PTR [rbx+44],0
 jne bs_settled_no_graphics
 mov DWORD PTR [rbx+348],5
 mov DWORD PTR [rbx+352],2
bs_settled_no_graphics:
 mov rcx,rbx
 call bs_transient_close
 mov DWORD PTR [rbx+356],0
 mov DWORD PTR [rbx+360],0
 mov DWORD PTR [rbx+364],0
 mov QWORD PTR [rbx+312],0
 mov DWORD PTR [rbx+376],0
 mov DWORD PTR [rbx+12],2
 test r12d,r12d
 jz bs_settled_state
 mov DWORD PTR [rbx+376],1
 inc QWORD PTR [rbx+384]
bs_settled_state:
 cmp DWORD PTR [rbx+44],0
 jne bs_settled_retired
 cmp DWORD PTR [rbx+1972],0
 je bs_settled_done
bs_settled_retired:
 mov DWORD PTR [rbx+12],5
bs_settled_done:
 xor eax,eax
 BS_RETURN bs_settled,32

BS_FRAME bs_end,32
 mov rbx,rcx
 mov rcx,rbx
 call bs_pending
 test eax,eax
 jnz bs_end_done
 mov rcx,[rbx+56]
 mov rdx,[rbx+312]
 call boom_vulkan_frame_owner_end
 mov r12d,eax
 mov rcx,rbx
 call bs_current
 test eax,eax
 jnz bs_end_done
 mov eax,[rbx+1944]
 mov [rbx+32],eax
 test r12d,r12d
 jnz bs_end_error
 mov DWORD PTR [rbx+364],1
 mov rcx,rbx
 mov edx,1
 call bs_settled
 jmp bs_end_done
bs_end_error:
 mov rcx,rbx
 call bs_pending
 test eax,eax
 jnz bs_end_done
 mov DWORD PTR [rbx+12],5
 mov eax,r12d
bs_end_done:
 BS_RETURN bs_end,32

BS_FRAME bs_begin_record,32
 mov rbx,rcx
 mov rcx,[rbx+56]
 mov rdx,[rbx+72]
 lea r8,[rbx+1792]
 mov r9d,128
 call boom_vulkan_frame_owner_begin
 mov r12d,eax
 mov rcx,rbx
 call bs_current
 test eax,eax
 jnz bs_br_done
 mov eax,[rbx+1944]
 mov [rbx+32],eax
 test r12d,r12d
 jz bs_br_frame
 mov rax,[rbx+72]
 cmp [rbx+1992],rax
 jne bs_br_no_frame
 mov rax,[rbx+2000]
 test rax,rax
 jz bs_br_no_frame
 mov [rbx+312],rax
 mov DWORD PTR [rbx+356],1
 mov DWORD PTR [rbx+360],1
 mov DWORD PTR [rbx+12],5
 jmp bs_br_error
bs_br_no_frame:
 mov DWORD PTR [rbx+356],0
 mov DWORD PTR [rbx+360],0
 mov DWORD PTR [rbx+12],2
 cmp DWORD PTR [rbx+1972],0
 je bs_br_error
 mov DWORD PTR [rbx+12],5
bs_br_error:
 mov eax,r12d
 jmp bs_br_done
bs_br_frame:
 mov rax,[rbx+1816]
 mov [rbx+312],rax
 mov DWORD PTR [rbx+356],1
 mov DWORD PTR [rbx+360],3
 mov DWORD PTR [rbx+364],0
 mov DWORD PTR [rbx+12],3
 mov rcx,rbx
 call bs_record
 test eax,eax
 jnz bs_br_vk
 mov DWORD PTR [rbx+360],2
 mov rcx,rbx
 call bs_end
 jmp bs_br_done
bs_br_vk:
 mov edx,eax
 mov rcx,rbx
 call bs_vk_error
bs_br_done:
 BS_RETURN bs_begin_record,32

PUBLIC boom_vulkan_blit_screen_draw
BS_FRAME boom_vulkan_blit_screen_draw,32,PUBLIC
 mov rbx,rcx
 mov r13d,edx
 call bs_enter
 test eax,eax
 jnz bs_draw_done
 cmp DWORD PTR [rbx+12],2
 jne bs_draw_state
 cmp DWORD PTR [rbx+356],0
 jne bs_draw_busy
 mov rcx,rbx
 call bs_current
 test eax,eax
 jnz bs_draw_leave
 test DWORD PTR [rbx+2044],4
 jz bs_draw_state
 cmp QWORD PTR [rbx+2000],0
 jne bs_draw_busy
 cmp DWORD PTR [rbx+348],0
 je bs_draw_layout
 cmp DWORD PTR [rbx+348],5
 jne bs_draw_bad
bs_draw_layout:
 cmp DWORD PTR [rbx+352],0
 je bs_draw_start
 cmp DWORD PTR [rbx+352],2
 jne bs_draw_bad
bs_draw_start:
 mov [rbx+372],r13d
 mov DWORD PTR [rbx+376],0
 mov DWORD PTR [rbx+28],10
 mov rcx,rbx
 call bs_begin_record
 jmp bs_draw_leave
bs_draw_busy:
 mov eax,170
 jmp bs_draw_leave
bs_draw_bad:
 mov eax,13
 jmp bs_draw_leave
bs_draw_state:
 mov eax,5023
bs_draw_leave:
 mov [rbx+24],eax
 mov DWORD PTR [rbx+20],0
bs_draw_done:
 BS_RETURN boom_vulkan_blit_screen_draw,32

PUBLIC boom_vulkan_blit_screen_resume
BS_FRAME boom_vulkan_blit_screen_resume,32,PUBLIC
 mov rbx,rcx
 call bs_enter
 test eax,eax
 jnz bs_resume_done
 cmp DWORD PTR [rbx+356],1
 jne bs_resume_state
 mov rcx,rbx
 call bs_pending
 test eax,eax
 jnz bs_resume_leave
 cmp DWORD PTR [rbx+44],0
 jne bs_resume_state
 cmp DWORD PTR [rbx+360],1
 je bs_resume_begin
 cmp DWORD PTR [rbx+360],2
 jne bs_resume_state
 mov rcx,rbx
 call bs_end
 jmp bs_resume_leave
bs_resume_begin:
 mov rcx,rbx
 call bs_begin_record
 jmp bs_resume_leave
bs_resume_state:
 mov eax,5023
bs_resume_leave:
 mov [rbx+24],eax
 mov DWORD PTR [rbx+20],0
bs_resume_done:
 BS_RETURN boom_vulkan_blit_screen_resume,32

PUBLIC boom_vulkan_blit_screen_abort
BS_FRAME boom_vulkan_blit_screen_abort,32,PUBLIC
 mov rbx,rcx
 call bs_enter
 test eax,eax
 jnz bs_abort_done
 cmp DWORD PTR [rbx+356],1
 jne bs_abort_state
 mov rcx,rbx
 call bs_pending
 test eax,eax
 jnz bs_abort_leave
 mov rcx,[rbx+56]
 mov rdx,[rbx+72]
 call boom_vulkan_frame_owner_abort
 mov r12d,eax
 mov rcx,rbx
 call bs_current
 test eax,eax
 jnz bs_abort_leave
 mov eax,[rbx+1944]
 mov [rbx+32],eax
 test r12d,r12d
 jnz bs_abort_error
 mov rcx,rbx
 xor edx,edx
 call bs_settled
 jmp bs_abort_leave
bs_abort_error:
 mov rcx,rbx
 call bs_pending
 test eax,eax
 jnz bs_abort_leave
 mov eax,r12d
 jmp bs_abort_leave
bs_abort_state:
 mov eax,5023
bs_abort_leave:
 mov [rbx+24],eax
 mov DWORD PTR [rbx+20],0
bs_abort_done:
 BS_RETURN boom_vulkan_blit_screen_abort,32

PUBLIC boom_vulkan_blit_screen_read
BS_FRAME boom_vulkan_blit_screen_read,64,PUBLIC
 mov rbx,rcx
 mov r13,rdx
 mov r14,r8
 call bs_enter
 test eax,eax
 jnz bs_read_done
 cmp DWORD PTR [rbx+12],2
 jne bs_read_state
 cmp DWORD PTR [rbx+356],0
 jne bs_read_busy
 cmp DWORD PTR [rbx+376],1
 jne bs_read_state
 mov rcx,rbx
 call bs_current
 test eax,eax
 jnz bs_read_leave
 cmp DWORD PTR [rbx+44],0
 jne bs_read_state
 test r13,r13
 jz bs_read_args
 mov eax,[rbx+344]
 cmp r14,rax
 jne bs_read_args
 mov rcx,r13
 mov rdx,r14
 mov r8,rbx
 mov r9d,4096
 call bs_disjoint
 test eax,eax
 jz bs_read_args
 mov rcx,r13
 mov rdx,r14
 mov r8,[rbx+56]
 mov r9d,2048
 call bs_disjoint
 test eax,eax
 jz bs_read_args
 mov DWORD PTR [rbx+28],20
 mov rcx,[rbx+96]
 mov rdx,[rbx+280]
 xor r8d,r8d
 mov r9,r14
 mov QWORD PTR [rsp+32],0
 mov QWORD PTR [rsp+48],0
 lea rax,[rsp+48]
 mov [rsp+40],rax
 call QWORD PTR [rbx+BF_MapMemory]
 test eax,eax
 jnz bs_read_vk
 mov rax,[rsp+48]
 mov [rbx+288],rax
 mov rsi,[rbx+288]
 mov rdi,r13
 mov rcx,r14
 rep movsb
 mov rcx,[rbx+96]
 mov rdx,[rbx+280]
 call QWORD PTR [rbx+BF_UnmapMemory]
 mov QWORD PTR [rbx+288],0
 xor eax,eax
 jmp bs_read_leave
bs_read_vk:
 mov edx,eax
 mov rcx,rbx
 call bs_vk_error
 jmp bs_read_leave
bs_read_args:
 mov eax,87
 jmp bs_read_leave
bs_read_state:
 mov eax,5023
 jmp bs_read_leave
bs_read_busy:
 mov eax,170
bs_read_leave:
 mov [rbx+24],eax
 mov DWORD PTR [rbx+20],0
bs_read_done:
 BS_RETURN boom_vulkan_blit_screen_read,64

BS_DESTROY MACRO off,fn
 LOCAL skip
 mov rdx,[rbx+off]
 test rdx,rdx
 jz skip
 mov rcx,[rbx+96]
 xor r8d,r8d
 call QWORD PTR [rbx+fn]
 mov QWORD PTR [rbx+off],0
skip:
ENDM
BS_FRAME bs_resources_close,32
 mov rbx,rcx
 call bs_transient_close
 cmp QWORD PTR [rbx+264],0
 je bs_resources_readmap
 mov rcx,[rbx+96]
 mov rdx,[rbx+256]
 call QWORD PTR [rbx+BF_UnmapMemory]
 mov QWORD PTR [rbx+264],0
bs_resources_readmap:
 cmp QWORD PTR [rbx+288],0
 je bs_resources_objects
 mov rcx,[rbx+96]
 mov rdx,[rbx+280]
 call QWORD PTR [rbx+BF_UnmapMemory]
 mov QWORD PTR [rbx+288],0
bs_resources_objects:
 BS_DESTROY 240,BF_DestroyFramebuffer
 BS_DESTROY 192,BF_DestroyPipeline
 BS_DESTROY 208,BF_DestroyPipeline
 BS_DESTROY 184,BF_DestroyRenderPass
 BS_DESTROY 200,BF_DestroyRenderPass
 BS_DESTROY 176,BF_DestroyPipelineLayout
 BS_DESTROY 160,BF_DestroyDescriptorPool
 mov QWORD PTR [rbx+168],0
 BS_DESTROY 152,BF_DestroyDescriptorSetLayout
 BS_DESTROY 136,BF_DestroyShaderModule
 BS_DESTROY 144,BF_DestroyShaderModule
 BS_DESTROY 128,BF_DestroySampler
 BS_DESTROY 120,BF_DestroyImageView
 BS_DESTROY 232,BF_DestroyImageView
 BS_DESTROY 104,BF_DestroyImage
 BS_DESTROY 216,BF_DestroyImage
 BS_DESTROY 112,BF_FreeMemory
 BS_DESTROY 224,BF_FreeMemory
 BS_DESTROY 248,BF_DestroyBuffer
 BS_DESTROY 272,BF_DestroyBuffer
 BS_DESTROY 256,BF_FreeMemory
 BS_DESTROY 280,BF_FreeMemory
 xor eax,eax
 BS_RETURN bs_resources_close,32

PUBLIC boom_vulkan_blit_screen_close
BS_FRAME boom_vulkan_blit_screen_close,32,PUBLIC
 mov rbx,rcx
 call bs_enter
 test eax,eax
 jnz bs_close_done
 cmp DWORD PTR [rbx+356],0
 je bs_close_no_pending
 cmp DWORD PTR [rbx+368],1
 jne bs_close_busy
 ; A stale renderer never aborts/resumes another frame. Only a public
 ; same-session quiescent lower proves all previous uses have settled.
 mov rcx,rbx
 call bs_current
 test eax,eax
 jnz bs_close_error
 cmp QWORD PTR [rbx+2000],0
 jne bs_close_busy
 cmp QWORD PTR [rbx+1992],0
 jne bs_close_busy
 cmp DWORD PTR [rbx+1964],0
 je bs_close_stale_settled
 cmp DWORD PTR [rbx+1956],1
 jne bs_close_busy
 cmp DWORD PTR [rbx+1964],10
 jne bs_close_busy
bs_close_stale_settled:
 mov DWORD PTR [rbx+356],0
 mov DWORD PTR [rbx+360],0
 mov DWORD PTR [rbx+364],0
 mov DWORD PTR [rbx+376],0
 mov QWORD PTR [rbx+312],0
bs_close_no_pending:
 cmp DWORD PTR [rbx+12],4
 je bs_close_success
 cmp QWORD PTR [rbx+72],0
 je bs_close_mark
 mov rcx,rbx
 call bs_current
 test eax,eax
 jnz bs_close_error
 mov DWORD PTR [rbx+28],30
 mov rcx,rbx
 call bs_resources_close
 mov rcx,[rbx+56]
 mov rdx,[rbx+72]
 call boom_vulkan_frame_owner_child_release
 test eax,eax
 jnz bs_close_error
 mov QWORD PTR [rbx+72],0
 mov QWORD PTR [rbx+96],0
bs_close_mark:
 mov DWORD PTR [rbx+12],4
 mov DWORD PTR [rbx+376],0
bs_close_success:
 xor eax,eax
 jmp bs_close_leave
bs_close_error:
 mov DWORD PTR [rbx+12],5
 mov [rbx+40],eax
 jmp bs_close_leave
bs_close_busy:
 mov eax,170
bs_close_leave:
 mov [rbx+24],eax
 mov DWORD PTR [rbx+20],0
bs_close_done:
 BS_RETURN boom_vulkan_blit_screen_close,32

PUBLIC boom_vulkan_blit_screen_status
BS_FRAME boom_vulkan_blit_screen_status,32,PUBLIC
 mov rbx,rcx
 mov r13,rdx
 mov r14d,r8d
 call bs_header
 test eax,eax
 jz bs_status_bad
 call GetCurrentThreadId
 cmp eax,[rbx+16]
 jne bs_status_thread
 cmp r14d,128
 jne bs_status_args
 test r13,r13
 jz bs_status_args
 test r13b,7
 jnz bs_status_args
 mov rcx,r13
 mov edx,128
 mov r8,rbx
 mov r9d,4096
 call bs_disjoint
 test eax,eax
 jz bs_status_args
 mov rcx,r13
 mov edx,128
 mov r8,[rbx+56]
 mov r9d,2048
 call bs_disjoint
 test eax,eax
 jz bs_status_args
 mov rcx,r13
 mov edx,128
 call bs_zero
 mov DWORD PTR [r13],031515342h
 mov DWORD PTR [r13+4],1
 mov DWORD PTR [r13+8],128
 mov eax,[rbx+12]
 mov [r13+12],eax
 mov rax,[rbx+24]
 mov [r13+16],rax
 mov rax,[rbx+32]
 mov [r13+24],rax
 mov rax,[rbx+40]
 mov [r13+32],rax
 mov rax,[rbx+72]
 mov [r13+40],rax
 mov rax,[rbx+80]
 mov [r13+48],rax
 mov rax,[rbx+88]
 mov [r13+56],rax
 mov rax,[rbx+328]
 mov [r13+64],rax
 mov rax,[rbx+336]
 mov [r13+72],rax
 mov eax,[rbx+344]
 mov [r13+80],eax
 mov eax,[rbx+348]
 mov [r13+84],eax
 mov eax,[rbx+352]
 mov [r13+88],eax
 mov eax,[rbx+356]
 mov [r13+92],eax
 mov eax,[rbx+360]
 mov [r13+96],eax
 mov eax,[rbx+364]
 mov [r13+100],eax
 mov eax,[rbx+376]
 mov [r13+104],eax
 mov rax,[rbx+384]
 mov [r13+112],rax
 mov eax,[rbx+20]
 mov [r13+120],eax
 xor eax,eax
 jmp bs_status_done
bs_status_bad:
 mov eax,13
 jmp bs_status_done
bs_status_args:
 mov eax,87
 jmp bs_status_done
bs_status_thread:
 mov eax,1444
bs_status_done:
 BS_RETURN boom_vulkan_blit_screen_status,32
