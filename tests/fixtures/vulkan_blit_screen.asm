; Controlled native loader delegates; never delivery runtime.
; Mechanical644 delegate reuse plus pipeline/framebuffer/draw hooks below.
option casemap:none
BLF_FRAME MACRO fn, space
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
BLF_RETURN MACRO fn, space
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
; Test-only loader delegates, never linked into the production component.
; Injection occurs before a not-enqueued call or after a real successful wait;
; no private Base/Sidecar dispatch cell is overwritten by the fixture.
.const
blf_name_gipa BYTE 'vkGetInstanceProcAddr',0
blf_name_gdpa BYTE 'vkGetDeviceProcAddr',0
blf_name_wait BYTE 'vkWaitForFences',0
blf_name_acquire BYTE 'vkAcquireNextImageKHR',0
blf_name_submit BYTE 'vkQueueSubmit',0
blf_name_present BYTE 'vkQueuePresentKHR',0
blf_name_release BYTE 'vkReleaseSwapchainImagesEXT',0
blf_name_end BYTE 'vkEndCommandBuffer',0
blf_name_pipeline BYTE 'vkCreateGraphicsPipelines',0
blf_name_framebuffer BYTE 'vkCreateFramebuffer',0
blf_name_draw BYTE 'vkCmdDrawIndexed',0
blf_poison_name_map BYTE 'vkMapMemory',0
blf_poison_name_image BYTE 'vkCreateImage',0
blf_poison_name_alloc BYTE 'vkAllocateMemory',0
blf_poison_name_view BYTE 'vkCreateImageView',0
blf_poison_name_buffer BYTE 'vkCreateBuffer',0
blf_poison_name_sampler BYTE 'vkCreateSampler',0
blf_poison_name_shader BYTE 'vkCreateShaderModule',0
blf_poison_name_dsl BYTE 'vkCreateDescriptorSetLayout',0
blf_poison_name_pool BYTE 'vkCreateDescriptorPool',0
blf_poison_name_layout BYTE 'vkCreatePipelineLayout',0
blf_poison_name_renderpass BYTE 'vkCreateRenderPass',0
blf_poison_name_sets BYTE 'vkAllocateDescriptorSets',0
blf_poison_name_unmap BYTE 'vkUnmapMemory',0
blf_poison_name_destroy_image BYTE 'vkDestroyImage',0
blf_poison_name_free_mem BYTE 'vkFreeMemory',0
blf_poison_name_destroy_view BYTE 'vkDestroyImageView',0
blf_poison_name_destroy_buffer BYTE 'vkDestroyBuffer',0
blf_poison_name_destroy_sampler BYTE 'vkDestroySampler',0
blf_poison_name_destroy_shader BYTE 'vkDestroyShaderModule',0
blf_poison_name_destroy_dsl BYTE 'vkDestroyDescriptorSetLayout',0
blf_poison_name_destroy_pool BYTE 'vkDestroyDescriptorPool',0
blf_poison_name_destroy_layout BYTE 'vkDestroyPipelineLayout',0
blf_poison_name_destroy_renderpass BYTE 'vkDestroyRenderPass',0
blf_poison_name_destroy_framebuffer BYTE 'vkDestroyFramebuffer',0
blf_intercept_names QWORD blf_name_wait,blf_name_acquire,blf_name_submit,blf_name_present,blf_name_release,blf_name_end,blf_name_pipeline
 QWORD blf_name_framebuffer,blf_name_draw,blf_poison_name_map,blf_poison_name_image,blf_poison_name_alloc,blf_poison_name_view,blf_poison_name_buffer
 QWORD blf_poison_name_sampler,blf_poison_name_shader,blf_poison_name_dsl,blf_poison_name_pool,blf_poison_name_layout,blf_poison_name_renderpass,blf_poison_name_sets
 QWORD blf_poison_name_unmap,blf_poison_name_destroy_image,blf_poison_name_free_mem,blf_poison_name_destroy_view,blf_poison_name_destroy_buffer,blf_poison_name_destroy_sampler,blf_poison_name_destroy_shader
 QWORD blf_poison_name_destroy_dsl,blf_poison_name_destroy_pool,blf_poison_name_destroy_layout,blf_poison_name_destroy_renderpass,blf_poison_name_destroy_framebuffer
blf_intercept_handlers QWORD blf_wait,blf_acquire,blf_submit,blf_present,blf_release,blf_end,blf_pipeline
 QWORD blf_framebuffer,blf_draw,blf_p_map,blf_p_image,blf_p_alloc,blf_p_view,blf_p_buffer
 QWORD blf_p_sampler,blf_p_shader,blf_p_dsl,blf_p_pool,blf_p_layout,blf_p_renderpass,blf_p_sets
 QWORD blf_p_unmap,blf_p_destroy_image,blf_p_free_mem,blf_p_destroy_view,blf_p_destroy_buffer,blf_p_destroy_sampler,blf_p_destroy_shader
 QWORD blf_p_destroy_dsl,blf_p_destroy_pool,blf_p_destroy_layout,blf_p_destroy_renderpass,blf_p_destroy_framebuffer
.data
blf_real_GetProcAddress QWORD 0
blf_real_gipa QWORD 0
blf_real_gdpa QWORD 0
blf_real_functions QWORD 33 DUP(0)
PUBLIC fixture_blf_fault_mode,fixture_blf_fault_calls,fixture_blf_wait_calls
fixture_blf_fault_mode DWORD 0
fixture_blf_fault_calls DWORD 0
fixture_blf_wait_calls DWORD 0
blf_fault_nth DWORD 1
.code
PUBLIC fixture_blf_configure,fixture_blf_fault,GetProcAddress
fixture_blf_configure PROC
 mov blf_real_GetProcAddress,rcx
 ret
fixture_blf_configure ENDP
fixture_blf_fault PROC
 mov fixture_blf_fault_mode,ecx
 mov blf_fault_nth,edx
 mov fixture_blf_fault_calls,0
 mov fixture_blf_wait_calls,0
 mov fixture_blf_poison_calls,0
 mov fixture_blf_failure_output_calls,0
 mov fixture_blf_poison_destroy_calls,0
 mov fixture_blf_poison_unmap_calls,0
 mov blf_output_attempts,0
 mov blf_poison_active,0
 mov fixture_blf_last_output,0
 ret
fixture_blf_fault ENDP
blf_equal PROC PRIVATE
 xor r8d,r8d
blf_eq_loop:
 cmp r8d,128
 jae blf_eq_no
 mov al,[rcx+r8]
 cmp al,[rdx+r8]
 jne blf_eq_no
 test al,al
 jz blf_eq_yes
 inc r8d
 jmp blf_eq_loop
blf_eq_yes:
 mov eax,1
 ret
blf_eq_no:
 xor eax,eax
 ret
blf_equal ENDP
GetProcAddress PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rbx,rdx
 call QWORD PTR blf_real_GetProcAddress
 mov rsi,rax
 test rsi,rsi
 jz blf_getproc_done
 mov rcx,rbx
 lea rdx,blf_name_gipa
 call blf_equal
 test eax,eax
 jz blf_getproc_real
 mov blf_real_gipa,rsi
 lea rax,blf_gipa
 jmp blf_getproc_done
blf_getproc_real:
 mov rax,rsi
blf_getproc_done:
 add rsp,40
 pop rsi
 pop rbx
 ret
GetProcAddress ENDP
BLF_FRAME blf_gipa,32
 mov rbx,rdx
 call QWORD PTR blf_real_gipa
 mov r12,rax
 test r12,r12
 jz blf_gipa_done
 mov rcx,rbx
 lea rdx,blf_name_gdpa
 call blf_equal
 test eax,eax
 jz blf_gipa_real
 mov blf_real_gdpa,r12
 lea rax,blf_gdpa
 jmp blf_gipa_done
blf_gipa_real:
 mov rax,r12
blf_gipa_done:
 BLF_RETURN blf_gipa,32
BLF_FRAME blf_gdpa,32
 mov rbx,rdx
 call QWORD PTR blf_real_gdpa
 mov r12,rax
 test r12,r12
 jz blf_gdpa_done
 xor esi,esi
blf_gdpa_find:
 mov rcx,rbx
 lea rax,blf_intercept_names
 mov rdx,[rax+rsi*8]
 call blf_equal
 test eax,eax
 jnz blf_gdpa_override
 inc esi
 cmp esi,33
 jb blf_gdpa_find
 mov rax,r12
 jmp blf_gdpa_done
blf_gdpa_override:
 lea rax,blf_real_functions
 mov [rax+rsi*8],r12
 lea rax,blf_intercept_handlers
 mov rax,[rax+rsi*8]
blf_gdpa_done:
 BLF_RETURN blf_gdpa,32

blf_acquire PROC PRIVATE
 cmp fixture_blf_fault_mode,1
 je blf_acquire_timeout
 cmp fixture_blf_fault_mode,2
 je blf_acquire_outdated
 jmp QWORD PTR [blf_real_functions+8]
blf_acquire_timeout:
 mov fixture_blf_fault_mode,0
 inc fixture_blf_fault_calls
 mov eax,2
 ret
blf_acquire_outdated:
 mov fixture_blf_fault_mode,0
 inc fixture_blf_fault_calls
 mov eax,-1000001004
 ret
blf_acquire ENDP
blf_submit PROC PRIVATE
 cmp fixture_blf_fault_mode,3
 je blf_submit_oom
 jmp QWORD PTR [blf_real_functions+16]
blf_submit_oom:
 mov fixture_blf_fault_mode,0
 inc fixture_blf_fault_calls
 mov eax,-1
 ret
blf_submit ENDP
blf_present PROC PRIVATE
 cmp fixture_blf_fault_mode,4
 je blf_present_oom
 jmp QWORD PTR [blf_real_functions+24]
blf_present_oom:
 mov fixture_blf_fault_mode,0
 inc fixture_blf_fault_calls
 mov eax,-1
 ret
blf_present ENDP
blf_release PROC PRIVATE
 cmp fixture_blf_fault_mode,7
 je blf_release_oom
 jmp QWORD PTR [blf_real_functions+32]
blf_release_oom:
 mov fixture_blf_fault_mode,0
 inc fixture_blf_fault_calls
 mov eax,-1
 ret
blf_release ENDP
blf_end PROC PRIVATE
 cmp fixture_blf_fault_mode,8
 je blf_end_oom
 jmp QWORD PTR [blf_real_functions+40]
blf_end_oom:
 mov fixture_blf_fault_mode,0
 inc fixture_blf_fault_calls
 mov eax,-1
 ret
blf_end ENDP
BLF_FRAME blf_wait,64
 mov r15,[rsp+160]
 mov [rsp+32],r15
 call QWORD PTR blf_real_functions
 test eax,eax
 jnz blf_wait_done
 inc fixture_blf_wait_calls
 mov edx,fixture_blf_wait_calls
 cmp edx,blf_fault_nth
 jne blf_wait_done
 cmp fixture_blf_fault_mode,5
 je blf_wait_timeout
 cmp fixture_blf_fault_mode,6
 je blf_wait_lost
 jmp blf_wait_done
blf_wait_timeout:
 mov fixture_blf_fault_mode,0
 inc fixture_blf_fault_calls
 mov eax,2
 jmp blf_wait_done
blf_wait_lost:
 mov fixture_blf_fault_mode,0
 inc fixture_blf_fault_calls
 mov eax,-4
blf_wait_done:
 BLF_RETURN blf_wait,64


.data
PUBLIC fixture_blf_draw_calls,fixture_blf_draw_shape_error
fixture_blf_draw_calls DWORD 0
fixture_blf_draw_shape_error DWORD 0
.code
blf_pipeline PROC PRIVATE
 cmp fixture_blf_fault_mode,9
 je blf_pipeline_oom
 jmp QWORD PTR [blf_real_functions+48]
blf_pipeline_oom:
 mov r10,[rsp+48]
 mov QWORD PTR [r10],0
 mov fixture_blf_last_output,r10
 inc fixture_blf_failure_output_calls
 mov fixture_blf_fault_mode,0
 inc fixture_blf_fault_calls
 mov eax,-1
 ret
blf_pipeline ENDP
blf_framebuffer PROC PRIVATE
 cmp fixture_blf_fault_mode,10
 je blf_framebuffer_oom
 jmp QWORD PTR [blf_real_functions+56]
blf_framebuffer_oom:
 mov r10,r9
 mov rax,0DEADF00D0BADCAFEh
 mov [r10],rax
 mov fixture_blf_last_output,r10
 inc fixture_blf_poison_calls
 inc fixture_blf_failure_output_calls
 mov blf_poison_active,1
 mov fixture_blf_poison_unmap_calls,0
 mov fixture_blf_fault_mode,0
 inc fixture_blf_fault_calls
 mov eax,-1
 ret
blf_framebuffer ENDP
blf_draw PROC PRIVATE
 inc fixture_blf_draw_calls
 cmp edx,6
 jne blf_draw_bad
 cmp r8d,1
 jne blf_draw_bad
 test r9d,r9d
 jnz blf_draw_bad
 cmp DWORD PTR [rsp+40],0
 jne blf_draw_bad
 cmp DWORD PTR [rsp+48],0
 je blf_draw_delegate
blf_draw_bad:
 mov fixture_blf_draw_shape_error,1
blf_draw_delegate:
 jmp QWORD PTR [blf_real_functions+64]
blf_draw ENDP
.data
PUBLIC fixture_blf_poison_calls,fixture_blf_failure_output_calls
PUBLIC fixture_blf_poison_destroy_calls,fixture_blf_poison_unmap_calls
PUBLIC fixture_blf_last_output
fixture_blf_poison_calls DWORD 0
fixture_blf_failure_output_calls DWORD 0
fixture_blf_poison_destroy_calls DWORD 0
fixture_blf_poison_unmap_calls DWORD 0
blf_output_attempts DWORD 0
blf_poison_active DWORD 0
ALIGN 8
fixture_blf_last_output QWORD 0
.code
blf_p_map PROC PRIVATE
 cmp fixture_blf_fault_mode,11
 jne blf_p_map_real
 inc blf_output_attempts
 mov eax,blf_output_attempts
 cmp eax,blf_fault_nth
 jne blf_p_map_real
 mov r10,[rsp+48]
 mov fixture_blf_last_output,r10
 mov rax,0DEADF00D0BADCAFEh
 mov [r10],rax
 inc fixture_blf_poison_calls
 mov blf_poison_active,1
 mov fixture_blf_poison_unmap_calls,0
 inc fixture_blf_failure_output_calls
 mov fixture_blf_fault_mode,0
 inc fixture_blf_fault_calls
 mov eax,-5
 ret
blf_p_map_real:
 jmp QWORD PTR [blf_real_functions+72]
blf_p_map ENDP
blf_p_image PROC PRIVATE
 cmp fixture_blf_fault_mode,12
 jne blf_p_image_real
 inc blf_output_attempts
 mov eax,blf_output_attempts
 cmp eax,blf_fault_nth
 jne blf_p_image_real
 mov r10,r9
 mov fixture_blf_last_output,r10
 mov rax,0DEADF00D0BADCAFEh
 mov [r10],rax
 inc fixture_blf_poison_calls
 mov blf_poison_active,1
 mov fixture_blf_poison_unmap_calls,0
 inc fixture_blf_failure_output_calls
 mov fixture_blf_fault_mode,0
 inc fixture_blf_fault_calls
 mov eax,-1
 ret
blf_p_image_real:
 jmp QWORD PTR [blf_real_functions+80]
blf_p_image ENDP
blf_p_alloc PROC PRIVATE
 cmp fixture_blf_fault_mode,13
 jne blf_p_alloc_real
 inc blf_output_attempts
 mov eax,blf_output_attempts
 cmp eax,blf_fault_nth
 jne blf_p_alloc_real
 mov r10,r9
 mov fixture_blf_last_output,r10
 mov rax,0DEADF00D0BADCAFEh
 mov [r10],rax
 inc fixture_blf_poison_calls
 mov blf_poison_active,1
 mov fixture_blf_poison_unmap_calls,0
 inc fixture_blf_failure_output_calls
 mov fixture_blf_fault_mode,0
 inc fixture_blf_fault_calls
 mov eax,-1
 ret
blf_p_alloc_real:
 jmp QWORD PTR [blf_real_functions+88]
blf_p_alloc ENDP
blf_p_view PROC PRIVATE
 cmp fixture_blf_fault_mode,14
 jne blf_p_view_real
 inc blf_output_attempts
 mov eax,blf_output_attempts
 cmp eax,blf_fault_nth
 jne blf_p_view_real
 mov r10,r9
 mov fixture_blf_last_output,r10
 mov rax,0DEADF00D0BADCAFEh
 mov [r10],rax
 inc fixture_blf_poison_calls
 mov blf_poison_active,1
 mov fixture_blf_poison_unmap_calls,0
 inc fixture_blf_failure_output_calls
 mov fixture_blf_fault_mode,0
 inc fixture_blf_fault_calls
 mov eax,-1
 ret
blf_p_view_real:
 jmp QWORD PTR [blf_real_functions+96]
blf_p_view ENDP
blf_p_buffer PROC PRIVATE
 cmp fixture_blf_fault_mode,15
 jne blf_p_buffer_real
 inc blf_output_attempts
 mov eax,blf_output_attempts
 cmp eax,blf_fault_nth
 jne blf_p_buffer_real
 mov r10,r9
 mov fixture_blf_last_output,r10
 mov rax,0DEADF00D0BADCAFEh
 mov [r10],rax
 inc fixture_blf_poison_calls
 mov blf_poison_active,1
 mov fixture_blf_poison_unmap_calls,0
 inc fixture_blf_failure_output_calls
 mov fixture_blf_fault_mode,0
 inc fixture_blf_fault_calls
 mov eax,-1
 ret
blf_p_buffer_real:
 jmp QWORD PTR [blf_real_functions+104]
blf_p_buffer ENDP
blf_p_sampler PROC PRIVATE
 cmp fixture_blf_fault_mode,16
 jne blf_p_sampler_real
 inc blf_output_attempts
 mov eax,blf_output_attempts
 cmp eax,blf_fault_nth
 jne blf_p_sampler_real
 mov r10,r9
 mov fixture_blf_last_output,r10
 mov rax,0DEADF00D0BADCAFEh
 mov [r10],rax
 inc fixture_blf_poison_calls
 mov blf_poison_active,1
 mov fixture_blf_poison_unmap_calls,0
 inc fixture_blf_failure_output_calls
 mov fixture_blf_fault_mode,0
 inc fixture_blf_fault_calls
 mov eax,-1
 ret
blf_p_sampler_real:
 jmp QWORD PTR [blf_real_functions+112]
blf_p_sampler ENDP
blf_p_shader PROC PRIVATE
 cmp fixture_blf_fault_mode,17
 jne blf_p_shader_real
 inc blf_output_attempts
 mov eax,blf_output_attempts
 cmp eax,blf_fault_nth
 jne blf_p_shader_real
 mov r10,r9
 mov fixture_blf_last_output,r10
 mov rax,0DEADF00D0BADCAFEh
 mov [r10],rax
 inc fixture_blf_poison_calls
 mov blf_poison_active,1
 mov fixture_blf_poison_unmap_calls,0
 inc fixture_blf_failure_output_calls
 mov fixture_blf_fault_mode,0
 inc fixture_blf_fault_calls
 mov eax,-1
 ret
blf_p_shader_real:
 jmp QWORD PTR [blf_real_functions+120]
blf_p_shader ENDP
blf_p_dsl PROC PRIVATE
 cmp fixture_blf_fault_mode,18
 jne blf_p_dsl_real
 inc blf_output_attempts
 mov eax,blf_output_attempts
 cmp eax,blf_fault_nth
 jne blf_p_dsl_real
 mov r10,r9
 mov fixture_blf_last_output,r10
 mov rax,0DEADF00D0BADCAFEh
 mov [r10],rax
 inc fixture_blf_poison_calls
 mov blf_poison_active,1
 mov fixture_blf_poison_unmap_calls,0
 inc fixture_blf_failure_output_calls
 mov fixture_blf_fault_mode,0
 inc fixture_blf_fault_calls
 mov eax,-1
 ret
blf_p_dsl_real:
 jmp QWORD PTR [blf_real_functions+128]
blf_p_dsl ENDP
blf_p_pool PROC PRIVATE
 cmp fixture_blf_fault_mode,19
 jne blf_p_pool_real
 inc blf_output_attempts
 mov eax,blf_output_attempts
 cmp eax,blf_fault_nth
 jne blf_p_pool_real
 mov r10,r9
 mov fixture_blf_last_output,r10
 mov rax,0DEADF00D0BADCAFEh
 mov [r10],rax
 inc fixture_blf_poison_calls
 mov blf_poison_active,1
 mov fixture_blf_poison_unmap_calls,0
 inc fixture_blf_failure_output_calls
 mov fixture_blf_fault_mode,0
 inc fixture_blf_fault_calls
 mov eax,-1
 ret
blf_p_pool_real:
 jmp QWORD PTR [blf_real_functions+136]
blf_p_pool ENDP
blf_p_layout PROC PRIVATE
 cmp fixture_blf_fault_mode,20
 jne blf_p_layout_real
 inc blf_output_attempts
 mov eax,blf_output_attempts
 cmp eax,blf_fault_nth
 jne blf_p_layout_real
 mov r10,r9
 mov fixture_blf_last_output,r10
 mov rax,0DEADF00D0BADCAFEh
 mov [r10],rax
 inc fixture_blf_poison_calls
 mov blf_poison_active,1
 mov fixture_blf_poison_unmap_calls,0
 inc fixture_blf_failure_output_calls
 mov fixture_blf_fault_mode,0
 inc fixture_blf_fault_calls
 mov eax,-1
 ret
blf_p_layout_real:
 jmp QWORD PTR [blf_real_functions+144]
blf_p_layout ENDP
blf_p_renderpass PROC PRIVATE
 cmp fixture_blf_fault_mode,21
 jne blf_p_renderpass_real
 inc blf_output_attempts
 mov eax,blf_output_attempts
 cmp eax,blf_fault_nth
 jne blf_p_renderpass_real
 mov r10,r9
 mov fixture_blf_last_output,r10
 mov rax,0DEADF00D0BADCAFEh
 mov [r10],rax
 inc fixture_blf_poison_calls
 mov blf_poison_active,1
 mov fixture_blf_poison_unmap_calls,0
 inc fixture_blf_failure_output_calls
 mov fixture_blf_fault_mode,0
 inc fixture_blf_fault_calls
 mov eax,-1
 ret
blf_p_renderpass_real:
 jmp QWORD PTR [blf_real_functions+152]
blf_p_renderpass ENDP
blf_p_sets PROC PRIVATE
 cmp fixture_blf_fault_mode,22
 jne blf_p_sets_real
 inc blf_output_attempts
 mov eax,blf_output_attempts
 cmp eax,blf_fault_nth
 jne blf_p_sets_real
 mov r10,r8
 mov fixture_blf_last_output,r10
 mov QWORD PTR [r10],0
 inc fixture_blf_failure_output_calls
 mov fixture_blf_fault_mode,0
 inc fixture_blf_fault_calls
 mov eax,-1
 ret
blf_p_sets_real:
 jmp QWORD PTR [blf_real_functions+160]
blf_p_sets ENDP
blf_p_unmap PROC PRIVATE
 cmp blf_poison_active,0
 je blf_p_unmap_real
 inc fixture_blf_poison_unmap_calls
 ret
blf_p_unmap_real:
 jmp QWORD PTR [blf_real_functions+168]
blf_p_unmap ENDP
blf_p_destroy_image PROC PRIVATE
 mov rax,0DEADF00D0BADCAFEh
 cmp rdx,rax
 jne blf_p_destroy_image_real
 inc fixture_blf_poison_destroy_calls
 ret
blf_p_destroy_image_real:
 jmp QWORD PTR [blf_real_functions+176]
blf_p_destroy_image ENDP
blf_p_free_mem PROC PRIVATE
 mov rax,0DEADF00D0BADCAFEh
 cmp rdx,rax
 jne blf_p_free_mem_real
 inc fixture_blf_poison_destroy_calls
 ret
blf_p_free_mem_real:
 jmp QWORD PTR [blf_real_functions+184]
blf_p_free_mem ENDP
blf_p_destroy_view PROC PRIVATE
 mov rax,0DEADF00D0BADCAFEh
 cmp rdx,rax
 jne blf_p_destroy_view_real
 inc fixture_blf_poison_destroy_calls
 ret
blf_p_destroy_view_real:
 jmp QWORD PTR [blf_real_functions+192]
blf_p_destroy_view ENDP
blf_p_destroy_buffer PROC PRIVATE
 mov rax,0DEADF00D0BADCAFEh
 cmp rdx,rax
 jne blf_p_destroy_buffer_real
 inc fixture_blf_poison_destroy_calls
 ret
blf_p_destroy_buffer_real:
 jmp QWORD PTR [blf_real_functions+200]
blf_p_destroy_buffer ENDP
blf_p_destroy_sampler PROC PRIVATE
 mov rax,0DEADF00D0BADCAFEh
 cmp rdx,rax
 jne blf_p_destroy_sampler_real
 inc fixture_blf_poison_destroy_calls
 ret
blf_p_destroy_sampler_real:
 jmp QWORD PTR [blf_real_functions+208]
blf_p_destroy_sampler ENDP
blf_p_destroy_shader PROC PRIVATE
 mov rax,0DEADF00D0BADCAFEh
 cmp rdx,rax
 jne blf_p_destroy_shader_real
 inc fixture_blf_poison_destroy_calls
 ret
blf_p_destroy_shader_real:
 jmp QWORD PTR [blf_real_functions+216]
blf_p_destroy_shader ENDP
blf_p_destroy_dsl PROC PRIVATE
 mov rax,0DEADF00D0BADCAFEh
 cmp rdx,rax
 jne blf_p_destroy_dsl_real
 inc fixture_blf_poison_destroy_calls
 ret
blf_p_destroy_dsl_real:
 jmp QWORD PTR [blf_real_functions+224]
blf_p_destroy_dsl ENDP
blf_p_destroy_pool PROC PRIVATE
 mov rax,0DEADF00D0BADCAFEh
 cmp rdx,rax
 jne blf_p_destroy_pool_real
 inc fixture_blf_poison_destroy_calls
 ret
blf_p_destroy_pool_real:
 jmp QWORD PTR [blf_real_functions+232]
blf_p_destroy_pool ENDP
blf_p_destroy_layout PROC PRIVATE
 mov rax,0DEADF00D0BADCAFEh
 cmp rdx,rax
 jne blf_p_destroy_layout_real
 inc fixture_blf_poison_destroy_calls
 ret
blf_p_destroy_layout_real:
 jmp QWORD PTR [blf_real_functions+240]
blf_p_destroy_layout ENDP
blf_p_destroy_renderpass PROC PRIVATE
 mov rax,0DEADF00D0BADCAFEh
 cmp rdx,rax
 jne blf_p_destroy_renderpass_real
 inc fixture_blf_poison_destroy_calls
 ret
blf_p_destroy_renderpass_real:
 jmp QWORD PTR [blf_real_functions+248]
blf_p_destroy_renderpass ENDP
blf_p_destroy_framebuffer PROC PRIVATE
 mov rax,0DEADF00D0BADCAFEh
 cmp rdx,rax
 jne blf_p_destroy_framebuffer_real
 inc fixture_blf_poison_destroy_calls
 ret
blf_p_destroy_framebuffer_real:
 jmp QWORD PTR [blf_real_functions+256]
blf_p_destroy_framebuffer ENDP
END
