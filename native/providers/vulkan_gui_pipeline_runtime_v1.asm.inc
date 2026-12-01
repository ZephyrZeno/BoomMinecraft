; Native finite rendertype_gui test renderer;not original Java/GL coordinates.
; Production uses only public653/690 control ABIs. All own offsets are private.
; @HEADER@
EXTERN boom_ui_uniform_upload_view_acquire_v1:PROC
EXTERN boom_ui_uniform_upload_view_release_v1:PROC
EXTERN boom_vulkan_frame_record_acquire:PROC
EXTERN boom_vulkan_frame_record_release:PROC
GP_ClearDepth EQU 872
GP_SNAPSHOT EQU 1024
GP_STATUS EQU 1792
GP_FRAME_VIEW EQU 1920
GP_GUARD EQU 2048
GP_VIEWS EQU 2240
GP_CONFIG EQU 4096
.const
gp_depth_clear_name BYTE 'vkCmdClearDepthStencilImage',0
gp_properties_name BYTE 'vkGetPhysicalDeviceProperties',0
gp_format_name BYTE 'vkGetPhysicalDeviceFormatProperties',0
gp_main BYTE 'main',0
; New controlled native profile:POSITION_COLOR16,not a copied647 blit state.
ALIGN 8
gp_vertex_binding DWORD 0,16,0
gp_vertex_attrs DWORD 0,0,106,0,1,0,37,12
ALIGN 8
gp_vertex_input DWORD 19,0
 QWORD 0
 DWORD 0,1
 QWORD gp_vertex_binding
 DWORD 2,0
 QWORD gp_vertex_attrs
gp_assembly DWORD 20,0
 QWORD 0
 DWORD 0,3,0,0
gp_viewport_state DWORD 22,0
 QWORD 0
 DWORD 0,1
 QWORD 0
 DWORD 1,0
 QWORD 0
gp_raster DWORD 23,0
 QWORD 0
 DWORD 0,0,0,0,0,0,0,0,0,0
 REAL4 1.0
 DWORD 0
gp_multisample DWORD 24,0
 QWORD 0
 DWORD 0,1,0,0
 QWORD 0
 DWORD 0,0
gp_depth_stencil DWORD 25,0
 QWORD 0
 DWORD 0,1,1,3,0,0
 DWORD 0,0,0,0,0,0,0
 DWORD 0,0,0,0,0,0,0
 REAL4 0.0,1.0
gp_color_attachment DWORD 1,6,7,0,1,7,0,15
gp_color_blend DWORD 26,0
 QWORD 0
 DWORD 0,0,0,1
 QWORD gp_color_attachment
 REAL4 0.0,0.0,0.0,0.0
gp_dynamic_values DWORD 0,1
ALIGN 8
gp_dynamic DWORD 27,0
 QWORD 0
 DWORD 0,2
 QWORD gp_dynamic_values
; Controlled vertices all have native input z0;each real UBO sets clipZ.
ALIGN 16
gp_geometry REAL4 -1.0,-1.0,0.0
 BYTE 128,192,64,128
 REAL4 1.0,-1.0,0.0
 BYTE 128,192,64,128
 REAL4 1.0,1.0,0.0
 BYTE 128,192,64,128
 REAL4 -1.0,1.0,0.0
 BYTE 128,192,64,128
 WORD 0,1,2,2,3,0
 DWORD 0
; @SHADER_POOL@
.code
; @RESOURCE_HELPERS@

gp_range PROC PRIVATE
 xor eax,eax
 test rcx,rcx
 jz gp_range_done
 test rcx,7
 jnz gp_range_done
 mov r10,rcx
 add r10,rdx
 jc gp_range_done
 mov r11,00007FFFFFFFFFFFh
 cmp r10,r11
 ja gp_range_done
 mov eax,1
gp_range_done:
 ret
gp_range ENDP
gp_header PROC PRIVATE
 xor eax,eax
 test rcx,rcx
 jz gp_header_done
 test rcx,7
 jnz gp_header_done
 cmp DWORD PTR [rcx],031524747h
 jne gp_header_done
 cmp DWORD PTR [rcx+4],1
 jne gp_header_done
 cmp DWORD PTR [rcx+8],8192
 jne gp_header_done
 cmp [rcx+48],rcx
 jne gp_header_done
 mov eax,1
gp_header_done:
 ret
gp_header ENDP
GP_FRAME gp_enter,32
 mov rbx,rcx
 call gp_header
 test eax,eax
 jz gp_enter_bad
 call GetCurrentThreadId
 cmp eax,[rbx+16]
 jne gp_enter_thread
 xor eax,eax
 mov edx,1
 lock cmpxchg DWORD PTR [rbx+20],edx
 jnz gp_enter_busy
 xor eax,eax
 jmp gp_enter_done
gp_enter_bad:
 mov eax,13
 jmp gp_enter_done
gp_enter_thread:
 mov eax,1444
 jmp gp_enter_done
gp_enter_busy:
 mov eax,170
gp_enter_done:
 GP_RETURN gp_enter,32
; Owner,external span,len -> boolean,excluding complete control blocks.
GP_FRAME gp_span,32
 mov rbx,rcx
 mov r12,rdx
 mov r13,r8
 mov rcx,r12
 mov rdx,r13
 call gp_range
 test eax,eax
 jz gp_span_done
 mov rcx,r12
 mov rdx,r13
 mov r8,rbx
 mov r9d,8192
 call gp_disjoint
 test eax,eax
 jz gp_span_done
 mov rcx,r12
 mov rdx,r13
 mov r8,[rbx+56]
 mov r9d,2048
 call gp_disjoint
 test eax,eax
 jz gp_span_done
 mov rcx,r12
 mov rdx,r13
 mov r8,[rbx+64]
 mov r9d,4096
 call gp_disjoint
gp_span_done:
 GP_RETURN gp_span,32
; Public output spans also exclude every complete borrowed UBO owner.
GP_FRAME gp_output,32
 mov rbx,rcx
 mov r12,rdx
 mov r13,r8
 call gp_span
 test eax,eax
 jz gp_output_done
 xor esi,esi
gp_output_owners:
 mov r8,[rbx+rsi*8+344]
 test r8,r8
 jz gp_output_next
 mov rcx,r12
 mov rdx,r13
 mov r9d,2048
 call gp_disjoint
 test eax,eax
 jz gp_output_done
gp_output_next:
 inc esi
 cmp esi,3
 jb gp_output_owners
 mov eax,1
gp_output_done:
 GP_RETURN gp_output,32
GP_FRAME gp_current,32
 mov rbx,rcx
 mov rcx,[rbx+56]
 lea rdx,[rbx+GP_STATUS]
 mov r8d,128
 call boom_vulkan_frame_owner_status
 test eax,eax
 jnz gp_current_done
 mov rax,[rbx+88]
 cmp rax,[rbx+GP_STATUS+64]
 jne gp_current_bad
 mov rax,[rbx+336]
 cmp rax,[rbx+GP_STATUS+112]
 jne gp_current_bad
 test DWORD PTR [rbx+GP_STATUS+124],3
 jnz gp_current_busy
 xor eax,eax
 jmp gp_current_done
gp_current_bad:
 mov eax,13
 jmp gp_current_done
gp_current_busy:
 mov eax,170
gp_current_done:
 GP_RETURN gp_current,32
GP_FRAME gp_idle,32
 mov rbx,rcx
 call gp_current
 test eax,eax
 jnz gp_idle_done
 cmp QWORD PTR [rbx+GP_STATUS+72],0
 jne gp_idle_busy
 cmp QWORD PTR [rbx+GP_STATUS+80],0
 jne gp_idle_busy
 cmp DWORD PTR [rbx+GP_STATUS+36],0
 jne gp_idle_lost
 cmp DWORD PTR [rbx+GP_STATUS+44],0
 jne gp_idle_busy
 test DWORD PTR [rbx+GP_STATUS+124],4
 jz gp_idle_state
 xor eax,eax
 jmp gp_idle_done
gp_idle_lost:
 cmp DWORD PTR [rbx+GP_STATUS+44],10
 jne gp_idle_busy
 mov DWORD PTR [rbx+44],1
 xor eax,eax
 jmp gp_idle_done
gp_idle_busy:
 mov eax,170
 jmp gp_idle_done
gp_idle_state:
 mov eax,5023
gp_idle_done:
 GP_RETURN gp_idle,32
gp_vk_error PROC PRIVATE
 mov [rcx+32],edx
 cmp edx,-4
 jne gp_vk_first
 mov DWORD PTR [rcx+44],1
gp_vk_first:
 cmp DWORD PTR [rcx+36],0
 jne gp_vk_done
 mov DWORD PTR [rcx+36],31
gp_vk_done:
 mov eax,31
 ret
gp_vk_error ENDP

; R,format,aspect -> actual optimal feature check from public handles/GIPA.
GP_FRAME gp_format,64
 mov rbx,rcx
 mov r12d,edx
 mov r13d,r8d
 mov rcx,[rbx+GP_SNAPSHOT+32]
 lea rdx,gp_format_name
 call QWORD PTR [rbx+GP_SNAPSHOT+64]
 test rax,rax
 jz gp_format_no
 mov r14,rax
 mov rcx,[rbx+GP_SNAPSHOT+40]
 mov edx,r12d
 lea r8,[rsp+48]
 call r14
 mov eax,[rsp+52]
 and eax,r13d
 cmp eax,r13d
 sete al
 movzx eax,al
 jmp gp_format_done
gp_format_no:
 xor eax,eax
gp_format_done:
 GP_RETURN gp_format,64

; New two-attachment render pass,three uniform sets and original shader modules.
; All structs are new native GUI-profile structs;no blit render state copied.
GP_FRAME gp_create_graphics,512
 mov rbx,rcx
 ; Original664 modules from the exact immutable generated pool.
 xor esi,esi
gp_graphics_shader:
 GP_ZERO 64,40
 mov DWORD PTR [rsp+64],16
 mov rax,[rbx+72]
 mov ecx,esi
 shl ecx,4
 mov rdx,[rax+rcx+24]
 mov [rsp+88],rdx
 mov rdx,[rax+rcx+16]
 mov [rsp+96],rdx
 mov rcx,[rbx+96]
 lea rdx,[rsp+64]
 xor r8d,r8d
 mov QWORD PTR [rsp+48],0
 lea r9,[rsp+48]
 call QWORD PTR [rbx+BF_CreateShaderModule]
 test eax,eax
 jnz gp_graphics_done
 mov rax,[rsp+48]
 mov [rbx+rsi*8+200],rax
 inc esi
 cmp esi,2
 jb gp_graphics_shader
 ; One uniform binding visible in both original stages.
 GP_ZERO 64,32
 GP_ZERO 128,24
 mov DWORD PTR [rsp+64],32
 mov DWORD PTR [rsp+84],1
 lea rax,[rsp+128]
 mov [rsp+88],rax
 mov DWORD PTR [rsp+132],6
 mov DWORD PTR [rsp+136],1
 mov DWORD PTR [rsp+140],011h
 mov rcx,[rbx+96]
 lea rdx,[rsp+64]
 xor r8d,r8d
 mov QWORD PTR [rsp+48],0
 lea r9,[rsp+48]
 call QWORD PTR [rbx+BF_CreateDescriptorSetLayout]
 test eax,eax
 jnz gp_graphics_done
 mov rax,[rsp+48]
 mov [rbx+216],rax
 GP_ZERO 64,40
 mov DWORD PTR [rsp+64],33
 mov DWORD PTR [rsp+84],3
 mov DWORD PTR [rsp+88],1
 lea rax,[rsp+128]
 mov [rsp+96],rax
 mov DWORD PTR [rsp+128],6
 mov DWORD PTR [rsp+132],3
 mov rcx,[rbx+96]
 lea rdx,[rsp+64]
 xor r8d,r8d
 mov QWORD PTR [rsp+48],0
 lea r9,[rsp+48]
 call QWORD PTR [rbx+BF_CreateDescriptorPool]
 test eax,eax
 jnz gp_graphics_done
 mov rax,[rsp+48]
 mov [rbx+224],rax
 GP_ZERO 64,40
 GP_ZERO 160,24
 mov DWORD PTR [rsp+64],34
 mov rax,[rbx+224]
 mov [rsp+80],rax
 mov DWORD PTR [rsp+88],3
 lea rax,[rsp+128]
 mov [rsp+96],rax
 mov rax,[rbx+216]
 mov [rsp+128],rax
 mov [rsp+136],rax
 mov [rsp+144],rax
 mov rcx,[rbx+96]
 lea rdx,[rsp+64]
 lea r8,[rsp+160]
 call QWORD PTR [rbx+BF_AllocateDescriptorSets]
 test eax,eax
 jnz gp_graphics_done
 mov rax,[rsp+160]
 mov [rbx+232],rax
 mov rax,[rsp+168]
 mov [rbx+240],rax
 mov rax,[rsp+176]
 mov [rbx+248],rax
 ; Updates only here,while the lower is idle,before any frame begins.
 GP_ZERO 64,192
 GP_ZERO 256,72
 xor esi,esi
gp_graphics_writes:
 mov eax,esi
 shl eax,6
 lea rdi,[rsp+rax+64]
 mov DWORD PTR [rdi],35
 mov rax,[rbx+rsi*8+232]
 mov [rdi+16],rax
 mov DWORD PTR [rdi+32],1
 mov DWORD PTR [rdi+36],6
 imul eax,esi,24
 lea rdx,[rsp+rax+256]
 mov [rdi+48],rdx
 mov eax,esi
 shl eax,7
 mov rcx,[rbx+rax+GP_VIEWS+72]
 mov [rdx],rcx
 mov QWORD PTR [rdx+16],144
 inc esi
 cmp esi,3
 jb gp_graphics_writes
 mov rcx,[rbx+96]
 mov edx,3
 lea r8,[rsp+64]
 xor r9d,r9d
 mov QWORD PTR [rsp+32],0
 call QWORD PTR [rbx+BF_UpdateDescriptorSets]
 GP_ZERO 64,48
 mov DWORD PTR [rsp+64],30
 mov DWORD PTR [rsp+84],1
 lea rax,[rbx+216]
 mov [rsp+88],rax
 mov rcx,[rbx+96]
 lea rdx,[rsp+64]
 xor r8d,r8d
 mov QWORD PTR [rsp+48],0
 lea r9,[rsp+48]
 call QWORD PTR [rbx+BF_CreatePipelineLayout]
 test eax,eax
 jnz gp_graphics_done
 mov rax,[rsp+48]
 mov [rbx+256],rax
 ; Color/depth LOAD. Actual explicit clear commands supply defined contents.
 GP_ZERO 64,64
 GP_ZERO 128,72
 GP_ZERO 208,16
 GP_ZERO 240,72
 GP_ZERO 320,32
 mov DWORD PTR [rsp+64],38
 mov DWORD PTR [rsp+84],2
 lea rax,[rsp+128]
 mov [rsp+88],rax
 mov DWORD PTR [rsp+96],1
 lea rax,[rsp+240]
 mov [rsp+104],rax
 mov DWORD PTR [rsp+112],1
 lea rax,[rsp+320]
 mov [rsp+120],rax
 mov DWORD PTR [rsp+132],37
 mov DWORD PTR [rsp+136],1
 mov DWORD PTR [rsp+148],2
 mov DWORD PTR [rsp+152],1
 mov DWORD PTR [rsp+156],2
 mov DWORD PTR [rsp+160],2
 mov DWORD PTR [rsp+168],126
 mov DWORD PTR [rsp+172],1
 mov DWORD PTR [rsp+184],2
 mov DWORD PTR [rsp+188],1
 mov DWORD PTR [rsp+192],3
 mov DWORD PTR [rsp+196],3
 mov DWORD PTR [rsp+212],2
 mov DWORD PTR [rsp+216],1
 mov DWORD PTR [rsp+220],3
 mov DWORD PTR [rsp+264],1
 lea rax,[rsp+208]
 mov [rsp+272],rax
 lea rax,[rsp+216]
 mov [rsp+288],rax
 mov DWORD PTR [rsp+320],-1
 mov DWORD PTR [rsp+328],01700h
 mov DWORD PTR [rsp+332],0700h
 mov DWORD PTR [rsp+336],01500h
 mov DWORD PTR [rsp+340],0780h
 mov rcx,[rbx+96]
 lea rdx,[rsp+64]
 xor r8d,r8d
 mov QWORD PTR [rsp+48],0
 lea r9,[rsp+48]
 call QWORD PTR [rbx+BF_CreateRenderPass]
 test eax,eax
 jnz gp_graphics_done
 mov rax,[rsp+48]
 mov [rbx+264],rax
 GP_ZERO 64,144
 GP_ZERO 240,96
 mov DWORD PTR [rsp+64],28
 mov DWORD PTR [rsp+84],2
 lea rax,[rsp+240]
 mov [rsp+88],rax
 lea rax,gp_vertex_input
 mov [rsp+96],rax
 lea rax,gp_assembly
 mov [rsp+104],rax
 lea rax,gp_viewport_state
 mov [rsp+120],rax
 lea rax,gp_raster
 mov [rsp+128],rax
 lea rax,gp_multisample
 mov [rsp+136],rax
 lea rax,gp_depth_stencil
 mov [rsp+144],rax
 lea rax,gp_color_blend
 mov [rsp+152],rax
 lea rax,gp_dynamic
 mov [rsp+160],rax
 mov rax,[rbx+256]
 mov [rsp+168],rax
 mov rax,[rbx+264]
 mov [rsp+176],rax
 mov DWORD PTR [rsp+200],-1
 mov DWORD PTR [rsp+240],18
 mov DWORD PTR [rsp+260],1
 mov rax,[rbx+200]
 mov [rsp+264],rax
 lea rax,gp_main
 mov [rsp+272],rax
 mov DWORD PTR [rsp+288],18
 mov DWORD PTR [rsp+308],16
 mov rax,[rbx+208]
 mov [rsp+312],rax
 lea rax,gp_main
 mov [rsp+320],rax
 mov rcx,[rbx+96]
 xor edx,edx
 mov r8d,1
 lea r9,[rsp+64]
 mov QWORD PTR [rsp+32],0
 mov QWORD PTR [rsp+48],0
 lea rax,[rsp+48]
 mov [rsp+40],rax
 call QWORD PTR [rbx+BF_CreateGraphicsPipelines]
 test eax,eax
 jnz gp_graphics_done
 mov rax,[rsp+48]
 mov [rbx+272],rax
 GP_ZERO 64,64
 mov DWORD PTR [rsp+64],37
 mov rax,[rbx+264]
 mov [rsp+88],rax
 mov DWORD PTR [rsp+96],2
 lea rax,[rsp+144]
 mov [rsp+104],rax
 mov rax,[rbx+288]
 mov [rsp+112],rax
 mov DWORD PTR [rsp+120],1
 mov rax,[rbx+168]
 mov [rsp+144],rax
 mov rax,[rbx+192]
 mov [rsp+152],rax
 mov rcx,[rbx+96]
 lea rdx,[rsp+64]
 xor r8d,r8d
 mov QWORD PTR [rsp+48],0
 lea r9,[rsp+48]
 call QWORD PTR [rbx+BF_CreateFramebuffer]
 test eax,eax
 jnz gp_graphics_done
 mov rax,[rsp+48]
 mov [rbx+280],rax
 xor eax,eax
gp_graphics_done:
 GP_RETURN gp_create_graphics,512


PUBLIC boom_vulkan_gui_pipeline_init_v1
GP_FRAME boom_vulkan_gui_pipeline_init_v1,32,PUBLIC
 mov rbx,rcx
 mov r12,rdx
 mov r13,r8
 lea rax,boom_vulkan_gui_pipeline_pool_v1
 cmp r9,rax
 jne gp_init_args
 mov edx,8192
 call gp_range
 test eax,eax
 jz gp_init_args
 mov rcx,r12
 mov edx,2048
 call gp_range
 test eax,eax
 jz gp_init_args
 mov rcx,r13
 mov edx,4096
 call gp_range
 test eax,eax
 jz gp_init_args
 mov rcx,rbx
 mov edx,8192
 mov r8,r12
 mov r9d,2048
 call gp_disjoint
 test eax,eax
 jz gp_init_args
 mov rcx,r12
 mov edx,2048
 mov r8,r13
 mov r9d,4096
 call gp_disjoint
 test eax,eax
 jz gp_init_args
 mov rcx,rbx
 mov edx,8192
 mov r8,r13
 mov r9d,4096
 call gp_disjoint
 test eax,eax
 jz gp_init_args
 xor esi,esi
gp_init_zero:
 cmp QWORD PTR [rbx+rsi],0
 jne gp_init_state
 add esi,8
 cmp esi,8192
 jb gp_init_zero
 call GetCurrentThreadId
 mov [rbx+16],eax
 mov DWORD PTR [rbx],031524747h
 mov DWORD PTR [rbx+4],1
 mov DWORD PTR [rbx+8],8192
 mov DWORD PTR [rbx+12],1
 mov [rbx+48],rbx
 mov [rbx+56],r12
 mov [rbx+64],r13
 lea rax,boom_vulkan_gui_pipeline_pool_v1
 mov [rbx+72],rax
 xor eax,eax
 jmp gp_init_done
gp_init_args:
 mov eax,87
 jmp gp_init_done
gp_init_state:
 mov eax,5023
gp_init_done:
 GP_RETURN boom_vulkan_gui_pipeline_init_v1,32

PUBLIC boom_vulkan_gui_pipeline_open_v1
GP_FRAME boom_vulkan_gui_pipeline_open_v1,320,PUBLIC
 mov rbx,rcx
 mov r12,rdx
 call gp_enter
 test eax,eax
 jnz gp_open_done
 cmp DWORD PTR [rbx+12],1
 je gp_open_args_check
 cmp DWORD PTR [rbx+12],4
 jne gp_open_state
gp_open_args_check:
 mov rcx,rbx
 mov rdx,r12
 mov r8d,128
 call gp_span
 test eax,eax
 jz gp_open_args
 cmp DWORD PTR [r12],031435047h
 jne gp_open_data
 cmp DWORD PTR [r12+4],1
 jne gp_open_data
 cmp DWORD PTR [r12+8],128
 jne gp_open_data
 cmp DWORD PTR [r12+12],1
 jne gp_open_data
 mov eax,[r12+16]
 dec eax
 cmp eax,63
 ja gp_open_args
 mov eax,[r12+20]
 dec eax
 cmp eax,63
 ja gp_open_args
 cmp DWORD PTR [r12+24],0FFh
 jne gp_open_data
 cmp DWORD PTR [r12+28],15
 jne gp_open_data
 cmp DWORD PTR [r12+32],1
 jne gp_open_data
 cmp QWORD PTR [r12+36],0
 jne gp_open_data
 cmp QWORD PTR [r12+44],0
 jne gp_open_data
 cmp DWORD PTR [r12+56],03F800000h
 jne gp_open_data
 cmp DWORD PTR [r12+60],1
 jne gp_open_data
 cmp QWORD PTR [r12+88],0
 jne gp_open_data
 cmp QWORD PTR [r12+104],0
 jne gp_open_data
 cmp QWORD PTR [r12+120],0
 jne gp_open_data
 mov rax,[r12+16]
 cmp rax,[r12+96]
 jne gp_open_data
 cmp rax,[r12+112]
 jne gp_open_data
 ; Three distinct native UBO owners,complete spans disjoint from this realm.
 xor esi,esi
gp_open_ubo_check:
 mov rdx,[r12+rsi*8+64]
 mov rcx,rbx
 mov r8d,2048
 call gp_span
 test eax,eax
 jz gp_open_args
 mov rax,[r12+rsi*8+64]
 mov [rbx+rsi*8+344],rax
 inc esi
 cmp esi,3
 jb gp_open_ubo_check
 mov rax,[rbx+344]
 cmp rax,[rbx+352]
 je gp_open_args
 cmp rax,[rbx+360]
 je gp_open_args
 mov rax,[rbx+352]
 cmp rax,[rbx+360]
 je gp_open_args
 mov rcx,[rbx+344]
 mov edx,2048
 mov r8,[rbx+352]
 mov r9d,2048
 call gp_disjoint
 test eax,eax
 jz gp_open_args
 mov rcx,[rbx+344]
 mov edx,2048
 mov r8,[rbx+360]
 mov r9d,2048
 call gp_disjoint
 test eax,eax
 jz gp_open_args
 mov rcx,[rbx+352]
 mov edx,2048
 mov r8,[rbx+360]
 mov r9d,2048
 call gp_disjoint
 test eax,eax
 jz gp_open_args
 lea rdi,[rbx+GP_CONFIG]
 mov rsi,r12
 mov ecx,16
 rep movsq
 mov rax,[r12+16]
 mov [rbx+288],rax
 mov eax,[r12+52]
 mov [rbx+296],eax
 mov DWORD PTR [rbx+300],03F800000h
 mov DWORD PTR [rbx+28],1
 mov rcx,[rbx+56]
 lea rdx,[rbx+GP_SNAPSHOT]
 mov r8d,768
 call boom_vulkan_frame_owner_child_acquire
 test eax,eax
 jnz gp_open_leave
 mov rax,[rbx+GP_SNAPSHOT+24]
 mov [rbx+80],rax
 mov rax,[rbx+GP_SNAPSHOT+104]
 mov [rbx+88],rax
 mov rax,[rbx+GP_SNAPSHOT+112]
 mov [rbx+336],rax
 mov rax,[rbx+GP_SNAPSHOT+48]
 mov [rbx+96],rax
 mov DWORD PTR [rbx+12],5
 ; Resources are retained for explicit close from this point forward.
 mov DWORD PTR [rbx+44],0
 mov DWORD PTR [rbx+32],0
 mov DWORD PTR [rbx+304],0
 mov DWORD PTR [rbx+308],0
 mov DWORD PTR [rbx+312],0
 mov DWORD PTR [rbx+316],0
 xor esi,esi
gp_open_views:
 mov ecx,esi
 shl ecx,7
 lea rdx,[rbx+rcx+GP_VIEWS]
 mov rcx,[rbx+rsi*8+344]
 mov r8d,128
 call boom_ui_uniform_upload_view_acquire_v1
 test eax,eax
 jnz gp_open_leave
 bts DWORD PTR [rbx+324],esi
 mov ecx,esi
 shl ecx,7
 lea rdi,[rbx+rcx+GP_VIEWS]
 mov rax,[rbx+56]
 cmp rax,[rdi+32]
 jne gp_open_data
 mov rax,[rbx+96]
 cmp rax,[rdi+48]
 jne gp_open_data
 mov rax,[rbx+88]
 cmp rax,[rdi+56]
 jne gp_open_data
 mov rax,[rbx+336]
 cmp rax,[rdi+64]
 jne gp_open_data
 cmp QWORD PTR [rdi+80],0
 jne gp_open_data
 cmp QWORD PTR [rdi+88],144
 jne gp_open_data
 cmp DWORD PTR [rdi+112],1
 jne gp_open_data
 mov rax,0EEC1EA81A28DDAF0h
 cmp rax,[rdi+104]
 jne gp_open_data
 inc esi
 cmp esi,3
 jb gp_open_views
 mov DWORD PTR [rbx+28],2
 ; Resolve only this provider's used Vulkan entry points.
 lea r15,gp_names
 xor esi,esi
gp_open_dispatch:
 mov r14,rsi
 shl r14,4
 add r14,r15
 mov rcx,[rbx+96]
 mov rdx,[r14]
 call QWORD PTR [rbx+GP_SNAPSHOT+56]
 test rax,rax
 jz gp_open_unsupported
 mov ecx,[r14+8]
 mov [rbx+rcx],rax
 inc esi
 cmp esi,GP_NAMES_COUNT
 jb gp_open_dispatch
 mov rcx,rbx
 mov edx,37
 mov r8d,0C180h
 call gp_format
 test eax,eax
 jz gp_open_unsupported
 mov rcx,rbx
 mov edx,126
 mov r8d,08200h
 call gp_format
 test eax,eax
 jz gp_open_unsupported
 mov DWORD PTR [rbx+28],3
 mov rcx,rbx
 mov edx,80
 mov r8d,0C0h
 lea r9,[rbx+104]
 call gp_buffer
 test eax,eax
 jnz gp_open_vk
 mov rcx,[rbx+96]
 mov rdx,[rbx+112]
 xor r8d,r8d
 mov r9d,80
 mov QWORD PTR [rsp+32],0
 mov QWORD PTR [rsp+48],0
 lea rax,[rsp+48]
 mov [rsp+40],rax
 call QWORD PTR [rbx+BF_MapMemory]
 test eax,eax
 jnz gp_open_vk
 mov rax,[rsp+48]
 mov [rbx+120],rax
 mov rdi,rax
 lea rsi,gp_geometry
 mov ecx,10
 rep movsq
 mov rcx,[rbx+96]
 mov rdx,[rbx+112]
 call QWORD PTR [rbx+BF_UnmapMemory]
 mov QWORD PTR [rbx+120],0
 mov eax,[rbx+288]
 imul eax,[rbx+292]
 shl eax,2
 mov [rbx+368],eax
 mov rcx,rbx
 mov edx,eax
 mov r8d,2
 lea r9,[rbx+128]
 call gp_buffer
 test eax,eax
 jnz gp_open_vk
 GP_ZERO 64,16
 mov DWORD PTR [rsp+64],37
 mov rax,[rbx+288]
 mov [rsp+68],rax
 mov DWORD PTR [rsp+76],013h
 mov rcx,rbx
 lea rdx,[rsp+64]
 lea r8,[rbx+152]
 call gp_image
 test eax,eax
 jnz gp_open_vk
 mov DWORD PTR [rsp+64],126
 mov DWORD PTR [rsp+76],022h
 mov rcx,rbx
 lea rdx,[rsp+64]
 lea r8,[rbx+176]
 call gp_depth_image
 test eax,eax
 jnz gp_open_vk
 mov rcx,rbx
 call gp_create_graphics
 test eax,eax
 jnz gp_open_vk
 mov DWORD PTR [rbx+12],2
 xor eax,eax
 jmp gp_open_leave
gp_open_args:
 mov eax,87
 jmp gp_open_leave
gp_open_data:
 mov eax,13
 jmp gp_open_leave
gp_open_state:
 mov eax,5023
 jmp gp_open_leave
gp_open_unsupported:
 mov eax,50
 jmp gp_open_leave
gp_open_vk:
 mov edx,eax
 mov rcx,rbx
 call gp_vk_error
gp_open_leave:
 mov [rbx+24],eax
 mov DWORD PTR [rbx+20],0
gp_open_done:
 GP_RETURN boom_vulkan_gui_pipeline_open_v1,320

; Owner,image,oldLayout,newLayout;fifth DWORD exact aspect1(color)/2(depth).
GP_FRAME gp_image_barrier,224
 mov rbx,rcx
 mov r12,rdx
 mov r13d,r8d
 mov r14d,r9d
 mov esi,[rsp+320]
 GP_ZERO 112,72
 mov DWORD PTR [rsp+112],45
 mov [rsp+136],r13d
 mov [rsp+140],r14d
 mov DWORD PTR [rsp+144],-1
 mov DWORD PTR [rsp+148],-1
 mov [rsp+152],r12
 mov [rsp+160],esi
 mov DWORD PTR [rsp+168],1
 mov DWORD PTR [rsp+176],1
 mov edx,1
 test r13d,r13d
 jz gp_bar_dest
 mov edx,0400h
 mov DWORD PTR [rsp+128],0100h
 cmp r13d,2
 je gp_bar_dest
 mov edx,0300h
 mov DWORD PTR [rsp+128],0400h
 cmp r13d,3
 je gp_bar_dest
 mov edx,01000h
 mov DWORD PTR [rsp+128],0800h
 cmp r13d,6
 je gp_bar_dest
 mov DWORD PTR [rsp+128],01000h
gp_bar_dest:
 mov r8d,0400h
 mov DWORD PTR [rsp+132],0180h
 cmp r14d,2
 je gp_bar_call
 mov r8d,0300h
 mov DWORD PTR [rsp+132],0600h
 cmp r14d,3
 je gp_bar_call
 mov r8d,01000h
 mov DWORD PTR [rsp+132],0800h
 cmp r14d,6
 je gp_bar_call
 mov DWORD PTR [rsp+132],01000h
gp_bar_call:
 mov rcx,[rbx+GP_GUARD+104]
 xor r9d,r9d
 mov QWORD PTR [rsp+32],0
 mov QWORD PTR [rsp+40],0
 mov QWORD PTR [rsp+48],0
 mov QWORD PTR [rsp+56],0
 mov QWORD PTR [rsp+64],1
 lea rax,[rsp+112]
 mov [rsp+72],rax
 call QWORD PTR [rbx+BF_CmdPipelineBarrier]
 GP_RETURN gp_image_barrier,224

; All commands below use the canonical command buffer inside the held Guard.
GP_FRAME gp_record,432
 mov rbx,rcx
 ; Explicit host visibility for geometry and the three already immutable UBOs.
 GP_ZERO 96,224
 xor esi,esi
gp_record_host:
 imul eax,esi,56
 lea rdi,[rsp+rax+96]
 mov DWORD PTR [rdi],44
 mov DWORD PTR [rdi+16],04000h
 mov DWORD PTR [rdi+20],8
 mov DWORD PTR [rdi+24],-1
 mov DWORD PTR [rdi+28],-1
 mov eax,esi
 shl eax,7
 mov rax,[rbx+rax+GP_VIEWS+72]
 mov [rdi+32],rax
 mov QWORD PTR [rdi+48],144
 inc esi
 cmp esi,3
 jb gp_record_host
 mov DWORD PTR [rsp+264],44
 mov DWORD PTR [rsp+280],04000h
 mov DWORD PTR [rsp+284],6
 mov DWORD PTR [rsp+288],-1
 mov DWORD PTR [rsp+292],-1
 mov rax,[rbx+104]
 mov [rsp+296],rax
 mov QWORD PTR [rsp+312],80
 mov rcx,[rbx+GP_GUARD+104]
 mov edx,04000h
 mov r8d,08Ch
 xor r9d,r9d
 mov QWORD PTR [rsp+32],0
 mov QWORD PTR [rsp+40],0
 mov QWORD PTR [rsp+48],4
 lea rax,[rsp+96]
 mov [rsp+56],rax
 mov QWORD PTR [rsp+64],0
 mov QWORD PTR [rsp+72],0
 call QWORD PTR [rbx+BF_CmdPipelineBarrier]
 mov rcx,rbx
 mov rdx,[rbx+152]
 xor r8d,r8d
 mov r9d,7
 mov QWORD PTR [rsp+32],1
 call gp_image_barrier
 mov rcx,rbx
 mov rdx,[rbx+176]
 xor r8d,r8d
 mov r9d,7
 mov QWORD PTR [rsp+32],2
 call gp_image_barrier
 mov esi,[rbx+296]
 xor edi,edi
gp_record_clear_lanes:
 mov eax,esi
 and eax,255
 cvtsi2ss xmm0,eax
 divss xmm0,DWORD PTR gp_float255
 movss DWORD PTR [rsp+rdi*4+64],xmm0
 shr esi,8
 inc edi
 cmp edi,4
 jb gp_record_clear_lanes
 GP_ZERO 96,24
 mov DWORD PTR [rsp+96],1
 mov DWORD PTR [rsp+104],1
 mov DWORD PTR [rsp+112],1
 mov rcx,[rbx+GP_GUARD+104]
 mov rdx,[rbx+152]
 mov r8d,7
 lea r9,[rsp+64]
 mov QWORD PTR [rsp+32],1
 lea rax,[rsp+96]
 mov [rsp+40],rax
 call QWORD PTR [rbx+BF_CmdClearColorImage]
 mov DWORD PTR [rsp+64],03F800000h
 mov DWORD PTR [rsp+68],0
 mov DWORD PTR [rsp+96],2
 mov rcx,[rbx+GP_GUARD+104]
 mov rdx,[rbx+176]
 mov r8d,7
 lea r9,[rsp+64]
 mov QWORD PTR [rsp+32],1
 lea rax,[rsp+96]
 mov [rsp+40],rax
 call QWORD PTR [rbx+GP_ClearDepth]
 mov rcx,rbx
 mov rdx,[rbx+152]
 mov r8d,7
 mov r9d,2
 mov QWORD PTR [rsp+32],1
 call gp_image_barrier
 mov rcx,rbx
 mov rdx,[rbx+176]
 mov r8d,7
 mov r9d,3
 mov QWORD PTR [rsp+32],2
 call gp_image_barrier
 ; Both render-pass attachments LOAD actual cleared contents.
 GP_ZERO 96,64
 mov DWORD PTR [rsp+96],43
 mov rax,[rbx+264]
 mov [rsp+112],rax
 mov rax,[rbx+280]
 mov [rsp+120],rax
 mov rax,[rbx+288]
 mov [rsp+136],rax
 mov DWORD PTR [rbx+372],1
 mov rcx,[rbx+GP_GUARD+104]
 lea rdx,[rsp+96]
 xor r8d,r8d
 call QWORD PTR [rbx+BF_CmdBeginRenderPass]
 GP_ZERO 160,24
 cvtsi2ss xmm0,DWORD PTR [rbx+288]
 movss DWORD PTR [rsp+168],xmm0
 cvtsi2ss xmm0,DWORD PTR [rbx+292]
 movss DWORD PTR [rsp+172],xmm0
 mov DWORD PTR [rsp+180],03F800000h
 mov rcx,[rbx+GP_GUARD+104]
 xor edx,edx
 mov r8d,1
 lea r9,[rsp+160]
 call QWORD PTR [rbx+BF_CmdSetViewport]
 mov QWORD PTR [rsp+192],0
 mov rax,[rbx+288]
 mov [rsp+200],rax
 mov rcx,[rbx+GP_GUARD+104]
 xor edx,edx
 mov r8d,1
 lea r9,[rsp+192]
 call QWORD PTR [rbx+BF_CmdSetScissor]
 mov rcx,[rbx+GP_GUARD+104]
 xor edx,edx
 mov r8,[rbx+272]
 call QWORD PTR [rbx+BF_CmdBindPipeline]
 mov QWORD PTR [rsp+208],0
 mov rcx,[rbx+GP_GUARD+104]
 xor edx,edx
 mov r8d,1
 lea r9,[rbx+104]
 lea rax,[rsp+208]
 mov [rsp+32],rax
 call QWORD PTR [rbx+BF_CmdBindVertexBuffers]
 mov rcx,[rbx+GP_GUARD+104]
 mov rdx,[rbx+104]
 mov r8d,64
 xor r9d,r9d
 call QWORD PTR [rbx+BF_CmdBindIndexBuffer]
 xor esi,esi
gp_record_three:
 mov rcx,[rbx+GP_GUARD+104]
 xor edx,edx
 mov r8,[rbx+256]
 xor r9d,r9d
 mov QWORD PTR [rsp+32],1
 lea rax,[rbx+rsi*8+232]
 mov [rsp+40],rax
 mov QWORD PTR [rsp+48],0
 mov QWORD PTR [rsp+56],0
 call QWORD PTR [rbx+BF_CmdBindDescriptorSets]
 mov rcx,[rbx+GP_GUARD+104]
 mov edx,6
 mov r8d,1
 xor r9d,r9d
 mov QWORD PTR [rsp+32],0
 mov QWORD PTR [rsp+40],0
 call QWORD PTR [rbx+BF_CmdDrawIndexed]
 inc esi
 cmp esi,3
 jb gp_record_three
 mov rcx,[rbx+GP_GUARD+104]
 call QWORD PTR [rbx+BF_CmdEndRenderPass]
 mov DWORD PTR [rbx+372],0
 mov rcx,rbx
 mov rdx,[rbx+152]
 mov r8d,2
 mov r9d,6
 mov QWORD PTR [rsp+32],1
 call gp_image_barrier
 GP_ZERO 96,56
 mov DWORD PTR [rsp+112],1
 mov DWORD PTR [rsp+124],1
 mov rax,[rbx+288]
 mov [rsp+140],rax
 mov DWORD PTR [rsp+148],1
 mov rcx,[rbx+GP_GUARD+104]
 mov rdx,[rbx+152]
 mov r8d,6
 mov r9,[rbx+128]
 mov QWORD PTR [rsp+32],1
 lea rax,[rsp+96]
 mov [rsp+40],rax
 call QWORD PTR [rbx+BF_CmdCopyImageToBuffer]
 mov rcx,rbx
 mov rdx,[rbx+152]
 mov r8d,6
 mov r9d,2
 mov QWORD PTR [rsp+32],1
 call gp_image_barrier
 GP_ZERO 96,56
 mov DWORD PTR [rsp+96],44
 mov DWORD PTR [rsp+112],01000h
 mov DWORD PTR [rsp+116],02000h
 mov DWORD PTR [rsp+120],-1
 mov DWORD PTR [rsp+124],-1
 mov rax,[rbx+128]
 mov [rsp+128],rax
 mov eax,[rbx+368]
 mov [rsp+144],rax
 mov rcx,[rbx+GP_GUARD+104]
 mov edx,01000h
 mov r8d,04000h
 xor r9d,r9d
 mov QWORD PTR [rsp+32],0
 mov QWORD PTR [rsp+40],0
 mov QWORD PTR [rsp+48],1
 lea rax,[rsp+96]
 mov [rsp+56],rax
 mov QWORD PTR [rsp+64],0
 mov QWORD PTR [rsp+72],0
 call QWORD PTR [rbx+BF_CmdPipelineBarrier]
 GP_RETURN gp_record,432

; Caller owns enter;retry stages never repeat recorded commands.
GP_FRAME gp_advance,32
 mov rbx,rcx
 call gp_current
 test eax,eax
 jnz gp_advance_done
 cmp DWORD PTR [rbx+GP_STATUS+36],0
 jne gp_advance_state
 cmp DWORD PTR [rbx+316],1
 jne gp_advance_existing
 mov rax,[rbx+328]
 test rax,rax
 jnz gp_advance_pending_identity
 ; No token was captured:only an actually idle lower permits a fresh begin.
 cmp QWORD PTR [rbx+GP_STATUS+72],0
 jne gp_advance_bad
 cmp QWORD PTR [rbx+GP_STATUS+80],0
 jne gp_advance_bad
 jmp gp_advance_begin
gp_advance_pending_identity:
 cmp rax,[rbx+GP_STATUS+80]
 jne gp_advance_bad
 mov rax,[rbx+80]
 cmp rax,[rbx+GP_STATUS+72]
 jne gp_advance_bad
 cmp DWORD PTR [rbx+GP_STATUS+44],1
 je gp_advance_begin
 cmp DWORD PTR [rbx+GP_STATUS+44],2
 jne gp_advance_bad
gp_advance_begin:
 mov rcx,[rbx+56]
 mov rdx,[rbx+80]
 lea r8,[rbx+GP_FRAME_VIEW]
 mov r9d,128
 call boom_vulkan_frame_owner_begin
 test eax,eax
 jnz gp_advance_begin_failed
 mov rax,[rbx+GP_FRAME_VIEW+24]
 mov [rbx+328],rax
 mov DWORD PTR [rbx+316],2
 jmp gp_advance_guard
gp_advance_begin_failed:
 ; Capture only immediately after OUR begin returned,before handing control
 ; back to a caller. A later arbitrary same-child frame is never adopted.
 mov r15d,eax
 mov rcx,rbx
 call gp_current
 test eax,eax
 jnz gp_advance_begin_failed_return
 mov rax,[rbx+80]
 cmp rax,[rbx+GP_STATUS+72]
 jne gp_advance_begin_failed_return
 mov rax,[rbx+GP_STATUS+80]
 test rax,rax
 jz gp_advance_begin_failed_return
 cmp DWORD PTR [rbx+GP_STATUS+44],1
 je gp_advance_begin_latch
 cmp DWORD PTR [rbx+GP_STATUS+44],2
 jne gp_advance_begin_failed_return
gp_advance_begin_latch:
 cmp QWORD PTR [rbx+328],0
 je gp_advance_begin_store
 cmp rax,[rbx+328]
 jne gp_advance_begin_failed_return
gp_advance_begin_store:
 mov [rbx+328],rax
gp_advance_begin_failed_return:
 mov eax,r15d
 jmp gp_advance_done
gp_advance_existing:
 mov rax,[rbx+80]
 cmp rax,[rbx+GP_STATUS+72]
 jne gp_advance_bad
 mov rax,[rbx+328]
 cmp rax,[rbx+GP_STATUS+80]
 jne gp_advance_bad
 cmp DWORD PTR [rbx+316],2
 jne gp_advance_release
gp_advance_guard:
 mov rcx,[rbx+56]
 lea rdx,[rbx+GP_FRAME_VIEW]
 lea r8,[rbx+GP_GUARD]
 mov r9d,192
 call boom_vulkan_frame_record_acquire
 test eax,eax
 jnz gp_advance_done
 mov DWORD PTR [rbx+320],1
 mov DWORD PTR [rbx+316],3
 mov rcx,rbx
 call gp_record
 mov DWORD PTR [rbx+316],4
gp_advance_release:
 cmp DWORD PTR [rbx+316],4
 jne gp_advance_end
 mov rcx,[rbx+56]
 lea rdx,[rbx+GP_GUARD]
 call boom_vulkan_frame_record_release
 test eax,eax
 jnz gp_advance_done
 mov DWORD PTR [rbx+320],0
 mov DWORD PTR [rbx+316],5
gp_advance_end:
 cmp DWORD PTR [rbx+316],5
 jne gp_advance_state
 mov rcx,[rbx+56]
 mov rdx,[rbx+328]
 call boom_vulkan_frame_owner_end
 test eax,eax
 jnz gp_advance_done
 mov DWORD PTR [rbx+316],0
 mov QWORD PTR [rbx+328],0
 mov DWORD PTR [rbx+304],2
 mov DWORD PTR [rbx+308],3
 mov DWORD PTR [rbx+312],1
 mov DWORD PTR [rbx+12],2
 jmp gp_advance_done
gp_advance_bad:
 mov eax,13
 jmp gp_advance_done
gp_advance_state:
 mov eax,5023
gp_advance_done:
 GP_RETURN gp_advance,32

PUBLIC boom_vulkan_gui_pipeline_draw_v1
GP_FRAME boom_vulkan_gui_pipeline_draw_v1,32,PUBLIC
 mov rbx,rcx
 call gp_enter
 test eax,eax
 jnz gp_draw_done
 cmp DWORD PTR [rbx+12],2
 jne gp_draw_state
 cmp DWORD PTR [rbx+312],0
 jne gp_draw_state
 mov rcx,rbx
 call gp_idle
 test eax,eax
 jnz gp_draw_leave
 cmp DWORD PTR [rbx+44],0
 jne gp_draw_state
 mov DWORD PTR [rbx+316],1
 mov DWORD PTR [rbx+12],3
 mov rcx,rbx
 call gp_advance
 jmp gp_draw_leave
gp_draw_state:
 mov eax,5023
gp_draw_leave:
 mov [rbx+24],eax
 mov DWORD PTR [rbx+20],0
gp_draw_done:
 GP_RETURN boom_vulkan_gui_pipeline_draw_v1,32
PUBLIC boom_vulkan_gui_pipeline_resume_v1
GP_FRAME boom_vulkan_gui_pipeline_resume_v1,32,PUBLIC
 mov rbx,rcx
 call gp_enter
 test eax,eax
 jnz gp_resume_done
 cmp DWORD PTR [rbx+12],3
 jne gp_resume_state
 mov rcx,rbx
 call gp_advance
 jmp gp_resume_leave
gp_resume_state:
 mov eax,5023
gp_resume_leave:
 mov [rbx+24],eax
 mov DWORD PTR [rbx+20],0
gp_resume_done:
 GP_RETURN boom_vulkan_gui_pipeline_resume_v1,32
PUBLIC boom_vulkan_gui_pipeline_abort_v1
GP_FRAME boom_vulkan_gui_pipeline_abort_v1,32,PUBLIC
 mov rbx,rcx
 call gp_enter
 test eax,eax
 jnz gp_abort_done
 cmp DWORD PTR [rbx+12],3
 jne gp_abort_state
 mov rcx,rbx
 call gp_current
 test eax,eax
 jnz gp_abort_leave
 mov rax,[rbx+GP_STATUS+72]
 mov rdx,[rbx+GP_STATUS+80]
 test rax,rax
 jnz gp_abort_owned_identity
 test rdx,rdx
 jnz gp_abort_data
 ; Public0/0 may only retire local pixels after independently proven idle
 ; or explicit lost-terminal state. Never call abort on a consumed token.
 cmp DWORD PTR [rbx+320],0
 jne gp_abort_data
 mov rcx,rbx
 call gp_idle
 test eax,eax
 jnz gp_abort_leave
 jmp gp_abort_retire
gp_abort_owned_identity:
 cmp rax,[rbx+80]
 jne gp_abort_data
 cmp QWORD PTR [rbx+328],0
 je gp_abort_data
 cmp rdx,[rbx+328]
 jne gp_abort_data
 cmp DWORD PTR [rbx+316],1
 jne gp_abort_guard_owned
 ; Unpublished begin may be settled only with the token latched from its
 ; own immediate failure observation and the actual beginpending phase.
 cmp DWORD PTR [rbx+GP_STATUS+44],1
 je gp_abort_guard_owned
 cmp DWORD PTR [rbx+GP_STATUS+44],2
 jne gp_abort_data
gp_abort_guard_owned:
 cmp DWORD PTR [rbx+320],0
 je gp_abort_lower
 mov rcx,[rbx+56]
 lea rdx,[rbx+GP_GUARD]
 call boom_vulkan_frame_record_release
 test eax,eax
 jnz gp_abort_leave
 mov DWORD PTR [rbx+320],0
gp_abort_lower:
 mov rcx,[rbx+56]
 mov rdx,[rbx+80]
 call boom_vulkan_frame_owner_abort
 test eax,eax
 jnz gp_abort_leave
gp_abort_retire:
 mov DWORD PTR [rbx+316],0
 mov QWORD PTR [rbx+328],0
 mov DWORD PTR [rbx+312],0
 mov DWORD PTR [rbx+12],5
 jmp gp_abort_leave
gp_abort_state:
 mov eax,5023
 jmp gp_abort_leave
gp_abort_data:
 mov eax,13
gp_abort_leave:
 mov [rbx+24],eax
 mov DWORD PTR [rbx+20],0
gp_abort_done:
 GP_RETURN boom_vulkan_gui_pipeline_abort_v1,32

PUBLIC boom_vulkan_gui_pipeline_read_v1
GP_FRAME boom_vulkan_gui_pipeline_read_v1,64,PUBLIC
 mov rbx,rcx
 mov r12,rdx
 mov r13,r8
 call gp_enter
 test eax,eax
 jnz gp_read_done
 cmp DWORD PTR [rbx+12],2
 jne gp_read_state
 cmp DWORD PTR [rbx+312],1
 jne gp_read_state
 mov eax,[rbx+368]
 cmp r13,rax
 jne gp_read_args
 mov rcx,rbx
 mov rdx,r12
 mov r8,r13
 call gp_output
 test eax,eax
 jz gp_read_args
 mov rcx,rbx
 call gp_idle
 test eax,eax
 jnz gp_read_leave
 cmp DWORD PTR [rbx+44],0
 jne gp_read_state
 mov rcx,[rbx+96]
 mov rdx,[rbx+136]
 xor r8d,r8d
 mov r9,r13
 mov QWORD PTR [rsp+32],0
 mov QWORD PTR [rsp+48],0
 lea rax,[rsp+48]
 mov [rsp+40],rax
 call QWORD PTR [rbx+BF_MapMemory]
 test eax,eax
 jnz gp_read_vk
 mov rsi,[rsp+48]
 mov [rbx+144],rsi
 mov rdi,r12
 mov rcx,r13
 rep movsb
 mov rcx,[rbx+96]
 mov rdx,[rbx+136]
 call QWORD PTR [rbx+BF_UnmapMemory]
 mov QWORD PTR [rbx+144],0
 xor eax,eax
 jmp gp_read_leave
gp_read_vk:
 mov edx,eax
 mov rcx,rbx
 call gp_vk_error
 jmp gp_read_leave
gp_read_args:
 mov eax,87
 jmp gp_read_leave
gp_read_state:
 mov eax,5023
gp_read_leave:
 mov [rbx+24],eax
 mov DWORD PTR [rbx+20],0
gp_read_done:
 GP_RETURN boom_vulkan_gui_pipeline_read_v1,64

GP_DESTROY MACRO off,fn
 LOCAL empty
 mov rdx,[rbx+off]
 test rdx,rdx
 jz empty
 mov rcx,[rbx+96]
 xor r8d,r8d
 call QWORD PTR [rbx+fn]
 mov QWORD PTR [rbx+off],0
empty:
ENDM
PUBLIC boom_vulkan_gui_pipeline_close_v1
GP_FRAME boom_vulkan_gui_pipeline_close_v1,32,PUBLIC
 mov rbx,rcx
 call gp_enter
 test eax,eax
 jnz gp_close_done
 cmp DWORD PTR [rbx+12],1
 je gp_close_empty
 cmp DWORD PTR [rbx+12],4
 je gp_close_empty
 cmp DWORD PTR [rbx+12],2
 je gp_close_owned
 cmp DWORD PTR [rbx+12],5
 jne gp_close_state
gp_close_owned:
 cmp DWORD PTR [rbx+316],0
 jne gp_close_busy
 cmp DWORD PTR [rbx+320],0
 jne gp_close_busy
 cmp QWORD PTR [rbx+80],0
 je gp_close_data
 mov rcx,rbx
 call gp_idle
 test eax,eax
 jnz gp_close_leave
 mov rax,[rbx+120]
 test rax,rax
 jz gp_close_readmap
 mov rcx,[rbx+96]
 mov rdx,[rbx+112]
 call QWORD PTR [rbx+BF_UnmapMemory]
 mov QWORD PTR [rbx+120],0
gp_close_readmap:
 mov rax,[rbx+144]
 test rax,rax
 jz gp_close_resources
 mov rcx,[rbx+96]
 mov rdx,[rbx+136]
 call QWORD PTR [rbx+BF_UnmapMemory]
 mov QWORD PTR [rbx+144],0
gp_close_resources:
 GP_DESTROY 280,BF_DestroyFramebuffer
 GP_DESTROY 272,BF_DestroyPipeline
 GP_DESTROY 264,BF_DestroyRenderPass
 GP_DESTROY 256,BF_DestroyPipelineLayout
 GP_DESTROY 224,BF_DestroyDescriptorPool
 mov QWORD PTR [rbx+232],0
 mov QWORD PTR [rbx+240],0
 mov QWORD PTR [rbx+248],0
 GP_DESTROY 216,BF_DestroyDescriptorSetLayout
 GP_DESTROY 200,BF_DestroyShaderModule
 GP_DESTROY 208,BF_DestroyShaderModule
 GP_DESTROY 168,BF_DestroyImageView
 GP_DESTROY 192,BF_DestroyImageView
 GP_DESTROY 152,BF_DestroyImage
 GP_DESTROY 176,BF_DestroyImage
 GP_DESTROY 160,BF_FreeMemory
 GP_DESTROY 184,BF_FreeMemory
 GP_DESTROY 104,BF_DestroyBuffer
 GP_DESTROY 128,BF_DestroyBuffer
 GP_DESTROY 112,BF_FreeMemory
 GP_DESTROY 136,BF_FreeMemory
 ; Descriptor users are gone and the same lower epoch is settled before views.
 xor esi,esi
gp_close_views:
 bt DWORD PTR [rbx+324],esi
 jnc gp_close_next_view
 mov eax,esi
 shl eax,7
 lea rdx,[rbx+rax+GP_VIEWS]
 mov rcx,[rbx+rsi*8+344]
 call boom_ui_uniform_upload_view_release_v1
 test eax,eax
 jnz gp_close_leave
 btr DWORD PTR [rbx+324],esi
gp_close_next_view:
 inc esi
 cmp esi,3
 jb gp_close_views
 mov rcx,[rbx+56]
 mov rdx,[rbx+80]
 call boom_vulkan_frame_owner_child_release
 test eax,eax
 jnz gp_close_leave
 mov QWORD PTR [rbx+80],0
 mov QWORD PTR [rbx+96],0
gp_close_empty:
 mov DWORD PTR [rbx+12],4
 mov DWORD PTR [rbx+312],0
 xor eax,eax
 jmp gp_close_leave
gp_close_busy:
 mov eax,170
 jmp gp_close_leave
gp_close_data:
 mov eax,13
 jmp gp_close_leave
gp_close_state:
 mov eax,5023
gp_close_leave:
 mov [rbx+24],eax
 test eax,eax
 jz gp_close_unlock
 mov [rbx+40],eax
gp_close_unlock:
 mov DWORD PTR [rbx+20],0
gp_close_done:
 GP_RETURN boom_vulkan_gui_pipeline_close_v1,32

PUBLIC boom_vulkan_gui_pipeline_status_v1
GP_FRAME boom_vulkan_gui_pipeline_status_v1,32,PUBLIC
 mov rbx,rcx
 mov r12,rdx
 mov r13d,r8d
 call gp_header
 test eax,eax
 jz gp_status_bad
 call GetCurrentThreadId
 cmp eax,[rbx+16]
 jne gp_status_thread
 cmp r13d,128
 jne gp_status_args
 mov rcx,rbx
 mov rdx,r12
 mov r8d,128
 call gp_output
 test eax,eax
 jz gp_status_args
 mov rcx,r12
 mov edx,128
 call gp_zero
 mov DWORD PTR [r12],031534747h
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
 mov rax,[rbx+80]
 mov [r12+40],rax
 mov rax,[rbx+88]
 mov [r12+48],rax
 mov rax,[rbx+336]
 mov [r12+56],rax
 mov rax,[rbx+288]
 mov [r12+64],rax
 mov eax,[rbx+316]
 mov [r12+72],eax
 mov eax,[rbx+320]
 mov [r12+76],eax
 mov eax,[rbx+324]
 mov [r12+80],eax
 mov eax,[rbx+312]
 mov [r12+84],eax
 mov eax,[rbx+368]
 mov [r12+88],eax
 mov eax,[rbx+372]
 mov [r12+92],eax
 mov rax,[rbx+328]
 mov [r12+96],rax
 mov eax,[rbx+20]
 mov [r12+104],eax
 xor eax,eax
 jmp gp_status_done
gp_status_bad:
 mov eax,13
 jmp gp_status_done
gp_status_thread:
 mov eax,1444
 jmp gp_status_done
gp_status_args:
 mov eax,87
gp_status_done:
 GP_RETURN boom_vulkan_gui_pipeline_status_v1,32


END
