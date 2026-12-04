; Compose original-client value readers into the real GUI std140 writer.
; This is a finite capture kernel, not a replacement for original gfn.a.
; Caller holds the original objects, metadata, bindings and heap quiescent.
option casemap:none
EXTERN boom_vulkan_java_render_thread_is_current_v1:PROC
EXTERN boom_vulkan_java_uniform_presence_read_v1:PROC
EXTERN boom_vulkan_java_matrix_read_v1:PROC
EXTERN boom_vulkan_java_color_read_v1:PROC
EXTERN boom_ui_uniform_snapshot_write_v1:PROC
EXTERN boom_vulkan_java_render_thread_heap_cell_v1:QWORD
EXTERN boom_vulkan_java_uniform_presence_heap_cell_v1:QWORD
EXTERN boom_vulkan_java_matrix_heap_cell_v1:QWORD
EXTERN boom_vulkan_java_color_heap_cell_v1:QWORD
EXTERN boom_vulkan_java_render_thread_static_cell_address_v1:QWORD
EXTERN boom_vulkan_java_render_thread_pool_v1:BYTE
EXTERN boom_vulkan_java_uniform_presence_pool_v1:BYTE
EXTERN boom_vulkan_java_matrix_pool_v1:BYTE
EXTERN boom_vulkan_java_color_pool_v1:BYTE

.data
ALIGN 8
PUBLIC boom_vulkan_gui_uniform_color_static_cell_address_v1
boom_vulkan_gui_uniform_color_static_cell_address_v1 QWORD 0

; Exclude [RAX,RDX) from the destination [RDI,R12).
VGC_EXCLUDE MACRO
 LOCAL disjoint
 cmp rdi,rdx
 jae disjoint
 cmp r12,rax
 ja vgc_span
disjoint:
ENDM

VGC_CONTEXT MACRO
 cmp DWORD PTR [rbx],0
 jne vgc_failure
 cmp QWORD PTR [rbx+16],0
 jne vgc_failure
ENDM

.code
PUBLIC boom_vulkan_gui_uniform_capture_v1
boom_vulkan_gui_uniform_capture_v1 PROC FRAME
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
 sub rsp,224
 .allocstack 224
 .endprolog
 ; [0,32) shadow space; [32,192) private 160-byte writer input;
 ; [192,216) copied Java arguments. No helper may publish the destination.
 mov rbx,rcx
 mov rsi,rdx
 mov rdi,r8
 test rbx,rbx
 jz vgc_failure
 VGC_CONTEXT
 cmp r9,176
 jne vgc_span
 test rdi,rdi
 jz vgc_span
 test dil,15
 jnz vgc_span
 mov r12,rdi
 add r12,176
 jc vgc_span
 mov r15,00007FFFFFFFFFFFh
 cmp r12,r15
 ja vgc_span
 test rsi,rsi
 jz vgc_span
 test sil,7
 jnz vgc_span
 mov r14,rsi
 add r14,48
 jc vgc_span
 cmp r14,r15
 ja vgc_span
 mov rax,rsi
 mov rdx,r14
 VGC_EXCLUDE
 mov rax,rbx
 mov rdx,rbx
 add rdx,32
 jc vgc_span
 VGC_EXCLUDE
 ; The live native request cannot alias the exclusive Context either.
 cmp rsi,rdx
 jae vgc_request_disjoint
 cmp r14,rbx
 ja vgc_span
vgc_request_disjoint:
 cmp DWORD PTR [rsi],031434756h
 jne vgc_span
 cmp DWORD PTR [rsi+4],1
 jne vgc_span
 cmp DWORD PTR [rsi+8],48
 jne vgc_span
 cmp DWORD PTR [rsi+12],1
 jne vgc_span
 cmp QWORD PTR [rsi+40],0
 jne vgc_span
 ; All four independently Source-owned maps must borrow the SAME heap.
 mov r13,QWORD PTR [boom_vulkan_java_matrix_heap_cell_v1]
 test r13,r13
 jz vgc_unbound
 cmp r13,QWORD PTR [boom_vulkan_java_color_heap_cell_v1]
 jne vgc_binding
 cmp r13,QWORD PTR [boom_vulkan_java_uniform_presence_heap_cell_v1]
 jne vgc_binding
 cmp r13,QWORD PTR [boom_vulkan_java_render_thread_heap_cell_v1]
 jne vgc_binding
 cmp DWORD PTR [r13],048454150h
 jne vgc_bad
 cmp DWORD PTR [r13+4],1
 jne vgc_bad
 mov rdx,QWORD PTR [r13+40]
 cmp rdx,008000000h
 ja vgc_bad
 shl rdx,3
 add rdx,QWORD PTR [r13+32]
 jc vgc_bad
 cmp rdx,r13
 jbe vgc_bad
 mov rax,r13
 VGC_EXCLUDE
 ; Reject writes into every reader's complete Source metadata span.
 lea r14,boom_vulkan_java_matrix_pool_v1
 mov rax,QWORD PTR [r14+80]
 mov rdx,QWORD PTR [r14+88]
 VGC_EXCLUDE
 mov rax,QWORD PTR [r14+96]
 mov rdx,QWORD PTR [r14+104]
 VGC_EXCLUDE
 lea r14,boom_vulkan_java_uniform_presence_pool_v1
 mov rax,QWORD PTR [r14+80]
 mov rdx,QWORD PTR [r14+88]
 VGC_EXCLUDE
 mov rax,QWORD PTR [r14+96]
 mov rdx,QWORD PTR [r14+104]
 VGC_EXCLUDE
 lea r14,boom_vulkan_java_render_thread_pool_v1
 mov rax,QWORD PTR [r14+72]
 mov rdx,QWORD PTR [r14+80]
 VGC_EXCLUDE
 mov rax,QWORD PTR [r14+88]
 mov rdx,QWORD PTR [r14+96]
 VGC_EXCLUDE
 lea r14,boom_vulkan_java_color_pool_v1
 mov rax,QWORD PTR [r14+48]
 mov rdx,QWORD PTR [r14+56]
 VGC_EXCLUDE
 mov rax,QWORD PTR [r14+64]
 mov rdx,QWORD PTR [r14+72]
 VGC_EXCLUDE
 lea rax,boom_vulkan_gui_uniform_color_static_cell_address_v1
 lea rdx,[rax+8]
 VGC_EXCLUDE
 mov r14,QWORD PTR [boom_vulkan_gui_uniform_color_static_cell_address_v1]
 test r14,r14
 jz vgc_unbound
 test r14b,7
 jnz vgc_bad
 mov rax,r14
 mov rdx,r14
 add rdx,8
 jc vgc_bad
 cmp rdx,r15
 ja vgc_bad
 VGC_EXCLUDE
 mov rax,QWORD PTR [boom_vulkan_java_render_thread_static_cell_address_v1]
 test rax,rax
 jz vgc_unbound
 test al,7
 jnz vgc_bad
 mov rdx,rax
 add rdx,8
 jc vgc_bad
 cmp rdx,r15
 ja vgc_bad
 VGC_EXCLUDE
 mov rax,QWORD PTR [rsi+16]
 mov QWORD PTR [rsp+192],rax
 mov rax,QWORD PTR [rsi+24]
 mov QWORD PTR [rsp+200],rax
 mov rax,QWORD PTR [rsi+32]
 mov QWORD PTR [rsp+208],rax
 mov rcx,rbx
 call boom_vulkan_java_render_thread_is_current_v1
 VGC_CONTEXT
 cmp eax,1
 jne vgc_thread
 mov rcx,rbx
 mov rdx,QWORD PTR [rsp+192]
 call boom_vulkan_java_uniform_presence_read_v1
 VGC_CONTEXT
 cmp eax,7
 jne vgc_missing
 mov rcx,rbx
 mov rdx,QWORD PTR [rsp+200]
 lea r8,[rsp+48]
 call boom_vulkan_java_matrix_read_v1
 VGC_CONTEXT
 test eax,eax
 jnz vgc_bad
 mov rcx,rbx
 mov rdx,QWORD PTR [rsp+208]
 lea r8,[rsp+112]
 call boom_vulkan_java_matrix_read_v1
 VGC_CONTEXT
 test eax,eax
 jnz vgc_bad
 ; Original getShaderColor asserts its thread before reading the static cell.
 ; Mismatch returns a gate result: the original exception path is not replaced.
 mov rcx,rbx
 call boom_vulkan_java_render_thread_is_current_v1
 VGC_CONTEXT
 cmp eax,1
 jne vgc_thread
 mov rcx,rbx
 mov rdx,QWORD PTR [r14]
 lea r8,[rsp+176]
 call boom_vulkan_java_color_read_v1
 VGC_CONTEXT
 test eax,eax
 jnz vgc_bad
 mov DWORD PTR [rsp+32],031554942h
 mov DWORD PTR [rsp+36],1
 mov DWORD PTR [rsp+40],1
 mov DWORD PTR [rsp+44],7
 lea rcx,[rsp+32]
 mov edx,160
 mov r8,rdi
 mov r9d,176
 call boom_ui_uniform_snapshot_write_v1
 ; The real writer is the sole destination publisher, after all validation.
 test eax,eax
 jz vgc_done
 add eax,256
 jmp vgc_done
vgc_binding:
 cmp QWORD PTR [boom_vulkan_java_color_heap_cell_v1],0
 je vgc_unbound
 cmp QWORD PTR [boom_vulkan_java_uniform_presence_heap_cell_v1],0
 je vgc_unbound
 cmp QWORD PTR [boom_vulkan_java_render_thread_heap_cell_v1],0
 je vgc_unbound
vgc_bad:
 mov DWORD PTR [rbx],7
 jmp vgc_failure
vgc_unbound:
 mov DWORD PTR [rbx],20
vgc_failure:
 mov eax,1
 jmp vgc_done
vgc_span:
 mov eax,2
 jmp vgc_done
vgc_thread:
 mov eax,3
 jmp vgc_done
vgc_missing:
 mov eax,4
vgc_done:
 add rsp,224
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_vulkan_gui_uniform_capture_v1 ENDP
END
