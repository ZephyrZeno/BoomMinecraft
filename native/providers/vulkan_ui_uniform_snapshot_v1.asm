; Source-bound Minecraft1.21.1 seven-program std140 CPU snapshot writer.
; Caller owns readable immutable input and writable cached-RAM destination leases.
; No Java adapter, allocation, Vulkan call, texture/state/coordinate adapter here.
option casemap:none

; BEGIN SOURCE-DERIVED DESCRIPTORS
UI_LAYOUT_TAG EQU 0EEC1EA81A28DDAF0h
.const
ALIGN 16
ui_uniform_descriptors_v1 LABEL DWORD
 DWORD 160,144,7,176
 DWORD 160,144,7,176
 DWORD 188,192,127,224
 DWORD 160,144,7,176
 DWORD 160,144,7,176
 DWORD 160,144,7,176
 DWORD 188,192,127,224
; END SOURCE-DERIVED DESCRIPTORS

.code
; u32 input_size(u32 program). Returns0 for an unknown program.
PUBLIC boom_ui_uniform_input_size_v1
boom_ui_uniform_input_size_v1 PROC
 xor eax,eax
 sub ecx,1
 cmp ecx,6
 ja ui_input_size_done
 lea r10,ui_uniform_descriptors_v1
 shl ecx,4
 mov eax,DWORD PTR [r10+rcx]
ui_input_size_done:
 ret
boom_ui_uniform_input_size_v1 ENDP

; u32 snapshot_size(u32 program). Payload starts32 bytes after snapshot base.
PUBLIC boom_ui_uniform_snapshot_size_v1
boom_ui_uniform_snapshot_size_v1 PROC
 xor eax,eax
 sub ecx,1
 cmp ecx,6
 ja ui_snapshot_size_done
 lea r10,ui_uniform_descriptors_v1
 shl ecx,4
 mov eax,DWORD PTR [r10+rcx+12]
ui_snapshot_size_done:
 ret
boom_ui_uniform_snapshot_size_v1 ENDP

; u32 write(const void* input,u64 input_bytes,void* snapshot,u64 snapshot_bytes).
; All rejection paths before CAS leave the destination byte-for-byte unchanged.
; State0 is claimed only after all input validation. There is no failure branch
; after a successful claim. A claimed or Ready snapshot can never be overwritten.
PUBLIC boom_ui_uniform_snapshot_write_v1
boom_ui_uniform_snapshot_write_v1 PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 push r12
 .pushreg r12
 sub rsp,424
 .allocstack 424
 .endprolog
 mov rsi,rcx
 mov rbx,r8
 test rsi,rsi
 jz ui_write_input_span
 test rsi,3
 jnz ui_write_input_span
 cmp rdx,160
 je ui_write_input_length_ok
 cmp rdx,188
 jne ui_write_input_span
ui_write_input_length_ok:
 mov r10,rsi
 add r10,rdx
 jc ui_write_input_span
 mov rax,00007FFFFFFFFFFFh
 cmp r10,rax
 ja ui_write_input_span
 test rbx,rbx
 jz ui_write_output_span
 test rbx,15
 jnz ui_write_output_span
 cmp r9,176
 je ui_write_output_length_ok
 cmp r9,224
 jne ui_write_output_span
ui_write_output_length_ok:
 mov r11,rbx
 add r11,r9
 jc ui_write_output_span
 cmp r11,rax
 ja ui_write_output_span
 cmp rsi,r11
 jae ui_write_disjoint
 cmp rbx,r10
 jb ui_write_overlap
ui_write_disjoint:
 mov DWORD PTR [rsp+388],edx
 mov DWORD PTR [rsp+396],r9d
 ; Capture each source byte once. Later validation and copying use only this
 ; private stack image, so input changes after capture cannot change the output.
 lea rdi,[rsp+192]
 mov rcx,rdx
 cld
 rep movsb
 cmp DWORD PTR [rsp+192],031554942h
 jne ui_write_input_abi
 cmp DWORD PTR [rsp+196],1
 jne ui_write_input_abi
 mov edx,DWORD PTR [rsp+200]
 mov DWORD PTR [rsp+384],edx
 lea eax,[rdx-1]
 cmp eax,6
 ja ui_write_program
 shl eax,4
 lea r12,ui_uniform_descriptors_v1
 add r12,rax
 mov eax,DWORD PTR [r12]
 cmp DWORD PTR [rsp+388],eax
 jne ui_write_input_span
 mov eax,DWORD PTR [r12+12]
 cmp DWORD PTR [rsp+396],eax
 jne ui_write_output_span
 mov eax,DWORD PTR [r12+8]
 cmp DWORD PTR [rsp+204],eax
 jne ui_write_fields
 mov ecx,36
 cmp DWORD PTR [r12+4],192
 jne ui_write_finite_begin
 mov ecx,42
ui_write_finite_begin:
 lea rsi,[rsp+208]
ui_write_finite_loop:
 mov eax,DWORD PTR [rsi]
 and eax,07F800000h
 cmp eax,07F800000h
 je ui_write_nonfinite
 add rsi,4
 dec ecx
 jnz ui_write_finite_loop
 ; Initialize every std140 gap/tail. Only the seven explicitly present members
 ; are copied; no JSON default, transpose, float operation or color clamp exists.
 pxor xmm0,xmm0
 lea rdi,[rsp]
 mov ecx,12
ui_write_zero_loop:
 movdqa XMMWORD PTR [rdi],xmm0
 add rdi,16
 dec ecx
 jnz ui_write_zero_loop
 lea rsi,[rsp+208]
 lea rdi,[rsp]
 mov ecx,9
ui_write_base_loop:
 movdqu xmm0,XMMWORD PTR [rsi]
 movdqa XMMWORD PTR [rdi],xmm0
 add rsi,16
 add rdi,16
 dec ecx
 jnz ui_write_base_loop
 cmp DWORD PTR [r12+4],192
 jne ui_write_validated
 mov rax,QWORD PTR [rsp+352]
 mov QWORD PTR [rsp+144],rax
 movdqu xmm0,XMMWORD PTR [rsp+360]
 movdqa XMMWORD PTR [rsp+160],xmm0
 mov eax,DWORD PTR [rsp+376]
 mov DWORD PTR [rsp+176],eax
ui_write_validated:
 xor eax,eax
 mov ecx,1
 lock cmpxchg DWORD PTR [rbx],ecx
 jne ui_write_destination_state
 ; Writing state1 prevents readers observing any partially filled envelope/data.
 mov DWORD PTR [rbx+4],1
 mov eax,DWORD PTR [rsp+384]
 mov DWORD PTR [rbx+8],eax
 mov eax,DWORD PTR [r12+4]
 mov DWORD PTR [rbx+12],eax
 mov rax,UI_LAYOUT_TAG
 mov QWORD PTR [rbx+16],rax
 mov QWORD PTR [rbx+24],0
 lea rsi,[rsp]
 lea rdi,[rbx+32]
 mov ecx,DWORD PTR [r12+4]
 shr ecx,4
ui_write_commit_loop:
 movdqa xmm0,XMMWORD PTR [rsi]
 movdqa XMMWORD PTR [rdi],xmm0
 add rsi,16
 add rdi,16
 dec ecx
 jnz ui_write_commit_loop
 ; x86-64 ordinary cached stores publish payload before this release store.
 mov DWORD PTR [rbx],2
 xor eax,eax
 jmp ui_write_exit
ui_write_input_span:
 mov eax,1
 jmp ui_write_exit
ui_write_output_span:
 mov eax,2
 jmp ui_write_exit
ui_write_overlap:
 mov eax,3
 jmp ui_write_exit
ui_write_input_abi:
 mov eax,4
 jmp ui_write_exit
ui_write_program:
 mov eax,5
 jmp ui_write_exit
ui_write_fields:
 mov eax,6
 jmp ui_write_exit
ui_write_nonfinite:
 mov eax,7
 jmp ui_write_exit
ui_write_destination_state:
 mov eax,8
ui_write_exit:
 add rsp,424
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_ui_uniform_snapshot_write_v1 ENDP

; const void* acquire(const void* snapshot,u64 snapshot_bytes,u32 program).
; This validates the immutable envelope, not a caller-forged capability. The
; caller retains the read lease and must not fabricate or mutate Ready records.
PUBLIC boom_ui_uniform_snapshot_acquire_v1
boom_ui_uniform_snapshot_acquire_v1 PROC
 xor eax,eax
 test rcx,rcx
 jz ui_acquire_done
 test rcx,15
 jnz ui_acquire_done
 cmp rdx,176
 je ui_acquire_length_ok
 cmp rdx,224
 jne ui_acquire_done
ui_acquire_length_ok:
 mov r11,rcx
 add r11,rdx
 jc ui_acquire_done
 mov r10,00007FFFFFFFFFFFh
 cmp r11,r10
 ja ui_acquire_done
 ; Aligned DWORD load is the x86-64 acquire of state published by the writer.
 cmp DWORD PTR [rcx],2
 jne ui_acquire_done
 cmp DWORD PTR [rcx+4],1
 jne ui_acquire_done
 mov r9d,DWORD PTR [rcx+8]
 cmp r9d,r8d
 jne ui_acquire_done
 sub r9d,1
 cmp r9d,6
 ja ui_acquire_done
 shl r9d,4
 lea r10,ui_uniform_descriptors_v1
 add r10,r9
 mov r9d,DWORD PTR [r10+12]
 cmp rdx,r9
 jne ui_acquire_done
 mov r9d,DWORD PTR [r10+4]
 cmp DWORD PTR [rcx+12],r9d
 jne ui_acquire_done
 mov r9,UI_LAYOUT_TAG
 cmp QWORD PTR [rcx+16],r9
 jne ui_acquire_done
 cmp QWORD PTR [rcx+24],0
 jne ui_acquire_done
 lea rax,[rcx+32]
ui_acquire_done:
 ret
boom_ui_uniform_snapshot_acquire_v1 ENDP
END
