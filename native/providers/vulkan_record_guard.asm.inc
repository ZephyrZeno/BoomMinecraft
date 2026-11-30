; VRG1 extension inside the repaired ABI2 lower unit. Not a standalone OBJ.
; Reuses VF_FRAME/header/base/copy/output/child helpers from that same owner.
; Persistent Sidecar slots176..239 are admitted by the exact source producer.
; There are no Vulkan, queue, image, Java, callback or allocation operations.
.code

vrg_equal_frame PROC PRIVATE
 mov r10,rcx
 mov r11,rdx
 mov r8d,16
vrg_equal_loop:
 mov rax,[r10]
 cmp rax,[r11]
 jne vrg_equal_no
 add r10,8
 add r11,8
 dec r8d
 jnz vrg_equal_loop
 mov eax,1
 ret
vrg_equal_no:
 xor eax,eax
 ret
vrg_equal_frame ENDP

; Sidecar RCX, exact validated Base RDX. Reconstruct every canonical Frame128
; scalar/reserved field from the same sources as vf_begin; no Vulkan calls.
vrg_canonical_frame PROC PRIVATE
 xor eax,eax
 cmp DWORD PTR [rcx+256],032464B56h
 jne vrg_canonical_done
 cmp DWORD PTR [rcx+260],2
 jne vrg_canonical_done
 cmp DWORD PTR [rcx+264],128
 jne vrg_canonical_done
 cmp DWORD PTR [rcx+268],1
 jne vrg_canonical_done
 cmp [rcx+272],rcx
 jne vrg_canonical_done
 mov r8,[rcx+128]
 test r8,r8
 jz vrg_canonical_done
 cmp [rcx+280],r8
 jne vrg_canonical_done
 mov r8,[rcx+120]
 test r8,r8
 jz vrg_canonical_done
 cmp [rcx+288],r8
 jne vrg_canonical_done
 mov r8,[rdx+136]
 test r8,r8
 jz vrg_canonical_done
 cmp [rcx+296],r8
 jne vrg_canonical_done
 mov r8d,[rcx+108]
 cmp r8d,16
 jae vrg_canonical_done
 cmp r8d,[rdx+248]
 jae vrg_canonical_done
 cmp [rcx+312],r8d
 jne vrg_canonical_done
 mov r9,[rdx+r8*8+1080]
 test r9,r9
 jz vrg_canonical_done
 cmp [rcx+304],r9
 jne vrg_canonical_done
 mov r8d,[rdx+240]
 cmp [rcx+316],r8d
 jne vrg_canonical_done
 mov r8,[rdx+232]
 cmp [rcx+320],r8
 jne vrg_canonical_done
 cmp DWORD PTR [rcx+328],2
 jne vrg_canonical_done
 cmp DWORD PTR [rcx+332],2
 jne vrg_canonical_done
 mov r8,[rcx+72]
 cmp [rcx+336],r8
 jne vrg_canonical_done
 mov r8,[rdx+96]
 test r8,r8
 jz vrg_canonical_done
 cmp [rcx+344],r8
 jne vrg_canonical_done
 cmp QWORD PTR [rcx+352],0
 jne vrg_canonical_done
 cmp QWORD PTR [rcx+360],0
 jne vrg_canonical_done
 cmp QWORD PTR [rcx+368],0
 jne vrg_canonical_done
 cmp QWORD PTR [rcx+376],0
 jne vrg_canonical_done
 mov eax,1
vrg_canonical_done:
 ret
vrg_canonical_frame ENDP

; This entry is the original vf_enter protocol except for its live-guard
; rejection. Release must still obey header, OS thread, dispatch and CAS owner.
VF_FRAME vrg_release_enter,32
 mov rbx,rcx
 call vf_header
 test eax,eax
 jz vrg_re_bad
 call GetCurrentThreadId
 cmp eax,[rbx+16]
 jne vrg_re_thread
 cmp DWORD PTR [rbx+168],0
 jne vrg_re_busy
 xor eax,eax
 mov edx,1
 lock cmpxchg DWORD PTR [rbx+20],edx
 jnz vrg_re_busy
 xor eax,eax
 jmp vrg_re_done
vrg_re_bad:
 mov eax,13
 jmp vrg_re_done
vrg_re_thread:
 mov eax,1444
 jmp vrg_re_done
vrg_re_busy:
 mov eax,170
vrg_re_done:
 VF_RETURN vrg_release_enter,32

; RCX Sidecar, RDX expected immutable Frame128, R8 Guard192 output, R9D192.
; Every validation precedes any output, counter consumption or lease store.
PUBLIC boom_vulkan_frame_record_acquire
VF_FRAME boom_vulkan_frame_record_acquire,32,PUBLIC
 mov rbx,rcx
 mov r13,rdx
 mov r14,r8
 mov r15d,r9d
 call vf_enter
 test eax,eax
 jnz vrg_acquire_done
 VF_BASE vrg_acquire_bad
 mov DWORD PTR [rbx+28],60
 cmp r15d,192
 jne vrg_acquire_args
 mov rcx,rbx
 mov rdx,r14
 mov r8d,192
 call vf_output
 test eax,eax
 jz vrg_acquire_args
 mov rcx,rbx
 mov rdx,r13
 mov r8d,128
 call vf_output
 test eax,eax
 jz vrg_acquire_args
 mov rcx,r13
 mov edx,128
 mov r8,r14
 mov r9d,192
 call vf_disjoint
 test eax,eax
 jz vrg_acquire_args
 cmp DWORD PTR [rbx+12],3
 jne vrg_acquire_state
 cmp DWORD PTR [rbx+104],3
 jne vrg_acquire_state
 cmp DWORD PTR [rbx+44],0
 jne vrg_acquire_state
 cmp DWORD PTR [r12+44],0
 jne vrg_acquire_state
 cmp DWORD PTR [rbx+156],0
 jne vrg_acquire_state
 cmp QWORD PTR [rbx+128],0
 je vrg_acquire_bad
 mov rcx,rbx
 mov rdx,[rbx+120]
 call vf_child
 test rax,rax
 jz vrg_acquire_bad
 mov rcx,rbx
 mov rdx,r12
 call vrg_canonical_frame
 test eax,eax
 jz vrg_acquire_bad
 mov rcx,r13
 lea rdx,[rbx+256]
 call vrg_equal_frame
 test eax,eax
 jz vrg_acquire_bad
 mov rax,[rbx+176]
 test rax,rax
 jz vrg_acquire_bad
 mov edx,0FFFFFFFFh
 cmp rax,rdx
 jae vrg_acquire_bad
 ; Per-Sidecar monotonic sequence1..FFFFFFFE; no reset on attach/detach.
 mov r15,rax
 shl r15,16
 mov rax,0A700000000000001h
 or r15,rax
 inc QWORD PTR [rbx+176]
 mov rax,[rbx+128]
 mov [rbx+192],rax
 mov rax,[rbx+120]
 mov [rbx+200],rax
 mov rax,[rbx+72]
 mov [rbx+208],rax
 mov rax,[rbx+64]
 mov [rbx+216],rax
 mov eax,[rbx+16]
 mov [rbx+224],eax
 mov DWORD PTR [rbx+228],0
 mov [rbx+184],r15
 ; Only the success path writes caller output; input is never copied blind.
 mov rcx,r14
 mov edx,192
 call vf_zero
 mov DWORD PTR [r14],031475256h
 mov DWORD PTR [r14+4],1
 mov DWORD PTR [r14+8],192
 mov DWORD PTR [r14+12],1
 mov [r14+16],rbx
 mov [r14+24],r15
 mov rax,[rbx+72]
 mov [r14+32],rax
 mov rax,[rbx+64]
 mov [r14+40],rax
 mov eax,[rbx+16]
 mov [r14+48],eax
 mov DWORD PTR [r14+52],1
 lea rcx,[r14+64]
 lea rdx,[rbx+256]
 mov r8d,128
 call vf_copy
 xor eax,eax
 jmp vrg_acquire_leave
vrg_acquire_bad:
 mov eax,13
 jmp vrg_acquire_leave
vrg_acquire_args:
 mov eax,87
 jmp vrg_acquire_leave
vrg_acquire_state:
 mov eax,5023
vrg_acquire_leave:
 mov [rbx+24],eax
 mov DWORD PTR [rbx+20],0
vrg_acquire_done:
 VF_RETURN boom_vulkan_frame_record_acquire,32

; RCX exact Sidecar, RDX immutable Guard192 packet. No output or Vulkan call.
; Raw sequence values can coincide between owners; the entire packet's owner,
; realm/thread and canonical Frame128 must also match before unlocking.
PUBLIC boom_vulkan_frame_record_release
VF_FRAME boom_vulkan_frame_record_release,32,PUBLIC
 mov rbx,rcx
 mov r13,rdx
 call vrg_release_enter
 test eax,eax
 jnz vrg_release_done
 VF_BASE vrg_release_bad
 mov DWORD PTR [rbx+28],61
 mov rcx,rbx
 mov rdx,r13
 mov r8d,192
 call vf_output
 test eax,eax
 jz vrg_release_args
 cmp QWORD PTR [rbx+184],0
 je vrg_release_state
 cmp DWORD PTR [r13],031475256h
 jne vrg_release_bad
 cmp DWORD PTR [r13+4],1
 jne vrg_release_bad
 cmp DWORD PTR [r13+8],192
 jne vrg_release_bad
 cmp DWORD PTR [r13+12],1
 jne vrg_release_bad
 cmp [r13+16],rbx
 jne vrg_release_bad
 mov rax,[rbx+184]
 test rax,rax
 jz vrg_release_bad
 cmp [r13+24],rax
 jne vrg_release_bad
 mov rax,[rbx+208]
 cmp [r13+32],rax
 jne vrg_release_bad
 mov rax,[rbx+216]
 cmp [r13+40],rax
 jne vrg_release_bad
 mov eax,[rbx+16]
 cmp [r13+48],eax
 jne vrg_release_bad
 cmp DWORD PTR [r13+52],1
 jne vrg_release_bad
 cmp QWORD PTR [r13+56],0
 jne vrg_release_bad
 cmp DWORD PTR [rbx+12],3
 jne vrg_release_bad
 cmp DWORD PTR [rbx+104],3
 jne vrg_release_bad
 mov eax,[rbx+16]
 cmp [rbx+224],eax
 jne vrg_release_bad
 mov rax,[rbx+128]
 cmp [rbx+192],rax
 jne vrg_release_bad
 mov rax,[rbx+120]
 cmp [rbx+200],rax
 jne vrg_release_bad
 mov rax,[rbx+72]
 cmp [rbx+208],rax
 jne vrg_release_bad
 mov rax,[rbx+64]
 cmp [rbx+216],rax
 jne vrg_release_bad
 mov rcx,rbx
 mov rdx,[rbx+200]
 call vf_child
 test rax,rax
 jz vrg_release_bad
 ; The token alone never unlocks an unrelated in-flight canonical frame.
 mov rcx,rbx
 mov rdx,r12
 call vrg_canonical_frame
 test eax,eax
 jz vrg_release_bad
 lea rcx,[r13+64]
 lea rdx,[rbx+256]
 call vrg_equal_frame
 test eax,eax
 jz vrg_release_bad
 mov QWORD PTR [rbx+184],0
 mov QWORD PTR [rbx+192],0
 mov QWORD PTR [rbx+200],0
 mov QWORD PTR [rbx+208],0
 mov QWORD PTR [rbx+216],0
 mov QWORD PTR [rbx+224],0
 xor eax,eax
 jmp vrg_release_leave
vrg_release_bad:
 mov eax,13
 jmp vrg_release_leave
vrg_release_args:
 mov eax,87
 jmp vrg_release_leave
vrg_release_state:
 mov eax,5023
vrg_release_leave:
 mov [rbx+24],eax
 mov DWORD PTR [rbx+20],0
vrg_release_done:
 VF_RETURN boom_vulkan_frame_record_release,32
