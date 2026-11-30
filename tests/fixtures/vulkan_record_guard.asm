; Controlled Native test support only. Mock metadata has no actual GPU handles
; and is used only by guard functions or inherited admission paths that must
; reject before Vulkan dispatch. Real-frame tests never use mock field faults.
option casemap:none
EXTERN GetCurrentThreadId:PROC
VG_FRAME MACRO fn
fn PROC PUBLIC FRAME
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
 sub rsp,32
 .allocstack 32
 .endprolog
ENDM
VG_RETURN MACRO fn
 add rsp,32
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
.data
vg_mock_owner QWORD 0
vg_mock_base QWORD 0
PUBLIC fixture_vrg_unexpected_gpu_calls
fixture_vrg_unexpected_gpu_calls DWORD 0
.code
; A broken negative guard must never forward fabricated mock handles to a
; real driver. Any visit fails the suite permanently; no counter is reset.
fixture_vrg_unexpected_gpu PROC PRIVATE
 lock inc DWORD PTR [fixture_vrg_unexpected_gpu_calls]
 mov eax,-13
 ret
fixture_vrg_unexpected_gpu ENDP

; RCX zero Base4096,RDX zero Sidecar2048,R8 Frame128 out,R9 nextGuard.
; This is explicit synthetic metadata, not init/open/begin or a Vulkan receipt.
PUBLIC fixture_vrg_seed
VG_FRAME fixture_vrg_seed
 mov r12,rcx
 mov r13,rdx
 mov r14,r8
 mov r15,r9
 mov rdi,r12
 xor eax,eax
 mov ecx,512
 rep stosq
 mov rdi,r13
 mov ecx,256
 rep stosq
 call GetCurrentThreadId
 mov DWORD PTR [r12],04F524B56h
 mov DWORD PTR [r12+4],2
 mov DWORD PTR [r12+8],4096
 mov DWORD PTR [r12+12],2
 mov [r12+16],eax
 mov DWORD PTR [r12+20],1
 mov [r12+48],r12
 mov QWORD PTR [r12+96],01234h
 mov QWORD PTR [r12+136],05678h
 mov DWORD PTR [r12+232],2
 mov DWORD PTR [r12+236],2
 mov DWORD PTR [r12+240],37
 mov DWORD PTR [r12+248],1
 mov QWORD PTR [r12+280],1
 mov QWORD PTR [r12+1080],09ABCh
 mov [r12+2432],r13
 mov QWORD PTR [r12+2440],1
 lea rdi,[r12+1280]
 lea rdx,fixture_vrg_unexpected_gpu
 mov ecx,80
vg_seed_dispatch:
 mov [rdi],rdx
 add rdi,8
 dec ecx
 jnz vg_seed_dispatch
 mov DWORD PTR [r13],032465256h
 mov DWORD PTR [r13+4],2
 mov DWORD PTR [r13+8],2048
 mov DWORD PTR [r13+12],3
 mov [r13+16],eax
 mov [r13+48],r13
 mov [r13+56],r12
 mov QWORD PTR [r13+64],1
 mov QWORD PTR [r13+72],1
 mov QWORD PTR [r13+80],2
 mov QWORD PTR [r13+88],2
 mov DWORD PTR [r13+96],1
 mov DWORD PTR [r13+100],16
 mov DWORD PTR [r13+104],3
 mov DWORD PTR [r13+108],0
 mov DWORD PTR [r13+112],2
 mov rdx,0D600000000010001h
 mov [r13+120],rdx
 mov DWORD PTR [r13+1024],1
 mov QWORD PTR [r13+1032],1
 mov [r13+1040],rdx
 mov QWORD PTR [r13+1048],1
 mov rcx,0F600000000010001h
 mov [r13+128],rcx
 mov [r13+176],r15
 mov DWORD PTR [r13+232],031475256h
 mov DWORD PTR [r13+236],1
 mov DWORD PTR [r13+256],032464B56h
 mov DWORD PTR [r13+260],2
 mov DWORD PTR [r13+264],128
 mov DWORD PTR [r13+268],1
 mov [r13+272],r13
 mov [r13+280],rcx
 mov [r13+288],rdx
 mov QWORD PTR [r13+296],05678h
 mov QWORD PTR [r13+304],09ABCh
 mov DWORD PTR [r13+312],0
 mov DWORD PTR [r13+316],37
 mov DWORD PTR [r13+320],2
 mov DWORD PTR [r13+324],2
 mov DWORD PTR [r13+328],2
 mov DWORD PTR [r13+332],2
 mov QWORD PTR [r13+336],1
 mov QWORD PTR [r13+344],01234h
 mov rsi,r13
 add rsi,256
 mov rdi,r14
 mov ecx,16
 rep movsq
 mov vg_mock_owner,r13
 mov vg_mock_base,r12
 xor eax,eax
 VG_RETURN fixture_vrg_seed

; Only the most recently seeded mock is admitted; never real lower instances.
; RCX mock owner,EDX finite selector,R8 new value -> previous value,or -1.
PUBLIC fixture_vrg_mock_fault
fixture_vrg_mock_fault PROC
 cmp rcx,vg_mock_owner
 jne vg_fault_bad
 mov r9,vg_mock_base
 cmp [rcx+56],r9
 jne vg_fault_bad
 cmp edx,1
 je vg_fault_session
 cmp edx,2
 je vg_fault_generation
 cmp edx,3
 je vg_fault_frame
 cmp edx,4
 je vg_fault_child
 cmp edx,5
 je vg_fault_thread
 cmp edx,6
 je vg_fault_dispatch
 cmp edx,7
 je vg_fault_active
 cmp edx,8
 je vg_fault_stamp
 cmp edx,9
 je vg_fault_command
 cmp edx,10
 je vg_fault_image
 cmp edx,11
 je vg_fault_reserved
 jmp vg_fault_bad
vg_fault_session:
 mov rax,[rcx+72]
 mov [rcx+72],r8
 mov [rcx+336],r8
 mov [rcx+1048],r8
 mov [r9+2440],r8
 ret
vg_fault_generation:
 mov rax,[rcx+64]
 mov [rcx+64],r8
 mov [r9+280],r8
 ret
vg_fault_frame:
 mov rax,[rcx+128]
 mov [rcx+128],r8
 mov [rcx+280],r8
 ret
vg_fault_child:
 mov rax,[rcx+120]
 mov [rcx+120],r8
 mov [rcx+288],r8
 mov [rcx+1040],r8
 ret
vg_fault_thread:
 mov eax,[rcx+224]
 mov [rcx+224],r8d
 ret
vg_fault_dispatch:
 mov eax,[rcx+168]
 mov [rcx+168],r8d
 ret
vg_fault_active:
 mov eax,[rcx+20]
 mov [rcx+20],r8d
 ret
vg_fault_stamp:
 mov eax,[rcx+232]
 mov [rcx+232],r8d
 ret
vg_fault_command:
 mov rax,[rcx+296]
 mov [rcx+296],r8
 ret
vg_fault_image:
 mov rax,[rcx+304]
 mov [rcx+304],r8
 ret
vg_fault_reserved:
 mov rax,[rcx+352]
 mov [rcx+352],r8
 ret
vg_fault_bad:
 mov rax,-1
 ret
fixture_vrg_mock_fault ENDP

; RCX entry,RDX argv4,R8 Result16. CABI nonvolatile GPR check; no GPU work.
PUBLIC fixture_vrg_probe
fixture_vrg_probe PROC FRAME
 push rbx
 .pushreg rbx
 push rbp
 .pushreg rbp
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
 sub rsp,88
 .allocstack 88
 .endprolog
 mov [rsp+32],rcx
 mov [rsp+40],rdx
 mov [rsp+48],r8
 mov ebx,011111111h
 mov ebp,018181818h
 mov esi,022222222h
 mov edi,033333333h
 mov r12d,044444444h
 mov r13d,055555555h
 mov r14d,066666666h
 mov r15d,077777777h
 mov rax,[rsp+40]
 mov rcx,[rax]
 mov rdx,[rax+8]
 mov r8,[rax+16]
 mov r9,[rax+24]
 call QWORD PTR [rsp+32]
 mov r11,[rsp+48]
 mov [r11],eax
 xor r10d,r10d
 cmp rbx,011111111h
 je vg_probe_rbp
 or r10d,1
vg_probe_rbp:
 cmp rbp,018181818h
 je vg_probe_rsi
 or r10d,2
vg_probe_rsi:
 cmp rsi,022222222h
 je vg_probe_rdi
 or r10d,4
vg_probe_rdi:
 cmp rdi,033333333h
 je vg_probe_r12
 or r10d,8
vg_probe_r12:
 cmp r12,044444444h
 je vg_probe_r13
 or r10d,16
vg_probe_r13:
 cmp r13,055555555h
 je vg_probe_r14
 or r10d,32
vg_probe_r14:
 cmp r14,066666666h
 je vg_probe_r15
 or r10d,64
vg_probe_r15:
 cmp r15,077777777h
 je vg_probe_result
 or r10d,128
vg_probe_result:
 mov [r11+4],r10d
 mov QWORD PTR [r11+8],0
 add rsp,88
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbp
 pop rbx
 ret
fixture_vrg_probe ENDP
END
