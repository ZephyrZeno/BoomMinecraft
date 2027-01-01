; OperatingSystemImpl for the Win64 assembly VM. Java values, including
; the bits of a double, return in RAX under the normal Frame8 convention.
; The borrowed process pseudo-handle needs no release. Sampling state and
; its lock are shared by all receivers in one VM.
EXTERN GetCurrentProcess:PROC
EXTERN GetProcessTimes:PROC
EXTERN GlobalMemoryStatusEx:PROC
EXTERN K32GetProcessMemoryInfo:PROC
EXTERN GetActiveProcessorCount:PROC
EXTERN GetActiveProcessorGroupCount:PROC
EXTERN GetSystemTimes:PROC
EXTERN GetTickCount64:PROC
EXTERN AcquireSRWLockExclusive:PROC
EXTERN ReleaseSRWLockExclusive:PROC
.data
ALIGN 8
PUBLIC boom_management_os_pool
boom_management_os_pool DWORD 0534F4D42h,1
mos_lock QWORD 0
mos_process QWORD 0
; Each sample has two monotonic counters, a cached ratio, and a scale.
mos_system_sample QWORD 0,0,0BFF0000000000000h,0
mos_process_sample QWORD 0,0,0BFF0000000000000h,0
.code

; Return kernel + user time in 100 ns units, or -1 on failure.
mos_process_ticks PROC PRIVATE FRAME
 sub rsp,72
 .allocstack 72
 .endprolog
 mov rcx,QWORD PTR [mos_process]
 lea rdx,[rsp+40]
 lea r8,[rsp+48]
 lea r9,[rsp+56]
 lea rax,[rsp+64]
 mov QWORD PTR [rsp+32],rax
 call GetProcessTimes
 test eax,eax
 jz mpt_failed
 mov rax,QWORD PTR [rsp+56]
 add rax,QWORD PTR [rsp+64]
 jc mpt_failed
 jns mpt_done
mpt_failed:
 mov rax,-1
mpt_done:
 add rsp,72
 ret
mos_process_ticks ENDP

; RCX sample, RDX busy ticks, R8 capacity clock, R9 scale per clock unit.
; A new scale or backwards counter starts a new interval. Two reads in
; the same tick share the last result without losing accrued busy time.
mos_ratio PROC PRIVATE
 cmp r9,QWORD PTR [rcx+24]
 jne mr_baseline
 cmp rdx,QWORD PTR [rcx]
 jb mr_baseline
 mov r11,r8
 sub r11,QWORD PTR [rcx+8]
 jb mr_baseline
 jz mr_cached
 imul r11,r9
 jo mr_baseline
 test r11,r11
 jle mr_baseline
 mov r10,rdx
 sub r10,QWORD PTR [rcx]
 cmp r10,r11
 cmova r10,r11
 cvtsi2sd xmm0,r10
 cvtsi2sd xmm1,r11
 divsd xmm0,xmm1
 movq rax,xmm0
 jmp mr_store
mr_baseline:
 mov rax,0BFF0000000000000h
mr_store:
 mov QWORD PTR [rcx],rdx
 mov QWORD PTR [rcx+8],r8
 mov QWORD PTR [rcx+16],rax
 mov QWORD PTR [rcx+24],r9
 ret
mr_cached:
 mov rax,QWORD PTR [rcx+16]
 ret
mos_ratio ENDP

; Called under mos_lock. The process and system have independent intervals.
mos_sample PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 sub rsp,64
 .allocstack 64
 .endprolog
 mov rbx,rcx
 lea rax,mos_system_sample
 cmp rbx,rax
 je ms_system
 mov ecx,0FFFFh
 call GetActiveProcessorCount
 test eax,eax
 jz ms_missing
 mov eax,eax
 imul rax,rax,10000
 mov QWORD PTR [rsp+32],rax
 call mos_process_ticks
 test rax,rax
 js ms_missing
 mov QWORD PTR [rsp+40],rax
 call GetTickCount64
 mov r8,rax
 mov rdx,QWORD PTR [rsp+40]
 mov r9,QWORD PTR [rsp+32]
 jmp ms_ratio
ms_system:
 ; GetSystemTimes is group-local on larger systems. Do not report one
 ; group as the whole machine or combine samples from different groups.
 call GetActiveProcessorGroupCount
 cmp ax,1
 jne ms_missing
 lea rcx,[rsp+32]
 lea rdx,[rsp+40]
 lea r8,[rsp+48]
 call GetSystemTimes
 test eax,eax
 jz ms_missing
 mov r8,QWORD PTR [rsp+40]
 add r8,QWORD PTR [rsp+48]
 jc ms_missing
 mov rdx,r8
 sub rdx,QWORD PTR [rsp+32]
 jb ms_missing
 mov r9d,1
ms_ratio:
 mov rcx,rbx
 call mos_ratio
 jmp ms_done
ms_missing:
 mov QWORD PTR [rbx+24],0
 mov rax,0BFF0000000000000h
ms_done:
 add rsp,64
 pop rbx
 ret
mos_sample ENDP

PUBLIC boom_management_os_service
boom_management_os_service PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,128
 .allocstack 128
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov edi,r9d
 test rbx,rbx
 jz mos_zero
 cmp DWORD PTR [rbx],0
 jne mos_zero
 cmp QWORD PTR [rbx+16],0
 jne mos_zero
 lea rax,boom_management_os_pool
 cmp r8,rax
 jne mos_invalid
 cmp edi,8
 ja mos_invalid
 cmp DWORD PTR [boom_management_epoch],2
 jne mos_inactive
 cmp DWORD PTR [boom_management_ext_library_module+28],1
 jne mos_inactive
 cmp DWORD PTR [boom_management_ext_library_module+12],0
 je mos_inactive
 cmp QWORD PTR [boom_management_ext_library_module+16],0
 je mos_inactive
 test edi,edi
 jz mos_initialize
 cmp QWORD PTR [mos_process],0
 je mos_inactive
 test rsi,rsi
 jz mos_invalid
 mov rsi,QWORD PTR [rsi]
 test rsi,rsi
 jz mos_null
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,rsi
 call boom_heap_contains
 test eax,eax
 jz mos_invalid
 mov rcx,rsi
 lea rdx,MOS_LAYOUT
 mov r8,rbx
 call boom_object_check
 test rax,rax
 jz mos_zero
 cmp edi,1
 je mos_committed
 cmp edi,6
 je mos_cpu_time
 ja mos_load
 ; MEMORYSTATUSEX: physical total/free and pagefile total/free.
 mov DWORD PTR [rsp+48],64
 lea rcx,[rsp+48]
 call GlobalMemoryStatusEx
 test eax,eax
 jz mos_missing
 mov rax,QWORD PTR [rsp+rdi*8+40]
 jmp mos_done
mos_committed:
 ; PROCESS_MEMORY_COUNTERS.PagefileUsage at byte 56 on Win64.
 mov rcx,QWORD PTR [mos_process]
 lea rdx,[rsp+48]
 mov r8d,72
 mov DWORD PTR [rdx],r8d
 call K32GetProcessMemoryInfo
 test eax,eax
 jz mos_missing
 mov rax,QWORD PTR [rsp+104]
 jmp mos_done
mos_cpu_time:
 call mos_process_ticks
 test rax,rax
 js mos_missing
 imul rax,rax,100
 jo mos_missing
 jmp mos_done
mos_initialize:
 lea rcx,mos_lock
 call AcquireSRWLockExclusive
 cmp QWORD PTR [mos_process],0
 jne mos_ready
 call GetCurrentProcess
 test rax,rax
 jz mos_init_failed
 mov QWORD PTR [mos_process],rax
 lea rcx,mos_system_sample
 call mos_sample
 lea rcx,mos_process_sample
 call mos_sample
mos_ready:
 xor esi,esi
 jmp mos_release
mos_init_failed:
 mov DWORD PTR [rbx],20
 jmp mos_ready
mos_load:
 lea rcx,mos_lock
 call AcquireSRWLockExclusive
 lea rcx,mos_system_sample
 lea rdx,mos_process_sample
 cmp edi,8
 cmove rcx,rdx
 call mos_sample
 mov rsi,rax
mos_release:
 lea rcx,mos_lock
 call ReleaseSRWLockExclusive
 mov rax,rsi
 jmp mos_done
mos_missing:
 mov rax,-1
 jmp mos_done
mos_inactive:
 mov DWORD PTR [rbx],20
 jmp mos_zero
mos_null:
 mov DWORD PTR [rbx],4
 jmp mos_zero
mos_invalid:
 mov DWORD PTR [rbx],7
mos_zero:
 xor eax,eax
mos_done:
 add rsp,128
 pop rdi
 pop rsi
 pop rbx
 ret
boom_management_os_service ENDP
