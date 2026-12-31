; One writable native allocation directory per VM, separate from the heap
; and the read-only JDK image. Owner128 and Job128 match the x64 core.
UOM_OWNER_MAGIC EQU NM_MAGIC
UOM_BUSY_MILLISECONDS EQU 2000
UOMJ_OWNER EQU 0
UOMJ_ADDRESS EQU 8
UOMJ_BYTES EQU 16
UOMJ_OTHER EQU 24
UOMJ_VALUE EQU 32
UOMJ_RESULT EQU 40
UOMJ_TOKEN EQU 48
UOMJ_WIDTH EQU 64
UOMJ_FLAGS EQU 68
UOMJ_OP EQU 72
UOM_CLEAR_JOB MACRO displacement
 LOCAL clear_next
 lea r10,[rsp+displacement]
 xor eax,eax
 mov ecx,16
clear_next:
 mov QWORD PTR [r10],rax
 add r10,8
 dec ecx
 jnz clear_next
ENDM
UOM_UNWIND MACRO framebytes
 add rsp,framebytes
 pop r15
 pop r14
 pop r13
 pop r12
 pop rbp
 pop rdi
 pop rsi
 pop rbx
ENDM

.data?
ALIGN 8
client_memory_owner BYTE 128 DUP(?)
client_memory_initialized DWORD ?
.code
; RCX is the configured heap capacity, also the separate native byte limit.
; The table admits up to 4,096 simultaneous allocations and 16 leases each.
boom_client_memory_open PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 mov r9,rcx
 lea rcx,client_memory_owner
 mov edx,128
 mov r8d,4096
 call boom_native_memory_init
 test eax,eax
 jnz cmo_return
 ; Keep cleanup possible even if publication itself fails.
 mov client_memory_initialized,1
 lea rcx,client_memory_owner
 call boom_provider_owned_unsafe_bind
 test eax,eax
 jnz cmo_return
 lea rcx,client_memory_owner
 call boom_perf_owner_open
 test eax,eax
 jnz cmo_return
 lea rcx,boom_provider_inflater_pool
 lea rdx,client_memory_owner
 call boom_inflater_owner_open
cmo_return:
 add rsp,40
 ret
boom_client_memory_open ENDP

; Called after Java users have exited. Closing releases outstanding allocations
; including buffers retained by the JDK cache. Live leases prevent close.
boom_client_memory_close PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 xor eax,eax
 cmp client_memory_initialized,0
 je cmc_return
 ; Stop new file queries and release both borrowed spans before closing.
 call boom_windows_nio_attributes_drain
 test eax,eax
 jnz cmc_return
 ; Native ZIP streams hold allocations in this same owner. Return their
 ; final leases and free the decoder state before closing the allocator.
 lea rcx,boom_provider_inflater_pool
 call boom_inflater_owner_close
 test eax,eax
 jnz cmc_return
 call boom_perf_owner_close
 test eax,eax
 jnz cmc_return
 lea rcx,client_memory_owner
 call boom_native_memory_close
 test eax,eax
 jnz cmc_return
 call boom_provider_owned_unsafe_unbind
 test eax,eax
 jnz cmc_return
 mov client_memory_initialized,0
cmc_return:
 add rsp,40
 ret
boom_client_memory_close ENDP
