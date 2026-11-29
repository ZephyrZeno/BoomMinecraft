; VM-internal startup-only, monotonic nonnull ProtectionDomain publication.
; The legacy quiescent binder and PDOM80 engine are not modified.
; PDSG128/1: magic0 abi4 bytes8 phase12 ownerOSID16 reserved20,
; AccessPool24 plan32 roots40 heapCell48 Context56 PDST64,
; domains72 bindings76 returnRootSpanCells80 reserved84 heapSnapshot88,
; TracePool96 lastStatus104 publishedCursor108 reserved112/120.
; Phases: NEW0, FACTORY1, PUBLISH2, READY3, FAILED4, MAIN5.
; Static pointers/counts are source/graph-bound VM metadata, not Java arguments.
; Entry owns startup and all explicit GC; no application execution is admitted
; until READY. Factory callbacks run without an Access lock. All PDs must first
; occupy the registered strong-root bank. Publication never allocates/calls Java.
; Closing/closed trace pools still reject. Other Context entry leases may live.
; Invalid/foreign calls do not close another owner's gate. Every claimed engine
; attempt ends sealed READY or FAILED. Previously visible roots never roll back.
EXTERN GetCurrentThreadId:PROC
EXTERN boom_runtime_type:PROC
EXTERN boom_type_assignable:PROC
PUBLIC boom_startup_pd_gate_open
PUBLIC boom_startup_pd_begin_publish
PUBLIC boom_startup_pd_publish
PUBLIC boom_startup_pd_gate_finish
PUBLIC boom_startup_pd_admit_main
PUBLIC boom_startup_protection_domains_initialize
.code

; gate -> 0/31/87/170. All pointer arguments are trusted live VM metadata.
; The actual ABI3 validators/type helpers precede this include in its renderer.
spg_validate PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 mov eax,87
 test rcx,rcx
 jz spg_validate_done
 test cl,7
 jnz spg_validate_done
 cmp DWORD PTR [rbx],047534450h
 jne spg_validate_done
 cmp DWORD PTR [rbx+4],1
 jne spg_validate_done
 cmp DWORD PTR [rbx+8],128
 jne spg_validate_done
 cmp DWORD PTR [rbx+12],5
 ja spg_validate_done
 cmp DWORD PTR [rbx+20],0
 jne spg_validate_done
 cmp DWORD PTR [rbx+84],0
 jne spg_validate_done
 cmp QWORD PTR [rbx+112],0
 jne spg_validate_done
 cmp QWORD PTR [rbx+120],0
 jne spg_validate_done
 mov ecx,24
spg_validate_pointers:
 mov rax,QWORD PTR [rbx+rcx]
 test rax,rax
 jz spg_validate_bad
 test al,7
 jnz spg_validate_bad
 add ecx,8
 cmp ecx,72
 jb spg_validate_pointers
 mov eax,DWORD PTR [rbx+72]
 dec eax
 cmp eax,65535
 ja spg_validate_bad
 mov eax,DWORD PTR [rbx+76]
 dec eax
 cmp eax,1048575
 ja spg_validate_bad
 mov eax,DWORD PTR [rbx+80]
 cmp eax,DWORD PTR [rbx+72]
 jne spg_validate_bad
 mov rdi,QWORD PTR [rbx+32]
 cmp DWORD PTR [rdi],04D4F4450h
 jne spg_validate_bad
 cmp DWORD PTR [rdi+4],1
 jne spg_validate_bad
 cmp DWORD PTR [rdi+8],80
 jne spg_validate_bad
 cmp DWORD PTR [rdi+12],32
 jne spg_validate_bad
 mov eax,DWORD PTR [rbx+72]
 cmp DWORD PTR [rdi+16],eax
 jne spg_validate_bad
 cmp DWORD PTR [rdi+56],eax
 jne spg_validate_bad
 mov eax,DWORD PTR [rbx+76]
 cmp DWORD PTR [rdi+20],eax
 jne spg_validate_bad
 cmp DWORD PTR [rdi+60],0
 jne spg_validate_bad
 cmp QWORD PTR [rdi+64],0
 jne spg_validate_bad
 cmp QWORD PTR [rdi+72],0
 jne spg_validate_bad
 mov rax,QWORD PTR [rdi+24]
 test rax,rax
 jz spg_validate_bad
 test al,7
 jnz spg_validate_bad
 mov rax,QWORD PTR [rdi+32]
 test rax,rax
 jz spg_validate_bad
 test al,7
 jnz spg_validate_bad
 mov rax,QWORD PTR [rbx+40]
 cmp QWORD PTR [rdi+40],rax
 jne spg_validate_bad
 mov rsi,QWORD PTR [rbx+24]
 cmp QWORD PTR [rdi+48],rsi
 jne spg_validate_bad
 mov rcx,rsi
 call spd_pool_valid
 test eax,eax
 jz spg_validate_bad
 mov rax,QWORD PTR [rbx+48]
 cmp QWORD PTR [rsi+16],rax
 jne spg_validate_bad
 mov rax,QWORD PTR [rax]
 test rax,rax
 jz spg_validate_bad
 cmp DWORD PTR [rax],048454150h
 jne spg_validate_bad
 cmp DWORD PTR [rax+4],1
 jne spg_validate_bad
 cmp QWORD PTR [rbx+88],0
 jne spg_validate_heap_snapshot
 cmp DWORD PTR [rbx+12],0
 jne spg_validate_bad
 jmp spg_validate_trace
spg_validate_heap_snapshot:
 cmp QWORD PTR [rbx+88],rax
 jne spg_validate_bad
spg_validate_trace:
 mov rax,QWORD PTR [rbx+96]
 test rax,rax
 jz spg_validate_bad
 test al,7
 jnz spg_validate_bad
 cmp QWORD PTR [rsi+40],rax
 jne spg_validate_bad
 cmp DWORD PTR [rax],05452504Ch
 jne spg_validate_bad
 cmp DWORD PTR [rax+4],3
 jne spg_validate_bad
 cmp DWORD PTR [rax+8],2
 jne spg_validate_bad
 cmp DWORD PTR [rax+40],0
 jne spg_validate_busy
 ; New gate state cannot overlap the original checked engine inputs/outputs.
 mov rcx,rbx
 mov edx,128
 mov r8,rdi
 mov r9d,80
 call pdom_disjoint
 test eax,eax
 jz spg_validate_bad
 mov rcx,rbx
 mov edx,128
 mov r8,rsi
 mov r9d,192
 call pdom_disjoint
 test eax,eax
 jz spg_validate_bad
 mov rcx,rbx
 mov edx,128
 mov r8,QWORD PTR [rbx+40]
 mov r9d,DWORD PTR [rbx+80]
 shl r9,3
 call pdom_disjoint
 test eax,eax
 jz spg_validate_bad
 mov rcx,rbx
 mov edx,128
 mov r8,QWORD PTR [rbx+56]
 mov r9d,32
 call pdom_disjoint
 test eax,eax
 jz spg_validate_bad
 mov rcx,rbx
 mov edx,128
 mov r8,QWORD PTR [rbx+64]
 mov r9d,48
 call pdom_disjoint
 test eax,eax
 jz spg_validate_bad
 mov rax,QWORD PTR [rbx+56]
 cmp DWORD PTR [rax],0
 jne spg_validate_pending
 cmp QWORD PTR [rax+16],0
 jne spg_validate_pending
 cmp DWORD PTR [rax+12],0
 jne spg_validate_busy
 xor eax,eax
 jmp spg_validate_done
spg_validate_pending:
 mov eax,31
 jmp spg_validate_done
spg_validate_busy:
 mov eax,170
 jmp spg_validate_done
spg_validate_bad:
 mov eax,87
spg_validate_done:
 add rsp,32
 pop rdi
 pop rsi
 pop rbx
 ret
spg_validate ENDP

; (Context, original PDOM80, original PDST48, source-bound Gate128) -> status.
boom_startup_pd_gate_open PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 push r12
 .pushreg r12
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rbx,r9
 mov rsi,rcx
 mov rdi,rdx
 mov r12,r8
 mov eax,87
 test rbx,rbx
 jz spg_open_done
 test bl,7
 jnz spg_open_done
 cmp DWORD PTR [rbx],047534450h
 jne spg_open_done
 cmp DWORD PTR [rbx+4],1
 jne spg_open_done
 cmp DWORD PTR [rbx+8],128
 jne spg_open_done
 cmp QWORD PTR [rbx+56],rsi
 jne spg_open_done
 cmp QWORD PTR [rbx+32],rdi
 jne spg_open_done
 cmp QWORD PTR [rbx+64],r12
 jne spg_open_done
 cmp DWORD PTR [rbx+16],0
 jne spg_open_done
 cmp QWORD PTR [rbx+88],0
 jne spg_open_done
 call GetCurrentThreadId
 test eax,eax
 jz spg_open_bad
 mov esi,eax
 xor eax,eax
 mov edx,1
 lock cmpxchg DWORD PTR [rbx+12],edx
 jne spg_open_busy
 mov DWORD PTR [rbx+16],esi
 mov rax,QWORD PTR [rbx+48]
 test rax,rax
 jz spg_open_claimed_bad
 test al,7
 jnz spg_open_claimed_bad
 mov rax,QWORD PTR [rax]
 mov QWORD PTR [rbx+88],rax
 mov DWORD PTR [rbx+104],0
 mov DWORD PTR [rbx+108],0
 mov rcx,rbx
 call spg_validate
 test eax,eax
 jz spg_open_done
 jmp spg_open_fail
spg_open_claimed_bad:
 mov eax,87
spg_open_fail:
 mov DWORD PTR [rbx+104],eax
 mov DWORD PTR [rbx+12],4
 jmp spg_open_done
spg_open_bad:
 mov eax,87
 jmp spg_open_done
spg_open_busy:
 mov eax,170
spg_open_done:
 add rsp,40
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_startup_pd_gate_open ENDP

; Only the original engine, after every callback returned/rooted, enters phase2.
boom_startup_pd_begin_publish PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 call spg_validate
 test eax,eax
 jnz spg_begin_done
 call GetCurrentThreadId
 cmp DWORD PTR [rbx+16],eax
 jne spg_begin_bad
 cmp DWORD PTR [rbx+12],1
 jne spg_begin_bad
 mov rax,QWORD PTR [rbx+64]
 cmp DWORD PTR [rax],054534450h
 jne spg_begin_bad
 cmp DWORD PTR [rax+4],1
 jne spg_begin_bad
 cmp DWORD PTR [rax+12],4
 jne spg_begin_bad
 mov ecx,DWORD PTR [rbx+72]
 cmp DWORD PTR [rax+24],ecx
 jne spg_begin_bad
 cmp DWORD PTR [rax+28],0
 jne spg_begin_bad
 cmp DWORD PTR [rax+32],0
 jne spg_begin_bad
 mov rax,QWORD PTR [rbx+40]
 xor edx,edx
spg_begin_roots:
 cmp QWORD PTR [rax+rdx*8],0
 je spg_begin_bad
 inc edx
 cmp edx,ecx
 jb spg_begin_roots
 mov eax,1
 mov edx,2
 lock cmpxchg DWORD PTR [rbx+12],edx
 jne spg_begin_bad
 xor eax,eax
 jmp spg_begin_done
spg_begin_bad:
 mov eax,87
spg_begin_done:
 add rsp,32
 pop rbx
 ret
boom_startup_pd_begin_publish ENDP

; (gate, exact BindingRow index, already-rooted nonnull PD) -> 0/31/87/170.
; The row's Class/domain is derived from the immutable source plan, not supplied.
boom_startup_pd_publish PROC FRAME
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
 sub rsp,96
 .allocstack 96
 .endprolog
 mov rbx,rcx
 mov esi,edx
 mov r12,r8
 call spg_validate
 test eax,eax
 jnz spg_publish_done
 call GetCurrentThreadId
 mov r13d,eax
 cmp DWORD PTR [rbx+16],eax
 jne spg_publish_bad
 cmp DWORD PTR [rbx+12],2
 jne spg_publish_bad
 test r12,r12
 jz spg_publish_bad
 cmp esi,DWORD PTR [rbx+76]
 jae spg_publish_bad
 cmp esi,DWORD PTR [rbx+108]
 ja spg_publish_bad
 mov rax,QWORD PTR [rbx+32]
 mov rax,QWORD PTR [rax+32]
 mov r15d,DWORD PTR [rax+rsi*8+4]
 cmp r15d,DWORD PTR [rbx+72]
 jae spg_publish_bad
 mov rax,QWORD PTR [rbx+40]
 cmp QWORD PTR [rax+r15*8],r12
 jne spg_publish_bad
 mov rdi,QWORD PTR [rbx+24]
 xor eax,eax
 mov QWORD PTR [rsp+32],rax
 mov QWORD PTR [rsp+40],rax
 mov QWORD PTR [rsp+48],rax
 mov QWORD PTR [rsp+56],rax
 lea rcx,[rsp+32]
 mov rdx,r12
 mov r8,rdi
 mov r9,QWORD PTR [rdi+88]
 call spd_object_type
 test eax,eax
 jz spg_publish_bad
 mov rax,QWORD PTR [rbx+32]
 mov rax,QWORD PTR [rax+32]
 mov edx,DWORD PTR [rax+rsi*8]
 mov rcx,rdi
 call spd_domain_type
 cmp eax,-1
 je spg_publish_bad
 mov r14d,eax
 mov rax,QWORD PTR [rdi+168]
 cmp DWORD PTR [rax+r14*4],r14d
 jne spg_publish_bad
 lea rcx,[rdi+160]
 call spd_acquire_exclusive
 mov DWORD PTR [rsp+64],87
 ; No Java, allocation or OS callback while the original Access lock is held.
 cmp DWORD PTR [rbx+12],2
 jne spg_publish_unlock
 cmp DWORD PTR [rbx+16],r13d
 jne spg_publish_unlock
 cmp QWORD PTR [rbx+24],rdi
 jne spg_publish_unlock
 mov rax,QWORD PTR [rdi+40]
 cmp rax,QWORD PTR [rbx+96]
 jne spg_publish_unlock
 cmp DWORD PTR [rax+8],2
 jne spg_publish_unlock
 cmp DWORD PTR [rax+40],0
 jne spg_publish_locked_busy
 mov rax,QWORD PTR [rbx+56]
 cmp DWORD PTR [rax],0
 jne spg_publish_locked_pending
 cmp QWORD PTR [rax+16],0
 jne spg_publish_locked_pending
 cmp DWORD PTR [rax+12],0
 jne spg_publish_locked_busy
 mov rax,QWORD PTR [rbx+40]
 cmp QWORD PTR [rax+r15*8],r12
 jne spg_publish_unlock
 cmp esi,DWORD PTR [rbx+108]
 ja spg_publish_unlock
 mov r10,QWORD PTR [rdi+128]
 mov r11,QWORD PTR [rdi+120]
 cmp DWORD PTR [r10+r14*4],1
 je spg_publish_existing
 cmp DWORD PTR [r10+r14*4],0
 jne spg_publish_unlock
 cmp QWORD PTR [r11+r14*8],0
 jne spg_publish_unlock
 mov QWORD PTR [r11+r14*8],r12
 mov DWORD PTR [r10+r14*4],1
 jmp spg_publish_count
spg_publish_existing:
 cmp QWORD PTR [r11+r14*8],r12
 jne spg_publish_unlock
spg_publish_count:
 cmp esi,DWORD PTR [rbx+108]
 jb spg_publish_success
 inc DWORD PTR [rbx+108]
spg_publish_success:
 mov DWORD PTR [rsp+64],0
 jmp spg_publish_unlock
spg_publish_locked_busy:
 mov DWORD PTR [rsp+64],170
 jmp spg_publish_unlock
spg_publish_locked_pending:
 mov DWORD PTR [rsp+64],31
spg_publish_unlock:
 lea rcx,[rdi+160]
 call spd_release_exclusive
 mov eax,DWORD PTR [rsp+64]
 jmp spg_publish_done
spg_publish_bad:
 mov eax,87
spg_publish_done:
 add rsp,96
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_startup_pd_publish ENDP

; (gate, original engine status) -> status; seal every owned attempt.
boom_startup_pd_gate_finish PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rbx,rcx
 mov esi,edx
 mov eax,87
 test rbx,rbx
 jz spg_finish_done
 test bl,7
 jnz spg_finish_done
 cmp DWORD PTR [rbx],047534450h
 jne spg_finish_done
 cmp DWORD PTR [rbx+4],1
 jne spg_finish_done
 cmp DWORD PTR [rbx+8],128
 jne spg_finish_done
 call GetCurrentThreadId
 cmp DWORD PTR [rbx+16],eax
 jne spg_finish_bad
 cmp DWORD PTR [rbx+12],1
 je spg_finish_owned
 cmp DWORD PTR [rbx+12],2
 jne spg_finish_bad
spg_finish_owned:
 test esi,esi
 jnz spg_finish_fail
 mov rcx,rbx
 call spg_validate
 test eax,eax
 jnz spg_finish_validation_fail
 mov eax,DWORD PTR [rbx+76]
 cmp DWORD PTR [rbx+108],eax
 jne spg_finish_owned_bad
 mov rax,QWORD PTR [rbx+64]
 cmp DWORD PTR [rax],054534450h
 jne spg_finish_owned_bad
 cmp DWORD PTR [rax+4],1
 jne spg_finish_owned_bad
 cmp DWORD PTR [rax+8],0
 jne spg_finish_owned_bad
 cmp DWORD PTR [rax+12],6
 jne spg_finish_owned_bad
 mov edx,DWORD PTR [rbx+72]
 cmp DWORD PTR [rax+24],edx
 jne spg_finish_owned_bad
 mov edx,DWORD PTR [rbx+76]
 cmp DWORD PTR [rax+28],edx
 jne spg_finish_owned_bad
 mov eax,2
 mov edx,3
 lock cmpxchg DWORD PTR [rbx+12],edx
 jne spg_finish_owned_bad
 mov DWORD PTR [rbx+104],0
 xor eax,eax
 jmp spg_finish_done
spg_finish_owned_bad:
 mov eax,87
spg_finish_validation_fail:
 mov esi,eax
spg_finish_fail:
 mov DWORD PTR [rbx+104],esi
 mov DWORD PTR [rbx+12],4
 mov eax,esi
 jmp spg_finish_done
spg_finish_bad:
 mov eax,87
spg_finish_done:
 add rsp,40
 pop rsi
 pop rbx
 ret
boom_startup_pd_gate_finish ENDP

; Main admission occurs BEFORE Main Class initialization, never in Java code.
boom_startup_pd_admit_main PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 call spg_validate
 test eax,eax
 jnz spg_main_done
 call GetCurrentThreadId
 cmp DWORD PTR [rbx+16],eax
 jne spg_main_bad
 cmp DWORD PTR [rbx+12],3
 jne spg_main_bad
 mov eax,DWORD PTR [rbx+76]
 cmp DWORD PTR [rbx+108],eax
 jne spg_main_bad
 cmp DWORD PTR [rbx+104],0
 jne spg_main_bad
 mov rax,QWORD PTR [rbx+64]
 cmp DWORD PTR [rax],054534450h
 jne spg_main_bad
 cmp DWORD PTR [rax+4],1
 jne spg_main_bad
 cmp DWORD PTR [rax+8],0
 jne spg_main_bad
 cmp DWORD PTR [rax+12],6
 jne spg_main_bad
 mov edx,DWORD PTR [rbx+76]
 cmp DWORD PTR [rax+28],edx
 jne spg_main_bad
 mov eax,3
 mov edx,5
 lock cmpxchg DWORD PTR [rbx+12],edx
 jne spg_main_bad
 xor eax,eax
 jmp spg_main_done
spg_main_bad:
 mov eax,87
spg_main_done:
 add rsp,32
 pop rbx
 ret
boom_startup_pd_admit_main ENDP

; New engine signature keeps original Context/PDOM80/PDST48, adds Gate in R9.
; Derived impl retains every old plan/range/factory/root/status check.
boom_startup_protection_domains_initialize PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 push r12
 .pushreg r12
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov rdi,r8
 mov r12,r9
 call boom_startup_pd_gate_open
 test eax,eax
 jnz spg_engine_done
 mov rcx,rbx
 mov rdx,rsi
 mov r8,rdi
 mov r9,r12
 call boom_startup_protection_domains_initialize_impl
 mov edx,eax
 mov rcx,r12
 call boom_startup_pd_gate_finish
 ; The original output shape stays PDST48. A final gate rejection is explicit.
 cmp DWORD PTR [rdi],054534450h
 jne spg_engine_done
 cmp DWORD PTR [rdi+4],1
 jne spg_engine_done
 mov DWORD PTR [rdi+8],eax
spg_engine_done:
 add rsp,40
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_startup_protection_domains_initialize ENDP
