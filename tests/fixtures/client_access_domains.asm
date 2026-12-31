; Only the Java source factory and imported services are simulated.
; The ACCP192 stack walk, loader checks, heap checks and locking are real.
EXTERN CreateThread:PROC
EXTERN WaitForSingleObject:PROC
EXTERN CloseHandle:PROC
.data
ALIGN 16
test_heap DD 048454150h,1
 DQ 0,96,test_heap_end
 DB 96 DUP(0)
 DQ 48,0B00B0001h,16,0
test_loader DQ 0,0
 DQ 48,0B00B0001h,16,0
test_domain DQ 0,0
test_heap_end LABEL BYTE
heap_ref DQ test_heap
boom_t1 DD 054595045h,1,1,0
domain_type DD 054595045h,1,1,0
app_type DD 054595045h,1,1,0
loaders DQ 0,test_loader
class_rows DQ 6 DUP(0)
 DQ app_type,0,1,0,0,0
lambda_row DQ app_type,0,1,2,0,0
mirror_pool DQ 0
 DD 0,3
 DQ 0,class_rows,0,0,0,loaders,0,0
 DD 0,2
 DQ 0
 DD 0,0
app_mirror DQ test_loader,0
lambda_mirror DQ test_loader,0
lambda_slot DQ lambda_mirror
boom_client_lambda_hosts DD 1,2
boom_client_domain_slots DD 0,1
source_row DQ 0
 DD 0,1
 DQ 0
boom_client_domain_table DD 2,1
 DQ source_row
domain_roots DQ 0,0,0
domain_flags DD 1,0,0
ALIGN 8

async_ctx DQ 4 DUP(0)
async_result DQ 0
mirror_slot DQ app_mirror
test_ctx DD 0,0,0,0
 DQ 0,0
test_method DD 0,0,0,0,4,0
test_view DQ test_method
 DD 1,0,0,0
 DQ 0
trace_pool DQ 0
test_frame DD 04652414Dh,2
 DQ 0,test_method
 DD 1,0
 DQ test_ctx,trace_pool
test_array DQ 0
test_acc DQ 0,0,0
access_pool DD 050434341h,2,4,0
 DQ heap_ref,app_type,mirror_pool,trace_pool,test_method
 DQ app_type,domain_type,test_ctx,app_type,domain_type
 DD 0,8,16,17,0,3
 DQ domain_roots,domain_flags,test_view
 DD 1,0
 DQ app_type,0,0,0,0

load_count DD 0
factory_count DD 0
fault_mode DD 0
repeat_count DD 0
.code
boom_trace_head PROC
 lea rax,test_frame
 ret
boom_trace_head ENDP
boom_class_ensure32 PROC
 xor eax,eax
 ret
boom_class_ensure32 ENDP
boom_threads_current PROC
 xor eax,eax
 ret
boom_threads_current ENDP
boom_heap_alloc PROC
 xor eax,eax
 cmp edx,8
 jne alloc_done
 cmp r8d,1
 jne alloc_done
 lea rax,test_array
alloc_done:
 ret
boom_heap_alloc ENDP
boom_object_new PROC
 lea rax,test_acc
 ret
boom_object_new ENDP
boom_runtime_type PROC
 lea rax,test_loader
 cmp rcx,rax
 lea rax,boom_t1
 je runtime_type_done
 lea rax,domain_type
runtime_type_done:
 ret
boom_runtime_type ENDP
boom_type_assignable PROC
 xor eax,eax
 cmp rcx,rdx
 sete al
 ret
boom_type_assignable ENDP

boom_java_class_load PROC
 inc load_count
 xor eax,eax
 cmp QWORD PTR [access_pool+160],0
 jne load_done
 lea r10,mirror_pool
 cmp rdx,r10
 jne load_done
 cmp r8d,2
 je load_lambda
 cmp r8d,1
 jne load_done
 lea rax,app_mirror
 ret
load_lambda:
 lea rax,lambda_mirror
load_done:
 ret
boom_java_class_load ENDP
boom_java_class_typeid PROC
 xor eax,eax
 cmp fault_mode,1
 je typeid_done
 lea r10,lambda_mirror
 cmp r8,r10
 jne check_original
 mov eax,2
 ret
check_original:
 lea r10,app_mirror
 cmp r8,r10
 sete al
typeid_done:
 ret
boom_java_class_typeid ENDP

; Simulate the defining loader. A callback can run other Java code and
; overwrite the caller's diagnostic PC and method, or encounter a race.
cd_from_source PROC
 lock inc factory_count
 xor eax,eax
 cmp QWORD PTR [access_pool+160],0
 jne factory_done
 lea r10,source_row
 cmp rdx,r10
 jne factory_done
 lea r10,test_loader
 cmp r8,r10
 jne factory_done
 mov DWORD PTR [rcx+4],55
 mov DWORD PTR [rcx+8],66
 cmp fault_mode,2
 jne factory_publish
 mov DWORD PTR [rcx],16
 mov QWORD PTR [rcx+16],777
 ret
factory_publish:
 cmp fault_mode,5
 jne simulated_race
 lea r10,async_ctx
 cmp rcx,r10
 jne publish_on_worker
 lea rax,test_domain
 ret
simulated_race:
 lea rax,test_domain
 cmp fault_mode,3
 jb factory_done
 mov DWORD PTR [domain_flags+4],1
 mov QWORD PTR [domain_roots+8],rax
 cmp fault_mode,4
 jne factory_done
 mov QWORD PTR [domain_roots+8],r10
factory_done:
 ret
cd_from_source ENDP

; A second native thread calls the static service before the stack walk
; can publish. It must obtain the writer lock and publish the same domain.
async_lookup PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 lea rcx,async_ctx
 lea rdx,mirror_slot
 lea r8,access_pool
 xor r9d,r9d
 call boom_client_class_domain
 mov async_result,rax
 xor eax,eax
 add rsp,40
 ret
async_lookup ENDP

publish_on_worker PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,48
 .allocstack 48
 .endprolog
 xor ecx,ecx
 xor edx,edx
 lea r8,async_lookup
 xor r9d,r9d
 mov QWORD PTR [rsp+32],0
 mov QWORD PTR [rsp+40],0
 call CreateThread
 test rax,rax
 jz worker_done
 mov rbx,rax
 mov rcx,rax
 mov edx,5000
 call WaitForSingleObject
 mov DWORD PTR [rsp+32],eax
 mov rcx,rbx
 call CloseHandle
 test eax,eax
 jz worker_done
 xor eax,eax
 cmp DWORD PTR [rsp+32],0
 jne worker_done
 cmp DWORD PTR [async_ctx],0
 jne worker_done
 cmp QWORD PTR [async_ctx+16],0
 jne worker_done
 mov rax,async_result
worker_done:
 add rsp,48
 pop rbx
 ret
publish_on_worker ENDP

check_stack MACRO expected, loads, calls
 inc ebx
 mov DWORD PTR [test_ctx],0
 mov DWORD PTR [test_ctx+4],12
 mov DWORD PTR [test_ctx+8],34
 mov QWORD PTR [test_ctx+16],0
 mov load_count,0
 mov factory_count,0
 mov test_array,0
 mov test_acc,0
 lea rcx,test_ctx
 xor edx,edx
 lea r8,access_pool
 xor r9d,r9d
 call boom_provider_access_service
 cmp QWORD PTR [access_pool+160],0
 jne case_failed
 cmp load_count,loads
 jne case_failed
 cmp factory_count,calls
 jne case_failed
 cmp DWORD PTR [test_ctx],expected
 jne case_failed
 IF expected EQ 0
  lea r10,test_acc
  cmp rax,r10
  jne case_failed
  lea r10,test_array
  cmp test_acc,r10
  jne case_failed
  lea r10,test_domain
  cmp test_array,r10
  jne case_failed
  cmp DWORD PTR [test_ctx+4],12
  jne case_failed
  cmp DWORD PTR [test_ctx+8],34
  jne case_failed
 ELSE
  test rax,rax
  jnz case_failed
 ENDIF
ENDM

verify_access_domains PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 xor ebx,ebx
 ; Absent and out-of-bounds sources must not even load the mirror.
 mov DWORD PTR [boom_client_domain_slots+4],0
 check_stack 7,0,0
 mov DWORD PTR [boom_client_domain_slots+4],2
 check_stack 7,0,0
 mov DWORD PTR [boom_client_domain_slots+4],1
 ; Wrong mirror ID, wrong defining loader, then an exception during resolution.
 mov fault_mode,1
 check_stack 7,1,0
 mov fault_mode,0
 mov app_mirror,0
 check_stack 7,1,0
 lea rax,test_loader
 mov app_mirror,rax
 mov fault_mode,2
 check_stack 16,1,1
 cmp QWORD PTR [test_ctx+16],777
 jne case_failed
 cmp DWORD PTR [test_ctx+4],55
 jne case_failed
 cmp DWORD PTR [domain_flags+4],0
 jne case_failed
 cmp QWORD PTR [domain_roots+8],0
 jne case_failed
 ; A racing publication must match the canonical identity exactly.
 mov fault_mode,4
 check_stack 7,1,1
 mov DWORD PTR [domain_flags+4],0
 check_stack 7,0,0
 mov QWORD PTR [domain_roots+8],0
 mov fault_mode,3
 check_stack 0,1,1
 ; Resolve a new domain, then reuse the published root on the hot path.
 mov DWORD PTR [domain_flags+4],0
 mov QWORD PTR [domain_roots+8],0
 mov fault_mode,0
 check_stack 0,1,1
 check_stack 0,0,0
 mov DWORD PTR [domain_flags+4],0
 mov QWORD PTR [domain_roots+8],0
 mov fault_mode,5
 check_stack 0,1,2
 ; The generated class is outside the original source table. Only the
 ; verified generated ID -> original owner mapping may resolve it.
 mov DWORD PTR [test_view+8],2
 mov DWORD PTR [domain_flags+4],0
 mov QWORD PTR [domain_roots+8],0
 mov fault_mode,0
 mov DWORD PTR [boom_client_lambda_hosts],0
 check_stack 7,0,0
 mov DWORD PTR [boom_client_lambda_hosts],1
 mov DWORD PTR [boom_client_lambda_hosts+4],0
 check_stack 7,0,0
 mov DWORD PTR [boom_client_lambda_hosts+4],3
 check_stack 7,0,0
 mov DWORD PTR [boom_client_lambda_hosts+4],1
 check_stack 7,0,0
 mov DWORD PTR [boom_client_lambda_hosts+4],2
 mov DWORD PTR [lambda_row+24],0
 check_stack 7,0,0
 mov DWORD PTR [lambda_row+24],2
 mov DWORD PTR [lambda_row+16],0
 check_stack 7,0,0
 mov DWORD PTR [lambda_row+16],1
 mov DWORD PTR [lambda_row+20],1
 check_stack 7,0,0
 mov DWORD PTR [lambda_row+20],0
 mov DWORD PTR [boom_client_domain_slots+4],0
 check_stack 7,0,0
 mov DWORD PTR [boom_client_domain_slots+4],1
 mov lambda_mirror,0
 check_stack 7,1,0
 lea rax,test_loader
 mov lambda_mirror,rax
 ; A host exception must survive both resolutions with neither root set.
 mov fault_mode,2
 check_stack 16,2,1
 cmp QWORD PTR [test_ctx+16],777
 jne case_failed
 cmp QWORD PTR [domain_flags+4],0
 jne case_failed
 cmp QWORD PTR [domain_roots+8],0
 jne case_failed
 cmp QWORD PTR [domain_roots+16],0
 jne case_failed
 ; Race the original publisher against the generated class lookup.
 mov fault_mode,5
 check_stack 0,2,2
 lea rax,test_domain
 cmp QWORD PTR [domain_roots+8],rax
 jne case_failed
 cmp QWORD PTR [domain_roots+16],rax
 jne case_failed
 check_stack 0,0,0
 ; An already published host can satisfy another lookup without invoking
 ; the Java factory. A direct Class query must return that same object.
 mov DWORD PTR [domain_flags+8],0
 mov QWORD PTR [domain_roots+16],0
 mov fault_mode,0
 check_stack 0,2,0
 lea rcx,test_ctx
 lea rdx,lambda_slot
 lea r8,access_pool
 xor r9d,r9d
 call boom_client_class_domain
 cmp DWORD PTR [test_ctx],0
 jne case_failed
 cmp rax,QWORD PTR [domain_roots+8]
 jne case_failed
 cmp QWORD PTR [access_pool+160],0
 jne case_failed
 ; Two lookups of the same lambda race through an unpublished host.
 ; The callback waits for the worker, so retaining either lock across a
 ; Java call would prevent it from publishing both roots before the timeout.
 lea rax,lambda_mirror
 mov mirror_slot,rax
 mov fault_mode,5
 mov repeat_count,128
repeat_alias_race:
 mov QWORD PTR [domain_flags+4],0
 mov QWORD PTR [domain_roots+8],0
 mov QWORD PTR [domain_roots+16],0
 mov async_result,0
 check_stack 0,3,2
 lea rax,test_domain
 cmp async_result,rax
 jne case_failed
 cmp QWORD PTR [domain_roots+8],rax
 jne case_failed
 cmp QWORD PTR [domain_roots+16],rax
 jne case_failed
 cmp DWORD PTR [domain_flags+4],1
 jne case_failed
 cmp DWORD PTR [domain_flags+8],1
 jne case_failed
 dec repeat_count
 jnz repeat_alias_race
 xor ebx,ebx
case_failed:
 mov eax,ebx
 add rsp,32
 pop rbx
 ret
verify_access_domains ENDP
END
