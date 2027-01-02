; WSEG64 for the client process. Resolve the live heap at each invocation.
.const
ALIGN 8
PUBLIC boom_windows_seed_pool
boom_windows_seed_pool DWORD 047455357h,1,64,0
 QWORD OFFSET boom_heap_ptr
 DWORD 264,32
 QWORD 0,0,0,0
