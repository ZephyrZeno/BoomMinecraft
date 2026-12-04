; Controlled metadata for real Class/heap/array/trace runtime regression.
; No original Java Class initializer is executed by this fixture.
option casemap:none
.data
ALIGN 8
PUBLIC boom_java_class_pool
boom_java_class_pool BYTE 144 DUP(0)
PUBLIC boom_provider_access_pool
boom_provider_access_pool BYTE 192 DUP(0)
PUBLIC boom_class_protection_domain_pool
boom_class_protection_domain_pool BYTE 64 DUP(0)
PUBLIC boom_provider_reflection_array_pool
boom_provider_reflection_array_pool BYTE 48 DUP(0)
PUBLIC boom_class5203
boom_class5203 DWORD 0434C4153h,2,2,0
 QWORD 0
 DWORD 5203,0
 QWORD 0,0,0,OFFSET fixture_failure
PUBLIC boom_trace_pool
boom_trace_pool DWORD 05452504Ch,3,0,0FFFFFFFFh,2,0
 QWORD OFFSET boom_trace_method50331,0,0
.const
ALIGN 8
fixture_native_type DWORD 054595045h,1,1,0
 QWORD 0,0
 DWORD 0,0
PUBLIC boom_trace_method50331
boom_trace_method50331 DWORD 50331,32
 QWORD OFFSET fixture_native_type
 DWORD 0,5203
 QWORD 0
PUBLIC boom_trace_method50332
boom_trace_method50332 DWORD 50332,32
 QWORD OFFSET fixture_native_type
 DWORD 0,5203
 QWORD 0
.data?
fixture_failure QWORD ?
END
