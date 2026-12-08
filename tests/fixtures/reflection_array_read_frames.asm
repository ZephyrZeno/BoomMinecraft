; Controlled native-frame metadata. Class initialization is already complete.
option casemap:none
.data
ALIGN 8
PUBLIC boom_provider_reflection_array_read_pool
boom_provider_reflection_array_read_pool BYTE 48 DUP(0)
PUBLIC boom_class5203
boom_class5203 DWORD 0434C4153h,2,2,0
 QWORD 0
 DWORD 5203,0
 QWORD 0,0,0,OFFSET read_fixture_failure
PUBLIC boom_trace_pool
boom_trace_pool DWORD 05452504Ch,3,0,0FFFFFFFFh,2,0
 QWORD OFFSET boom_trace_method50312,0,0
.const
ALIGN 8
read_fixture_type DWORD 054595045h,1,1,0
 QWORD 0,0
 DWORD 0,0
PUBLIC boom_trace_method50312
boom_trace_method50312 DWORD 50312,32
 QWORD OFFSET read_fixture_type
 DWORD 0,5203
 QWORD 0
PUBLIC boom_trace_method50313
boom_trace_method50313 DWORD 50313,32
 QWORD OFFSET read_fixture_type
 DWORD 0,5203
 QWORD 0
.data?
read_fixture_failure QWORD ?
END
