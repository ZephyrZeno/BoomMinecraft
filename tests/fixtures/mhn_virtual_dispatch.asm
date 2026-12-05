; Controlled native metadata. Managed fields are written only by ASM peers.
option casemap:none
EXTERN boom_batch_virtual_invoke:PROC
EXTERN fixture_typed_target:PROC
.data
ALIGN 8
PUBLIC boom_runtime_type_map
boom_runtime_type_map BYTE 48 DUP(0)
PUBLIC boom_mhn_virtual_dispatch_directory
boom_mhn_virtual_dispatch_directory BYTE 64 DUP(0)
PUBLIC fixture_virtual_directory_rows
fixture_virtual_directory_rows BYTE 48 DUP(0)
PUBLIC fixture_virtual_constraints
fixture_virtual_constraints QWORD 0,0
PUBLIC fixture_virtual_table
fixture_virtual_table DWORD 056445350h,1,1,0
 QWORD OFFSET fixture_virtual_receiver_rows,0
 DWORD 13,0
PUBLIC fixture_virtual_receiver_rows
fixture_virtual_receiver_rows DWORD 3,0
 QWORD OFFSET fixture_typed_target
.code
PUBLIC fixture_virtual_dispatch_thunk
fixture_virtual_dispatch_thunk PROC FRAME
 .endprolog
 lea r8,fixture_virtual_table
 lea r9,fixture_virtual_constraints
 jmp boom_batch_virtual_invoke
fixture_virtual_dispatch_thunk ENDP
END
