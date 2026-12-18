; A separate writable MHID64 fixture. The typed processor and DSPV service
; are the same as in the server. Tests provide a controlled class hierarchy.
option casemap:none
EXTERN boom_batch_virtual_invoke:PROC
EXTERN fixture_virtual_table:BYTE
EXTERN fixture_virtual_constraints:BYTE
.data
ALIGN 8
PUBLIC boom_mhn_interface_dispatch_directory
boom_mhn_interface_dispatch_directory BYTE 64 DUP(0)
.code
PUBLIC fixture_interface_thunk
fixture_interface_thunk PROC FRAME
 .endprolog
 lea r8,fixture_virtual_table
 lea r9,fixture_virtual_constraints
 jmp boom_batch_virtual_invoke
fixture_interface_thunk ENDP
END
