; Two interface records plus the three address metadata stages. No sockets.
.data
ALIGN 8
ni_ctx QWORD 0,0,0,0
ni_ready DWORD 0,0
ni_type DWORD 054595045h,1,1,0
NI_CLASS MACRO symbol, cid
 symbol DWORD 0434C4153h,2,0,0
 QWORD 0,cid,0,0,0,0
ENDM
NI_CLASS ni_host,101
NI_CLASS ni_binding,102
NI_CLASS ni_addr,103
NI_CLASS ni_v4,104
NI_CLASS ni_v6,105
ni_layout DWORD 04F424A43h,2
 QWORD 53
 DWORD 6,8
ni_binding_layout DWORD 04F424A43h,2
 QWORD 18
 DWORD 2,3
ni_classes DWORD 101,0
 QWORD OFFSET ni_type,OFFSET ni_host,OFFSET ni_layout
 DWORD 102,0
 QWORD OFFSET ni_type,OFFSET ni_binding,OFFSET ni_binding_layout
ni_fields LABEL BYTE
NI_ROW MACRO owner_id, width, off, slot, isref
 DWORD owner_id,width
 QWORD off
 DWORD slot,isref,101+owner_id,0
ENDM
NI_ROW 0,8,0,0,1
NI_ROW 0,8,8,1,1
NI_ROW 0,4,48,2,0
NI_ROW 0,8,16,3,1
NI_ROW 0,8,24,4,1
NI_ROW 0,8,32,5,1
NI_ROW 1,8,0,0,1
NI_ROW 1,8,8,1,1
NI_ROW 1,2,16,2,0
ni_ctors DWORD 0,0,23,0
 QWORD OFFSET ni_host
 DWORD 1,0,24,0
 QWORD OFFSET ni_binding
ni_address_rows LABEL BYTE
row_off = 0
REPT 5
 DWORD 0,8
 QWORD row_off
 DWORD row_off/8,1
 row_off = row_off+8
ENDM
ni_addr_ctor DWORD 044494D4Ah,1
 QWORD OFFSET ni_type
 DWORD 0,0
 QWORD 0
ni_base_cache DWORD 052444149h,1,0,5
 QWORD OFFSET ni_addr,OFFSET ni_type,OFFSET ni_type,OFFSET ni_layout,OFFSET ni_layout,OFFSET ni_address_rows,0,0
ni_cache4 DWORD 052444149h,2,0,0
 QWORD OFFSET ni_v4,OFFSET ni_type,OFFSET ni_type,OFFSET ni_layout,OFFSET ni_layout,0,OFFSET ni_addr_ctor,4
ni_cache6 DWORD 052444149h,2,0,5
 QWORD OFFSET ni_v6,OFFSET ni_type,OFFSET ni_type,OFFSET ni_layout,OFFSET ni_layout,OFFSET ni_address_rows,OFFSET ni_addr_ctor,6
ni_stages QWORD OFFSET ni_addr,OFFSET ni_addr,OFFSET ni_base_cache
 DWORD 0,0
 QWORD OFFSET ni_v4,OFFSET ni_v4,OFFSET ni_cache4
 DWORD 4,0
 QWORD OFFSET ni_v6,OFFSET ni_v6,OFFSET ni_cache6
 DWORD 6,0
ni_pool DWORD 0494E494Eh,1,64,9
 QWORD OFFSET ni_classes,OFFSET ni_fields,OFFSET ni_ctors,OFFSET ni_stages,OFFSET ni_ready,0
.code
boom_exception_init_failure:
boom_exception_class_failed:
 ud2
test_network_init PROC
 lea rcx,ni_ctx
 xor edx,edx
 lea r8,ni_pool
 xor r9d,r9d
 jmp boom_network_interface_init
test_network_init ENDP
PUBLIC verify_network_init
verify_network_init PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog

 ; Reject a scalar in the reference prefix before initializing dependencies.
 mov QWORD PTR [ni_fields+72],8
 call test_network_init
 cmp DWORD PTR [ni_ctx],7
 jne ni_failed
 cmp DWORD PTR [ni_binding+8],0
 jne ni_failed
 cmp ni_ready,0
 jne ni_failed
 mov QWORD PTR [ni_fields+72],48
 mov DWORD PTR [ni_ctx],0

 ; Failure at the last stage cannot publish a partially prepared interface.
 mov DWORD PTR [ni_stages+88],5
 call test_network_init
 cmp DWORD PTR [ni_ctx],7
 jne ni_failed
 cmp DWORD PTR [ni_binding+8],2
 jne ni_failed
 cmp DWORD PTR [ni_cache4+8],2
 jne ni_failed
 cmp DWORD PTR [ni_cache6+8],0
 jne ni_failed
 cmp ni_ready,0
 jne ni_failed
 mov DWORD PTR [ni_stages+88],6
 mov DWORD PTR [ni_ctx],0

 ; A pending exception must survive a retry unchanged.
 mov QWORD PTR [ni_ctx+16],1
 call test_network_init
 cmp ni_ready,0
 jne ni_failed
 cmp QWORD PTR [ni_ctx+16],1
 jne ni_failed
 mov QWORD PTR [ni_ctx+16],0
 call test_network_init
 cmp ni_ready,2
 jne ni_failed
 cmp DWORD PTR [ni_cache6+8],2
 jne ni_failed
 call test_network_init
 cmp DWORD PTR [ni_ctx],0
 jne ni_failed
 cmp ni_ready,2
 jne ni_failed
 xor eax,eax
 jmp ni_end
ni_failed:
 mov eax,1
ni_end:
 add rsp,40
 ret
verify_network_init ENDP
