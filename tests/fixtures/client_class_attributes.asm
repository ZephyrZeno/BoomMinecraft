; Mirror 0 has no attributes. 1 and 2 have data. 3 is unqualified.
.data
ALIGN 8
ctx QWORD 4 DUP(0)
mirror DWORD 0,0
argv QWORD OFFSET mirror
heap_cell QWORD OFFSET arena
jcls DWORD 04A434C53h,1,0,4
 QWORD 4 DUP(0),OFFSET heap_cell
layout_string DWORD 04F424A43h,2
 QWORD 24
 DWORD 1,0
raw_pool DWORD 04E4E4152h,1,64,4
 QWORD OFFSET raw_rows,OFFSET jcls,OFFSET heap_cell,OFFSET raw_body,6
 DWORD 16,0
raw_rows DWORD 1,0,0,0, 2,6,0,0, 2,0,6,0, 0,0,0,0
raw_body BYTE 0,1,0,17,0,0
ALIGN 8
signature_pool DWORD 047495347h,1,96,4
 QWORD OFFSET jcls,OFFSET heap_cell,OFFSET signature_rows,OFFSET signature_body
 QWORD 6,OFFSET layout_string
 DWORD 0,12,24,1,16,0
 QWORD 0
signature_rows DWORD 1,0,0,0, 2,3,0,0, 2,3,3,0, 0,0,0,0
signature_body WORD 84,65,59,84,04E16h,59
ALIGN 8
first_array QWORD 0
allocated DWORD 0
arena BYTE 256 DUP(0)
.code
boom_java_class_typeid PROC
 mov eax,DWORD PTR [r8]
 ret
boom_java_class_typeid ENDP

; The fixture allocates fixed 32-byte cells and checks the byte array tags.
alloc_cell PROC
 cmp edx,32
 ja failed_allocation
 mov eax,DWORD PTR [allocated]
 cmp eax,256
 jae failed_allocation
 add DWORD PTR [allocated],32
 add rax,rcx
 ret
failed_allocation:
 xor eax,eax
 ret
alloc_cell ENDP
boom_array_new PROC
 cmp r8d,8
 jne failed_array
 jmp alloc_cell
failed_array:
 xor eax,eax
 ret
boom_array_new ENDP
boom_object_new PROC
 mov edx,DWORD PTR [rdx+8]
 jmp alloc_cell
boom_object_new ENDP
boom_heap_alloc PROC
 cmp r9d,264
 jne failed_bytes
 jmp alloc_cell
failed_bytes:
 xor eax,eax
 ret
boom_heap_alloc ENDP
raw_call PROC
 lea rcx,ctx
 lea rdx,argv
 lea r8,raw_pool
 xor r9d,r9d
 jmp boom_class_raw_annotations_service
raw_call ENDP
signature_call PROC
 lea rcx,ctx
 lea rdx,argv
 lea r8,signature_pool
 xor r9d,r9d
 jmp boom_class_generic_signature_service
signature_call ENDP

PUBLIC verify_class_attributes
verify_class_attributes PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 call raw_call
 test rax,rax
 jnz failed
 call signature_call
 test rax,rax
 jnz failed
 cmp DWORD PTR [ctx],0
 jne failed
 cmp DWORD PTR [allocated],0
 jne failed
 mov DWORD PTR [mirror],1
 call raw_call
 test rax,rax
 jz failed
 mov first_array,rax
 mov BYTE PTR [rax+3],0
 call raw_call
 test rax,rax
 jz failed
 cmp first_array,rax
 je failed
 cmp DWORD PTR [rax],11000100h
 jne failed
 cmp WORD PTR [rax+4],0
 jne failed
 call signature_call
 test rax,rax
 jz failed
 cmp BYTE PTR [rax+12],0
 jne failed
 mov r10,QWORD PTR [rax]
 cmp WORD PTR [r10],04154h
 jne failed
 cmp BYTE PTR [r10+2],59
 jne failed
 mov DWORD PTR [mirror],2
 call raw_call
 test rax,rax
 jz failed
 call signature_call
 test rax,rax
 jz failed
 cmp BYTE PTR [rax+12],1
 jne failed
 mov r10,QWORD PTR [rax]
 cmp DWORD PTR [r10],04E160054h
 jne failed
 cmp WORD PTR [r10+4],59
 jne failed
 cmp DWORD PTR [ctx],0
 jne failed
 ; Out-of-bounds byte spans must fail before allocation.
 mov DWORD PTR [raw_rows+36],1
 call raw_call
 test rax,rax
 jnz failed
 cmp DWORD PTR [ctx],7
 jne failed
 mov DWORD PTR [ctx],0
 mov DWORD PTR [mirror],3
 call signature_call
 test rax,rax
 jnz failed
 cmp DWORD PTR [ctx],20
 jne failed
 cmp DWORD PTR [allocated],224
 jne failed
 xor eax,eax
 jmp done
failed:
 mov eax,1
done:
 add rsp,40
 ret
verify_class_attributes ENDP
END
