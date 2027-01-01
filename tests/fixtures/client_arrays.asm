; Two-element payloads. The reference array contains a nested array and null.
.data
ALIGN 16
arena DWORD 048454150h,1,0,0
 QWORD arena_end - payload,OFFSET arena_end
 BYTE 96 DUP(0)
payload QWORD 48
 DWORD 0B00B0001h,0
 QWORD 16,260
prim QWORD 0,0
 QWORD 48
 DWORD 0B00B0001h,2
 QWORD 16,OFFSET nested_type
nested QWORD OFFSET prim,0
 QWORD 48
 DWORD 0B00B0001h,0
 QWORD 16,OFFSET class_type
ordinary QWORD 0,0
arena_end LABEL BYTE
boom_heap_ptr QWORD OFFSET arena
boom_runtime_type_map DWORD 052545950h,2,3,4
 QWORD OFFSET row_list,0,OFFSET slots
 DWORD 15,0
slots QWORD 16 DUP(0)
row_list QWORD 260,OFFSET prim_type
 DWORD 1,1
 QWORD 0
 DWORD 0,0
 QWORD OFFSET nested_type,OFFSET nested_type
 DWORD 2,2
 QWORD 0
 DWORD 0,3
 QWORD OFFSET class_type,OFFSET class_type
 DWORD 0,0
 QWORD 16
 DWORD 0,0
component DWORD 054595045h,1,0,0
prim_type DWORD 054595045h,1,3,0
 QWORD OFFSET component
nested_type DWORD 054595045h,1,3,0
 QWORD OFFSET prim_type
class_type DWORD 054595045h,1,1,0
boom_batch_type_descriptors QWORD 4 DUP(0)
boom_java_class_pool QWORD 0
boom_client_array_components DWORD 4 DUP(0)
boom_t3 QWORD 0
ctx QWORD 4 DUP(0)
args QWORD 0,0
car_errors QWORD 1,1,OFFSET ctor,2,2,OFFSET ctor,3,3,OFFSET ctor,4,4,OFFSET ctor
car_boxes QWORD OFFSET box0,OFFSET box1,OFFSET box2,OFFSET box3
 QWORD OFFSET box4,OFFSET box5,OFFSET box6,OFFSET box7
box_bits QWORD 0
boxed DWORD 0
inject DWORD 0
.code
boom_runtime_row PROC
 jmp boom_runtime_lookup_indexed
boom_runtime_row ENDP

; Only the Java callbacks and the unused allocation path are substitutes.
boom_java_class_typeid PROC
 int 3
boom_java_class_typeid ENDP
boom_typed_multi_new PROC
 int 3
boom_typed_multi_new ENDP
boom_class_ensure32 PROC
 xor eax,eax
 ret
boom_class_ensure32 ENDP
boom_object_new PROC
 mov rax,rdx
 ret
boom_object_new ENDP
ctor PROC
 mov rax,QWORD PTR [rdx]
 mov QWORD PTR [rcx+24],rax
 ret
ctor ENDP
boom_exception_set32 PROC
 mov DWORD PTR [rcx],16
 mov QWORD PTR [rcx+16],rdx
 ret
boom_exception_set32 ENDP

box_method MACRO n
box&n PROC
 mov boxed,n
 mov rax,QWORD PTR [rdx]
 mov box_bits,rax
 mov eax,inject
 mov DWORD PTR [rcx],eax
 lea rax,box_bits
 ret
box&n ENDP
ENDM
box_method 0
box_method 1
box_method 2
box_method 3
box_method 4
box_method 5
box_method 6
box_method 7

check_read MACRO obj,op,idx,status,exception
 inc ebx
 mov DWORD PTR [ctx],0
 mov QWORD PTR [ctx+16],0
 mov QWORD PTR [ctx+24],0
 mov boxed,-1
 lea rax,obj
 mov args,rax
 mov QWORD PTR [args+8],idx
 lea rcx,ctx
 lea rdx,args
 lea r8,boom_client_array_components
 mov r9d,op
 call boom_client_array_create
 cmp DWORD PTR [ctx],status
 jne failed
 cmp QWORD PTR [ctx+16],exception
 jne failed
 cmp QWORD PTR [ctx+24],exception
 jne failed
 IF status NE 0
  test rax,rax
  jnz failed
 ENDIF
ENDM

; Shape the primitive cell for two values, leaving element zero clear.
check_box MACRO kind,shift_,width_,bits,expected
 mov DWORD PTR [component+12],kind
 mov DWORD PTR [row_list+36],shift_
 mov QWORD PTR [prim-16],2 SHL shift_
 mov QWORD PTR [prim],0
 mov rax,bits
 mov QWORD PTR [prim+width_],rax
 check_read prim,2,99,0,0
 cmp rax,2
 jne failed
 check_read prim,3,1,0,0
 lea rdx,box_bits
 cmp rax,rdx
 jne failed
 cmp boxed,kind
 jne failed
 mov rdx,expected
 cmp box_bits,rdx
 jne failed
ENDM

verify_arrays PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 xor ebx,ebx
 check_read nested,2,0,0,0
 cmp eax,2
 jne failed
 check_read nested,3,0,0,0
 lea rdx,prim
 cmp rax,rdx
 jne failed
 check_read nested,3,1,0,0
 test rax,rax
 jnz failed
 check_read nested,3,-1,16,4
 check_read nested,3,2,16,4
 check_read nested,5,0,16,3
 check_read ordinary,2,0,16,3
 check_read prim+1,2,0,7,0
 check_read prim,7,0,7,0
 check_box 0,0,1,1,1
 check_read prim,5,1,16,3
 check_box 1,0,1,080h,0FFFFFF80h
 check_read prim,4,1,0,0
 cmp eax,-128
 jne failed
 check_read prim,6,1,0,0
 cmp rax,-128
 jne failed
 check_box 2,1,2,0FFFFh,65535
 check_read prim,4,1,16,3
 check_read prim,5,1,0,0
 cmp eax,65535
 jne failed
 check_box 3,1,2,08000h,0FFFF8000h
 check_read prim,6,1,0,0
 cmp rax,-32768
 jne failed
 check_box 4,2,4,080000000h,080000000h
 check_read prim,6,1,0,0
 mov rdx,-2147483648
 cmp rax,rdx
 jne failed
 check_read prim,4,1,16,3
 check_box 5,3,8,0123456789ABCDEF0h,0123456789ABCDEF0h
 check_read prim,6,1,0,0
 mov rdx,0123456789ABCDEF0h
 cmp rax,rdx
 jne failed
 check_read prim,5,1,16,3
 check_box 6,2,4,07FC00001h,07FC00001h
 check_read prim,6,1,16,3
 check_box 7,3,8,08000000000000000h,08000000000000000h
 check_read prim,3,2,16,4
 mov inject,10
 check_read prim,3,1,10,0
 mov QWORD PTR [prim-16],0
 check_read prim,2,0,0,0
 test rax,rax
 jnz failed
 check_read prim,3,0,16,4
 mov QWORD PTR [prim-16],9
 check_read prim,2,0,7,0
 mov QWORD PTR [prim-16],8
 mov DWORD PTR [row_list+36],1
 check_read prim,2,0,7,0
 inc ebx
 mov QWORD PTR [args],0
 lea rcx,ctx
 mov DWORD PTR [rcx],0
 lea rdx,args
 lea r8,boom_client_array_components
 mov r9d,2
 call boom_client_array_create
 cmp DWORD PTR [ctx],16
 jne failed
 cmp QWORD PTR [ctx+16],1
 jne failed
 xor ebx,ebx
failed:
 mov eax,ebx
 add rsp,32
 pop rbx
 ret
verify_arrays ENDP
END
