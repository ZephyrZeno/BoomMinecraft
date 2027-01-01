; java.lang.reflect.Array allocation and reads. The table is indexed by the exact
; component Class ID. A zero successor means this image lacks that array.
; High byte = existing rank (255 also marks void), low 24 bits = next ID.
.const
car_shifts BYTE 0,0,1,1,2,3,2,3
.code
boom_client_array_create PROC FRAME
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
 sub rsp,2112
 .allocstack 2112
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov rdi,r8
 mov r12d,r9d
 test rbx,rbx
 jz car_zero
 cmp DWORD PTR [rbx],0
 jne car_zero
 cmp QWORD PTR [rbx+16],0
 jne car_zero
 test rsi,rsi
 jz car_bad
 lea rax,boom_client_array_components
 cmp rdi,rax
 jne car_bad
 cmp r12d,6
 ja car_bad
 mov r8,QWORD PTR [rsi]
 test r8,r8
 jz car_null
 cmp r12d,2
 jae car_read
 lea rdx,boom_java_class_pool
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne car_zero
 cmp eax,@CAPACITY@
 jae car_bad
 mov r13d,eax
 test r12d,r12d
 jnz car_multi
 movsxd rax,DWORD PTR [rsi+8]
 test eax,eax
 js car_negative
 mov QWORD PTR [rsp+48],rax
 mov r12d,1
 jmp car_shape
car_multi:
 mov rsi,QWORD PTR [rsi+8]
 test rsi,rsi
 jz car_null
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,rsi
 call boom_heap_contains
 test eax,eax
 jz car_bad
 mov rcx,rsi
 lea rdx,boom_runtime_type_map
 mov r8,rbx
 call boom_runtime_row
 test rax,rax
 jz car_zero
 cmp DWORD PTR [rax+16],@INT_ARRAY@
 jne car_bad
 mov rax,QWORD PTR [rsi-16]
 test al,3
 jnz car_bad
 shr rax,2
 lea rdx,[rax-1]
 cmp rdx,254
 ja car_illegal
 mov r12d,eax
 xor ecx,ecx
car_copy:
 movsxd rax,DWORD PTR [rsi+rcx*4]
 test eax,eax
 js car_negative
 mov QWORD PTR [rsp+rcx*8+48],rax
 inc ecx
 cmp ecx,r12d
 jb car_copy
car_shape:
 mov eax,DWORD PTR [rdi+r13*4]
 shr eax,24
 add eax,r12d
 cmp eax,255
 ja car_illegal
 lea r10,boom_batch_type_descriptors
 mov r11,QWORD PTR [r10+r13*8]
 test r11,r11
 jz car_missing
 xor ecx,ecx
car_next:
 mov r13d,DWORD PTR [rdi+r13*4]
 and r13d,0FFFFFFh
 jz car_missing
 cmp r13d,@CAPACITY@
 jae car_bad
 mov r8,QWORD PTR [r10+r13*8]
 test r8,r8
 jz car_bad
 cmp DWORD PTR [r8+8],3
 jne car_bad
 cmp QWORD PTR [r8+16],r11
 jne car_bad
 mov r11,r8
 inc ecx
 cmp ecx,r12d
 jb car_next
 mov rcx,QWORD PTR [boom_heap_ptr]
 lea rdx,[rsp+48]
 mov r9d,r12d
 mov QWORD PTR [rsp+32],rbx
 call boom_typed_multi_new
 jmp car_return
; Row validation checks the entire live block, payload alignment and Java
; length limit. The reflective API reports ordinary objects as bad arguments.
car_read:
 mov r13,r8
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,r13
 call boom_heap_contains
 test eax,eax
 jz car_bad
 mov rcx,r13
 lea rdx,boom_runtime_type_map
 mov r8,rbx
 call boom_runtime_row
 test rax,rax
 jz car_zero
 cmp DWORD PTR [rax+20],0
 je car_illegal
 mov r10,QWORD PTR [rax+8]
 mov r10,QWORD PTR [r10+16]
 test r10,r10
 jz car_bad
 cmp DWORD PTR [r10],054595045h
 jne car_bad
 cmp DWORD PTR [r10+4],1
 jne car_bad
 cmp DWORD PTR [rax+20],2
 je car_references
 cmp DWORD PTR [r10+8],0
 jne car_bad
 mov r11d,DWORD PTR [r10+12]
 cmp r11d,7
 ja car_bad
 lea r10,car_shifts
 movzx ecx,BYTE PTR [r10+r11]
 cmp DWORD PTR [rax+36],ecx
 jne car_bad
 mov rax,QWORD PTR [r13-16]
 shr rax,cl
 cmp r12d,2
 je car_return
 mov edx,DWORD PTR [rsi+8]
 cmp edx,eax
 jae car_bounds
 ; Z B C S I J F D. Typed reads only accept identity and Java widening.
 test r11d,r11d
 jz car_boolean
 cmp r11d,1
 je car_byte
 cmp r11d,2
 je car_char
 cmp r11d,3
 je car_short
 cmp r11d,4
 je car_int
 cmp r11d,5
 je car_long
 cmp r12d,3
 jne car_illegal
 cmp r11d,6
 je car_bits32
 mov rax,QWORD PTR [r13+rdx*8]
 jmp car_box
car_boolean:
 cmp r12d,3
 jne car_illegal
 movzx eax,BYTE PTR [r13+rdx]
 and eax,1
 jmp car_box
car_byte:
 movsx eax,BYTE PTR [r13+rdx]
 jmp car_integral
car_short:
 movsx eax,WORD PTR [r13+rdx*2]
 jmp car_integral
car_char:
 cmp r12d,4
 je car_illegal
 movzx eax,WORD PTR [r13+rdx*2]
 jmp car_integral
car_int:
 cmp r12d,4
 je car_illegal
car_bits32:
 mov eax,DWORD PTR [r13+rdx*4]
car_integral:
 cmp r12d,3
 je car_box
 cmp r12d,6
 jne car_return
 movsxd rax,eax
 jmp car_return
car_long:
 mov rax,QWORD PTR [r13+rdx*8]
 cmp r12d,6
 je car_return
 cmp r12d,3
 jne car_illegal
car_box:
 mov QWORD PTR [rsp+48],rax
 lea r10,car_boxes
 mov rcx,rbx
 lea rdx,[rsp+48]
 call QWORD PTR [r10+r11*8]
 cmp DWORD PTR [rbx],0
 jne car_zero
 test rax,rax
 jz car_bad
 jmp car_return
car_references:
 mov edx,DWORD PTR [r10+8]
 dec edx
 cmp edx,2
 ja car_bad
 cmp DWORD PTR [rax+36],3
 jne car_bad
 mov eax,DWORD PTR [r13-20]
 cmp r12d,2
 je car_return
 cmp r12d,3
 jne car_illegal
 mov edx,DWORD PTR [rsi+8]
 cmp edx,eax
 jae car_bounds
 mov rax,QWORD PTR [r13+rdx*8]
 jmp car_return
car_bounds:
 lea rsi,car_errors+72
 jmp car_throw
car_null:
 lea rsi,car_errors
 jmp car_throw
car_negative:
 lea rsi,car_errors+24
 jmp car_throw
car_illegal:
 lea rsi,car_errors+48
car_throw:
 mov rcx,QWORD PTR [rsi]
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz car_zero
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,QWORD PTR [rsi+8]
 mov r8,rbx
 call boom_object_new
 cmp DWORD PTR [rbx],0
 jne car_zero
 test rax,rax
 jz car_bad
 mov QWORD PTR [rsp+40],rax
 mov rcx,rbx
 lea rdx,[rsp+40]
 call QWORD PTR [rsi+16]
 cmp DWORD PTR [rbx],0
 jne car_zero
 mov rcx,rbx
 mov rdx,QWORD PTR [rsp+40]
 lea r8,boom_runtime_type_map
 lea r9,boom_t@THROWABLE@
 call boom_exception_set32
 jmp car_zero
car_missing:
 mov DWORD PTR [rbx],20
 jmp car_zero
car_bad:
 mov DWORD PTR [rbx],7
car_zero:
 xor eax,eax
car_return:
 add rsp,2112
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_client_array_create ENDP
