; This fixture links the complete client handle kernel. Owner 1 has a
; public empty constructor, a private two-argument constructor and a static
; method named "x". All three have distinct pre-resolved token cells.
.data
ALIGN 8
boom_client_handle_classes DWORD -1,1,0,0,0,0,0,0
 DWORD 0,1,0,1,0,3,0,0
boom_client_handle_selectors DWORD 80000000h,80000000h,0
boom_client_ctor_ranges DWORD 0,0,2
boom_client_ctor_rows DWORD 0,1,0,0,0,0,0,0
 DWORD 1,2,2,0,0,0,0,0
boom_client_ctor_data DWORD 9,10
boom_client_method_pages QWORD OFFSET method_page
method_page DWORD 12,12,48
 DWORD 36
 WORD 9,2,0,0
 DWORD 31
 WORD 1,0
 DWORD 0,0,0
 WORD 'x',0
owner_id DWORD 1
other_id DWORD 0
void_id DWORD 31
left_id DWORD 9
right_id DWORD 10
ALIGN 8
tokens QWORD 3 DUP(0)
ctx DWORD 0,43,57,0,0,0,0,0
; Each fixture object has a 32-byte header with class ID and length.
 DWORD 11,0,0,0,0,0,0,0
member_obj QWORD 5 DUP(0)
ctor_type DWORD 19,0,0,0,0,0,0,0
ctor_slot DWORD 1
ctor_mods DWORD 2
ctor_owner QWORD OFFSET owner_id
ctor_params QWORD OFFSET params
array_type DWORD 13,0,0,0,0,0,0,0
empty_params LABEL QWORD
 DWORD 13,0,0,2,0,0,0,0
params QWORD OFFSET left_id, OFFSET right_id
 DWORD 15,0,0,0,1,0,0,0
chars BYTE 'x'
ALIGN 8
 DWORD 14,0,0,0,0,0,0,0
name_obj QWORD OFFSET chars,0
 DWORD 12,0,0,0,0,0,0,0
method_obj QWORD OFFSET owner_id
 DWORD 2,9
 QWORD OFFSET name_obj,OFFSET void_id,OFFSET empty_params
argv QWORD OFFSET member_obj, OFFSET ctor_slot

; Field uses a separate carrier layout. Parent 0 declares z, owner 1
; declares a private instance x, static final U+03A9 and a record final r.
ALIGN 8
 DWORD 20,0,0,0,0,0,0,0
field_obj LABEL BYTE
field_name QWORD OFFSET name_obj
field_type QWORD OFFSET left_id
field_slot DWORD 0
field_trusted BYTE 0,0,0,0
field_mods DWORD 2,0
field_owner QWORD OFFSET owner_id
 DWORD 15,0,0,0,2,0,0,0
wide_chars WORD 03A9h
ALIGN 8
 DWORD 14,0,0,0,0,0,0,0
wide_name QWORD OFFSET wide_chars,1
field_cell QWORD 0
field_names WORD 'z','x',03A9h,'r'
field_ranges DWORD 0,1,1,3
field_pages QWORD OFFSET field_rows
field_rows DWORD 0,0,2,0,0,1,0,0
 QWORD OFFSET field_cell,0
 DWORD 0,10
 QWORD 0
 DWORD 1,0,2,0,1,1,0,0
 QWORD OFFSET field_cell,0
 DWORD 1,10
 QWORD 0
 DWORD 1,1,19h,0,2,1,0,0
 QWORD 0,OFFSET field_cell
 DWORD 2,11
 QWORD 0
 DWORD 1,2,12h,0,3,1,0,0
 QWORD OFFSET field_cell,0
 DWORD 3,10
 QWORD 0
boom_client_field_attributes DWORD 0,8,80000000h,8000000Ch
boom_java_unsafe_field_pool DWORD 055464D50h,3,32,4
 QWORD 0,OFFSET boom_java_class_pool
 QWORD 4 DUP(0)
 QWORD OFFSET field_names,OFFSET field_ranges,OFFSET field_pages
 DWORD 4,1,0,0,0,64
 QWORD 055464C3200000000h,053464C44h

; No field operation may initialize a class or allocate method tokens.
boom_heap_ptr QWORD 1
boom_runtime_type_map LABEL BYTE
boom_java_class_pool LABEL BYTE
boom_class3 LABEL BYTE
boom_class4 LABEL BYTE
boom_layout3 LABEL BYTE
boom_layout4 LABEL BYTE
boom_t5 LABEL BYTE
boom_t16 LABEL BYTE
mhn_errors LABEL BYTE
mh_loader_masks BYTE 32 DUP(7)

.code
boom_heap_contains PROC
 xor eax,eax
 test rdx,rdx
 setnz al
 ret
boom_heap_contains ENDP
boom_runtime_row PROC
 lea rax,[rcx-48]
 ret
boom_runtime_row ENDP
boom_java_class_typeid PROC
 mov eax,DWORD PTR [r8]
 ret
boom_java_class_typeid ENDP
boom_java_class_load PROC
 cmp r8d,1
 jne unexpected
 lea rax,owner_id
 ret
boom_java_class_load ENDP
boom_class_ensure32 LABEL NEAR
boom_object_new LABEL NEAR
boom_typed_multi_new LABEL NEAR
boom_exception_set32 LABEL NEAR
mh_intrinsic_slot LABEL NEAR
unexpected:
 ud2

check_init MACRO status,expected_flags,index
 inc ebx
 mov DWORD PTR [ctx],0
 lea rcx,ctx
 lea rdx,argv
 call boom_client_member_init
 test rax,rax
 jnz failed
 cmp DWORD PTR [ctx],status
 jne failed
 IF status EQ 0
  lea rax,owner_id
  cmp QWORD PTR [member_obj],rax
  jne failed
  lea rax,[tokens+index*8]
  cmp QWORD PTR [member_obj+8],rax
  jne failed
  cmp DWORD PTR [member_obj+16],expected_flags
  jne failed
  mov QWORD PTR [member_obj],0
  mov QWORD PTR [member_obj+8],0
  mov DWORD PTR [member_obj+16],0
 ENDIF
 ; Failures must not publish anything. Java fills name and type on success.
 mov rax,QWORD PTR [member_obj]
 or rax,QWORD PTR [member_obj+8]
 or rax,QWORD PTR [member_obj+16]
 or rax,QWORD PTR [member_obj+24]
 or rax,QWORD PTR [member_obj+32]
 jnz failed
ENDM

; Java fills name/type after successful init and changes a getter to
; a setter by adding two to the reference kind. Both use the same offset.
check_field MACRO flags,operation,expected
 inc ebx
 mov DWORD PTR [ctx],0
 lea rcx,ctx
 lea rdx,argv
 call boom_client_member_init
 test rax,rax
 jnz failed
 cmp DWORD PTR [ctx],0
 jne failed
 lea rax,owner_id
 cmp QWORD PTR [member_obj],rax
 jne failed
 cmp DWORD PTR [member_obj+16],flags
 jne failed
 mov rax,QWORD PTR [member_obj+8]
 or rax,QWORD PTR [member_obj+24]
 or rax,QWORD PTR [member_obj+32]
 jnz failed
 mov rax,field_name
 mov QWORD PTR [member_obj+24],rax
 mov rax,field_type
 mov QWORD PTR [member_obj+32],rax
 REPT 2
  inc ebx
  lea rcx,ctx
  lea rdx,argv
  call operation
  cmp DWORD PTR [ctx],0
  jne failed
  mov rdx,expected
  cmp rax,rdx
  jne failed
  add DWORD PTR [member_obj+16],02000000h
 ENDM
 mov QWORD PTR [member_obj],0
 mov QWORD PTR [member_obj+16],0
 mov QWORD PTR [member_obj+24],0
 mov QWORD PTR [member_obj+32],0
ENDM

PUBLIC verify_member_init
verify_member_init PROC
 push rbx
 sub rsp,32
 xor ebx,ebx
 lea rax,tokens
 mov QWORD PTR [boom_client_handle_roots],rax
 add rax,8
 mov QWORD PTR [boom_client_handle_roots+8],rax
 add rax,8
 mov QWORD PTR [boom_client_handle_roots+16],rax

 check_init 0,07020002h,1
 mov ctor_slot,0
 check_init 20,0,0
 mov ctor_slot,1
 mov ctor_mods,1
 check_init 20,0,0
 mov ctor_mods,2
 lea rax,other_id
 mov ctor_owner,rax
 check_init 20,0,0
 lea rax,owner_id
 mov ctor_owner,rax
 lea rax,left_id
 mov QWORD PTR [params+8],rax
 check_init 20,0,0
 lea rax,empty_params
 mov ctor_params,rax
 check_init 20,0,0
 mov ctor_slot,0
 mov ctor_mods,1
 ; Keep a matching zero-argument declaration when varying only the type.
 mov ctor_type,17
 check_init 20,0,0
 mov ctor_type,19
 mov array_type,14
 check_init 7,0,0
 mov array_type,13
 check_init 0,07020001h,0
 lea rax,method_obj
 mov QWORD PTR [argv+8],rax
 check_init 0,06010009h,2
 lea rax,field_obj
 mov QWORD PTR [argv+8],rax
 check_field 01040002h,boom_client_object_field_offset,280h
 mov field_slot,-1
 check_init 20,0,0
 mov field_slot,1
 check_init 20,0,0
 mov field_slot,0
 mov field_mods,0Ah
 check_init 20,0,0
 mov field_mods,2
 mov field_trusted,1
 check_init 20,0,0
 mov field_trusted,0
 lea rax,right_id
 mov field_type,rax
 check_init 20,0,0
 lea rax,left_id
 mov field_type,rax
 lea rax,other_id
 mov field_owner,rax
 check_init 20,0,0
 lea rax,owner_id
 mov field_owner,rax
 ; A field with the same name and type exists only on the parent.
 mov chars,'z'
 check_init 20,0,0
 mov chars,'x'
 mov field_name,0
 check_init 7,0,0
 lea rax,name_obj
 mov field_name,rax
 mov field_type,0
 check_init 7,0,0
 lea rax,left_id
 mov field_type,rax
 mov field_owner,0
 check_init 7,0,0
 lea rax,owner_id
 mov field_owner,rax
 mov chars,'r'
 mov field_slot,2
 mov field_mods,12h
 check_init 20,0,0
 mov field_trusted,1
 check_field 01240012h,boom_client_object_field_offset,480h
 lea rax,wide_name
 mov field_name,rax
 lea rax,right_id
 mov field_type,rax
 mov field_slot,1
 mov field_mods,19h
 check_field 02240019h,boom_client_static_field_offset,055464C3200000380h
 mov field_trusted,0
 check_init 20,0,0
 mov field_trusted,1
 ; The effective slot and attribute index are both checked before use.
 mov DWORD PTR [field_rows+128+48],4
 check_init 7,0,0
 mov DWORD PTR [field_rows+128+48],2
 mov DWORD PTR [field_rows+128+52],0
 check_init 20,0,0
 mov DWORD PTR [field_rows+128+52],11
 mov QWORD PTR [field_rows+128+40],0
 check_init 20,0,0
 cmp DWORD PTR [ctx+4],43
 jne failed
 cmp DWORD PTR [ctx+8],57
 jne failed
 xor ebx,ebx
failed:
 mov eax,ebx
 add rsp,32
 pop rbx
 ret
verify_member_init ENDP
END
