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

; Unused metadata must never be queried by these resolved declarations.
boom_heap_ptr QWORD 1
boom_runtime_type_map LABEL BYTE
boom_java_class_pool LABEL BYTE
boom_class3 LABEL BYTE
boom_class4 LABEL BYTE
boom_layout3 LABEL BYTE
boom_layout4 LABEL BYTE
boom_t5 LABEL BYTE
boom_t16 LABEL BYTE
boom_java_unsafe_field_pool LABEL BYTE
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
mh_field_lookup LABEL NEAR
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
 xor ebx,ebx
failed:
 mov eax,ebx
 add rsp,32
 pop rbx
 ret
verify_member_init ENDP
END
