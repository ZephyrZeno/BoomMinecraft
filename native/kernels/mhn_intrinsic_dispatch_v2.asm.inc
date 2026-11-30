; Typed linkage intrinsics. No Java method UID or business-name special case.
; MIDP128 immutable pool ABI is documented beside this fragment.
; Normal callbacks use (Context32 RCX, raw QWORD argv RDX) -> raw RAX.
MID_FRAME EQU 2840
MID_REQUEST EQU 136
MID_CANON EQU 200
MID_IDS EQU 1296
MID_ARGV EQU 1424
MID_TOKENS EQU 1680
.code
PUBLIC boom_mhn_intrinsic_dispatch_static
boom_mhn_intrinsic_dispatch_static PROC
 mov r9d,2
 jmp mids_dispatch
boom_mhn_intrinsic_dispatch_static ENDP
PUBLIC boom_mhn_intrinsic_dispatch_special
boom_mhn_intrinsic_dispatch_special PROC
 mov r9d,3
 jmp mids_dispatch
boom_mhn_intrinsic_dispatch_special ENDP

; Native pointer inputs are VM-owned readable spans, never arbitrary host
; capabilities. Canonical record validation is done under the new admission.
mids_dispatch PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rbp
 .pushreg rbp
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 push r12
 .pushreg r12
 push r13
 .pushreg r13
 push r14
 .pushreg r14
 push r15
 .pushreg r15
 sub rsp,MID_FRAME
 .allocstack MID_FRAME
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov r14,r8
 lea rdi,boom_mhn_intrinsic_dispatch_pool
 mov DWORD PTR [rsp+52],r9d
 mov QWORD PTR [rsp+32],0
 mov DWORD PTR [rsp+56],0
 mov DWORD PTR [rsp+60],0
 mov DWORD PTR [rsp+64],0
 mov DWORD PTR [rsp+128],0
 mov DWORD PTR [rsp+132],0
 mov DWORD PTR [rsp+2764],0
 test rbx,rbx
 jz mids_return_zero
 cmp DWORD PTR [rbx],0
 jne mids_return_zero
 cmp QWORD PTR [rbx+16],0
 jne mids_return_zero
 mov rax,QWORD PTR [rbx+4]
 mov QWORD PTR [rsp+40],rax
 mov eax,DWORD PTR [rbx+12]
 mov DWORD PTR [rsp+48],eax
 test rsi,rsi
 jz mids_bad
 cmp DWORD PTR [rdi],05044494Dh
 jne mids_bad
 cmp DWORD PTR [rdi+4],2
 jne mids_bad
 cmp DWORD PTR [rdi+8],128
 jne mids_bad
 cmp DWORD PTR [rdi+12],32
 jne mids_bad
 mov ecx,16
mids_pool_pointers:
 cmp QWORD PTR [rdi+rcx],0
 je mids_bad
 add ecx,8
 cmp ecx,72
 jb mids_pool_pointers
 mov ecx,72
mids_pool_reserved:
 cmp QWORD PTR [rdi+rcx],0
 jne mids_bad
 add ecx,8
 cmp ecx,128
 jb mids_pool_reserved
 mov r13,QWORD PTR [rdi+24]
 cmp DWORD PTR [r13],04D48524Dh
 jne mids_bad
 cmp DWORD PTR [r13+4],1
 jne mids_bad
 cmp DWORD PTR [r13+8],512
 jne mids_bad
 mov rax,QWORD PTR [rdi+32]
 cmp QWORD PTR [r13+48],rax
 jne mids_bad
 mov rcx,QWORD PTR [rdi+40]
 call boom_mhn_intrinsic_owner_enter
 test eax,eax
 jnz mids_unsupported
 mov DWORD PTR [rsp+56],1
 mov rcx,QWORD PTR [rdi+40]
 mov rdx,r14
 call boom_mhn_intrinsic_owner_validate_record
 cmp rax,r14
 jne mids_unsupported
 test rax,rax
 jz mids_unsupported
 mov eax,DWORD PTR [rsp+52]
 cmp DWORD PTR [r14+4],eax
 jne mids_unsupported
 cmp DWORD PTR [r14+52],01118h
 jne mids_bad
 cmp eax,2
 jne mids_entry_special
 lea rax,boom_mhn_intrinsic_dispatch_static
 jmp mids_entry_check
mids_entry_special:
 lea rax,boom_mhn_intrinsic_dispatch_special
mids_entry_check:
 cmp QWORD PTR [r14+40],rax
 jne mids_bad
 mov rcx,QWORD PTR [rdi+16]
 lea rdx,[r14+64]
 call boom_mhn_intrinsic_dispatch_shape
 test eax,eax
 jnz mids_unsupported
 mov eax,DWORD PTR [r14+80]
 cmp eax,DWORD PTR [rsp+52]
 jne mids_bad
 mov eax,DWORD PTR [r14+76]
 cmp eax,DWORD PTR [r14+16]
 jne mids_bad
 mov rax,QWORD PTR [rdi+16]
 mov r10,QWORD PTR [rax+16]
 cmp QWORD PTR [r14+24],r10
 jne mids_bad
 mov r10,QWORD PTR [rax+24]
 cmp QWORD PTR [r14+32],r10
 jne mids_bad
 mov rcx,QWORD PTR [rdi+32]
 call boom_mhn_method_owner_enter
 test eax,eax
 jnz mids_unsupported
 mov DWORD PTR [rsp+60],1
 mov rax,QWORD PTR [rdi+16]
 mov r10,QWORD PTR [rax+16]
 mov r11,QWORD PTR [rdi+32]
 cmp QWORD PTR [r11+64],r10
 jne mids_bad
 mov ebp,DWORD PTR [r14+84]
 mov DWORD PTR [rsp+68],ebp
 xor ecx,ecx
mids_copy_arguments:
 mov rax,QWORD PTR [rsi+rcx*8]
 mov QWORD PTR [rsp+rcx*8+MID_ARGV],rax
 inc ecx
 cmp ecx,ebp
 jb mids_copy_arguments
 lea eax,[rbp-1]
 mov r15,QWORD PTR [rsp+rax*8+MID_ARGV]
 mov QWORD PTR [rsp+96],r15
 test r15,r15
 jz mids_null
 mov rax,QWORD PTR [r13+16]
 mov r12,QWORD PTR [rax]
 test r12,r12
 jz mids_bad
 mov rcx,r12
 mov rdx,r15
 call boom_heap_contains
 test eax,eax
 jz mids_bad
 mov rcx,r15
 mov rdx,QWORD PTR [r13+120]
 mov r8,rbx
 call boom_object_check
 test rax,rax
 jz mids_finally
 mov ecx,DWORD PTR [r13+244]
 mov eax,DWORD PTR [r15+rcx]
 mov r10d,eax
 and eax,0F0F0000h
 cmp DWORD PTR [rsp+52],2
 jne mids_target_special_kind
 cmp eax,06010000h
 jne mids_unsupported
 jmp mids_target_kind_valid
mids_target_special_kind:
 cmp eax,07020000h
 je mids_target_kind_valid
 cmp eax,07010000h
 jne mids_unsupported
mids_target_kind_valid:
 test r10d,0100000h
 jnz mids_unsupported
 mov DWORD PTR [rsp+76],r10d
 mov ecx,DWORD PTR [r13+236]
 mov rdx,QWORD PTR [r15+rcx]
 test rdx,rdx
 jz mids_unsupported
 mov rcx,QWORD PTR [rdi+32]
 call boom_mhn_method_owner_find
 test rax,rax
 jz mids_unsupported
 mov QWORD PTR [rsp+104],rax
 mov ecx,DWORD PTR [rsp+76]
 cmp DWORD PTR [rax+28],ecx
 jne mids_bad
 mov ecx,DWORD PTR [rax+16]
 mov DWORD PTR [rsp+72],ecx
 mov edx,DWORD PTR [rax+20]
 mov DWORD PTR [rsp+76],edx
 cmp edx,DWORD PTR [r13+208]
 jae mids_bad
 mov r10,QWORD PTR [r13+88]
 mov ecx,DWORD PTR [rax+24]
 cmp ecx,DWORD PTR [r10+rdx*8+4]
 jae mids_bad
 add ecx,DWORD PTR [r10+rdx*8]
 jc mids_bad
 cmp ecx,DWORD PTR [rsp+72]
 jne mids_bad
 mov ecx,DWORD PTR [r13+224]
 mov r8,QWORD PTR [r15+rcx]
 mov rcx,rbx
 mov rdx,QWORD PTR [r13+32]
 call boom_java_class_typeid
 cmp eax,DWORD PTR [rsp+76]
 jne mids_bad
 cmp DWORD PTR [rbx],0
 jne mids_finally
 cmp DWORD PTR [rsp+52],3
 jne mids_select_static
 mov rax,QWORD PTR [rsp+104]
 mov eax,DWORD PTR [rax+28]
 and eax,0F0F0000h
 cmp eax,07020000h
 je mids_select_constructor
 jmp mids_select_ordinary_special
mids_select_static:

 ; Exact ordinary canonical REF6 target; do not reinterpret constructor rows.
 mov r10,QWORD PTR [r13+64]
 cmp DWORD PTR [r10],04E4D5448h
 jne mids_bad
 cmp DWORD PTR [r10+4],1
 jne mids_bad
 cmp DWORD PTR [r10+120],144
 jne mids_bad
 mov rax,QWORD PTR [rsp+104]
 mov r11,QWORD PTR [rax+40]
 mov rax,r11
 sub rax,QWORD PTR [r10+40]
 jc mids_bad
 mov ecx,DWORD PTR [r10+12]
 imul rcx,144
 cmp rax,rcx
 jae mids_bad
 xor edx,edx
 mov ecx,144
 div rcx
 test rdx,rdx
 jnz mids_bad
 mov eax,DWORD PTR [rsp+76]
 cmp DWORD PTR [r11],eax
 jne mids_bad
 mov rax,QWORD PTR [rsp+104]
 mov eax,DWORD PTR [rax+24]
 cmp DWORD PTR [r11+4],eax
 jne mids_bad
 mov eax,DWORD PTR [r11+8]
 test eax,8
 jz mids_bad
 test eax,0500h
 jnz mids_unsupported
 and eax,01DFFh
 or eax,06010000h
 mov r10,QWORD PTR [rsp+104]
 cmp DWORD PTR [r10+28],eax
 jne mids_bad
 cmp DWORD PTR [r11+36],0
 jne mids_unsupported
 mov eax,DWORD PTR [r11+12]
 lea ecx,[rax+1]
 cmp ecx,ebp
 jne mids_unsupported
 mov DWORD PTR [rsp+120],eax
 mov ecx,DWORD PTR [r11+52]
 mov DWORD PTR [rsp+124],ecx
 mov r10,QWORD PTR [r11+16]
 mov QWORD PTR [rsp+112],r10
 mov QWORD PTR [rsp+80],r11
 xor ecx,ecx
mids_static_type_ids:
 cmp ecx,DWORD PTR [rsp+120]
 jae mids_static_directory
 test r10,r10
 jz mids_bad
 mov eax,DWORD PTR [r10+rcx*4]
 mov DWORD PTR [rsp+rcx*4+MID_IDS],eax
 inc ecx
 jmp mids_static_type_ids
mids_static_directory:
 mov r10,QWORD PTR [rdi+48]
 cmp DWORD PTR [r10],05443484Dh
 jne mids_bad
 cmp DWORD PTR [r10+4],1
 jne mids_bad
 cmp DWORD PTR [r10+8],128
 jne mids_bad
 cmp DWORD PTR [r10+64],32
 jne mids_bad
 cmp DWORD PTR [r10+68],144
 jne mids_bad
 mov rax,QWORD PTR [rdi+16]
 mov rdx,QWORD PTR [rax+16]
 cmp QWORD PTR [r10+16],rdx
 jne mids_bad
 mov rdx,QWORD PTR [rax+24]
 cmp QWORD PTR [r10+24],rdx
 jne mids_bad
 mov rdx,QWORD PTR [r13+64]
 cmp QWORD PTR [r10+32],rdx
 jne mids_bad
 cmp QWORD PTR [r10+40],r13
 jne mids_bad
 xor ecx,ecx
 mov edx,DWORD PTR [r10+12]
mids_raw_entry_search:
 cmp ecx,edx
 jae mids_unsupported
 mov eax,ecx
 shl rax,5
 add rax,QWORD PTR [r10+48]
 mov r11d,DWORD PTR [rsp+72]
 cmp DWORD PTR [rax],r11d
 je mids_raw_entry_found
 ja mids_unsupported
 inc ecx
 jmp mids_raw_entry_search
mids_raw_entry_found:
 mov ecx,DWORD PTR [rsp+76]
 cmp DWORD PTR [rax+4],ecx
 jne mids_bad
 mov r11,QWORD PTR [rsp+80]
 mov ecx,DWORD PTR [r11+8]
 and ecx,01DFFh
 cmp DWORD PTR [rax+8],ecx
 jne mids_bad
 cmp DWORD PTR [rax+12],1
 je mids_static_ready
 cmp DWORD PTR [rax+12],2
 jne mids_unsupported
 cmp QWORD PTR [rax+16],0
 jne mids_bad
 mov rax,QWORD PTR [rax+24]
 test rax,rax
 jz mids_bad
 mov DWORD PTR [rsp+132],2
 mov QWORD PTR [rsp+88],rax
 jmp mids_canonical_signature
mids_static_ready:
 cmp QWORD PTR [rax+24],0
 jne mids_bad
 mov rax,QWORD PTR [rax+16]
 test rax,rax
 jz mids_bad
 mov DWORD PTR [rsp+132],1
 mov QWORD PTR [rsp+88],rax
 jmp mids_canonical_signature

mids_select_ordinary_special:
 ; Original ordinary Record128.Q40 must be a genuine source NMTH144 row.
 mov r10,QWORD PTR [r13+64]
 cmp DWORD PTR [r10],04E4D5448h
 jne mids_bad
 cmp DWORD PTR [r10+4],1
 jne mids_bad
 cmp DWORD PTR [r10+120],144
 jne mids_bad
 mov rax,QWORD PTR [rsp+104]
 mov r11,QWORD PTR [rax+40]
 mov rax,r11
 sub rax,QWORD PTR [r10+40]
 jc mids_bad
 mov ecx,DWORD PTR [r10+12]
 imul rcx,144
 cmp rax,rcx
 jae mids_bad
 xor edx,edx
 mov ecx,144
 div rcx
 test rdx,rdx
 jnz mids_bad
 mov eax,DWORD PTR [rsp+76]
 cmp DWORD PTR [r11],eax
 jne mids_bad
 mov rax,QWORD PTR [rsp+104]
 mov eax,DWORD PTR [rax+24]
 cmp DWORD PTR [r11+4],eax
 jne mids_bad
 mov eax,DWORD PTR [r11+8]
 test eax,8
 jnz mids_unsupported
 test eax,0500h
 jnz mids_unsupported
 cmp DWORD PTR [r11+36],0
 jne mids_unsupported
 mov QWORD PTR [rsp+80],r11
 ; Shared source authorizer verifies canonical kind7/-2 including real mods,
 ; CallerSensitive facts, original holder/slot/UID and source directory epoch.
 mov rcx,QWORD PTR [rdi+64]
 mov edx,DWORD PTR [rsp+72]
 mov r8,r11
 call boom_mhn_virtual_source_query
 test rax,rax
 jz mids_unsupported
 mov r10,QWORD PTR [rsp+104]
 mov ecx,DWORD PTR [r10+28]
 cmp DWORD PTR [rax+12],ecx
 jne mids_bad
 and ecx,0F0F0000h
 cmp ecx,07010000h
 jne mids_unsupported
 cmp QWORD PTR [rax+16],-2
 jne mids_bad
 mov r11,QWORD PTR [rsp+80]
 mov eax,DWORD PTR [r11+12]
 lea ecx,[rax+2]
 cmp ecx,ebp
 jne mids_unsupported
 mov DWORD PTR [rsp+120],eax
 mov eax,DWORD PTR [r11+52]
 mov DWORD PTR [rsp+124],eax
 mov r10,QWORD PTR [r11+16]
 mov QWORD PTR [rsp+112],r10
 mov eax,DWORD PTR [rsp+76]
 mov DWORD PTR [rsp+MID_IDS],eax
 mov DWORD PTR [rsp+2764],1
 xor ecx,ecx
mids_special_type_ids:
 cmp ecx,DWORD PTR [rsp+120]
 jae mids_static_directory
 test r10,r10
 jz mids_bad
 mov eax,DWORD PTR [r10+rcx*4]
 mov DWORD PTR [rsp+rcx*4+MID_IDS+4],eax
 inc ecx
 jmp mids_special_type_ids

mids_select_constructor:
 mov r10,QWORD PTR [rdi+56]
 cmp DWORD PTR [r10],04B56494Eh
 jne mids_bad
 cmp DWORD PTR [r10+4],1
 jne mids_bad
 mov r11,QWORD PTR [r10+16]
 cmp DWORD PTR [r11],04E435452h
 jne mids_bad
 cmp DWORD PTR [r11+4],1
 jne mids_bad
 cmp DWORD PTR [r11+116],80
 jne mids_bad
 mov eax,DWORD PTR [r11+12]
 cmp DWORD PTR [r10+12],eax
 jne mids_bad
 mov rax,QWORD PTR [rsp+104]
 mov r9,QWORD PTR [rax+40]
 mov rax,r9
 sub rax,QWORD PTR [r11+40]
 jc mids_bad
 mov ecx,DWORD PTR [r11+12]
 imul rcx,80
 cmp rax,rcx
 jae mids_bad
 xor edx,edx
 mov ecx,80
 div rcx
 test rdx,rdx
 jnz mids_bad
 mov ecx,DWORD PTR [rsp+76]
 cmp DWORD PTR [r9],ecx
 jne mids_bad
 mov r11,QWORD PTR [rsp+104]
 mov ecx,DWORD PTR [r11+24]
 cmp DWORD PTR [r9+4],ecx
 jne mids_bad
 mov ecx,DWORD PTR [r9+8]
 test ecx,0508h
 jnz mids_bad
 and ecx,01DFFh
 or ecx,07020000h
 cmp DWORD PTR [r11+28],ecx
 jne mids_bad
 cmp DWORD PTR [r9+36],0
 jne mids_unsupported
 mov ecx,DWORD PTR [r9+12]
 lea edx,[rcx+2]
 cmp edx,ebp
 jne mids_unsupported
 mov DWORD PTR [rsp+120],ecx
 mov r11,QWORD PTR [rdi+16]
 mov edx,DWORD PTR [r11+92]
 mov DWORD PTR [rsp+124],edx
 mov r11,QWORD PTR [r9+16]
 mov QWORD PTR [rsp+112],r11
 mov edx,DWORD PTR [rsp+76]
 mov DWORD PTR [rsp+MID_IDS],edx
 xor ecx,ecx
mids_ctor_type_ids:
 cmp ecx,DWORD PTR [rsp+120]
 jae mids_ctor_site
 test r11,r11
 jz mids_bad
 mov edx,DWORD PTR [r11+rcx*4]
 mov DWORD PTR [rsp+rcx*4+MID_IDS+4],edx
 inc ecx
 jmp mids_ctor_type_ids
mids_ctor_site:
 mov QWORD PTR [rsp+80],r9
 shl rax,4
 add rax,QWORD PTR [r10+56]
 mov r11,QWORD PTR [rax]
 test r11,r11
 jnz mids_ctor_ready
 mov rax,QWORD PTR [rax+8]
 test rax,rax
 jz mids_unsupported
 mov QWORD PTR [rsp+88],rax
 mov DWORD PTR [rsp+132],2
 jmp mids_canonical_signature
mids_ctor_ready:
 cmp QWORD PTR [rax+8],0
 jne mids_bad
 cmp DWORD PTR [r11],0564E4943h
 jne mids_bad
 cmp DWORD PTR [r11+4],1
 jne mids_bad
 cmp DWORD PTR [r11+16],1
 ja mids_bad
 cmp DWORD PTR [r11+20],0
 jne mids_bad
 cmp DWORD PTR [r11+60],0
 jne mids_bad
 mov eax,DWORD PTR [rsp+76]
 cmp DWORD PTR [r11+8],eax
 jne mids_bad
 mov eax,DWORD PTR [rsp+120]
 cmp DWORD PTR [r11+12],eax
 jne mids_bad
 mov eax,DWORD PTR [rsp+72]
 cmp DWORD PTR [r11+56],eax
 jne mids_bad
 mov rax,QWORD PTR [r11+32]
 test rax,rax
 jz mids_bad
 cmp DWORD PTR [rax],0434C4153h
 jne mids_bad
 cmp DWORD PTR [rax+4],2
 jne mids_bad
 mov edx,DWORD PTR [rsp+76]
 cmp DWORD PTR [rax+24],edx
 jne mids_bad
 mov QWORD PTR [rsp+2744],rax
 mov rax,QWORD PTR [r11+40]
 test rax,rax
 jz mids_bad
 mov QWORD PTR [rsp+88],rax
 mov DWORD PTR [rsp+132],1
 mov rdx,QWORD PTR [r11+48]
 mov r10,QWORD PTR [rsp+112]
 xor ecx,ecx
mids_ctor_param_ids:
 cmp ecx,DWORD PTR [rsp+120]
 jae mids_canonical_signature
 test rdx,rdx
 jz mids_bad
 mov eax,DWORD PTR [r10+rcx*4]
 cmp DWORD PTR [rdx+4],eax
 jne mids_bad
 cmp DWORD PTR [rdx],8
 ja mids_bad
 cmp QWORD PTR [rdx+8],0
 je mids_bad
 add rdx,16
 inc ecx
 jmp mids_ctor_param_ids

mids_canonical_signature:
 mov rax,QWORD PTR [rdi+16]
 mov ecx,DWORD PTR [rax+52]
 lea edx,[rbp-1]
 mov DWORD PTR [rsp+rdx*4+MID_IDS],ecx
 mov DWORD PTR [rsp+MID_REQUEST],04E495342h
 mov DWORD PTR [rsp+MID_REQUEST+4],1
 mov DWORD PTR [rsp+MID_REQUEST+8],64
 mov ecx,DWORD PTR [rsp+52]
 mov DWORD PTR [rsp+MID_REQUEST+12],ecx
 mov DWORD PTR [rsp+MID_REQUEST+16],ebp
 mov ecx,DWORD PTR [rsp+124]
 mov DWORD PTR [rsp+MID_REQUEST+20],ecx
 mov rcx,QWORD PTR [rax+16]
 mov QWORD PTR [rsp+MID_REQUEST+24],rcx
 mov rcx,QWORD PTR [rax+24]
 mov QWORD PTR [rsp+MID_REQUEST+32],rcx
 lea rcx,[rsp+MID_IDS]
 mov QWORD PTR [rsp+MID_REQUEST+40],rcx
 lea rcx,[rbp*4]
 mov QWORD PTR [rsp+MID_REQUEST+48],rcx
 mov QWORD PTR [rsp+MID_REQUEST+56],0
 mov rcx,rax
 lea rdx,[rsp+MID_REQUEST]
 lea r8,[rsp+MID_CANON]
 mov r9d,1084
 call boom_mhn_basic_signature
 test eax,eax
 jnz mids_unsupported
 mov ecx,DWORD PTR [r14+16]
 xor edx,edx
mids_compare_signature:
 mov al,BYTE PTR [rsp+rdx+MID_CANON]
 cmp al,BYTE PTR [r14+rdx+64]
 jne mids_unsupported
 inc edx
 cmp edx,ecx
 jb mids_compare_signature

 ; Publish references through native scratch operations before any Java call.
 xor r14d,r14d
mids_root_arguments:
 cmp r14d,ebp
 jae mids_root_result_token
 lea eax,[rbp-1]
 cmp r14d,eax
 je mids_root_this
 mov eax,DWORD PTR [rsp+r14*4+MID_CANON+64]
 mov r10,QWORD PTR [rdi+16]
 cmp eax,DWORD PTR [r10+48]
 jne mids_root_next
mids_root_this:
 mov rax,QWORD PTR [rsp+r14*8+MID_ARGV]
 test rax,rax
 jz mids_root_publish
 mov rcx,r12
 mov rdx,rax
 call boom_heap_contains
 test eax,eax
 jz mids_bad
mids_root_publish:
 mov eax,DWORD PTR [rsp+64]
 shl rax,5
 lea rdx,[rsp+rax+MID_TOKENS]
 mov rcx,QWORD PTR [rdi+32]
 call boom_mhn_method_scratch_acquire
 test eax,eax
 jnz mids_unsupported
 inc DWORD PTR [rsp+64]
 mov eax,DWORD PTR [rsp+64]
 dec eax
 shl rax,5
 lea rdx,[rsp+rax+MID_TOKENS]
 mov rcx,QWORD PTR [rdi+32]
 mov r8,r15
 mov r9,QWORD PTR [rsp+r14*8+MID_ARGV]
 call boom_mhn_method_scratch_set
 test eax,eax
 jnz mids_unsupported
mids_root_next:
 inc r14d
 jmp mids_root_arguments
mids_root_result_token:
 mov r10,QWORD PTR [rdi+16]
 mov eax,DWORD PTR [rsp+MID_CANON+28]
 cmp eax,DWORD PTR [r10+48]
 jne mids_execute
 mov eax,DWORD PTR [rsp+64]
 shl rax,5
 lea rdx,[rsp+rax+MID_TOKENS]
 mov QWORD PTR [rsp+2752],rdx
 mov rcx,QWORD PTR [rdi+32]
 call boom_mhn_method_scratch_acquire
 test eax,eax
 jnz mids_unsupported
 inc DWORD PTR [rsp+64]
 mov rcx,QWORD PTR [rdi+32]
 mov rdx,QWORD PTR [rsp+2752]
 mov r8,r15
 xor r9d,r9d
 call boom_mhn_method_scratch_set
 test eax,eax
 jnz mids_unsupported
 mov DWORD PTR [rsp+2760],1
 jmp mids_execute_ready
mids_execute:
 mov DWORD PTR [rsp+2760],0
mids_execute_ready:
 ; Basic erasure must not let a wrong normal reference enter an original
 ; typed Java parameter. No allocation/Java callback is made by this check.
 xor r14d,r14d
mids_reference_types:
 lea eax,[rbp-1]
 cmp r14d,eax
 jae mids_receiver_ready
 mov r10,QWORD PTR [rdi+16]
 mov eax,DWORD PTR [rsp+r14*4+MID_IDS]
 cmp eax,DWORD PTR [r10+12]
 jae mids_bad
 mov r11,QWORD PTR [r10+32]
 cmp BYTE PTR [r11+rax],1
 jne mids_reference_next
 mov rcx,QWORD PTR [rsp+r14*8+MID_ARGV]
 test rcx,rcx
 jz mids_reference_next
 mov r10,QWORD PTR [r13+32]
 cmp eax,DWORD PTR [r10+12]
 jae mids_bad
 imul rax,48
 add rax,QWORD PTR [r10+24]
 mov r8,QWORD PTR [rax]
 test r8,r8
 jz mids_bad
 mov rdx,QWORD PTR [r13+24]
 mov r9,rbx
 call boom_runtime_instanceof
 test eax,eax
 jnz mids_reference_next
 cmp DWORD PTR [rbx],0
 jne mids_finally
 mov DWORD PTR [rbx],12
 jmp mids_finally
mids_reference_next:
 inc r14d
 jmp mids_reference_types
mids_receiver_ready:
 cmp DWORD PTR [rsp+52],3
 jne mids_call_target
 cmp DWORD PTR [rsp+2764],1
 je mids_ordinary_receiver
 cmp DWORD PTR [rsp+132],1
 jne mids_call_target
 cmp QWORD PTR [rsp+MID_ARGV],0
 je mids_null
 ; The receiver already exists. The CINV allocation/unboxing service is never
 ; called. Only its original holder init and original raw Java entry are used.
 mov rcx,QWORD PTR [rsp+2744]
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz mids_finally
 cmp DWORD PTR [rbx],0
 jne mids_finally
 cmp QWORD PTR [rbx+16],0
 jne mids_finally
 jmp mids_call_target
mids_ordinary_receiver:
 cmp QWORD PTR [rsp+MID_ARGV],0
 je mids_null
mids_call_target:
 mov rcx,rbx
 lea rdx,[rsp+MID_ARGV]
 call QWORD PTR [rsp+88]
 cmp DWORD PTR [rbx],0
 jne mids_finally
 cmp QWORD PTR [rbx+16],0
 jne mids_finally
 cmp DWORD PTR [rsp+132],1
 jne mids_bad
 mov QWORD PTR [rsp+32],rax
 cmp DWORD PTR [rsp+2760],1
 jne mids_success
 test rax,rax
 jz mids_result_root
 mov rcx,r12
 mov rdx,rax
 call boom_heap_contains
 test eax,eax
 jz mids_bad
 mov eax,DWORD PTR [rsp+124]
 mov r10,QWORD PTR [r13+32]
 cmp eax,DWORD PTR [r10+12]
 jae mids_bad
 imul rax,48
 add rax,QWORD PTR [r10+24]
 mov r8,QWORD PTR [rax]
 mov rcx,QWORD PTR [rsp+32]
 mov rdx,QWORD PTR [r13+24]
 mov r9,rbx
 call boom_runtime_instanceof
 test eax,eax
 jnz mids_result_root
 cmp DWORD PTR [rbx],0
 jne mids_finally
 mov DWORD PTR [rbx],12
 jmp mids_finally
mids_result_root:
 mov rcx,QWORD PTR [rdi+32]
 mov rdx,QWORD PTR [rsp+2752]
 mov r8,r15
 mov r9,QWORD PTR [rsp+32]
 call boom_mhn_method_scratch_set
 test eax,eax
 jnz mids_unsupported
mids_success:
 mov rax,QWORD PTR [rsp+40]
 mov QWORD PTR [rbx+4],rax
 mov eax,DWORD PTR [rsp+48]
 mov DWORD PTR [rbx+12],eax
 jmp mids_finally
mids_null:
 mov DWORD PTR [rbx],4
 jmp mids_finally
mids_bad:
 cmp DWORD PTR [rbx],0
 jne mids_finally
 cmp QWORD PTR [rbx+16],0
 jne mids_finally
 mov DWORD PTR [rbx],7
 jmp mids_finally
mids_unsupported:
 cmp DWORD PTR [rbx],0
 jne mids_finally
 cmp QWORD PTR [rbx+16],0
 jne mids_finally
 mov DWORD PTR [rbx],20
mids_finally:
 cmp DWORD PTR [rsp+64],0
 je mids_leave_old
 dec DWORD PTR [rsp+64]
 mov eax,DWORD PTR [rsp+64]
 shl rax,5
 lea rdx,[rsp+rax+MID_TOKENS]
 mov rcx,QWORD PTR [rdi+32]
 call boom_mhn_method_scratch_release
 test eax,eax
 jz mids_finally
 mov DWORD PTR [rsp+128],1
 jmp mids_finally
mids_leave_old:
 cmp DWORD PTR [rsp+60],0
 je mids_leave_intrinsic
 mov rcx,QWORD PTR [rdi+32]
 call boom_mhn_method_owner_leave
 test eax,eax
 jz mids_leave_intrinsic
 mov DWORD PTR [rsp+128],1
mids_leave_intrinsic:
 cmp DWORD PTR [rsp+56],0
 je mids_cleanup_status
 mov rcx,QWORD PTR [rdi+40]
 call boom_mhn_intrinsic_owner_leave
 test eax,eax
 jz mids_cleanup_status
 mov DWORD PTR [rsp+128],1
mids_cleanup_status:
 cmp DWORD PTR [rsp+128],0
 je mids_return_value
 cmp DWORD PTR [rbx],0
 jne mids_return_zero
 cmp QWORD PTR [rbx+16],0
 jne mids_return_zero
 mov DWORD PTR [rbx],20
mids_return_zero:
 xor eax,eax
 jmp mids_done
mids_return_value:
 cmp DWORD PTR [rbx],0
 jne mids_return_zero
 cmp QWORD PTR [rbx+16],0
 jne mids_return_zero
 mov r10,QWORD PTR [rdi+16]
 mov eax,DWORD PTR [rsp+MID_CANON+28]
 cmp eax,DWORD PTR [r10+92]
 je mids_return_zero
 mov rax,QWORD PTR [rsp+32]
mids_done:
 add rsp,MID_FRAME
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbp
 pop rbx
 ret
mids_dispatch ENDP

; Explicit integration seam. Does not bind the erased Code0 native declarations.
PUBLIC boom_mhn_intrinsic_invoke
boom_mhn_intrinsic_invoke PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,48
 .allocstack 48
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov rdi,r8
 mov QWORD PTR [rsp+32],0
 test rbx,rbx
 jz mids_invoke_zero
 cmp DWORD PTR [rbx],0
 jne mids_invoke_zero
 cmp QWORD PTR [rbx+16],0
 jne mids_invoke_zero
 mov rcx,QWORD PTR [boom_mhn_intrinsic_dispatch_pool+40]
 call boom_mhn_intrinsic_owner_enter
 test eax,eax
 jnz mids_invoke_unsupported
 mov rcx,QWORD PTR [boom_mhn_intrinsic_dispatch_pool+40]
 mov rdx,rdi
 call boom_mhn_intrinsic_owner_find
 test rax,rax
 jz mids_invoke_not_found
 mov r8,rax
 mov rcx,rbx
 mov rdx,rsi
 call QWORD PTR [rax+40]
 mov QWORD PTR [rsp+32],rax
 jmp mids_invoke_leave
mids_invoke_not_found:
 mov DWORD PTR [rbx],20
mids_invoke_leave:
 mov rcx,QWORD PTR [boom_mhn_intrinsic_dispatch_pool+40]
 call boom_mhn_intrinsic_owner_leave
 test eax,eax
 jz mids_invoke_result
 cmp DWORD PTR [rbx],0
 jne mids_invoke_zero
 cmp QWORD PTR [rbx+16],0
 jne mids_invoke_zero
mids_invoke_unsupported:
 mov DWORD PTR [rbx],20
mids_invoke_zero:
 xor eax,eax
 jmp mids_invoke_done
mids_invoke_result:
 cmp DWORD PTR [rbx],0
 jne mids_invoke_zero
 cmp QWORD PTR [rbx+16],0
 jne mids_invoke_zero
 mov rax,QWORD PTR [rsp+32]
mids_invoke_done:
 add rsp,48
 pop rdi
 pop rsi
 pop rbx
 ret
boom_mhn_intrinsic_invoke ENDP
