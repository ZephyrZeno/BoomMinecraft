; Root-only real GPU buffer-copy fixture. Not a delivered runtime provider.
; All handles supplied by real public lower snapshots and successful creates.
option casemap:none
; @MACROS_AND_DISPATCH@
.const
fu_copy_name BYTE 'vkCmdCopyBuffer',0
fu_barrier_name BYTE 'vkCmdPipelineBarrier',0
fu_names QWORD uu_n0,uu_n1,uu_n2,uu_n3,uu_n4,uu_n5,uu_n6,uu_n7
 QWORD fu_copy_name,fu_barrier_name
.code
; @MEMORY_HELPER@
; @BUFFER_HELPER@

; Test Resources2048*,actual public Snapshot768*. Creates owned readback only.
PUBLIC fixture_ubo_copy_open
UU_FRAME fixture_ubo_copy_open,32,PUBLIC
 mov rbx,rcx
 mov rsi,rdx
 lea rdi,[rbx+512]
 mov ecx,96
 rep movsq
 mov rax,[rbx+512+48]
 mov [rbx+96],rax
 xor esi,esi
fu_open_names:
 mov rcx,[rbx+96]
 lea rax,fu_names
 mov rdx,[rax+rsi*8]
 call QWORD PTR [rbx+512+56]
 test rax,rax
 jz fu_open_bad
 mov [rbx+rsi*8+256],rax
 inc esi
 cmp esi,10
 jb fu_open_names
 mov rcx,rbx
 mov edx,144
 mov r8d,2
 lea r9,[rbx+104]
 call fu_buffer
 jmp fu_open_done
fu_open_bad:
 mov eax,-8
fu_open_done:
 UU_RETURN fixture_ubo_copy_open,32

; Resources*,canonical Frame128 from held Guard192,actual UBO View128*.
; Python host owns begin/Guard/end;fixture never submits/presents or reads lower.
PUBLIC fixture_ubo_copy_record
UU_FRAME fixture_ubo_copy_record,224,PUBLIC
 mov rbx,rcx
 mov r12,rdx
 mov r13,r8
 mov rax,[rbx+512+48]
 cmp rax,[r13+48]
 jne fu_record_bad
 cmp rax,[r12+88]
 jne fu_record_bad
 mov rax,[rbx+512+104]
 cmp rax,[r13+56]
 jne fu_record_bad
 cmp rax,[r12+80]
 jne fu_record_bad
 cmp QWORD PTR [r13+80],0
 jne fu_record_bad
 cmp QWORD PTR [r13+88],144
 jne fu_record_bad
 mov eax,[r13+116]
 and eax,011h
 cmp eax,011h
 jne fu_record_bad
 ; HOST_WRITE -> TRANSFER_READ for the exact immutable UBO source.
 UU_ZERO 96,56
 mov DWORD PTR [rsp+96],44
 mov DWORD PTR [rsp+112],04000h
 mov DWORD PTR [rsp+116],0800h
 mov DWORD PTR [rsp+120],-1
 mov DWORD PTR [rsp+124],-1
 mov rax,[r13+72]
 mov [rsp+128],rax
 mov QWORD PTR [rsp+144],144
 mov rcx,[r12+40]
 mov edx,04000h
 mov r8d,01000h
 xor r9d,r9d
 mov QWORD PTR [rsp+32],0
 mov QWORD PTR [rsp+40],0
 mov QWORD PTR [rsp+48],1
 lea rax,[rsp+96]
 mov [rsp+56],rax
 mov QWORD PTR [rsp+64],0
 mov QWORD PTR [rsp+72],0
 call QWORD PTR [rbx+328]
 ; VkBufferCopy srcOffset0,dstOffset0,size144.
 UU_ZERO 160,24
 mov QWORD PTR [rsp+176],144
 mov rcx,[r12+40]
 mov rdx,[r13+72]
 mov r8,[rbx+104]
 mov r9d,1
 lea rax,[rsp+160]
 mov [rsp+32],rax
 call QWORD PTR [rbx+320]
 ; TRANSFER_WRITE -> HOST_READ on the real readback buffer.
 mov DWORD PTR [rsp+112],01000h
 mov DWORD PTR [rsp+116],02000h
 mov rax,[rbx+104]
 mov [rsp+128],rax
 mov rcx,[r12+40]
 mov edx,01000h
 mov r8d,04000h
 xor r9d,r9d
 mov QWORD PTR [rsp+32],0
 mov QWORD PTR [rsp+40],0
 mov QWORD PTR [rsp+48],1
 lea rax,[rsp+96]
 mov [rsp+56],rax
 mov QWORD PTR [rsp+64],0
 mov QWORD PTR [rsp+72],0
 call QWORD PTR [rbx+328]
 xor eax,eax
 jmp fu_record_done
fu_record_bad:
 mov eax,13
fu_record_done:
 UU_RETURN fixture_ubo_copy_record,224

; Only host calls after exact lower successful end. Coherent readback bytes.
PUBLIC fixture_ubo_copy_read
UU_FRAME fixture_ubo_copy_read,64,PUBLIC
 mov rbx,rcx
 mov r12,rdx
 mov rcx,[rbx+96]
 mov rdx,[rbx+112]
 xor r8d,r8d
 mov r9d,144
 mov QWORD PTR [rsp+32],0
 mov QWORD PTR [rsp+48],0
 lea rax,[rsp+48]
 mov [rsp+40],rax
 call QWORD PTR [rbx+UF_MapMemory]
 test eax,eax
 jnz fu_read_done
 mov rsi,[rsp+48]
 mov rdi,r12
 mov ecx,18
 rep movsq
 mov rcx,[rbx+96]
 mov rdx,[rbx+112]
 call QWORD PTR [rbx+UF_UnmapMemory]
 xor eax,eax
fu_read_done:
 UU_RETURN fixture_ubo_copy_read,64

; Host must retain resources through exact lower completion/settled abort.
PUBLIC fixture_ubo_copy_close
UU_FRAME fixture_ubo_copy_close,32,PUBLIC
 mov rbx,rcx
 mov rdx,[rbx+104]
 test rdx,rdx
 jz fu_close_memory
 mov rcx,[rbx+96]
 xor r8d,r8d
 call QWORD PTR [rbx+UF_DestroyBuffer]
 mov QWORD PTR [rbx+104],0
fu_close_memory:
 mov rdx,[rbx+112]
 test rdx,rdx
 jz fu_close_done
 mov rcx,[rbx+96]
 xor r8d,r8d
 call QWORD PTR [rbx+UF_FreeMemory]
 mov QWORD PTR [rbx+112],0
fu_close_done:
 xor eax,eax
 UU_RETURN fixture_ubo_copy_close,32

; Test-only ordinary-error output injection. Normal real GPU scope uses the
; untouched production object,not the Source-instrumented fault variant.
.data
fixture_ubo_fault_mode DWORD 0
fixture_ubo_fault_calls DWORD 0
fixture_ubo_invalid_releases DWORD 0
fixture_ubo_release_calls DWORD 0
fu_real_create QWORD 0
fu_real_allocate QWORD 0
fu_real_map QWORD 0
fu_real_destroy QWORD 0
fu_real_free QWORD 0
fu_real_unmap QWORD 0
.code
PUBLIC fixture_ubo_fault_mode,fixture_ubo_fault_calls,fixture_ubo_invalid_releases,fixture_ubo_release_calls
PUBLIC fixture_ubo_resolve
; DeviceRCX,nameRDX,actual GDPA R8. Test variant adds this sole resolver seam.
UU_FRAME fixture_ubo_resolve,32,PUBLIC
 mov rbx,rdx
 call r8
 test rax,rax
 jz fu_resolve_done
 mov r12,rax
 ; Compare exactASCII names using existing immutable names.
 lea rsi,uu_n0
 mov rdi,rbx
 mov ecx,SIZEOF uu_n0
 repe cmpsb
 jne fu_resolve_alloc
 mov [fu_real_create],r12
 lea rax,fu_create
 jmp fu_resolve_done
fu_resolve_alloc:
 lea rsi,uu_n3
 mov rdi,rbx
 mov ecx,SIZEOF uu_n3
 repe cmpsb
 jne fu_resolve_map
 mov [fu_real_allocate],r12
 lea rax,fu_allocate
 jmp fu_resolve_done
fu_resolve_map:
 lea rsi,uu_n6
 mov rdi,rbx
 mov ecx,SIZEOF uu_n6
 repe cmpsb
 jne fu_resolve_destroy
 mov [fu_real_map],r12
 lea rax,fu_map
 jmp fu_resolve_done
fu_resolve_destroy:
 lea rsi,uu_n1
 mov rdi,rbx
 mov ecx,SIZEOF uu_n1
 repe cmpsb
 jne fu_resolve_free
 mov [fu_real_destroy],r12
 lea rax,fu_destroy
 jmp fu_resolve_done
fu_resolve_free:
 lea rsi,uu_n4
 mov rdi,rbx
 mov ecx,SIZEOF uu_n4
 repe cmpsb
 jne fu_resolve_unmap
 mov [fu_real_free],r12
 lea rax,fu_free
 jmp fu_resolve_done
fu_resolve_unmap:
 lea rsi,uu_n7
 mov rdi,rbx
 mov ecx,SIZEOF uu_n7
 repe cmpsb
 jne fu_resolve_actual
 mov [fu_real_unmap],r12
 lea rax,fu_unmap
 jmp fu_resolve_done
fu_resolve_actual:
 mov rax,r12
fu_resolve_done:
 UU_RETURN fixture_ubo_resolve,32
fu_create PROC PRIVATE
 cmp DWORD PTR [fixture_ubo_fault_mode],1
 jne fu_create_actual
 inc DWORD PTR [fixture_ubo_fault_calls]
 mov rax,0BAD0000000000061h
 mov [r9],rax
 mov eax,-1
 ret
fu_create_actual:
 jmp QWORD PTR [fu_real_create]
fu_create ENDP
fu_allocate PROC PRIVATE
 cmp DWORD PTR [fixture_ubo_fault_mode],2
 jne fu_allocate_actual
 inc DWORD PTR [fixture_ubo_fault_calls]
 mov rax,0BAD0000000000062h
 mov [r9],rax
 mov eax,-1
 ret
fu_allocate_actual:
 jmp QWORD PTR [fu_real_allocate]
fu_allocate ENDP
fu_map PROC PRIVATE
 cmp DWORD PTR [fixture_ubo_fault_mode],3
 jne fu_map_actual
 inc DWORD PTR [fixture_ubo_fault_calls]
 mov rax,[rsp+48]
 mov r10,0BAD0000000000063h
 mov [rax],r10
 mov eax,-1
 ret
fu_map_actual:
 jmp QWORD PTR [fu_real_map]
fu_map ENDP
fu_destroy PROC PRIVATE
 inc DWORD PTR [fixture_ubo_release_calls]
 mov rax,0BAD0000000000061h
 cmp rdx,rax
 je fu_destroy_poison
 jmp QWORD PTR [fu_real_destroy]
fu_destroy_poison:
 inc DWORD PTR [fixture_ubo_invalid_releases]
 ret
fu_destroy ENDP
fu_free PROC PRIVATE
 inc DWORD PTR [fixture_ubo_release_calls]
 mov rax,0BAD0000000000062h
 cmp rdx,rax
 je fu_free_poison
 jmp QWORD PTR [fu_real_free]
fu_free_poison:
 inc DWORD PTR [fixture_ubo_invalid_releases]
 ret
fu_free ENDP
fu_unmap PROC PRIVATE
 inc DWORD PTR [fixture_ubo_release_calls]
 mov rax,0BAD0000000000062h
 cmp rdx,rax
 je fu_unmap_poison
 jmp QWORD PTR [fu_real_unmap]
fu_unmap_poison:
 inc DWORD PTR [fixture_ubo_invalid_releases]
 ret
fu_unmap ENDP
END
