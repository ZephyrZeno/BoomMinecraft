; Original Windows getAll object graph. Context32, explicit/quiescent GC only.
; Pool240 is immutable Source-bound image metadata, never a Java argument.
; Native stack temporaries are not GC roots: no collection overlaps this call.
EXTERN boom_class_ensure32:PROC
EXTERN boom_object_new:PROC
EXTERN boom_object_check:PROC
EXTERN boom_heap_alloc:PROC
EXTERN boom_java_property_copy:PROC
EXTERN boom_exception_set32:PROC
EXTERN boom_netif_snapshot_open:PROC
EXTERN boom_netif_snapshot_addresses:PROC
EXTERN boom_netif_snapshot_close:PROC
EXTERN boom_netif_snapshot_interface:PROC
EXTERN boom_netif_snapshot_address_count:PROC
EXTERN boom_netif_snapshot_address:PROC
EXTERN ConvertLengthToIpv4Mask:PROC
EXTERN FormatMessageW:PROC
.code
; new0(ctx RCX, heap RDX, Class/layout/ctor record R8).
; Calls the actual original no-arg constructor; restores caller origin on success.
nijo_new0 PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 push r12
 .pushreg r12
 sub rsp,56
 .allocstack 56
 .endprolog
 mov rbx,rcx
 mov rdi,rdx
 mov rsi,r8
 mov rax,QWORD PTR [rbx+4]
 mov QWORD PTR [rsp+40],rax
 mov rcx,QWORD PTR [rsi]
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz nijo_new_zero
 cmp DWORD PTR [rbx],0
 jne nijo_new_zero
 mov rcx,rdi
 mov rdx,QWORD PTR [rsi+8]
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz nijo_new_zero
 mov r12,rax
 mov QWORD PTR [rsp+32],rax
 mov rcx,rbx
 lea rdx,[rsp+32]
 call QWORD PTR [rsi+16]
 cmp DWORD PTR [rbx],0
 jne nijo_new_zero
 mov rax,QWORD PTR [rsp+40]
 mov QWORD PTR [rbx+4],rax
 mov rax,r12
 jmp nijo_new_done
nijo_new_zero:
 xor eax,eax
nijo_new_done:
 add rsp,56
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
nijo_new0 ENDP

; array(ctx RCX, heap RDX, length R8D, original reference-array TYPE R9).
nijo_array PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 test r8d,r8d
 js nijo_array_bad
 cmp DWORD PTR [r9],054595045h
 jne nijo_array_bad
 cmp DWORD PTR [r9+4],1
 jne nijo_array_bad
 cmp DWORD PTR [r9+8],3
 jne nijo_array_bad
 mov rcx,rdx
 mov edx,r8d
 shl rdx,3
 call boom_heap_alloc
 test rax,rax
 jnz nijo_array_done
 mov DWORD PTR [rbx],3
 jmp nijo_array_done
nijo_array_bad:
 mov DWORD PTR [rbx],7
 xor eax,eax
nijo_array_done:
 add rsp,32
 pop rbx
 ret
nijo_array ENDP

; ipv4(ctx RCX, heap RDX, Pool R8, raw network-order DWORD R9D).
nijo_ipv4 PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 push r12
 .pushreg r12
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rbx,rcx
 mov rsi,r8
 mov r12d,r9d
 lea r8,[rsi+112]
 call nijo_new0
 test rax,rax
 jz nijo_ipv4_done
 mov rdi,rax
 mov rcx,QWORD PTR [rdi+NIJ_INET_HOLDER]
 mov rdx,QWORD PTR [rsi+208]
 mov r8,rbx
 call boom_object_check
 test rax,rax
 jz nijo_ipv4_done
 cmp DWORD PTR [rax+NIJ_HOLDER_FAMILY],1
 jne nijo_ipv4_bad
 bswap r12d
 mov DWORD PTR [rax+NIJ_HOLDER_ADDRESS],r12d
 mov rax,rdi
 jmp nijo_ipv4_done
nijo_ipv4_bad:
 mov DWORD PTR [rbx],7
 xor eax,eax
nijo_ipv4_done:
 add rsp,40
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
nijo_ipv4 ENDP

; Throw a real SocketException(String). Port message is API + hex status +
; bounded Windows system text. This replaces JNI's platform message formatting.
; (ctx RCX, status EDX, Pool R8, operation R9D).
nijo_os_error PROC PRIVATE FRAME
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
 sub rsp,1408
 .allocstack 1408
 .endprolog
 mov rbx,rcx
 mov rsi,r8
 mov r12d,edx
 mov r13d,r9d
 mov rax,QWORD PTR [rbx+4]
 mov QWORD PTR [rsp+64],rax
 cmp r13d,5
 jbe nijo_error_label_ok
 xor r13d,r13d
nijo_error_label_ok:
 mov rax,QWORD PTR [rsi+224]
 shl r13d,4
 mov rdx,QWORD PTR [rax+r13]
 mov ecx,DWORD PTR [rax+r13+8]
 lea rdi,[rsp+80]
nijo_error_label_loop:
 test ecx,ecx
 jz nijo_error_hex
 mov ax,WORD PTR [rdx]
 mov WORD PTR [rdi],ax
 add rdx,2
 add rdi,2
 dec ecx
 jmp nijo_error_label_loop
nijo_error_hex:
 mov DWORD PTR [rdi],0020003Ah
 mov DWORD PTR [rdi+4],00780030h
 add rdi,8
 mov edx,r12d
 mov ecx,8
nijo_error_hex_loop:
 rol edx,4
 mov eax,edx
 and eax,15
 cmp eax,10
 jb nijo_error_digit
 add eax,7
nijo_error_digit:
 add eax,48
 mov WORD PTR [rdi],ax
 add rdi,2
 dec ecx
 jnz nijo_error_hex_loop
 mov DWORD PTR [rdi],00200020h
 add rdi,4
 mov ecx,4608
 xor edx,edx
 mov r8d,r12d
 xor r9d,r9d
 mov QWORD PTR [rsp+32],rdi
 mov QWORD PTR [rsp+40],512
 mov QWORD PTR [rsp+48],0
 call FormatMessageW
 ; FormatMessage failure still leaves the Source API and exact status visible.
 lea rdi,[rdi+rax*2]
nijo_error_trim:
 lea rax,[rsp+80]
 cmp rdi,rax
 jbe nijo_error_string
 movzx eax,WORD PTR [rdi-2]
 cmp eax,13
 je nijo_error_trim_one
 cmp eax,10
 je nijo_error_trim_one
 cmp eax,32
 jne nijo_error_string
nijo_error_trim_one:
 sub rdi,2
 jmp nijo_error_trim
nijo_error_string:
 mov r9,rdi
 lea r8,[rsp+80]
 sub r9,r8
 shr r9,1
 mov rcx,rbx
 mov rdx,QWORD PTR [rsi+32]
 call boom_java_property_copy
 test rax,rax
 jz nijo_error_done
 mov QWORD PTR [rsp+56],rax
 mov rcx,QWORD PTR [rsi+160]
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz nijo_error_done
 cmp DWORD PTR [rbx],0
 jne nijo_error_done
 mov rax,QWORD PTR [rsi+16]
 mov rcx,QWORD PTR [rax]
 mov rdx,QWORD PTR [rsi+168]
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz nijo_error_done
 mov r12,rax
 mov QWORD PTR [rsp+48],rax
 mov rcx,rbx
 lea rdx,[rsp+48]
 call QWORD PTR [rsi+176]
 cmp DWORD PTR [rbx],0
 jne nijo_error_done
 mov rax,QWORD PTR [rsp+64]
 mov QWORD PTR [rbx+4],rax
 mov rcx,rbx
 mov rdx,r12
 mov r8,QWORD PTR [rsi+40]
 mov r9,QWORD PTR [rsi+48]
 call boom_exception_set32
nijo_error_done:
 add rsp,1408
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
nijo_os_error ENDP

PUBLIC boom_network_interface_get_all
boom_network_interface_get_all PROC FRAME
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
 sub rsp,776
 .allocstack 776
 .endprolog
 ; Owner40..103; InterfaceView112..663; AddressView672..703;
 ; count704, addressIndex708, status712, stage716, mask720,
 ; InetOOP728, bindingOOP736, savedOrigin744. No managed collection here.
 mov rbx,rcx
 mov rsi,r8
 xor r12d,r12d
 test rbx,rbx
 jz nijo_done
 cmp DWORD PTR [rbx],0
 jne nijo_done
 cmp QWORD PTR [rbx+16],0
 jne nijo_done
 test rsi,rsi
 jz nijo_bad
 test sil,7
 jnz nijo_bad
 cmp DWORD PTR [rsi],04F4A494Eh
 jne nijo_bad
 cmp DWORD PTR [rsi+4],1
 jne nijo_bad
 cmp DWORD PTR [rsi+8],240
 jne nijo_bad
 cmp DWORD PTR [rsi+12],1
 jne nijo_bad
 cmp QWORD PTR [rsi+232],0
 jne nijo_bad
 mov rax,QWORD PTR [rsi+56]
 cmp DWORD PTR [rax],2
 jne nijo_bad
 mov rax,QWORD PTR [rsi+16]
 mov rdi,QWORD PTR [rax]
 test rdi,rdi
 jz nijo_unbound
 mov rax,QWORD PTR [rbx+4]
 mov QWORD PTR [rsp+744],rax
 xor eax,eax
 mov QWORD PTR [rsp+40],05349464Eh
 mov DWORD PTR [rsp+44],1
 mov QWORD PTR [rsp+48],rax
 mov QWORD PTR [rsp+56],rax
 mov QWORD PTR [rsp+64],rax
 mov QWORD PTR [rsp+72],rax
 mov QWORD PTR [rsp+80],rax
 mov QWORD PTR [rsp+88],rax
 mov QWORD PTR [rsp+96],rax
 lea rcx,[rsp+40]
 mov rdx,QWORD PTR [rsi+24]
 call boom_netif_snapshot_open
 test eax,eax
 jnz nijo_snapshot_error
 mov rcx,rbx
 mov rdx,rdi
 mov r8d,DWORD PTR [rsp+100]
 mov r9,QWORD PTR [rsi+184]
 call nijo_array
 test rax,rax
 jz nijo_cleanup
 mov r12,rax
 lea rcx,[rsp+40]
 call boom_netif_snapshot_addresses
 test eax,eax
 jnz nijo_snapshot_error
 xor ebp,ebp
nijo_interface_loop:
 cmp ebp,DWORD PTR [rsp+100]
 jae nijo_cleanup
 mov rcx,rbx
 mov rdx,rdi
 lea r8,[rsi+64]
 call nijo_new0
 test rax,rax
 jz nijo_cleanup
 mov r13,rax
 lea rcx,[rsp+40]
 mov edx,ebp
 lea r8,[rsp+112]
 call boom_netif_snapshot_interface
 test eax,eax
 jnz nijo_name_error
 mov rcx,rbx
 mov rdx,QWORD PTR [rsi+32]
 lea r8,[rsp+144]
 mov r9d,DWORD PTR [rsp+116]
 call boom_java_property_copy
 test rax,rax
 jz nijo_cleanup
 mov QWORD PTR [r13+NIJ_NET_NAME],rax
 mov rcx,rbx
 mov rdx,QWORD PTR [rsi+32]
 mov r8,QWORD PTR [rsp+136]
 mov r9d,DWORD PTR [rsp+120]
 call boom_java_property_copy
 test rax,rax
 jz nijo_cleanup
 mov QWORD PTR [r13+NIJ_NET_DISPLAY],rax
 mov eax,DWORD PTR [rsp+112]
 mov DWORD PTR [r13+NIJ_NET_INDEX],eax
 lea rcx,[rsp+40]
 mov rdx,QWORD PTR [rsp+128]
 lea r8,[rsp+704]
 call boom_netif_snapshot_address_count
 test eax,eax
 jnz nijo_snapshot_error
 mov rcx,rbx
 mov rdx,rdi
 mov r8d,DWORD PTR [rsp+704]
 mov r9,QWORD PTR [rsi+192]
 call nijo_array
 test rax,rax
 jz nijo_cleanup
 mov r14,rax
 mov rcx,rbx
 mov rdx,rdi
 mov r8d,DWORD PTR [rsp+704]
 mov r9,QWORD PTR [rsi+200]
 call nijo_array
 test rax,rax
 jz nijo_cleanup
 mov r15,rax
 mov DWORD PTR [rsp+708],0
nijo_address_loop:
 mov r8d,DWORD PTR [rsp+708]
 cmp r8d,DWORD PTR [rsp+704]
 jae nijo_interface_finish
 lea rcx,[rsp+40]
 mov rdx,QWORD PTR [rsp+128]
 lea r9,[rsp+672]
 call boom_netif_snapshot_address
 test eax,eax
 jnz nijo_snapshot_error
 cmp DWORD PTR [rsp+672],2
 je nijo_address_ipv4
 cmp DWORD PTR [rsp+672],23
 jne nijo_bad_cleanup
 mov rcx,rbx
 mov rdx,rdi
 lea r8,[rsi+136]
 call nijo_new0
 test rax,rax
 jz nijo_cleanup
 mov QWORD PTR [rsp+728],rax
 mov rcx,QWORD PTR [rax+NIJ_INET6_HOLDER]
 mov rdx,QWORD PTR [rsi+216]
 mov r8,rbx
 call boom_object_check
 test rax,rax
 jz nijo_cleanup
 mov r10,rax
 mov rdx,QWORD PTR [rax+NIJ_HOLDER6_IP]
 test rdx,rdx
 jz nijo_bad_cleanup
 cmp QWORD PTR [rdx-8],264
 jne nijo_bad_cleanup
 cmp QWORD PTR [rdx-16],16
 jne nijo_bad_cleanup
 mov rax,QWORD PTR [rsp+688]
 mov QWORD PTR [rdx],rax
 mov rax,QWORD PTR [rsp+696]
 mov QWORD PTR [rdx+8],rax
 mov eax,DWORD PTR [rsp+680]
 test eax,eax
 jz nijo_address_binding
 mov DWORD PTR [r10+NIJ_HOLDER6_SCOPE],eax
 setg BYTE PTR [r10+NIJ_HOLDER6_SCOPE_SET]
 mov QWORD PTR [r10+NIJ_HOLDER6_SCOPE_IF],r13
 ; Original setInet6Address_scopeifname does not set scope_ifname_set.
 jmp nijo_address_binding
nijo_address_ipv4:
 mov rcx,rbx
 mov rdx,rdi
 mov r8,rsi
 mov r9d,DWORD PTR [rsp+688]
 call nijo_ipv4
 test rax,rax
 jz nijo_cleanup
 mov QWORD PTR [rsp+728],rax
nijo_address_binding:
 mov rcx,rbx
 mov rdx,rdi
 lea r8,[rsi+88]
 call nijo_new0
 test rax,rax
 jz nijo_cleanup
 mov QWORD PTR [rsp+736],rax
 mov rdx,QWORD PTR [rsp+728]
 mov QWORD PTR [rax+NIJ_BIND_ADDRESS],rdx
 mov ecx,DWORD PTR [rsp+676]
 cmp ecx,255
 je nijo_address_store
 mov WORD PTR [rax+NIJ_BIND_MASK],cx
 cmp DWORD PTR [rsp+672],2
 jne nijo_address_store
 lea rdx,[rsp+720]
 call ConvertLengthToIpv4Mask
 test eax,eax
 jnz nijo_mask_error
 mov r9d,DWORD PTR [rsp+720]
 not r9d
 or r9d,DWORD PTR [rsp+688]
 mov rcx,rbx
 mov rdx,rdi
 mov r8,rsi
 call nijo_ipv4
 test rax,rax
 jz nijo_cleanup
 mov rdx,QWORD PTR [rsp+736]
 mov QWORD PTR [rdx+NIJ_BIND_BROADCAST],rax
nijo_address_store:
 mov ecx,DWORD PTR [rsp+708]
 mov rax,QWORD PTR [rsp+728]
 mov QWORD PTR [r14+rcx*8],rax
 mov rax,QWORD PTR [rsp+736]
 mov QWORD PTR [r15+rcx*8],rax
 inc DWORD PTR [rsp+708]
 jmp nijo_address_loop
nijo_interface_finish:
 mov QWORD PTR [r13+NIJ_NET_ADDRESSES],r14
 mov QWORD PTR [r13+NIJ_NET_BINDINGS],r15
 mov rcx,rbx
 mov rdx,rdi
 xor r8d,r8d
 mov r9,QWORD PTR [rsi+184]
 call nijo_array
 test rax,rax
 jz nijo_cleanup
 mov QWORD PTR [r13+NIJ_NET_CHILDREN],rax
 mov QWORD PTR [r12+rbp*8],r13
 inc ebp
 jmp nijo_interface_loop
nijo_snapshot_error:
 mov edx,DWORD PTR [rsp+92]
 jmp nijo_save_error
nijo_name_error:
 mov edx,4
 jmp nijo_save_error
nijo_mask_error:
 mov edx,5
nijo_save_error:
 mov DWORD PTR [rsp+712],eax
 mov DWORD PTR [rsp+716],edx
 lea rcx,[rsp+40]
 call boom_netif_snapshot_close
 cmp DWORD PTR [rbx],0
 jne nijo_zero
 mov rcx,rbx
 mov edx,DWORD PTR [rsp+712]
 mov r8,rsi
 mov r9d,DWORD PTR [rsp+716]
 call nijo_os_error
 jmp nijo_zero
nijo_bad_cleanup:
 mov DWORD PTR [rbx],7
nijo_cleanup:
 lea rcx,[rsp+40]
 call boom_netif_snapshot_close
 cmp DWORD PTR [rbx],0
 jne nijo_zero
 test eax,eax
 jnz nijo_bad
 mov rax,QWORD PTR [rsp+744]
 mov QWORD PTR [rbx+4],rax
 jmp nijo_done
nijo_unbound:
 mov DWORD PTR [rbx],20
 jmp nijo_zero
nijo_bad:
 mov DWORD PTR [rbx],7
nijo_zero:
 xor r12d,r12d
nijo_done:
 mov rax,r12
 add rsp,776
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbp
 pop rbx
 ret
boom_network_interface_get_all ENDP
