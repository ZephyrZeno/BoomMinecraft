; Source-qualified Windows interface/address tables. No Java objects are built
; here. Every Owner64 is call-local; the retained NETM owner is leased until close.
; Owner64: magic0/ABI4/phase8/leased12; net16,if24,uni32,any40;
; firstError48/stage52/family56/interfaceCount60. Phases cold0/if1/all2.
EXTERN boom_builtin_net_platform_acquire:PROC
EXTERN boom_builtin_net_platform_release:PROC
EXTERN GetIfTable2:PROC
EXTERN GetUnicastIpAddressTable:PROC
EXTERN GetAnycastIpAddressTable:PROC
EXTERN FreeMibTable:PROC
EXTERN ConvertInterfaceLuidToNameW:PROC
.code
nif_owner_valid PROC PRIVATE
 xor eax,eax
 test rcx,rcx
 jz nif_owner_done
 test cl,7
 jnz nif_owner_done
 cmp DWORD PTR [rcx],05349464Eh
 jne nif_owner_done
 cmp DWORD PTR [rcx+4],1
 jne nif_owner_done
 cmp DWORD PTR [rcx+8],2
 ja nif_owner_done
 cmp DWORD PTR [rcx+12],1
 ja nif_owner_done
 mov eax,1
nif_owner_done:
 ret
nif_owner_valid ENDP

; open(Owner64 RCX, retained NETM80 RDX) -> Win32 status.
PUBLIC boom_netif_snapshot_open
boom_netif_snapshot_open PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 call nif_owner_valid
 test eax,eax
 jz nif_open_invalid
 cmp QWORD PTR [rbx+8],0
 jne nif_open_invalid
 cmp QWORD PTR [rbx+16],0
 jne nif_open_invalid
 cmp QWORD PTR [rbx+24],0
 jne nif_open_invalid
 cmp QWORD PTR [rbx+32],0
 jne nif_open_invalid
 cmp QWORD PTR [rbx+40],0
 jne nif_open_invalid
 test rsi,rsi
 jz nif_open_invalid
 test sil,7
 jnz nif_open_invalid
 mov QWORD PTR [rbx+48],0
 mov QWORD PTR [rbx+56],0
 mov rcx,rsi
 call boom_builtin_net_platform_acquire
 test eax,eax
 jnz nif_open_lease_error
 mov QWORD PTR [rbx+16],rsi
 mov DWORD PTR [rbx+12],1
 mov DWORD PTR [rbx+52],1
 lea rcx,[rbx+24]
 call GetIfTable2
 test eax,eax
 jnz nif_open_api_error
 mov rdx,QWORD PTR [rbx+24]
 test rdx,rdx
 jz nif_open_bad_data
 mov eax,DWORD PTR [rdx]
 test eax,eax
 js nif_open_bad_data
 mov DWORD PTR [rbx+60],eax
 mov DWORD PTR [rbx+8],1
 xor eax,eax
 jmp nif_open_done
nif_open_api_error:
 ; On API failure the out pointer has no caller-owned lifetime.
 mov QWORD PTR [rbx+24],0
 jmp nif_open_store_error
nif_open_bad_data:
 mov eax,13
 jmp nif_open_store_error
nif_open_lease_error:
 mov DWORD PTR [rbx+52],0
nif_open_store_error:
 mov DWORD PTR [rbx+48],eax
 jmp nif_open_done
nif_open_invalid:
 mov eax,87
nif_open_done:
 add rsp,40
 pop rsi
 pop rbx
 ret
boom_netif_snapshot_open ENDP

; addresses(Owner64 RCX) -> Win32 status. Call after Java outer-array allocation.
PUBLIC boom_netif_snapshot_addresses
boom_netif_snapshot_addresses PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 call nif_owner_valid
 test eax,eax
 jz nif_addresses_invalid
 cmp DWORD PTR [rbx+8],1
 jne nif_addresses_invalid
 cmp DWORD PTR [rbx+12],1
 jne nif_addresses_invalid
 cmp QWORD PTR [rbx+24],0
 je nif_addresses_invalid
 cmp QWORD PTR [rbx+32],0
 jne nif_addresses_invalid
 cmp QWORD PTR [rbx+40],0
 jne nif_addresses_invalid
 mov rax,QWORD PTR [rbx+16]
 test rax,rax
 jz nif_addresses_invalid
 mov eax,DWORD PTR [rax+36]
 cmp eax,1
 ja nif_addresses_bad_data
 xor ecx,ecx
 test eax,eax
 jnz nif_addresses_family
 mov ecx,NIF_AF_INET
nif_addresses_family:
 mov DWORD PTR [rbx+56],ecx
 mov DWORD PTR [rbx+52],2
 lea rdx,[rbx+32]
 call GetUnicastIpAddressTable
 test eax,eax
 jnz nif_addresses_uni_error
 mov rax,QWORD PTR [rbx+32]
 test rax,rax
 jz nif_addresses_bad_data
 cmp DWORD PTR [rax],07FFFFFFFh
 ja nif_addresses_bad_data
 mov DWORD PTR [rbx+52],3
 mov ecx,DWORD PTR [rbx+56]
 lea rdx,[rbx+40]
 call GetAnycastIpAddressTable
 test eax,eax
 jnz nif_addresses_any_error
 mov rax,QWORD PTR [rbx+40]
 test rax,rax
 jz nif_addresses_bad_data
 cmp DWORD PTR [rax],07FFFFFFFh
 ja nif_addresses_bad_data
 mov DWORD PTR [rbx+8],2
 xor eax,eax
 jmp nif_addresses_done
nif_addresses_uni_error:
 mov QWORD PTR [rbx+32],0
 jmp nif_addresses_store
nif_addresses_any_error:
 mov QWORD PTR [rbx+40],0
 jmp nif_addresses_store
nif_addresses_bad_data:
 mov eax,13
nif_addresses_store:
 cmp DWORD PTR [rbx+48],0
 jne nif_addresses_done
 mov DWORD PTR [rbx+48],eax
 jmp nif_addresses_done
nif_addresses_invalid:
 mov eax,87
nif_addresses_done:
 add rsp,32
 pop rbx
 ret
boom_netif_snapshot_addresses ENDP

; close(Owner64 RCX) -> status. Free each successful API allocation exactly once.
; If lease release fails, retain its owner/flag for an explicit cleanup retry.
PUBLIC boom_netif_snapshot_close
boom_netif_snapshot_close PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 call nif_owner_valid
 test eax,eax
 jz nif_close_invalid
 mov rcx,QWORD PTR [rbx+40]
 test rcx,rcx
 jz nif_close_uni
 mov QWORD PTR [rbx+40],0
 call FreeMibTable
nif_close_uni:
 mov rcx,QWORD PTR [rbx+32]
 test rcx,rcx
 jz nif_close_if
 mov QWORD PTR [rbx+32],0
 call FreeMibTable
nif_close_if:
 mov rcx,QWORD PTR [rbx+24]
 test rcx,rcx
 jz nif_close_lease
 mov QWORD PTR [rbx+24],0
 call FreeMibTable
nif_close_lease:
 mov DWORD PTR [rbx+8],0
 mov QWORD PTR [rbx+56],0
 cmp DWORD PTR [rbx+12],0
 je nif_close_success
 mov rcx,QWORD PTR [rbx+16]
 test rcx,rcx
 jz nif_close_invalid
 call boom_builtin_net_platform_release
 test eax,eax
 jnz nif_close_done
 mov DWORD PTR [rbx+12],0
 mov QWORD PTR [rbx+16],0
nif_close_success:
 xor eax,eax
 jmp nif_close_done
nif_close_invalid:
 mov eax,87
nif_close_done:
 add rsp,32
 pop rbx
 ret
boom_netif_snapshot_close ENDP

; interface(Owner64 RCX,index EDX,InterfaceView552 R8) -> status.
; View: index0/nameUnits4/descriptionUnits8/reserved12/LUID16/descriptionPtr24;
;       UTF16 name[257]32. Borrowed description is valid until close.
PUBLIC boom_netif_snapshot_interface
boom_netif_snapshot_interface PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 mov esi,edx
 mov rdi,r8
 call nif_owner_valid
 test eax,eax
 jz nif_interface_invalid
 cmp DWORD PTR [rbx+8],1
 jb nif_interface_invalid
 cmp DWORD PTR [rbx+12],1
 jne nif_interface_invalid
 test rdi,rdi
 jz nif_interface_invalid
 cmp esi,DWORD PTR [rbx+60]
 jae nif_interface_invalid
 mov rax,QWORD PTR [rbx+24]
 test rax,rax
 jz nif_interface_invalid
 imul rsi,rsi,NIF_IF_ROW_BYTES
 lea rsi,[rax+rsi+NIF_IF_TABLE_ROWS]
 mov eax,DWORD PTR [rsi+NIF_IF_INDEX]
 mov DWORD PTR [rdi],eax
 mov QWORD PTR [rdi+4],0
 mov DWORD PTR [rdi+12],0
 mov rax,QWORD PTR [rsi+NIF_IF_LUID]
 mov QWORD PTR [rdi+16],rax
 lea rax,[rsi+NIF_IF_DESCRIPTION]
 mov QWORD PTR [rdi+24],rax
 mov DWORD PTR [rbx+52],4
 lea rcx,[rsi+NIF_IF_LUID]
 lea rdx,[rdi+32]
 mov r8d,NIF_NAME_UNITS
 call ConvertInterfaceLuidToNameW
 test eax,eax
 jnz nif_interface_store
 xor ecx,ecx
nif_interface_name:
 cmp ecx,NIF_NAME_UNITS
 jae nif_interface_bad_data
 cmp WORD PTR [rdi+rcx*2+32],0
 je nif_interface_name_done
 inc ecx
 jmp nif_interface_name
nif_interface_name_done:
 mov DWORD PTR [rdi+4],ecx
 xor ecx,ecx
 mov rdx,QWORD PTR [rdi+24]
nif_interface_description:
 cmp ecx,NIF_DESCRIPTION_UNITS
 jae nif_interface_bad_data
 cmp WORD PTR [rdx+rcx*2],0
 je nif_interface_description_done
 inc ecx
 jmp nif_interface_description
nif_interface_description_done:
 mov DWORD PTR [rdi+8],ecx
 xor eax,eax
 jmp nif_interface_done
nif_interface_bad_data:
 mov eax,13
nif_interface_store:
 cmp DWORD PTR [rbx+48],0
 jne nif_interface_done
 mov DWORD PTR [rbx+48],eax
 jmp nif_interface_done
nif_interface_invalid:
 mov eax,87
nif_interface_done:
 add rsp,32
 pop rdi
 pop rsi
 pop rbx
 ret
boom_netif_snapshot_interface ENDP

; count(Owner64 RCX,LUID RDX,DWORD* R8) -> status. Original unicast DAD filter.
PUBLIC boom_netif_snapshot_address_count
boom_netif_snapshot_address_count PROC FRAME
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
 mov rsi,rdx
 mov rdi,r8
 call nif_owner_valid
 test eax,eax
 jz nif_count_invalid
 cmp DWORD PTR [rbx+8],2
 jne nif_count_invalid
 cmp DWORD PTR [rbx+12],1
 jne nif_count_invalid
 test rdi,rdi
 jz nif_count_invalid
 xor r12d,r12d
 mov rax,QWORD PTR [rbx+32]
 test rax,rax
 jz nif_count_invalid
 mov r9d,DWORD PTR [rax]
 lea r10,[rax+NIF_UNICAST_TABLE_ROWS]
 xor r11d,r11d
nif_count_unicast:
 cmp r11d,r9d
 jae nif_count_anycast_start
 cmp QWORD PTR [r10+NIF_UNICAST_LUID],rsi
 jne nif_count_unicast_next
 mov eax,DWORD PTR [r10+NIF_UNICAST_DAD]
 cmp eax,NIF_DAD_PREFERRED
 je nif_count_unicast_keep
 cmp eax,NIF_DAD_DEPRECATED
 jne nif_count_unicast_next
nif_count_unicast_keep:
 inc r12d
 js nif_count_overflow
nif_count_unicast_next:
 add r10,NIF_UNICAST_ROW_BYTES
 inc r11d
 jmp nif_count_unicast
nif_count_anycast_start:
 mov rax,QWORD PTR [rbx+40]
 test rax,rax
 jz nif_count_invalid
 mov r9d,DWORD PTR [rax]
 lea r10,[rax+NIF_ANYCAST_TABLE_ROWS]
 xor r11d,r11d
nif_count_anycast:
 cmp r11d,r9d
 jae nif_count_success
 cmp QWORD PTR [r10+NIF_ANYCAST_LUID],rsi
 jne nif_count_anycast_next
 inc r12d
 js nif_count_overflow
nif_count_anycast_next:
 add r10,NIF_ANYCAST_ROW_BYTES
 inc r11d
 jmp nif_count_anycast
nif_count_success:
 mov DWORD PTR [rdi],r12d
 xor eax,eax
 jmp nif_count_done
nif_count_overflow:
 mov eax,13
 cmp DWORD PTR [rbx+48],0
 jne nif_count_done
 mov DWORD PTR [rbx+48],eax
 jmp nif_count_done
nif_count_invalid:
 mov eax,87
nif_count_done:
 add rsp,40
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_netif_snapshot_address_count ENDP

; address(Owner64 RCX,LUID RDX,index R8D,AddressView32 R9) -> status.
; Reverse anycast followed by reverse accepted unicast matches original head-push.
; View: Windows family0,prefix4 (255 anycast),scope8,reserved12,raw IP bytes16[16].
PUBLIC boom_netif_snapshot_address
boom_netif_snapshot_address PROC FRAME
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
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov r12d,r8d
 mov rdi,r9
 call nif_owner_valid
 test eax,eax
 jz nif_address_invalid
 cmp DWORD PTR [rbx+8],2
 jne nif_address_invalid
 cmp DWORD PTR [rbx+12],1
 jne nif_address_invalid
 test rdi,rdi
 jz nif_address_invalid
 mov rax,QWORD PTR [rbx+40]
 test rax,rax
 jz nif_address_invalid
 mov r11d,DWORD PTR [rax]
 test r11d,r11d
 jz nif_address_unicast_start
 dec r11d
 mov r13d,1
nif_address_anycast:
 mov eax,r11d
 imul rax,rax,NIF_ANYCAST_ROW_BYTES
 mov r10,QWORD PTR [rbx+40]
 lea r10,[r10+rax+NIF_ANYCAST_TABLE_ROWS]
 cmp QWORD PTR [r10+NIF_ANYCAST_LUID],rsi
 jne nif_address_anycast_next
 test r12d,r12d
 jz nif_address_copy
 dec r12d
nif_address_anycast_next:
 dec r11d
 jns nif_address_anycast
nif_address_unicast_start:
 mov rax,QWORD PTR [rbx+32]
 test rax,rax
 jz nif_address_invalid
 mov r11d,DWORD PTR [rax]
 test r11d,r11d
 jz nif_address_not_found
 dec r11d
 xor r13d,r13d
nif_address_unicast:
 mov eax,r11d
 imul rax,rax,NIF_UNICAST_ROW_BYTES
 mov r10,QWORD PTR [rbx+32]
 lea r10,[r10+rax+NIF_UNICAST_TABLE_ROWS]
 cmp QWORD PTR [r10+NIF_UNICAST_LUID],rsi
 jne nif_address_unicast_next
 mov eax,DWORD PTR [r10+NIF_UNICAST_DAD]
 cmp eax,NIF_DAD_PREFERRED
 je nif_address_unicast_match
 cmp eax,NIF_DAD_DEPRECATED
 jne nif_address_unicast_next
nif_address_unicast_match:
 test r12d,r12d
 jz nif_address_copy
 dec r12d
nif_address_unicast_next:
 dec r11d
 jns nif_address_unicast
nif_address_not_found:
 mov eax,259
 jmp nif_address_done
nif_address_copy:
 xor eax,eax
 mov QWORD PTR [rdi],rax
 mov QWORD PTR [rdi+8],rax
 mov QWORD PTR [rdi+16],rax
 mov QWORD PTR [rdi+24],rax
 mov eax,255
 test r13d,r13d
 jnz nif_address_prefix
 movzx eax,BYTE PTR [r10+NIF_UNICAST_PREFIX]
nif_address_prefix:
 mov DWORD PTR [rdi+4],eax
 movzx eax,WORD PTR [r10]
 mov DWORD PTR [rdi],eax
 cmp eax,NIF_AF_INET
 je nif_address_ipv4
 cmp eax,NIF_AF_INET6
 jne nif_address_bad_data
 mov rax,QWORD PTR [r10+NIF_IPV6_ADDRESS]
 mov QWORD PTR [rdi+16],rax
 mov rax,QWORD PTR [r10+NIF_IPV6_ADDRESS+8]
 mov QWORD PTR [rdi+24],rax
 mov eax,DWORD PTR [r10+NIF_IPV6_SCOPE]
 mov DWORD PTR [rdi+8],eax
 xor eax,eax
 jmp nif_address_done
nif_address_ipv4:
 mov eax,DWORD PTR [r10+NIF_IPV4_ADDRESS]
 mov DWORD PTR [rdi+16],eax
 xor eax,eax
 jmp nif_address_done
nif_address_bad_data:
 mov eax,13
 cmp DWORD PTR [rbx+48],0
 jne nif_address_done
 mov DWORD PTR [rbx+48],eax
 jmp nif_address_done
nif_address_invalid:
 mov eax,87
nif_address_done:
 add rsp,32
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_netif_snapshot_address ENDP
