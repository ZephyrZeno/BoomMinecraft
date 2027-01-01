; One immutable java.home/lib/modules mapping per VM. Only the primordial
; startup/shutdown path calls these procedures. The bridge owns per-buffer
; leases, and the job retains a separate lease until all Java users have left.
.data?
ALIGN 8
client_jimage_owner BYTE 128 DUP(?)
client_jimage_job QWORD 8 DUP(?)
client_jimage_state DWORD ?
.data
ALIGN 8
PUBLIC boom_provider_jimage_native_map_pool
boom_provider_jimage_native_map_pool DWORD 050414D4Ah,1
 QWORD 9 DUP(0)
.code
boom_client_jimage_open PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 mov eax,2
 cmp client_jimage_state,0
 jne cji_open_return
 ; Start once before the first Java call, independent of library load time.
 call boom_management_start
 test eax,eax
 jnz cji_open_return
 lea rcx,client_jimage_owner
 mov edx,128
 mov r8d,1
 call boom_jimage_owner_init
 test eax,eax
 jnz cji_open_return
 mov client_jimage_state,1
 lea rax,client_jimage_owner
 mov QWORD PTR [client_jimage_job],rax
 lea rax,client_jimage_key
 mov QWORD PTR [client_jimage_job+8],rax
 mov QWORD PTR [client_jimage_job+16],CLIENT_JIMAGE_UNITS
 mov QWORD PTR [client_jimage_job+56],CLIENT_JIMAGE_BYTES
 lea rcx,client_jimage_job
 call boom_jimage_owner_open
 test eax,eax
 jnz cji_open_return
 mov client_jimage_state,2
 lea rcx,boom_provider_jimage_native_map_pool
 lea rdx,client_jimage_owner
 call boom_jimage_native_map_open
 test eax,eax
 jnz cji_open_return
 mov client_jimage_state,3
 lea rcx,boom_provider_jimage_native_map_pool
 call boom_jimage_native_map_ready
cji_open_return:
 add rsp,40
 ret
boom_client_jimage_open ENDP

; Also reached on partial startup failure. Do not unmap a view when the
; library callback, the native buffer directory or an owner lease is live.
boom_client_jimage_close PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 cmp client_jimage_state,3
 jb cji_release
 ; Only the owner reaches here, after draining its trace, joining all
 ; Java workers and destroying the registry. A terminal unresolved call
 ; inside a Java upcall never returns to the map service's epilogue.
 ; Retire exactly those calls represented by this owner's saved frames.
 ; Keep every node and lease for the ordinary checked close path.
 cmp DWORD PTR [boom_provider_jimage_native_map_pool+28],0
 je cji_check_pin
 test rcx,rcx
 jz cji_busy
 xor eax,eax
 mov edx,128
cji_scan:
 cmp DWORD PTR [rcx+12],1
 jne cji_retire
 cmp DWORD PTR [rcx],CLIENT_JIMAGE_MAP_ID
 jne cji_next
 inc eax
cji_next:
 add rcx,16
 dec edx
 jnz cji_scan
cji_retire:
 test eax,eax
 jz cji_busy
 xor edx,edx
 lock cmpxchg DWORD PTR [boom_provider_jimage_native_map_pool+28],edx
 jne cji_busy
cji_check_pin:
 ; Release the extension before management and jimage. Each module owns
 ; one OS image pin, even when multiple descriptors share the same HMODULE.
 lea rcx,[boom_jimage_library_module+64*(CLIENT_MODULE_COUNT-1)]
cji_module:
 cmp DWORD PTR [rcx+28],3
 je cji_busy
 cmp QWORD PTR [rcx+16],0
 je cji_previous
 mov QWORD PTR [rsp+32],rcx
 call lib_close_module
 test eax,eax
 jnz cji_close_return
 mov rcx,QWORD PTR [rsp+32]
 mov DWORD PTR [rcx+28],0
cji_previous:
 lea rax,boom_jimage_library_module
 sub rcx,64
 cmp rcx,rax
 jae cji_module
 mov eax,2
 cmp QWORD PTR [boom_native_library_pins],0
 jne cji_close_return
 lea rcx,boom_provider_jimage_native_map_pool
 call boom_jimage_native_map_close
 test eax,eax
 jnz cji_close_return
 mov client_jimage_state,2
cji_release:
 cmp client_jimage_state,2
 jb cji_owner
 ; Release jobs contain only an owner and its existing token.
 mov QWORD PTR [client_jimage_job+8],0
 mov QWORD PTR [client_jimage_job+16],0
 mov QWORD PTR [client_jimage_job+56],0
 lea rcx,client_jimage_job
 call boom_jimage_owner_release
 test eax,eax
 jnz cji_close_return
 mov client_jimage_state,1
cji_owner:
 xor eax,eax
 cmp client_jimage_state,0
 je cji_close_return
 lea rcx,client_jimage_owner
 call boom_jimage_owner_close
 test eax,eax
 jnz cji_close_return
 mov client_jimage_state,0
 jmp cji_close_return
cji_busy:
 mov eax,2
cji_close_return:
 add rsp,40
 ret
boom_client_jimage_close ENDP
