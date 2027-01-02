; WinNTFileSystem paths (Context32, argv, WFQ40, operation).
; The existing query provider owns the published File.path field and String factory.
.code
PUBLIC boom_windows_file_list
boom_windows_file_list PROC
 mov r10d,7
 jmp wfl_path
boom_windows_file_list ENDP

IFDEF WFL_ENABLE_CREATE
PUBLIC boom_windows_file_create_directory
boom_windows_file_create_directory PROC
 mov r10d,8
 jmp wfl_path
boom_windows_file_create_directory ENDP
ENDIF

IFDEF WFL_ENABLE_EXCLUSIVE
PUBLIC boom_windows_file_create_exclusive
boom_windows_file_create_exclusive PROC
 mov r10d,9
 jmp wfl_path
boom_windows_file_create_exclusive ENDP
ENDIF

IFDEF WFL_ENABLE_DELETE
EXTERN AcquireSRWLockExclusive:PROC
EXTERN ReleaseSRWLockExclusive:PROC
.data?
ALIGN 8
wfl_delete_lock QWORD ?
.code
PUBLIC boom_windows_file_delete
boom_windows_file_delete PROC
 mov r10d,10
 jmp wfl_path
boom_windows_file_delete ENDP
ENDIF

wfl_path PROC PRIVATE FRAME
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
 push r14
 .pushreg r14
 push r15
 .pushreg r15
 sub rsp,64
 .allocstack 64
 .endprolog
 mov rbx,rcx
 mov rsi,r8
 mov r12,rdx
 xor edi,edi
 xor r13d,r13d
 test rbx,rbx
 jz wfl_return
 cmp DWORD PTR [rbx],0
 jne wfl_return
 cmp r9d,r10d
 jne wfl_bad
 mov DWORD PTR [rsp+40],r10d
 test rsi,rsi
 jz wfl_bad
 cmp DWORD PTR [rsi],059514657h
 jne wfl_bad
 cmp DWORD PTR [rsi+4],1
 jne wfl_bad
 lea rax,boom_heap_ptr
 cmp QWORD PTR [rsi+8],rax
 jne wfl_bad
 cmp QWORD PTR [rsi+32],0
 je wfl_bad
 test r12,r12
 jz wfl_bad
 mov rdx,QWORD PTR [r12]
 test rdx,rdx
 jz wfl_null
 mov rcx,QWORD PTR [boom_heap_ptr]
 call boom_heap_contains
 test eax,eax
 jz wfl_bad
 mov rcx,QWORD PTR [r12]
 lea rdx,WFQ_FS_LAYOUT
 mov r8,rbx
 call boom_object_check
 test rax,rax
 jz wfl_return
IFDEF WFL_ENABLE_EXCLUSIVE
 ; createFileExclusively0 takes a String directly.
 cmp DWORD PTR [rsp+40],9
 jne wfl_from_file
 mov r15,QWORD PTR [r12+8]
 jmp wfl_string
wfl_from_file:
ENDIF
 ; initIDs publishes a checked field record. Subclasses use the inherited field map.
 mov rcx,QWORD PTR [rsi+16]
 test rcx,rcx
 jz wfl_bad
 cmp DWORD PTR [rcx],053464E57h
 jne wfl_bad
 cmp DWORD PTR [rcx+4],1
 jne wfl_bad
 cmp DWORD PTR [rcx+8],2
 jne wfl_bad
 mov rdx,QWORD PTR [rcx+32]
 test rdx,rdx
 jz wfl_bad
 cmp rdx,QWORD PTR [rcx+24]
 jne wfl_bad
 lea rax,WFQ_FILE_LAYOUT
 cmp QWORD PTR [rdx],rax
 jne wfl_bad
 cmp DWORD PTR [rdx+8],WFQ_PATH_OFFSET
 jne wfl_bad
 cmp DWORD PTR [rdx+12],WFQ_PATH_INDEX
 jne wfl_bad
 cmp DWORD PTR [rdx+16],WFQ_FILE_CLASS
 jne wfl_bad
 cmp DWORD PTR [rdx+20],8
 jne wfl_bad
 lea rax,WFL_PATH_MAP
 cmp QWORD PTR [rsi+24],rax
 jne wfl_bad
 mov r15,QWORD PTR [r12+8]
 test r15,r15
 jz wfl_null
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,r15
 call boom_heap_contains
 test eax,eax
 jz wfl_bad
 mov rcx,r15
 mov rdx,rbx
 call WFL_PATH_MAP
 test rax,rax
 jz wfl_return
 mov r15,QWORD PTR [rax]
wfl_string:
 test r15,r15
 jz wfl_null
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,r15
 call boom_heap_contains
 test eax,eax
 jz wfl_bad
 mov rcx,r15
 lea rdx,WFQ_STRING_LAYOUT
 mov r8,rbx
 call boom_object_check
 test rax,rax
 jz wfl_return
 mov QWORD PTR [rsp+32],r15
 mov rcx,rbx
 lea rdx,[rsp+32]
 call WFQ_LENGTH
 cmp DWORD PTR [rbx],0
 jne wfl_return
 test eax,eax
 js wfl_bad
 mov r15d,eax
 mov rcx,rbx
 lea rdx,[rsp+32]
 call WFQ_CHARS
 cmp DWORD PTR [rbx],0
 jne wfl_return
 mov r12,rax
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,r12
 call boom_heap_contains
 test eax,eax
 jz wfl_bad
 cmp QWORD PTR [r12-8],261
 jne wfl_bad
 cmp DWORD PTR [r12-20],0
 jne wfl_bad
 lea rax,[r15+r15]
 cmp QWORD PTR [r12-16],rax
 jne wfl_bad
 ; Leave room for the search suffix on both the raw and extended path.
 call GetProcessHeap
 test rax,rax
 jz wfl_oom
 mov r14,rax
 mov rcx,rax
 xor edx,edx
 lea r8,[r15*2+65664]
 call HeapAlloc
 test rax,rax
 jz wfl_oom
 mov rdi,rax
 xor edx,edx
wfl_copy:
 cmp edx,r15d
 jae wfl_copied
 mov ax,WORD PTR [r12+rdx*2]
 test ax,ax
 jnz wfl_copy_unit
 ; Never change the filesystem using a truncated path.
 cmp DWORD PTR [rsp+40],7
 jne wfl_release
 jmp wfl_copied
wfl_copy_unit:
 mov WORD PTR [rdi+rdx*2],ax
 inc edx
 jmp wfl_copy
wfl_copied:
 mov WORD PTR [rdi+rdx*2],0
 mov rcx,rdi
 lea r8,[rdi+r15*2+32]
 call wfq_nt_path
IFDEF WFL_ENABLE_DELETE
 cmp DWORD PTR [rsp+40],10
 jne wfl_keep
 ; Match WinNTFileSystem.delete0. An attribute change can fail on a
 ; directory that Windows still permits us to remove. Query it either way.
 mov r12,rax
 cmp WORD PTR [r12],0
 je wfl_release
 ; Overlapping DeleteFileW calls may both report success for the same
 ; name. Serialize just the native attribute and removal sequence. Keep
 ; Java calls, path allocation and the other file operations outside.
 lea rcx,wfl_delete_lock
 call AcquireSRWLockExclusive
 mov rcx,r12
 mov edx,80h
 call SetFileAttributesW
 mov rcx,r12
 call GetFileAttributesW
 cmp eax,-1
 je wfl_delete_unlock
 mov rcx,r12
 test eax,10h
 jnz wfl_rmdir
 call DeleteFileW
 jmp wfl_deleted
wfl_rmdir:
 call RemoveDirectoryW
wfl_deleted:
 test eax,eax
 setnz r13b
wfl_delete_unlock:
 lea rcx,wfl_delete_lock
 call ReleaseSRWLockExclusive
 jmp wfl_release
wfl_keep:
ENDIF
IFDEF WFL_ENABLE_EXCLUSIVE
 cmp DWORD PTR [rsp+40],9
 jne wfl_from_object
 mov rcx,rbx
 mov rdx,rsi
 mov r8,rax
 call wfx_create
 mov r13,rax
 jmp wfl_release
wfl_from_object:
ENDIF
IFDEF WFL_ENABLE_CREATE
 cmp DWORD PTR [rsp+40],8
 jne wfl_list
 ; One request, no parent creation or preflight. Only the winning caller
 ; gets true when several workers request the same directory.
 mov rcx,rax
 xor edx,edx
 call CreateDirectoryW
 test eax,eax
 setnz r13b
 jmp wfl_release
wfl_list:
ENDIF
 mov rcx,rbx
 mov rdx,QWORD PTR [rsi+32]
 mov r8,rax
 call wfl_enumerate
 mov r13,rax
wfl_release:
 mov rcx,r14
 xor edx,edx
 mov r8,rdi
 call HeapFree
 test eax,eax
 jnz wfl_return
 cmp DWORD PTR [rbx],0
 jne wfl_zero
 mov DWORD PTR [rbx],20
 jmp wfl_zero
wfl_bad:
 mov DWORD PTR [rbx],7
 jmp wfl_zero
wfl_null:
 mov DWORD PTR [rbx],4
 jmp wfl_zero
wfl_oom:
 mov DWORD PTR [rbx],3
wfl_zero:
 xor r13d,r13d
wfl_return:
 mov rax,r13
 add rsp,64
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
wfl_path ENDP

; Allocate an exact typed String[] and copy the initialized prefix.
; RCX = Context32, EDX = capacity, R8 = previous array, R9D = used length.
wfl_resize PROC PRIVATE FRAME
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
 mov rsi,r8
 mov edi,r9d
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov r8d,edx
 shl rdx,3
 lea r9,WFL_ARRAY_TYPE
 call boom_heap_alloc
 test rax,rax
 jz wfl_resize_oom
 mov ecx,edi
 mov rdi,rax
 rep movsq
 jmp wfl_resize_done
wfl_resize_oom:
 mov DWORD PTR [rbx],3
wfl_resize_done:
 add rsp,48
 pop rdi
 pop rsi
 pop rbx
 ret
wfl_resize ENDP

; RCX = Context32, RDX = String factory, R8 = writable NUL-terminated UTF-16.
; The runtime collects only at quiescence. Arrays and strings stay in the Java heap.
wfl_enumerate PROC PRIVATE FRAME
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
 push r14
 .pushreg r14
 push r15
 .pushreg r15
 sub rsp,640
 .allocstack 640
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov rdi,r8
 mov rcx,rdi
 call GetFileAttributesW
 cmp eax,-1
 je wfl_scan_nil
 test eax,10h
 jz wfl_scan_nil
 xor ecx,ecx
wfl_end:
 cmp WORD PTR [rdi+rcx*2],0
 je wfl_trim
 inc ecx
 jmp wfl_end
wfl_trim:
 test ecx,ecx
 jz wfl_scan_nil
 cmp WORD PTR [rdi+rcx*2-2],32
 jne wfl_suffix
 dec ecx
 jmp wfl_trim
wfl_suffix:
 cmp ecx,1
 jne wfl_drive
 cmp WORD PTR [rdi],92
 je wfl_star
 jmp wfl_slash
wfl_drive:
 cmp WORD PTR [rdi+2],58
 jne wfl_slash
 cmp ecx,2
 je wfl_star
 cmp ecx,3
 jne wfl_slash
 cmp WORD PTR [rdi+4],92
 je wfl_star
wfl_slash:
 mov WORD PTR [rdi+rcx*2],92
 inc ecx
wfl_star:
 mov DWORD PTR [rdi+rcx*2],42
 mov rcx,rdi
 lea rdx,[rsp+48]
 call FindFirstFileW
 cmp rax,-1
 je wfl_open_failed
 mov r15,rax
 xor r12d,r12d
 mov r13d,16
 mov rcx,rbx
 mov edx,r13d
 xor r8d,r8d
 xor r9d,r9d
 call wfl_resize
 test rax,rax
 jz wfl_abort
 mov r14,rax
wfl_name:
 ; WIN32_FIND_DATAW.cFileName starts at byte 44 and holds 260 UTF-16 units.
 lea r8,[rsp+92]
 cmp WORD PTR [r8],46
 jne wfl_measure
 cmp WORD PTR [r8+2],0
 je wfl_next
 cmp DWORD PTR [r8+2],46
 je wfl_next
wfl_measure:
 xor r9d,r9d
wfl_units:
 cmp r9d,260
 jae wfl_abort
 cmp WORD PTR [r8+r9*2],0
 je wfl_make_string
 inc r9d
 jmp wfl_units
wfl_make_string:
 test r9d,r9d
 jz wfl_abort
 mov rcx,rbx
 mov rdx,rsi
 call boom_java_property_copy
 test rax,rax
 jz wfl_abort
 mov rdi,rax
 cmp r12d,r13d
 jb wfl_store
 cmp r13d,40000000h
 jae wfl_capacity_limit
 add r13d,r13d
 mov rcx,rbx
 mov edx,r13d
 mov r8,r14
 mov r9d,r12d
 call wfl_resize
 test rax,rax
 jz wfl_abort
 mov r14,rax
wfl_store:
 mov QWORD PTR [r14+r12*8],rdi
 inc r12d
wfl_next:
 mov rcx,r15
 lea rdx,[rsp+48]
 call FindNextFileW
 test eax,eax
 jnz wfl_name
 call GetLastError
 cmp eax,18
 jne wfl_abort
 mov rcx,r15
 call FindClose
 test eax,eax
 jz wfl_close_failed
 mov rax,r14
 cmp r12d,r13d
 je wfl_scan_done
 mov rcx,rbx
 mov edx,r12d
 mov r8,r14
 mov r9d,r12d
 call wfl_resize
 jmp wfl_scan_done
wfl_open_failed:
 call GetLastError
 cmp eax,2
 jne wfl_scan_nil
 mov rcx,rbx
 xor edx,edx
 xor r8d,r8d
 xor r9d,r9d
 call wfl_resize
 jmp wfl_scan_done
wfl_capacity_limit:
 mov DWORD PTR [rbx],3
wfl_abort:
 mov rcx,r15
 call FindClose
 test eax,eax
 jnz wfl_scan_nil
wfl_close_failed:
 cmp DWORD PTR [rbx],0
 jne wfl_scan_nil
 mov DWORD PTR [rbx],20
wfl_scan_nil:
 xor eax,eax
wfl_scan_done:
 add rsp,640
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
wfl_enumerate ENDP
