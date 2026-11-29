option casemap:none
.data
PUBLIC boom_heap_ptr
boom_heap_ptr QWORD 0
PUBLIC fixture_legacy_resolve_count
fixture_legacy_resolve_count DWORD 0
PUBLIC fixture_legacy_info_count
fixture_legacy_info_count DWORD 0
.code
PUBLIC boom_mhn_intrinsic_resolve_external
boom_mhn_intrinsic_resolve_external PROC
 inc DWORD PTR [fixture_legacy_resolve_count]
 mov eax,05720h
 ret
boom_mhn_intrinsic_resolve_external ENDP
PUBLIC boom_mhn_intrinsic_vm_info_external
boom_mhn_intrinsic_vm_info_external PROC
 inc DWORD PTR [fixture_legacy_info_count]
 mov eax,05721h
 ret
boom_mhn_intrinsic_vm_info_external ENDP
PUBLIC fixture_member_view
; Controlled Java asSpecial/asNormalOriginal fixture: clone uses the same RMN.
fixture_member_view PROC
 mov rax,QWORD PTR [rdx]
 mov ecx,DWORD PTR [rdx+8]
 mov DWORD PTR [rax+40],ecx
 ret
fixture_member_view ENDP
END
