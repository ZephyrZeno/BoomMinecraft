; Match a counted UTF-16 query from the local OSHI paths. The caller checks
; WQL, the COM apartment, flags and service ownership before entering.
; RCX is a BSTR and EDX is SysStringLen. Return EAX = 1 only on an exact match.
jqx_match_query PROC PRIVATE
 test rcx,rcx
 jz jqx_no_match
 cmp edx,LENGTHOF jqx_query - 1
 je jqx_choose_processor
 cmp edx,jqx_physical_units
 je jqx_choose_physical
 cmp edx,jqx_legacy_units
 jne jqx_no_match
 lea r8,jqx_legacy
 jmp jqx_compare_text
jqx_choose_processor:
 lea r8,jqx_query
 jmp jqx_compare_text
jqx_choose_physical:
 lea r8,jqx_physical
jqx_compare_text:
 xor r9d,r9d
jqx_compare_unit:
 movzx eax,WORD PTR [r8+r9*2]
 cmp ax,WORD PTR [rcx+r9*2]
 jne jqx_no_match
 inc r9d
 cmp r9d,edx
 jb jqx_compare_unit
 mov eax,1
 ret
jqx_no_match:
 xor eax,eax
 ret
jqx_match_query ENDP
