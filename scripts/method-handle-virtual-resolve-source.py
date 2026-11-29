"""Compose ordinary virtual MemberName ASM and its exact prior routing seam.

The MHVR source directory and normal-heap interner are independent components.
This pure source renderer does not select Java, invent Code for abstract
declarations, modify old Frames/roots, assemble, or claim game acceptance.
"""
from pathlib import Path
import re

ROOT=Path(__file__).resolve().parents[1]
SERVICE=ROOT/'native/providers/mhn_virtual_resolve.asm.inc'
LOOKUP=ROOT/'native/providers/mhn_static_method_lookup.asm.inc'


def require(condition,message):
    if not condition:
        raise ValueError(message)


def render_runtime(service=None,lookup=None):
    service=SERVICE.read_text(encoding='utf8') if service is None else service
    lookup=LOOKUP.read_text(encoding='utf8') if lookup is None else lookup
    for fragment in (service,lookup):
        require(isinstance(fragment,str) and fragment.endswith('\n') and '\r' not in fragment and
                not re.search(r'^\s*END\s*$',fragment,re.M|re.I),'Complete LF ASM fragment required')
    text=service+'\n'+lookup
    private=set(re.findall(r'^(\w+) PROC',text,re.M))
    calls=set(re.findall(r'^\s*call (\w+)\s*$',text,re.M))-private
    data={'boom_mhn_method_pool','boom_heap_ptr','boom_mhn_virtual_pool'}
    require(not calls&data,'Procedure/data import collision')
    return ('option casemap:none\n'+''.join('EXTERN '+s+':PROC\n'for s in sorted(calls))+
            ''.join('EXTERN '+s+':BYTE\n'for s in sorted(data))+text+'\nEND\n')


def routing_assembly(previous):
    """Replace only the two real resolve/VMInfo handler symbols in MHRG13."""
    require('MHRG_NATIVE_COUNT EQU 13\n' in previous and
            'boom_mhn_bindings_cells BYTE 312 DUP(?)\n' in previous,'Original 13 native bindings required')
    names={47023:('boom_mhn_intrinsic_resolve_external','boom_mhn_virtual_resolve_external'),
           47027:('boom_mhn_intrinsic_vm_info_external','boom_mhn_virtual_vm_info_external')}
    result=previous
    for uid,(before,after)in names.items():
        require(re.search(r'^ DWORD '+str(uid)+r',4966,\d+,1\n QWORD OFFSET boom_m'+str(uid)+
                          r'_native,OFFSET '+before+r',OFFSET boom_trace_method'+str(uid)+r'$',previous,re.M),
                'Original native binding identity differs')
        require(len(re.findall(r'\b'+before+r'\b',previous))==2 and after not in previous,
                'Unexpected previous handler uses')
        result=re.sub(r'\b'+before+r'\b',after,result)
    return result
