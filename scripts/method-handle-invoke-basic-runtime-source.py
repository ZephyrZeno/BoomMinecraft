"""Pure renderers for the explicit invokeBasic intrinsic runtime extension.

The original owner ABI1 renderer/kernel remain available for historical and
standalone components. These functions opt into MHIO/MHIP ABI2 and kind6;
they do not create source MethodUIDs, Java Code, Frames or oop root spans.
"""
import re


def _fragment(value):
    if not isinstance(value,str) or '\r' in value or not value.endswith('\n'):
        raise ValueError('Complete LF-terminated ASM include required')
    if re.search(r'^\s*END\s*$',value,re.M|re.I):
        raise ValueError('An include cannot contain standalone END')
    return value


def owner_assembly(owner_kernel,legacy_signature_query,kind6_canonicalizer,*,inherited_renderer):
    """Render the same owner bank with explicit version2 metadata validation.

    inherited_renderer is the original method-handle-intrinsic-owner-source
    assembly function. The enclosing build pins it and all supplied fragments.
    No path discovery, metadata selection or tool execution occurs here.
    """
    owner_kernel=_fragment(owner_kernel)
    legacy_signature_query=_fragment(legacy_signature_query)
    kind6_canonicalizer=_fragment(kind6_canonicalizer)
    if ('cmp DWORD PTR [r13+4],2' not in owner_kernel or
        'cmp DWORD PTR [r13+144],6' not in owner_kernel or
        'boom_mhn_basic_signature_invoke_basic PROC FRAME' not in kind6_canonicalizer):
        raise ValueError('Explicit owner ABI2 and kind6 source required')
    return inherited_renderer(owner_kernel+'\n'+legacy_signature_query+'\n'+kind6_canonicalizer)


def resolver_assembly(resolver_kernel,dispatch_kernel):
    """Render metadata/VMInfo plus a generic adapter to the ordinary LF path."""
    body=_fragment(resolver_kernel)+'\n'+_fragment(dispatch_kernel)
    local=set(re.findall(r'^(\w+) PROC',body,re.M))
    procedures=set(re.findall(r'^\s*call (\w+)\s*$',body,re.M))-local
    data={'boom_mhn_method_pool','boom_mhn_intrinsic_owner','boom_mhn_intrinsic_owner_pool',
          'boom_mhn_invoke_basic_pool','boom_mhn_basic_signature_pool','boom_mhn_invoke_exact_pool'}
    if procedures & data:
        raise ValueError('Procedure/data import collision')
    return ('option casemap:none\n'+''.join('EXTERN '+name+':PROC\n'for name in sorted(procedures))+
            ''.join('EXTERN '+name+':BYTE\n'for name in sorted(data))+body+'\nEND\n')


def routing_assembly(previous):
    """Change only the two already provided MHN resolve/VMInfo handlers.

    Unknown requests still delegate to the retained ordinary virtual provider.
    This is source composition, not proof of the original Class/registration or
    actual linked provider ownership; the enclosing source/model pins those.
    """
    if not isinstance(previous,str) or ('\r' in previous and '\r\n' not in previous):
        raise ValueError('Original native routing source required')
    newline='\r\n' if '\r\n' in previous else '\n'
    if '\r' in previous.replace('\r\n',''):
        raise ValueError('Mixed/unsupported newlines')
    text=previous.replace('\r\n','\n')
    if ('MHRG_NATIVE_COUNT EQU 13\n' not in text or
        'boom_mhn_bindings_cells BYTE 312 DUP(?)\n' not in text):
        raise ValueError('Original thirteen-cell routing ABI required')
    pairs=(('boom_mhn_virtual_resolve_external','boom_mhn_invoke_basic_resolve_external'),
           ('boom_mhn_virtual_vm_info_external','boom_mhn_invoke_basic_vm_info_external'))
    result=text
    for before,after in pairs:
        if (text.count(before)!=2 or text.count('EXTERN '+before+':PROC\n')!=1 or after in text or
            text.count('OFFSET '+before+',OFFSET boom_trace_method')!=1):
            raise ValueError('Exact one import and one provided native handler required')
        result=result.replace(before,after)
    inverse=result
    for before,after in reversed(pairs):inverse=inverse.replace(after,before)
    if inverse!=text:
        raise ValueError('Exact complete routing source inverse differs')
    return result.replace('\n',newline)
