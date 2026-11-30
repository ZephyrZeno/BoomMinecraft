"""Compose a read-only intrinsic signature query and compiler call seam.

The original complete owner assembly is an explicit caller-verified input. Its
old kernel, owner storage, source imports, public functions and normal roots are
preserved. These renderers do not initialize a cache or execute managed code.
"""
import re


def require(value, message):
    if not value:
        raise ValueError(message)


def fragment(source, export):
    require(isinstance(source, str) and '\r' not in source and source.endswith('\n') and
            not re.search(r'^\s*END\s*$', source, re.M | re.I), 'Complete LF native fragment required')
    require(re.findall(r'^PUBLIC (\w+)\s*$', source, re.M) == [export], 'Exact native fragment export required')
    require(len(re.findall(r'^'+re.escape(export)+r' PROC FRAME$', source, re.M)) == 1,
            'One explicit framed native entry required')
    return source


def append_owner_signature(original_assembly, query_kernel):
    """Preserve the complete old source prefix, appending only the query body.

    The caller independently proves this original owner has the named private
    validators and the original MHIO ABI. An arbitrary source text's syntax is
    not proof of its provenance, machine contract, or root ownership.
    """
    export = 'boom_mhn_intrinsic_owner_find_signature'
    require(isinstance(original_assembly, str) and original_assembly.startswith('option casemap:none\n') and
            '\r' not in original_assembly and original_assembly.endswith('\nEND\n') and
            len(re.findall(r'^END$', original_assembly, re.M)) == 1, 'Complete original owner module required')
    require(not re.search(r'\b'+export+r'\b', original_assembly), 'Owner query already present')
    require('PUBLIC boom_mhn_intrinsic_owner\n' in original_assembly and
            'PUBLIC boom_mhn_intrinsic_records\n' in original_assembly, 'Explicit original MHIO owner module required')
    fragment(query_kernel, export)
    return original_assembly[:-4] + query_kernel + '\nEND\n'


def bridge_assembly(kernel):
    fragment(kernel, 'boom_mhn_intrinsic_signature_invoke')
    procs = {'boom_mhn_intrinsic_owner_enter', 'boom_mhn_intrinsic_owner_leave',
             'boom_mhn_intrinsic_owner_find_signature'}
    return ('option casemap:none\n'+''.join('EXTERN '+name+':PROC\n' for name in sorted(procs))+
            'EXTERN boom_mhn_intrinsic_owner:BYTE\n'+kernel+'\nEND\n')
