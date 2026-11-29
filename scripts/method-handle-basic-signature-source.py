"""Pure native basic-signature kernel/readonly-pool source renderers.

No Class decoding, target lookup, executable intrinsic admission or cache is
performed here. Callers supply the separately verified immutable type model.
"""
import hashlib
import re


PRIMITIVES = 'ZBCSIJFDV'


def require(value, message):
    if not value:
        raise ValueError(message)


def assembly(kernel):
    """Wrap a kernel fragment without changing one byte of its body."""
    require(isinstance(kernel, str) and '\r' not in kernel and kernel.endswith('\n'),
            'Complete LF kernel source required')
    require(not re.search(r'^\s*END\s*$', kernel, re.M | re.I), 'Standalone END in fragment')
    return 'option casemap:none\n'+kernel+'\nEND\n'


def pool_assembly(model, sorts, *, pool_symbol='boom_mhn_basic_signature_pool',
                  sort_symbol='boom_mhn_basic_signature_type_sorts'):
    """Render BSPC128 and dense sorts; source evidence is a caller obligation.

    The pool renderer never extends an unprovided type tail to references.
    Its output is source only until independently assembled/checked.
    """
    require(model.get('schema') == 'BSPC128_original_type_sorts_v1', 'Unknown source type model')
    require(type(sorts) is bytes and len(sorts) == model['type_capacity'] and
            0 < len(sorts) < 2**32, 'Exact bounded type-sort byte vector required')
    require(hashlib.sha256(sorts).hexdigest() == model['type_sort_table']['digest']['sha256'] and
            len(sorts) == model['type_sort_table']['digest']['size'], 'Type-sort artifact differs')
    require(0 < model['source_epoch'] < 2**64 and 0 < model['namespace_token'] < 2**64,
            'Explicit source epoch/fixed namespace required')
    require(model['maximum_parameter_slots'] == 255 and all(s <= 10 for s in sorts), 'Unknown sort or slot bound')
    require(all(re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*', s) for s in (pool_symbol, sort_symbol)) and
            pool_symbol != sort_symbol, 'Distinct assembler symbols required')
    c = model['canonical_type_ids']
    ref_ids = [c[s] for s in ('Object', 'MemberName', 'NativeEntryPoint')]
    primitive_ids = [c[s] for s in PRIMITIVES]
    require(len(set(ref_ids+primitive_ids)) == 12 and
            all(type(i) is int and 0 <= i < len(sorts) for i in ref_ids+primitive_ids),
            'Canonical type IDs differ')
    require(all(sorts[i] == 1 for i in ref_ids) and
            all(sorts[i] == n+2 for n, i in enumerate(primitive_ids)), 'Canonical type sorts differ')
    require(all(s == 1 or s == 0 or i == primitive_ids[s-2] for i, s in enumerate(sorts)),
            'Primitive sort has a noncanonical ID alias')
    lines = ['option casemap:none', '.const', 'ALIGN 8', 'PUBLIC '+pool_symbol,
             pool_symbol+' DWORD 043505342h,1,128,'+str(len(sorts)),
             ' QWORD 0'+format(model['source_epoch'], 'x')+'h,0'+format(model['namespace_token'], 'x')+'h',
             ' QWORD OFFSET '+sort_symbol,
             ' DWORD '+','.join(str(n) for n in [len(sorts), 255, *ref_ids, *primitive_ids]),
             ' QWORD 0,0,0,0', sort_symbol+' LABEL BYTE']
    lines.extend(' BYTE '+','.join(str(n) for n in sorts[at:at+32]) for at in range(0, len(sorts), 32))
    return '\n'.join(lines)+'\nEND\n'
