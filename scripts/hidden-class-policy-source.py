"""ASM-only per-template hidden-definition policy front door (HDCP256/4).

The legacy ABI3 fragment is retained as a privately renamed delegate. This
renderer creates no Class, namespace, pool, roots or Java method body.
"""
import re

EXPORTS = {'boom_hidden_class_open', 'boom_hidden_class_close', 'boom_hidden_class_define0'}
DATA = {'boom_hidden_class_pool', 'boom_hidden_class_bank', 'boom_hidden_class_records', 'boom_hidden_class_slots'}


def legacy_delegate(kernel):
    if not isinstance(kernel, str) or '\r' in kernel or re.search(r'^\s*END\s*$', kernel, re.M | re.I):
        raise ValueError('Complete original ABI3 fragment required')
    if set(re.findall(r'^PUBLIC (\w+)', kernel, re.M)) != EXPORTS:
        raise ValueError('Exact original hidden-definition exports required')
    renames = {name: 'hcl3_'+name.removeprefix('boom_hidden_class_') for name in EXPORTS}
    text = re.sub(r'\bhcd_', 'hcl3_', kernel)
    for before, after in renames.items():
        text = re.sub(r'^PUBLIC '+before+r'\n', '', text, flags=re.M)
        text = re.sub(r'\b'+before+r'\b', after, text)
        text = text.replace(after+' PROC FRAME', after+' PROC PRIVATE FRAME')
    inverse = text
    for before, after in renames.items():
        inverse = inverse.replace(after+' PROC PRIVATE FRAME', 'PUBLIC '+after+'\n'+after+' PROC FRAME')
        inverse = re.sub(r'\b'+after+r'\b', before, inverse)
    inverse = re.sub(r'\bhcl3_', 'hcd_', inverse)
    if inverse != kernel:
        raise ValueError('Legacy delegate source inverse changed')
    return text


def assembly(legacy_kernel, policy_kernel):
    if not isinstance(policy_kernel, str) or '\r' in policy_kernel or re.search(r'^\s*END\s*$', policy_kernel, re.M | re.I):
        raise ValueError('Complete ABI4 fragment required')
    if set(re.findall(r'^PUBLIC (\w+)', policy_kernel, re.M)) != EXPORTS:
        raise ValueError('Exact ABI4 hidden-definition exports required')
    body = legacy_delegate(legacy_kernel)+'\n'+policy_kernel
    local = set(re.findall(r'^(\w+) PROC', body, re.M))
    calls = set(re.findall(r'^\s*call (\w+)\s*$', body, re.M))-local
    if calls & DATA:
        raise ValueError('Data symbol used as a callable target')
    return ('option casemap:none\n'+''.join('EXTERN '+name+':PROC\n' for name in sorted(calls))+
        ''.join('EXTERN '+name+':BYTE\n' for name in sorted(DATA))+body+'\nEND\n')
