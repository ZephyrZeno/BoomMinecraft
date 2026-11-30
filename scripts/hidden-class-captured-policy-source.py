"""HDCP256/5 captured-instance policy, preserving the ABI1..4 delegate.

This source renderer defines no Java methods, Class identities or object layout.
Profile3 requires the source-owned application lookup, flags7 and NULL ClassData.
"""
import importlib.util
from pathlib import Path
import re


def _load():
    path = Path(__file__).with_name('hidden-class-policy-source.py')
    spec = importlib.util.spec_from_file_location('hidden_captured_policy_original', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


OLD = _load()
EXPORTS, DATA = OLD.EXPORTS, OLD.DATA


def _fragment(text, name):
    if not isinstance(text, str) or '\r' in text or re.search(r'^\s*END\s*$', text, re.M | re.I):
        raise ValueError('Complete ' + name + ' fragment required')
    if set(re.findall(r'^PUBLIC (\w+)', text, re.M)) != EXPORTS:
        raise ValueError('Exact ' + name + ' hidden-definition exports required')


def legacy_delegate(legacy3, policy4):
    """Keep every ABI1..4 instruction as an independently callable delegate."""
    _fragment(policy4, 'ABI4')
    original = OLD.legacy_delegate(legacy3) + '\n' + policy4
    renames = {name: 'hcl4_export_' + name.removeprefix('boom_hidden_class_') for name in EXPORTS}
    text = re.sub(r'\bhcd4_', 'hcl4_', original)
    for before, after in renames.items():
        text = re.sub(r'^PUBLIC ' + before + r'\n', '', text, flags=re.M)
        text = re.sub(r'\b' + before + r'\b', after, text)
        text = text.replace(after + ' PROC\n', after + ' PROC PRIVATE\n')
    inverse = text
    for before, after in renames.items():
        inverse = inverse.replace(after + ' PROC PRIVATE\n', 'PUBLIC ' + after + '\n' + after + ' PROC\n')
        inverse = re.sub(r'\b' + after + r'\b', before, inverse)
    inverse = re.sub(r'\bhcl4_', 'hcd4_', inverse)
    if inverse != original:
        raise ValueError('Complete ABI1..4 delegate source inverse changed')
    return text


def derive_kernel(policy4):
    """Derive the ABI5 front using explicit, single-match source edits only."""
    _fragment(policy4, 'ABI4')
    text = policy4.replace('hcd4_', 'hcd5_')

    def replace(before, after):
        nonlocal text
        if text.count(before) != 1:
            raise ValueError('Exact ABI4 source anchor required: ' + before[:90])
        text = text.replace(before, after, 1)

    replace('; HDCP256/4: explicit per-template source policy; no generated Java Code.',
            '; HDCP256/5: captured instance lambda policy; no generated Java Code.')
    replace('; RCX HDCP4,RDX Policy64 -> EAX1/0;', '; RCX HDCP5,RDX Policy64 -> EAX1/0;')
    replace(' cmp DWORD PTR [rdx],2\n jne hcd5_policy_no\n test DWORD PTR [rax+24],2',
            ' cmp DWORD PTR [rdx],2\n je hcd5_policy_app\n cmp DWORD PTR [rdx],3\n jne hcd5_policy_no\n'
            'hcd5_policy_app:\n test DWORD PTR [rax+24],2')
    replace(' cmp DWORD PTR [rdx+16],3\n jne hcd5_policy_no\n',
            ' cmp DWORD PTR [rdx],3\n je hcd5_policy_captured\n'
            ' cmp DWORD PTR [rdx+16],3\n jne hcd5_policy_no\n')
    replace(' mov eax,DWORD PTR [r8+108]\n cmp DWORD PTR [rdx+28],eax\n jne hcd5_policy_no\n'
            ' cmp QWORD PTR [rdx+32],0\n',
            ' mov eax,DWORD PTR [r8+108]\n cmp DWORD PTR [rdx+28],eax\n jne hcd5_policy_no\n'
            ' jmp hcd5_policy_app_storage\n'
            'hcd5_policy_captured:\n'
            ' cmp DWORD PTR [rdx+16],7\n jne hcd5_policy_no\n'
            ' cmp DWORD PTR [rdx+20],2\n jne hcd5_policy_no\n'
            ' cmp DWORD PTR [rdx+24],3\n jne hcd5_policy_no\n'
            ' cmp DWORD PTR [rdx+28],0\n jne hcd5_policy_no\n'
            'hcd5_policy_app_storage:\n cmp QWORD PTR [rdx+32],0\n')
    replace(' cmp DWORD PTR [rcx+4],4\n jne hcd5_pv_no\n',
            ' cmp DWORD PTR [rcx+4],5\n jne hcd5_pv_no\n')
    replace(' cmp DWORD PTR [r10],2\n jne hcd5_policy_name_ready\n',
            ' cmp DWORD PTR [r10],1\n je hcd5_policy_name_ready\n')
    replace(' cmp DWORD PTR [r10+24],2\n jne hcd5_typed_classdata\n',
            ' cmp DWORD PTR [r10+24],3\n je hcd5_null_classdata\n'
            ' cmp DWORD PTR [r10+24],2\n jne hcd5_typed_classdata\n')
    replace('hcd5_typed_classdata:\n test r14,r14\n',
            'hcd5_null_classdata:\n test r14,r14\n jnz hcd5_bytes_next_template\n jmp hcd5_input_ready\n'
            'hcd5_typed_classdata:\n test r14,r14\n')
    replace('; ABI1/2/3 remain the exact private original delegate.',
            '; ABI1/2/3/4 remain the exact private original delegate.')
    for name, register in (('open', 'rcx'), ('close', 'rcx'), ('define0', 'r8')):
        replace(' jne hcl3_' + name + '\n cmp DWORD PTR [' + register + '+4],4\n'
                ' je hcd5_' + name + '\n jmp hcl3_' + name + '\n',
                ' jne hcl4_export_' + name + '\n cmp DWORD PTR [' + register + '+4],5\n'
                ' je hcd5_' + name + '\n jmp hcl4_export_' + name + '\n')
    return text


def assembly(legacy3, policy4, policy5):
    _fragment(policy5, 'ABI5')
    if policy5 != derive_kernel(policy4):
        raise ValueError('ABI5 fragment differs from its bounded source derivation')
    body = legacy_delegate(legacy3, policy4) + '\n' + policy5
    local = set(re.findall(r'^(\w+) PROC', body, re.M))
    calls = set(re.findall(r'^\s*call (\w+)\s*$', body, re.M)) - local
    if calls & DATA:
        raise ValueError('Data symbol used as a callable target')
    return ('option casemap:none\n' + ''.join('EXTERN ' + name + ':PROC\n' for name in sorted(calls)) +
            ''.join('EXTERN ' + name + ':BYTE\n' for name in sorted(DATA)) + body + '\nEND\n')
