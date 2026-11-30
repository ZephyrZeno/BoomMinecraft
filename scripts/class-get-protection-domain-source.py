"""Facade-only original Class native provider; reuse the existing PD service.

No Java body, protection-domain object, lookup policy, pool, alias map or root
is created here. The enclosing graph binds the original class/method IDs and
the unchanged shared Class-PD service to its current source epoch.
"""
import re

POOL = 'boom_class_protection_domain_pool'
SERVICE = 'boom_class_protection_domain_service'


def validate_native(native):
    if (native['owner'],native['name'],native['descriptor'],native['access'],
            native['code_sha256'],native['operation']) != (
            'java/lang/Class','getProtectionDomain0','()Ljava/security/ProtectionDomain;',0x102,None,0):
        raise ValueError('Original private instance Class protection-domain native required')
    if any(type(native[key]) is not int or not 0 <= native[key] < 2**32 for key in ('method','class_id')):
        raise ValueError('Original numeric method/Class namespace required')
    if not re.fullmatch('[0-9a-f]{64}',native['class_sha256']):
        raise ValueError('Locked original Class digest required')
    return native


def project(class_row, original_Class, original_methods, *, class_domain_api):
    """Use the existing original-Class declaration verifier without relaxation."""
    return validate_native(class_domain_api.project(class_row,original_Class,original_methods))


def assembly(native, native_adapter):
    """Render only the standard traced native facade and its raw instance leaf."""
    validate_native(native)
    procs = {'boom_class_ensure32','boom_trace_enter','boom_trace_leave',SERVICE}
    data = {POOL,'boom_trace_pool','boom_class'+str(native['class_id']),
            'boom_trace_method'+str(native['method'])}
    text = 'OPTION CASEMAP:NONE\n'+''.join('EXTERN '+name+':'+
        ('PROC'if name in procs else'BYTE')+'\n'for name in sorted(procs|data))
    text += f"PUBLIC boom_m{native['method']}\nPUBLIC boom_m{native['method']}_native\n"
    return text+native_adapter(native['method'],native['class_id'],POOL,SERVICE,0)+'\nEND\n'
