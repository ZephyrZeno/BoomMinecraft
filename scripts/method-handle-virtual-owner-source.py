"""Pure source renderer for independent ordinary virtual RMN admission.

The caller supplies the complete verified kernel and separately source-proves
MHVR128, NMTH144 and the immutable Class/loader/module namespace. This renderer
does not project that directory, authorize Java lookup or supply receiver dispatch.
"""
import re


def assembly(kernel):
    """Render one self-contained MASM unit without changing kernel bytes."""
    if (not isinstance(kernel, str) or not kernel.startswith('.code\n') or
            not kernel.endswith('\n') or '\r' in kernel or
            re.search(r'^\s*END\s*$', kernel, re.M | re.I)):
        raise ValueError('Complete LF .code kernel fragment without END required')
    procedures = {'AcquireSRWLockExclusive', 'ReleaseSRWLockExclusive',
                  'boom_heap_contains', 'boom_object_check', 'boom_java_class_typeid'}
    data = {'boom_mhn_method_owner', 'boom_mhn_method_records',
            'boom_mhn_resolved_method_roots', 'boom_mhn_method_owner_pool',
            'boom_mhn_method_pool', 'boom_mhn_virtual_pool', 'boom_mhn_virtual_rows',
            'boom_mhn_virtual_selectors', 'boom_mhn_basic_signature_pool'}
    return ('option casemap:none\n' +
            ''.join('EXTERN ' + name + ':PROC\n' for name in sorted(procedures)) +
            ''.join('EXTERN ' + name + ':BYTE\n' for name in sorted(data)) +
            kernel + '\nEND\n')
