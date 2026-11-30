"""Pure source renderer for full-type MethodHandle/LF invocation.

The source-bound MHFE/Site/CP metadata renderer is separate. This module adds
no Java declaration, cache, root bank, reflection permission or runtime flag.
"""
import re


def assembly(kernel, *, materialize_wrong_type=True):
    """Render the current runtime or explicitly replay its historical A stage.

    The default is the WMT-capable kernel. The false option only selects the
    imports of a supplied historical kernel; it cannot disable WMT code in the
    current kernel. All source text is supplied explicitly and preserved.
    """
    if (not isinstance(kernel,str) or '\r' in kernel or not kernel.endswith('\n') or
            re.search(r'^\s*END\s*$',kernel,re.M|re.I) or type(materialize_wrong_type)is not bool):
        raise ValueError('Complete LF kernel fragment and explicit boolean stage required')
    has_factory='mhx_materialize_wrong_type PROC PRIVATE FRAME' in kernel
    if has_factory != materialize_wrong_type or (has_factory and 'call mhx_materialize_wrong_type' not in kernel):
        raise ValueError('Kernel and WMT source stage differ')
    procedures={'boom_heap_contains','boom_object_check','boom_runtime_instanceof','boom_runtime_row',
        'boom_java_class_typeid','boom_mhn_method_owner_enter','boom_mhn_method_owner_leave',
        'boom_mhn_method_owner_find','boom_mhn_method_scratch_acquire','boom_mhn_method_scratch_set',
        'boom_mhn_method_scratch_release','boom_class_ensure32'}
    if materialize_wrong_type:
        procedures|={'boom_java_class_load','boom_typed_multi_new','boom_exception_set32'}
    return 'option casemap:none\n'+''.join('EXTERN '+name+':PROC\n' for name in sorted(procedures))+\
        'EXTERN boom_mhn_invoke_exact_pool:BYTE\n'+kernel+'\nEND\n'
