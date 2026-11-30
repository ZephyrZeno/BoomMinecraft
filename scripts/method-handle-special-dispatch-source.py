"""Render typed Static/Special intrinsic dispatch with explicit immutable bindings.

No assembler, owner initialization, source selection or execution is performed.
"""
from pathlib import Path
import re

ROOT=Path(__file__).resolve().parents[1]
SHAPE=ROOT/'native/kernels/mhn_intrinsic_dispatch_shape_v2.asm.inc'
KERNEL=ROOT/'native/kernels/mhn_intrinsic_dispatch_v2.asm.inc'
DEFAULT_SYMBOLS=dict(signature_pool='boom_mhn_basic_signature_pool',method_pool='boom_mhn_method_pool',
    ordinary_owner='boom_mhn_method_owner',intrinsic_owner='boom_mhn_intrinsic_owner',
    call_targets='boom_mhn_call_target_pool',constructor_invoke='boom_provider_constructor_invoke_pool',virtual_source='boom_mhn_virtual_pool')
PROCS={'boom_mhn_intrinsic_owner_enter','boom_mhn_intrinsic_owner_leave','boom_mhn_intrinsic_owner_validate_record',
    'boom_mhn_intrinsic_owner_find','boom_mhn_method_owner_enter','boom_mhn_method_owner_leave',
    'boom_mhn_method_owner_find','boom_mhn_method_scratch_acquire','boom_mhn_method_scratch_set',
    'boom_mhn_method_scratch_release','boom_heap_contains','boom_object_check','boom_java_class_typeid',
    'boom_mhn_basic_signature','boom_class_ensure32','boom_runtime_instanceof','boom_mhn_virtual_source_query'}
EXPORTS={'boom_mhn_intrinsic_dispatch_pool','boom_mhn_intrinsic_dispatch_shape',
    'boom_mhn_intrinsic_dispatch_static','boom_mhn_intrinsic_dispatch_special','boom_mhn_intrinsic_invoke'}


def render_pool(symbols=None):
    symbols=dict(DEFAULT_SYMBOLS if symbols is None else symbols)
    if set(symbols)!=set(DEFAULT_SYMBOLS) or any(not isinstance(v,str) or not re.fullmatch(r'[A-Za-z_]\w*',v) for v in symbols.values()):
        raise ValueError('Exact typed immutable symbol bindings required')
    text='.const\nALIGN 8\nPUBLIC boom_mhn_intrinsic_dispatch_pool\n'
    text+='boom_mhn_intrinsic_dispatch_pool DWORD 05044494Dh,2,128,32\n'
    text+=' QWORD '+','.join('OFFSET '+symbols[k] for k in DEFAULT_SYMBOLS)+'\n'
    return text+' QWORD 7 DUP(0)\n'


def render(symbols=None):
    symbols=dict(DEFAULT_SYMBOLS if symbols is None else symbols)
    return ('option casemap:none\n'+''.join('EXTERN '+p+':PROC\n' for p in sorted(PROCS))+
        ''.join('EXTERN '+p+':BYTE\n' for p in sorted(set(symbols.values())))+
        render_pool(symbols)+SHAPE.read_text(encoding='utf-8')+'\n'+
        KERNEL.read_text(encoding='utf-8')+'\nEND\n')


def main():
    import argparse
    import json
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True,help='Fresh MASM source path; never assemble or execute')
    parser.add_argument('--symbols-json',type=Path,help='Exact seven symbolic bindings; defaults to normal production symbols')
    args=parser.parse_args()
    symbols=None if args.symbols_json is None else json.loads(args.symbols_json.read_bytes())
    with args.output.open('x',encoding='utf-8',newline='\n') as stream:
        stream.write(render(symbols))

if __name__=='__main__':main()
