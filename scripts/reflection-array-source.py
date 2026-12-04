"""Normal reflection Array allocation facades, with caller-owned Context32+24.

Callers qualify these native declarations against the locked original Class.
The native leaves call RARP48/2; the ordinary class-init/depth/shadow-frame
protocol is shared with the other original native adapters.
"""
import importlib.util
from pathlib import Path

POOL = 'boom_provider_reflection_array_pool'
SERVICE = 'boom_provider_reflection_array_allocate'
OWNER = 'java/lang/reflect/Array'


def normal_frames(methods):
    expected = [('newArray', '(Ljava/lang/Class;I)Ljava/lang/Object;'),
                ('multiNewArray', '(Ljava/lang/Class;[I)Ljava/lang/Object;')]
    if len(methods) != 2 or len({row['method'] for row in methods}) != 2:
        raise ValueError('Exactly two distinct original reflection Array natives required')
    rows = sorted(methods, key=lambda row: row['operation'])
    for operation, (row, signature) in enumerate(zip(rows, expected)):
        if (row['operation'] != operation or row['owner'] != OWNER or
                (row['name'], row['descriptor']) != signature or row['access'] != 0x10a or
                row['code_sha256'] is not None or row['symbol'] != 'boom_m'+str(row['method'])):
            raise ValueError('Original reflection Array allocation declaration differs')
    if len({row['class_id'] for row in rows}) != 1:
        raise ValueError('Reflection Array natives must have the same declaring Class')
    spec = importlib.util.spec_from_file_location(
        'reflection_array_normal_frames', Path(__file__).with_name('verify-batch-frames.py'))
    frames = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(frames)
    data = {POOL, 'boom_trace_pool'} | {'boom_class'+str(r['class_id']) for r in rows}
    data |= {'boom_trace_method'+str(r['method']) for r in rows}
    procs = {'boom_class_ensure32', 'boom_trace_enter', 'boom_trace_leave', SERVICE}
    text = 'option casemap:none\n'+''.join('EXTERN '+s+':BYTE\n' for s in sorted(data))
    text += ''.join('EXTERN '+s+':PROC\n' for s in sorted(procs))
    for row in rows:
        symbol = row['symbol']
        body = frames.native_adapter(row['method'], row['class_id'], POOL, SERVICE, row['operation'])
        before = f' cmp DWORD PTR [rcx],0\n jne {symbol}_zero\n'
        if body.count(before) != 2:
            raise ValueError('Shared native entry Context guard changed')
        body = body.replace(before, before+f' cmp QWORD PTR [rcx+16],0\n jne {symbol}_zero\n', 1)
        text += f'PUBLIC {symbol}\nPUBLIC {symbol}_native\n'+body
    return text+'END\n'
