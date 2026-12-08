"""Normal original native frames for Array.getLength/get, not Java execution.

The caller must qualify every declaration against locked java.base Array bytes,
bind original wrapper valueOf entries in primitive TYPE order and provide the
current heap/RTYP metadata. This source renderer grants no runtime admission.
"""
import importlib.util
from pathlib import Path
import re

POOL = 'boom_provider_reflection_array_read_pool'
SERVICE = 'boom_provider_reflection_array_read'
OWNER = 'java/lang/reflect/Array'
SIGNATURES = [('getLength', '(Ljava/lang/Object;)I'),
              ('get', '(Ljava/lang/Object;I)Ljava/lang/Object;')]
BOXES = list(zip(('Boolean','Byte','Character','Short','Integer','Long','Float','Double'),'ZBCSIJFD'))


def boxing_pool(boxes):
    """Render eight source-qualified original Java entries in TYPE order.

    This validates declaration facts only. The caller must bind each fact to
    locked original bytes and actual source/COFF ownership before integration.
    """
    if len(boxes) != 8 or len({row['method'] for row in boxes}) != 8:
        raise ValueError('Eight distinct original Java boxing methods required')
    rows = sorted(boxes, key=lambda row: row['kind'])
    for kind, (row, (name, primitive)) in enumerate(zip(rows, BOXES)):
        if (row['kind'] != kind or row['owner'] != 'java/lang/' + name
                or row['name'] != 'valueOf'
                or row['descriptor'] != '(' + primitive + ')Ljava/lang/' + name + ';'
                or row['access'] & 0x50f != 9
                or not isinstance(row['Code_sha256'], str)
                or re.fullmatch('[0-9a-f]{64}', row['Code_sha256']) is None
                or row['symbol'] != 'boom_m' + str(row['method'])):
            raise ValueError('Original wrapper valueOf declaration or primitive order differs')
    text = 'option casemap:none\nEXTERN boom_heap_ptr:QWORD\nEXTERN boom_runtime_type_map:BYTE\n'
    text += ''.join('EXTERN ' + row['symbol'] + ':PROC\n' for row in rows)
    text += '.const\nALIGN 8\nPUBLIC ' + POOL + '\n' + POOL + ' DWORD 052524152h,1\n'
    text += ' QWORD OFFSET boom_heap_ptr,OFFSET boom_runtime_type_map,OFFSET boom_provider_reflection_array_box_entries\n DWORD 8,0\n QWORD 0\nboom_provider_reflection_array_box_entries LABEL QWORD\n'
    text += ''.join(' QWORD OFFSET ' + row['symbol'] + '\n' for row in rows)
    return text + 'END\n'


def normal_frames(methods):
    if len(methods) != 2 or len({row['method'] for row in methods}) != 2:
        raise ValueError('Two distinct original Array read natives required')
    rows = sorted(methods, key=lambda row: row['operation'])
    for operation, (row, signature) in enumerate(zip(rows, SIGNATURES)):
        if (row['operation'] != operation or row['owner'] != OWNER
                or (row['name'], row['descriptor']) != signature or row['access'] != 0x109
                or row['code_sha256'] is not None or row['symbol'] != 'boom_m' + str(row['method'])):
            raise ValueError('Original Array read native declaration differs')
    if len({row['class_id'] for row in rows}) != 1:
        raise ValueError('Array read natives require the same original declaring Class')
    spec = importlib.util.spec_from_file_location('reflection_array_read_frames',
        Path(__file__).with_name('verify-batch-frames.py'))
    frames = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(frames)
    data = {POOL, 'boom_trace_pool'} | {'boom_class' + str(row['class_id']) for row in rows}
    data |= {'boom_trace_method' + str(row['method']) for row in rows}
    procs = {'boom_class_ensure32', 'boom_trace_enter', 'boom_trace_leave', SERVICE}
    text = 'option casemap:none\n' + ''.join('EXTERN ' + name + ':BYTE\n' for name in sorted(data))
    text += ''.join('EXTERN ' + name + ':PROC\n' for name in sorted(procs))
    for row in rows:
        symbol = row['symbol']
        body = frames.native_adapter(row['method'], row['class_id'], POOL, SERVICE, row['operation'])
        guard = f' cmp DWORD PTR [rcx],0\n jne {symbol}_zero\n'
        if body.count(guard) != 2:
            raise ValueError('Original native frame Context guard changed')
        body = body.replace(guard, guard + f' cmp QWORD PTR [rcx+16],0\n jne {symbol}_zero\n', 1)
        text += f'PUBLIC {symbol}\nPUBLIC {symbol}_native\n' + body
    return text + 'END\n'
