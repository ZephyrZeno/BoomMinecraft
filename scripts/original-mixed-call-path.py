"""Check original virtual and interface calls together with their static helpers."""
import importlib.util
from pathlib import Path
import struct


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BATCH = _load('original-entry-call-batch')
CALLS = _load('original-dispatch-callers-linked')
require = CALLS.require


def qualify(sources, previous, selected, batch, methods, *, retained_dispatch=None):
    """Replay every invocation from the source, keeping all PCs for shared adapters."""
    require(batch['verified'] and not batch['deferred_UIDs'] and not batch['dispatch_rows_pruned']
            and not previous['dispatch_rows_pruned'] and not selected['dispatch_rows_pruned'],
            'Incomplete source batch')
    roots = {r['UID']: r for r in batch['original_method_roots']}
    require(roots and len(roots) == len(batch['original_method_roots']) == len(methods)
            and roots.keys() == {m['UID'] for m in methods}, 'Different caller inventory')
    edges = {(r['caller'], r['PC']): r for r in batch['calls']}
    require(len(edges) == len(batch['calls']), 'Repeated invocation position')
    direct = []
    for method in methods:
        uid = method['UID']
        root = roots[uid]
        cls = sources.classes[root['ClassID']]
        caller, raw, code = BATCH._method(sources, cls, cls['method_ids'].index(uid),
                                         previous['selected_methods'])
        require(code and not caller['already_selected_Code']
                and root == dict(caller, loader=cls['origin']['loader'], owner=cls['name'])
                and code['bytes'] == bytes.fromhex(method['Code_hex']),
                'Different source method')
        for op in BATCH.IR.stream(code['bytes']):
            opcode = op['opcode']
            if not 182 <= opcode <= 186:
                continue
            pc = op['pc']
            edge, target = BATCH._resolve(sources, previous['selected_methods'], caller, raw, op)
            require(edges.pop((uid, pc), None) == dict(edge, caller=uid),
                    'Source call differs from planned invocation')
            if opcode in (182, 185):
                require(edge['kind'] in ('virtual-dispatch', 'interface-dispatch',
                                         'inherited-or-special-resolution'),
                        'Unexpected dispatch kind')
                continue
            require(opcode == 184 and edge['kind'] == 'original-code' and target
                    and edge['target'] in roots, 'Expected a static helper in this batch')
            owner, slot = target
            helper, _, body = BATCH._method(sources, owner, slot, selected['selected_methods'])
            require(body and helper['already_selected_Code'] and helper['access'] & 8
                    and not helper['access'] & 0x20 and not helper['name'].startswith('<')
                    and helper['UID'] == edge['target'] and not edge['member']['interface']
                    and pc in method['emitted_PCs'] and op['next'] in method['emitted_PCs'],
                    'Static helper differs from emitted call')
            direct.append(dict(caller=uid, PC=pc, end_PC=op['next'], target=helper['UID'],
                               owner=owner['id'], label='boom_m' + str(helper['UID'])))
    require(not edges, 'Invocation absent from original code')
    virtual = CALLS.qualify(methods, selected, batch['calls'], sources=sources,
                            retained_dispatch=retained_dispatch)
    require(direct and virtual and len(direct) + len(virtual) == len(batch['calls']),
            'Incomplete mixed call path')
    return sorted(direct + virtual, key=lambda row: (row['caller'], row['PC']))


def static_entry(image, symbols, frames, row):
    """Check Win64 class initialization, failure exit and the actual helper body call."""
    name = 'boom_m' + str(row['target'])
    require(name == row['label'], 'Wrong helper entry')
    start, body = symbols[name], symbols[name + '_body']
    owner, ensure = symbols['boom_class' + str(row['owner'])], symbols['boom_class_ensure32']
    require(min(start, body, owner, ensure) > 0 and start != body and body in frames,
            'Expected a translated static method')

    code = bytearray.fromhex('48 83 ec 48 48 89 4c 24 30 48 89 54 24 38')

    def relative(prefix, target):
        code.extend(bytes.fromhex(prefix))
        code.extend(struct.pack('<i', target - start - len(code) - 4))

    relative('48 8d 0d', owner)
    relative('48 8b 54 24 30 e8', ensure)
    # If class initialization fails, return zero with the pending exception intact.
    code.extend(bytes.fromhex('85 c0 74 04 33 c0 eb 0f 48 8b 4c 24 30 48 8b 54 24 38'))
    relative('e8', body)
    code.extend(bytes.fromhex('48 83 c4 48 c3'))
    require(frames.get(start) == start + len(code)
            and image.virtual_section(start, len(code))['flags'] & 0xa0000000 == 0x20000000
            and image.at(start, len(code)) == code, 'Static helper initialization differs')
    return dict(entry=start, body=body, owner=owner, ensure=ensure)
