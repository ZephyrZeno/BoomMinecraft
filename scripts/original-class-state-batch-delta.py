"""Append original Class descriptors/static cells with one initializer-map edit.

All declaration bytes come from the cached compiler. The complete old source
is reconstructed by three inverse edits; no Class ID, old cell, old root index
or Java procedure is replaced. Batching avoids rescanning a large source map
for every admitted class.
"""
from pathlib import Path
import importlib.util
import re

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / filename)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


A = load('state_batch_delta_original_pins', 'original-source-delta.py')
B = load('state_batch_delta_cached_declarations', 'batch-source.py')
require = A.require


def cached_declarations(states, summary, pin):
    cache = B.Sources()
    descriptors = []
    groups = {}
    for state in states:
        cid = state['class_id']
        unit = state['assembly_unit']
        ref = summary['class_state']['units'][unit]['assembly']
        descriptor = cache.class_descriptor(pin(ref), cid)
        work = bool(state['dependencies'] or state['initializer'] is not None or any(f['constant'] is not None for f in state['fields']))
        require(descriptor.splitlines()[1] == ' QWORD '+('OFFSET boom_batch_initialize_'+str(cid) if work else '0'),
                'Original descriptor initialization ABI differs')
        descriptors.append(descriptor)
        groups.setdefault(0, set()).add('boom_batch_class_failure_root'+str(cid))
        for field in state['fields']:
            groups.setdefault(0 if field['reference'] else unit, set()).add('boom_s'+str(cid)+'_'+str(field['index']))
    declarations = {}
    inputs = []
    for unit, names in sorted(groups.items()):
        ref = summary['class_state']['units'][unit]['assembly']
        inputs.append(ref)
        wanted = set(names)
        with pin(ref).open(encoding='utf8') as stream:
            for line in stream:
                name = line.partition(' ')[0]
                if name not in wanted:
                    continue
                require(line == name+' QWORD ?\n' and name not in declarations, 'Exact unique original static/root QWORD required')
                declarations[name] = line
                wanted.remove(name)
                if not wanted:
                    break
        require(not wanted, 'Complete requested original static/root cells required')
    return ''.join(descriptors)+''.join(declarations[k] for k in sorted(declarations)), dict(
        verified=True, classes=len(states), cells=len(declarations), original_units=inputs,
        original_descriptor_and_static_declarations_only=True, initialization_code_not_synthesized=True)


def indexed_edit(text, at, before, after, label):
    require(before and text[at:at+len(before)] == before, 'Exact original indexed span: '+label)
    return text[:at]+after+text[at+len(before):], dict(offset=at, before=before, after=after, label=label)


def exact_edit(text, before, after, label):
    require(before and text.count(before) == 1, 'Unique original source span: '+label)
    return indexed_edit(text, text.index(before), before, after, label)


def restore(text, edits):
    for edit in reversed(edits):
        at = edit['offset']
        require(text[at:at+len(edit['after'])] == edit['after'], 'Complete inverse offset differs')
        text = text[:at]+edit['before']+text[at+len(edit['after']):]
    return text


def class_state_delta(physical, old, new, compiler_initialization_source, *, root_count, defined):
    original = physical
    added = A.source_difference(old, new)['new_Class_states']
    require(added and all(r['diagnostic'] is None for r in added), 'Nonempty original valid state delta required')
    known = set(defined)
    descriptors = {}
    source = compiler_initialization_source.encode()
    for match in B.CLASS_DATA.finditer(source):
        cid = int(match[1])
        require(cid not in descriptors, 'Duplicate cached original Class descriptor')
        descriptors[cid] = match[0].decode('utf8')
    cells = {}
    for match in re.finditer(r'(?m)^(boom_(?:s\d+_\d+|batch_class_failure_root\d+)) QWORD \?\n', compiler_initialization_source):
        require(match[1] not in cells, 'Duplicate cached original root/static cell')
        cells[match[1]] = match[0]
    anchor = 'boom_java_class_initialization_map LABEL QWORD\n'
    require(physical.count(anchor) == 1, 'Unique complete original initialization map required')
    at = physical.index(anchor)+len(anchor)
    match = re.match(r'(?: QWORD [^\n]+\n)+', physical[at:])
    require(match is not None, 'Contiguous complete initialization map required')
    before_map = match[0]
    map_rows = before_map.splitlines(keepends=True)
    descriptor_tail, roots, scalars, root_symbols, symbols = [], [], [], [], set()
    for state in added:
        cid = state['class_id']
        name = 'boom_class'+str(cid)
        require(name not in known and cid in descriptors, 'New Class must have one real descriptor and no old storage')
        descriptor = descriptors[cid]
        require(descriptor.startswith(name+' DWORD 0434C4153h,2,0,0\n') and
                'OFFSET boom_batch_class_failure_root'+str(cid) in descriptor, 'Original ClassDescriptor64 ABI required')
        work = bool(state['dependencies'] or state['initializer'] is not None or any(f['constant'] is not None for f in state['fields']))
        require(descriptor.splitlines()[1] == ' QWORD '+('OFFSET boom_batch_initialize_'+str(cid) if work else '0'),
                'Original initialization work must retain its real descriptor entry')
        require(0 <= cid < len(map_rows) and map_rows[cid] == ' QWORD 0,OFFSET boom_batch_initialize_'+str(cid)+'\n',
                'Only actually unselected original map rows may be admitted')
        map_rows[cid] = ' QWORD OFFSET '+name+',0\n'
        descriptor_tail.append('PUBLIC '+name+'\n'+descriptor)
        known.add(name);symbols.add(name)
        for field in state['fields']:
            label = 'boom_s'+str(cid)+'_'+str(field['index'])
            require(label not in known and label in cells, 'New original static cell must be unique and source-backed')
            (roots if field['reference'] else scalars).append('PUBLIC '+label+'\n'+cells[label])
            if field['reference']:
                root_symbols.append(label)
            known.add(label);symbols.add(label)
        label = 'boom_batch_class_failure_root'+str(cid)
        require(label not in known and label in cells, 'New original failure root must be unique and source-backed')
        roots.append('PUBLIC '+label+'\n'+cells[label]);root_symbols.append(label)
        known.add(label);symbols.add(label)
    edits = []
    physical, edit = indexed_edit(physical, at, before_map, ''.join(map_rows), 'original-initialization-map-batch')
    edits.append(edit)
    before = '.const\nboom_probe_static_root_count QWORD '+str(root_count)+'\n'
    after = ''.join(roots)+'.const\nboom_probe_static_root_count QWORD '+str(root_count+len(root_symbols))+'\n'
    physical, edit = exact_edit(physical, before, after, 'source-root-tail-and-counter');edits.append(edit)
    tail = '.data\nALIGN 8\n'+''.join(descriptor_tail)
    if scalars:
        tail += '.data?\nALIGN 8\n'+''.join(scalars)
    physical, edit = exact_edit(physical, 'END\n', tail+'\nEND\n', 'real-original-Class-and-static-storage');edits.append(edit)
    require(restore(physical, edits) == original, 'Whole original physical Source inverse required')
    return physical, dict(added_class_ids=[r['class_id'] for r in added],root_symbols=root_symbols,
        ordinary_roots_before=root_count,ordinary_roots_after=root_count+len(root_symbols),provided_data_symbols=sorted(symbols),
        edits=edits,complete_source_inverse=True,original_Field_Type_Method_namespace_changed=False,static_Unsafe_memory_enabled=False,
        complete_map_passes=1,original_root_prefix_preserved=True)
