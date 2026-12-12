"""Source-bound post-return reports for named classes and bootstrap Lookup.

A registry append changes the stride for *every* nonbootstrap loader. Rebuild
each old observer from its previous definition rows before changing it. Never
read an old slot using the new stride or treat a mirror as a committed entry.
"""
from pathlib import Path
import importlib.util
import re


def load(name):
    spec = importlib.util.spec_from_file_location('lookup_'+name, Path(__file__).with_name(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


T = load('named_application_definition_entry')
D = load('named_application_definition_report')
need = T.need
FIRST = 'boom_named_structure_observe'
FIRST_IDS = [116048, 5222, 4761, 4770]


def render(definition, spec):
    directory = {r['class_id']: r for r in definition['rows']}
    first = [directory[cid] for cid in FIRST_IDS]
    ids, symbol = spec['class_ids'], spec['symbol']
    rows = [directory[cid] for cid in ids]
    if symbol == FIRST:
        need(list(ids) == FIRST_IDS and spec['report_name'] == 'named-structure-definition.bin' and
             all(r['defining_loader'] == 0 for r in rows), 'Exact initial bootstrap report required')
        text = T.B.assembly(rows)
    else:
        text = T.assembly(first, rows, name_capacity=definition['name_capacity'], class_ids=ids,
                          observer_name=symbol, report_name=spec['report_name'])
    for i, row in enumerate(rows):
        index = row['defining_loader']*definition['name_capacity']+row['name_id']
        for base, stride, suffix, offset in [('r10', 4, '', 88), ('r11', 32, '+20', 92)]:
            pair = (f' mov eax,DWORD PTR [{base}+{index}*{stride}{suffix}]\n'
                    f' mov DWORD PTR [rbx+{offset+8*i}],eax\n')
            need(text.count(pair) == 1, 'Report must read the exact current loader/name cell')
    return text


def rebind(old, new, spec, previous):
    need(old['name_capacity'] < new['name_capacity'] and old['type_capacity'] < new['type_capacity'] and
         old['Source_epoch'] != new['Source_epoch'], 'A fresh expanded definition directory is required')
    need(render(old, spec) == previous, 'Previous observer must replay exactly')
    source = render(new, spec)
    stripped = lambda text: re.sub(r'\[(r10|r11)\+\d+\*(4|32)(\+20)?\]', r'[\1+slot*\2\3]', text)
    need(stripped(previous) == stripped(source), 'Only the loader-major slot indices may change')
    return source


def lookup_spec(definition, class_id):
    directory = {r['class_id']: r for r in definition['rows']}
    target = directory[class_id]
    host = directory[target['lookup_type_id']]
    parent = directory[host['parent']]
    need(target['policy'] == 8 and target['dependencies'] == [host['class_id']] and
         host['policy'] == parent['policy'] == 5 and
         host['name'] == 'java/lang/invoke/BoundMethodHandle' and
         parent['name'] == 'java/lang/invoke/MethodHandle' and
         target['name'].startswith(host['name']+'$Species_'), 'Original method handle hierarchy required')
    interface, = [directory[i] for i in parent['dependencies'] if directory[i]['name'] == 'java/lang/constant/Constable']
    need(interface['policy'] == 2, 'Original bootstrap Constable interface required')
    ids = [row['class_id'] for row in (target, host, parent, interface)]
    symbol = f'boom_named_lookup_{class_id}_observe'
    return dict(role=f'lookup-named-class-observer-{class_id}', class_ids=ids, symbol=symbol,
                report_name=f'named-lookup-{class_id}.bin')


def decode(raw, specs, lookup, definition):
    ids = {s['report_name']: s['class_ids'] for s in specs}
    need(len(ids) == len(specs) and lookup['report_name'] not in ids, 'Unique observer reports required')
    common = dict(source_epoch=definition['Source_epoch'], type_capacity=definition['type_capacity'],
                  name_capacity=definition['name_capacity'])
    prior = D.decode_cohort({name: raw[name] for name in ids}, class_ids=ids, **common)
    current = D.decode(raw[lookup['report_name']], class_ids=lookup['class_ids'], **common)
    sample = next(iter(prior.values()))
    need(current['original_Context'] == sample['original_Context'] and
         current['original_Main_return'] == sample['original_Main_return'], 'All reports must preserve the same result')
    if current['generated_Class_committed']:
        need(all(r['definition_phase'] == 2 for r in current['rows']) and
             all(current['generated_Class_mirror'] != r['generated_Class_mirror'] for r in prior.values()),
             'Lookup publication requires independent parent entries and a distinct mirror')
    return prior, current
