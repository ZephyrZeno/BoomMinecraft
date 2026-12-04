"""Pure member-table model for zero-capture Lambda records at an exact tail.

Constructors retain declared slots but use the separate constructor provider.
Factory/SAM reflection and raw targets retain the actual generated Code.
Effective nestmate metadata requires an explicit pinned JDK factory proof.
"""
import hashlib
import importlib.util
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


M = load('normal_batch_member_tables', 'derived-class-members-source.py')
V = load('normal_batch_member_Class_verifier', 'verify-normal-lambda-shared-cp-source.py')
R = load('normal_batch_member_reflection', 'normal-methods-source.py')
F = load('normal_batch_member_frames', 'verify-batch-frames.py')
require = M.require


def model(records, namespace, sources, type_ids, nestmate_proof):
    require('Ljava/lang/Object;' in type_ids and 'V' in type_ids, 'Explicit Object and void type bindings required')
    factory_sha = nestmate_proof.get('original_factory_Class_SHA256', '')
    require(records and nestmate_proof.get('verified') is True and nestmate_proof.get('NESTMATE') is True and
            nestmate_proof.get('STRONG') is True and isinstance(factory_sha, str) and
            re.fullmatch(r'[0-9a-f]{64}', factory_sha) is not None,
            'Explicit original factory nestmate/strong proof required')
    first_host = records[0]['contract']['host']['class_id']
    first = M.inspect_sources(sources, first_host)
    hosts = {first_host: first}
    require((first['type_capacity'], first['class_capacity'], first['method_capacity']) ==
            (namespace['old_type_capacity'], namespace['old_type_capacity'], namespace['old_method_capacity']),
            'Exact current member frontier')
    require([g['type_id'] for g in records] == list(range(first['type_capacity'], namespace['type_capacity'])) and
            [m['id'] for g in records for m in g['methods']] == list(range(first['method_capacity'], namespace['method_capacity'])),
            'Disjoint contiguous Class and method tail')
    _, interface_end, text = M._section(sources['MHRM'], 'mhmm_interface_holders LABEL DWORD\n',
                                       'ALIGN 8\nmhmm_class_method_ranges LABEL DWORD\n')
    holders = [int(value) for line in text.splitlines() for value in line[7:].split(',')]
    header = M._match(sources['MHRM'], r'^ DWORD ([0-9]+(?:,[0-9]+){15})\n QWORD OFFSET boom_class[0-9]+,OFFSET boom_t[0-9]+$')
    offsets = list(map(int, header[1].split(',')))
    require(offsets[12] == len(holders), 'Original interface-holder count')
    classes, normal, targets, members, nests, interfaces = [], [], [], [], [], []
    for index, record in enumerate(records):
        require(not record['contract']['captures'], 'Zero-capture generated Class required')
        blob = Path(record['class_file']['path']).read_bytes()
        require(hashlib.sha256(blob).hexdigest() == record['class_file']['digest']['sha256'], 'Exact generated Class')
        V.semantics(blob, record['contract'], record)
        raw = V.I.Source(blob)
        owner, access, attrs = R.original_methods(blob)
        _, frames = F.original_methods(blob)
        plan, cid = record['contract'], record['type_id']
        require((owner, access) == (raw.name, raw.access) and raw.attrs == [] and raw.fields == [] and
                len(raw.methods) == len(record['methods']) == len(attrs) == len(frames) == 3,
                'Independent generated declarations; no invented nesting attributes')
        host = plan['host']['class_id']
        if host not in hosts:
            hosts[host] = M.inspect_sources(sources, host)
        base = hosts[host]
        require(all(base[k] == first[k] for k in ('type_capacity', 'class_capacity', 'method_capacity', 'normal_method_rows', 'MHCT_rows')),
                'Every host uses the exact same current catalogue')
        row = list(base['host_ClassRows64'])
        require(row[2] == record['class_mirror']['loader'] and row[5] in (0, 1) and
                raw.name.rpartition('/')[0] == plan['host']['name'].rpartition('/')[0], 'Actual host loader/package/effective nest')
        nest = row[4]
        row[:8] = [type_ids['Ljava/lang/Object;'], raw.access, record['class_mirror']['loader'], row[3], nest, 1, len(holders) + index, 1]
        row[8:] = [len(raw.name.rpartition('/')[0].encode('utf-16-le')) // 2, 1, 0, 0]
        classes.append(dict(type_id=cid, ClassRows64=row, first_method_uid=record['methods'][0]['id'], declared_method_count=3))
        interfaces.append(plan['interface']['class_id'])
        nests.append(dict(type_id=cid, lookup_host=host, effective_nest=nest, original_host_ClassRows64=base['host_ClassRows64']))
        for slot, (method, allocated, attributes, frame) in enumerate(zip(raw.methods, record['methods'], attrs, frames)):
            code = raw.code(method)['bytes']
            require((method['name'], method['descriptor'], method['access']) ==
                    (allocated['name'], allocated['descriptor'], allocated['access']) and len(code) == allocated['code_length'] and
                    hashlib.sha256(code).hexdigest() == allocated['code_sha256'] and 'Ljdk/internal/reflect/CallerSensitive;' not in frame['annotations'],
                    'Exact generated slot/Code and no new CallerSensitive authority')
            args, result = R.descriptor_types(method['descriptor'])
            require(set(args + [result]) <= set(type_ids), 'All descriptor types explicitly bound')
            members.append(dict(type_id=cid, declared_slot=slot, name=method['name'], descriptor=method['descriptor'], access=method['access'], Code_SHA256=allocated['code_sha256']))
            if slot == 0:
                require(method['name'] == '<init>', 'Constructor remains outside NMTH/MHCT')
                continue
            normal.append(dict(ordinal=first['normal_method_rows'] + len(normal), owner=cid, slot=slot, modifiers=method['access'],
                name=method['name'], parameters=[type_ids[d] for d in args], return_type=type_ids[result],
                exceptions=[type_ids['L' + name + ';'] for name in attributes['exceptions']], unavailable=False,
                **{key: attributes[key] for key in ('signature', 'annotations', 'parameter_annotations', 'annotation_default', 'type_annotations')}))
            targets.append(dict(UID=allocated['id'], holder=cid, modifiers=method['access'], state=1, entry='boom_m' + str(allocated['id']), pending=None))
    return dict(schema='ordinary_Lambda_batch_member_Source_v1', baseline=first, members=members, ClassRows64=classes,
        NMTH_rows=normal, MHCT_rows=targets, new_type_capacity=namespace['type_capacity'], new_class_capacity=namespace['type_capacity'],
        new_method_capacity=namespace['method_capacity'], captured_interface_holders=interfaces, normal_interface_holders=interfaces,
        original_interface_holder_count=len(holders), interface_header_span=[header.start(1), header.end(1)], interface_header_values=offsets,
        interface_directory_end=interface_end, nest_facts=nests, nestmate_proof=nestmate_proof,
        constructors_excluded_from_NMTH_and_MHCT=True, required_new_compiled_raw_entries=[r['entry'] for r in targets])
