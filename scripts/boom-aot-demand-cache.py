"""Resume verified, unlinked BoomAOT methods after another occurrence of the same physical stop."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
import shutil
from pathlib import Path


spec = spec_from_file_location('demand_objects', Path(__file__).with_name('original-server-batch.py'))
B = module_from_spec(spec)
spec.loader.exec_module(B)
REPLAY = B._load('original-entry-replay')
require, read, checked = B.require, B.read, B.checked


def method_origin(build):
    """Peel off classless Record adapters only when every original method slot is preserved."""
    current = build
    while 'record_audit' in current:
        audit = read(current['record_audit'])
        previous = read(current['previous_build'])
        record = read(audit['record'])
        bank, unit = record['retirement'], record['unit']
        require(audit['verified'] and not any(audit[k] for k in B.FLAGS) and record['verified']
                and audit['parent'] == record['parent'] == current['previous_build']
                and current['translation'] == previous['translation'] and current['runtime'] == previous['runtime']
                and current['guard_plan'] == audit['guards'] and current['guard_sites'] == previous['guard_sites']
                and current['verified'] and current['linked'] and current['inputs_before_after_equal']
                and current['development_only'] and not current['full_game_ready']
                and 'callback_audit' not in current and 'demand_audit' not in current and 'ordinary_audit' not in current
                and bank['role'] == B.BANKS.ORDINARY_BANK and unit['role'] == 'record-methods'
                and unit['exports'] == bank['removed_exports'] == sorted(record['evidence']['diagnostics'])
                and previous['objects'].count(bank['previous']) == 1, 'Wrong Record method predecessor')
        expected = previous['objects'].copy()
        expected[expected.index(bank['previous'])] = bank['object']
        expected.insert(-1, unit['object'])
        require(expected == current['objects'], 'Record adapter changed a method directory')
        current = previous
    require(current is build or 'demand_audit' in current, 'Missing original method generation')
    return current


def previous_feedback(build):
    key = 'record_audit' if 'record_audit' in build else 'demand_audit'
    return read(build[key])['feedback']


def identity(build, fields, change, inputs, inventory):
    kinds = [key for key in ('demand', 'callback', 'record', 'ordinary') if key + '_audit' in build]
    require(len(kinds) == 1, 'Ambiguous replay generation')
    kind, = kinds
    return dict(schema=1, diagnostic=list(fields), bank=change['object']['digest'],
                executable=build['EXE']['digest'], runtime=build['runtime']['digest'],
                link_map=build['current_link_map']['digest'], inputs=[ref['digest'] for ref in inputs],
                inventory=inventory['digest'], **{kind: build[kind + '_audit']['digest']})


def directory(key):
    digest = sha256(json.dumps(key, separators=(',', ':'), sort_keys=True).encode()).hexdigest()
    return B.PAIR.ROOT / 'boom-aot' / 'method-replay' / digest


def local(ref):
    path = B.PROVIDER.cache_path(ref['path'], B.PAIR.ROOT)
    require(path == Path(ref['path']) and path == checked(ref), 'Method cache belongs to a different location')
    return path


def group(record):
    """Keep only immutable original compiler inputs/outputs and object pairs. Never save provider decisions."""
    return dict(artifacts=record['artifacts'], units=record['units'] if 'units' in record else record['paired']['units'])


def groups(first, expansion, classes):
    yield group(first)
    refs = expansion['batches'].copy()
    if classes and classes.get('prefetch'):
        refs.append(classes['prefetch'])
    for ref in refs:
        batch = read(ref)
        require(not any(batch[k] for k in B.FLAGS), 'Installed object in method cache')
        if batch.get('units'):
            yield group(batch)


def restore(record, sources, inputs, inventory):
    refs = record['artifacts']
    paths = [local(ref) for ref in refs]
    request, stdout, stderr, child, report, *assemblies = paths
    rows = read(refs[0])
    tool, _, _, _, ir = inputs
    invocation = read(refs[3])
    argv = invocation['argv']
    require(invocation['CreateNoWindow'] and argv[0] == tool['path'] and argv[5:10] ==
            ['--ir', str(Path(ir['path']).parent), '--stream', '--output', str(report.parent.parent)]
            and request.parent.name == report.parent.name and request.parent == stdout.parent
            and report.name == 'report.json' and report.parent.parent.parent == child.parent,
            'Different method compiler or request group')
    proof = read(refs[4])
    require(proof['input_fingerprint'] == inventory['input_fingerprint']
            and proof['ir_identity'] == inventory['ir_identity'], 'Different method replay input')
    for result in proof['methods']:
        if result['assembly']:
            require(Path(result['assembly']['path']) in assemblies, 'Unexpected method assembly path')
    result = REPLAY._qualify(rows, REPLAY._encoded(rows), request, stdout, stderr, child, report.parent,
                             sources.classes, sources.files.read)
    require(result['files'] == paths, 'Cached replay file set differs')
    replay = result['candidate']
    sources_by_id = {uid: src for uid, src in B.ASM._sources(replay, [proof], checked, prefetch=True).values()}
    units = record['units']
    require(len(units) == len(sources_by_id) and {u['UID'] for u in units} == sources_by_id.keys(),
            'Missing or duplicate cached method object')
    for u in units:
        uid = u['UID']
        actual = B.ASM._pair(uid, sources_by_id[uid], local(u['object']), local(u['canonical_object']),
                             artifact=B.artifact, checked=checked, read_coff=B.OWNER.normalized_coff)
        require(u == actual, 'Changed cached machine proof')
    return replay, dict(B.ASM.classify(units, set(), set()), units=units, verified=True,
                        original_PCs=sum(len(m['emitted_PCs']) for m in replay['original_methods']),
                        Code_bytes=sum(len(m['Code_hex']) // 2 for m in replay['original_methods']), **B.FLAGS)


def inventory_of(records):
    root = records[0]['units']
    ids = [unit['UID'] for record in records for unit in record['units']]
    require(root and len(ids) == len(set(ids)) and all(type(k) is int and k >= 0 for k in ids),
            'Overlapping or empty demand checkpoint')
    return len(ids)


publish = B.publish_json


def store(key, records):
    """Content-address all groups so a later launch writes only the new ones."""
    folder = directory(key)
    count = inventory_of(records)
    refs = [publish(folder, 'group', r) for r in records]
    return publish(folder, f'checkpoint-{count:09d}', dict(key=key, methods=count, groups=refs, **B.FLAGS))


def resume(key, sources, inputs, inventory, rows):
    folder = directory(key)
    if not folder.is_dir() or folder.resolve() != folder:
        return None
    for path in sorted(folder.glob('checkpoint-*.json'), reverse=True):
        try:
            if path.resolve() != path or not path.is_file():
                continue
            ref = B.artifact(path)
            if not path.stem.endswith('-' + ref['digest']['sha256']):
                continue
            state = read(ref)
            require(state['key'] == key and not any(state[k] for k in B.FLAGS), 'Different method checkpoint')
            records = []
            for item in state['groups']:
                require(local(item).parent == folder, 'Unrelated group reference')
                records.append(read(item))
            require(records and state['methods'] == inventory_of(records), 'Different checkpoint method count')
            restored = [restore(g, sources, inputs, inventory) for g in records]
            first = restored[0][0]
            require(not first['failed_methods'] and read(records[0]['artifacts'][0]) == rows,
                    'Different observed method demand')
            return ref, records, restored
        except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError):
            # Stale or incomplete cache entries can never supply a method. Try an older checkpoint.
            continue
    return None


def object_key(ml, role, projected, size, previous):
    return dict(schema=1, assembler=ml['digest'], role=role, source=projected, source_bytes=size,
                previous=previous['digest'])


def verify_unit(key, previous, unit, *, retire=()):
    """Recheck a paired data object and reconstruct its delta against this launch's physical owner."""
    pair = unit['streamed_pair']
    obj = unit['object']
    require(unit['role'] == key['role'] and unit['complete_COFF_equal'] is True and unit['previous'] == previous
            and unit['projected_sha256'] == pair['projected_sha256'] == key['source']
            and pair['assembler_sha256'] == key['assembler']['sha256'] and pair['source_bytes'] == key['source_bytes']
            and pair['object_bytes'] == obj['digest']['size'] and len(pair['object_sha256']) == 2
            and pair['object_sha256'][0] == obj['digest']['sha256']
            and pair['normalized_sha256'] == pair['paired_sha256'] == B.PAIR._normalized(local(obj)),
            'Changed cached metadata or assembler')
    for ref in unit['logs']:
        local(ref)
    old_names, old_refs = B.COFF.link_symbols(checked(previous))
    names, refs = B.COFF.link_symbols(checked(obj))
    require(unit.get('removed_exports', []) == list(retire) == sorted(old_names - names)
            and (not retire or key['role'] in (B.BANKS.CTOR_BANK, B.BANKS.ORDINARY_BANK)
                 and names < old_names and refs == old_refs)
            and unit['add_exports'] == sorted(names - old_names)
            and unit['add_imports'] == sorted(refs - old_refs) and unit['removed_imports'] == sorted(old_refs - refs),
            'Different metadata symbol changes')


def remember(ml, unit):
    pair = unit['streamed_pair']
    key = object_key(ml, unit['role'], unit['projected_sha256'], pair['source_bytes'], unit['previous'])
    require(pair['assembler_sha256'] == ml['digest']['sha256'] and unit['complete_COFF_equal'],
            'Unpaired demand metadata')
    return publish(directory(key), 'metadata', dict(key=key, unit=unit, **B.FLAGS))


def candidates(key, prefix):
    root = directory(key)
    if root.is_dir() and root.resolve() == root:
        for path in sorted(root.glob(prefix + '-*.json')):
            try:
                if not path.is_file() or path.resolve() != path:
                    continue
                ref = B.artifact(path)
                if not path.stem.endswith('-' + ref['digest']['sha256']):
                    continue
                data = read(ref)
                require(data['key'] == key and not any(data[k] for k in B.FLAGS), 'Different cached metadata')
                yield ref, data['unit']
            except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError):
                continue


def streamed(metadata, folder, ml, role, source, previous, *, reserve_bytes, retire=()):
    key = object_key(ml, role, sha256(source).hexdigest(), len(source), previous)
    checked(ml)
    for ref, unit in candidates(key, 'metadata'):
        try:
            verify_unit(key, previous, unit, retire=retire)
            print('verified cached object', role, unit['object']['digest']['size'], flush=True)
            return dict(unit, reused_from=ref)
        except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError):
            continue
    required = reserve_bytes + previous['digest']['size'] + (4 << 20)
    if shutil.disk_usage(folder).free < required:
        return dict(deferred='disk_space', required_bytes=required, **B.FLAGS)
    unit = metadata.streamed(folder, ml, role, source, previous, reserve_bytes=reserve_bytes, retire=retire)
    remember(ml, unit)
    return unit
