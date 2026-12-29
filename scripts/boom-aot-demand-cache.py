"""Resume verified, unlinked BoomAOT methods after another occurrence of the same physical stop."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path


spec = spec_from_file_location('demand_objects', Path(__file__).with_name('original-server-batch.py'))
B = module_from_spec(spec)
spec.loader.exec_module(B)
REPLAY = B._load('original-entry-replay')
require, read, checked = B.require, B.read, B.checked


def identity(build, fields, change, inputs, inventory):
    return dict(schema=1, diagnostic=list(fields), bank=change['object']['digest'],
                executable=build['EXE']['digest'], runtime=build['runtime']['digest'],
                link_map=build['current_link_map']['digest'], callback=build['callback_audit']['digest'],
                inputs=[ref['digest'] for ref in inputs], inventory=inventory['digest'])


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


def store(key, records):
    """Content-address all groups so a later launch writes only the new ones."""
    folder = directory(key)
    folder.mkdir(parents=True, exist_ok=True)
    require(folder.resolve(strict=True) == folder, 'Unexpected method cache location')

    def save(prefix, value):
        raw = (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()
        digest = sha256(raw).hexdigest()
        path = folder / f'{prefix}-{digest}.json'
        if not path.exists():
            with path.open('xb') as f:
                f.write(raw)
        ref = B.artifact(path)
        require(ref['digest']['sha256'] == digest, 'Changed method cache record')
        return ref

    count = inventory_of(records)
    refs = [save('group', r) for r in records]
    return save(f'checkpoint-{count:09d}', dict(key=key, methods=count, groups=refs, **B.FLAGS))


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
