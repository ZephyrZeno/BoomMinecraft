"""Translate a verified ordinary method stop and its outstanding original server dependencies."""
from collections import deque
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path


spec = spec_from_file_location('demand_batch', Path(__file__).with_name('original-server-batch.py'))
B = module_from_spec(spec)
spec.loader.exec_module(B)
REPLAY = B._load('original-entry-replay')
read, checked, require, artifact = B.read, B.checked, B.require, B.artifact


def closure(blocked, uid, limit):
    """Keep the unresolved boundary visible when the next compiler request reaches its limit."""
    require(type(limit) is int and limit > 0 and uid in blocked, 'Missing demand root or capacity')
    pending = deque([uid])
    visited, selected, boundary = set(), [], []
    while pending:
        current = pending.popleft()
        if current in visited:
            continue
        visited.add(current)
        if current not in blocked or len(selected) >= limit:
            boundary.append(current)
            continue
        row = blocked[current]
        require(current == row['method_id'] and all(type(k) is int and k >= 0 for k in row['requires']),
                'Invalid method dependency record')
        selected.append(current)
        pending.extend(row['requires'])
    return selected, boundary


def requests(sources, wanted, cid):
    found = {}
    required = set(wanted)
    for cls in sources.classes:
        if required.isdisjoint(cls['method_ids']):
            continue
        origin = cls['origin']
        blob = sources.files.read(cls)
        require(origin['source_id'] == B.SERVER and sha256(blob).hexdigest() == origin['sha256'],
                'Different server class in dependency walk')
        raw = B.REPLAY.RAW.Source(blob)
        require(raw.name == cls['name'] and raw.access == cls['access'], 'Different original method owner')
        for uid, method in zip(cls['method_ids'], raw.methods, strict=True):
            if uid not in required:
                continue
            code = raw.code(method)
            require(code and uid not in found, 'Missing Code or repeated method definition')
            found[uid] = dict(class_id=cls['id'], method_id=uid, name=method['name'], descriptor=method['descriptor'],
                              class_sha256=origin['sha256'], code_sha256=sha256(code['bytes']).hexdigest())
    require(found.keys() == required and found[wanted[0]]['class_id'] == cid, 'Wrong registered method stop')
    return [found[uid] for uid in wanted]


def compile_methods(output, build, fields, change, sources_type, diagnostics):
    _, kind, cid, uid, pc, opcode = fields
    require((kind, pc, opcode) == (1, 0, 0), 'Expected an ordinary method diagnostic')
    translation = read(build['translation'])
    inventory = read(translation['inventory'])
    with checked(inventory['blocked']).open('rb') as stream:
        blocked = {}
        for row in map(json.loads, stream):
            require(row['method_id'] not in blocked, 'Repeated blocked method')
            blocked[row['method_id']] = row
    if uid not in blocked:
        return dict(status='outside_server_inventory', method=uid)
    wanted, boundary = closure(blocked, uid, min(512, REPLAY.MAX_REQUESTS))
    previous = read(build['previous_build'])
    owners = diagnostics(previous)
    require(owners[B.BANKS.ORDINARY_BANK]['object'] == change['previous'], 'Wrong linked method bank')
    owners[B.BANKS.ORDINARY_BANK] = change
    banks = {u['object']['path']: role for role, u in owners.items()}
    candidates = {f'boom_m{key}' for key in [*wanted, *boundary]}
    existing, stops = B.active_providers(build, banks, candidates)
    require(f'boom_m{uid}' in stops, 'Demand root already has a provider')
    installed = [key for key in wanted if f'boom_m{key}' in existing]
    wanted = [key for key in wanted if key not in installed]
    inputs = read(translation['batches'][0])['inputs']
    tool, ml, lock, jdk, ir = inputs
    compiler = read(read(build['parent'])['current_compiler'])
    require(compiler['verified'] and compiler['original_replay_tool'] == tool
            and read(previous['runtime_adaptation'])['assembler'] == ml
            and read(ir)['identity'] == inventory['ir_identity'], 'Different replay compiler or IR')
    output.mkdir()
    local_lock, local_jdk = B.replay_manifests(lock, jdk, B.PAIR.ROOT, output)
    sources = sources_type(inventory)
    try:
        rows = requests(sources, wanted, cid)
        result = REPLAY._compile_rows(rows, compiler=checked(tool), lock=checked(local_lock), jdk=checked(local_jdk),
                                      ir=checked(ir).parent, work=output / 'compiler', classes=sources.classes,
                                      read_class=sources.files.read, workers=1)
    finally:
        sources.close()
    replay, report = result['candidate'], read(artifact(result['report']))
    require(report['input_fingerprint'] == inventory['input_fingerprint']
            and report['ir_identity'] == inventory['ir_identity'], 'Mismatched compiler replay')
    pairs = None
    if replay['original_methods']:
        machine = B.ASM.assemble_prefetch(replay, [report], checked=checked, assembler=ml, work=output / 'objects',
                                         known=set(), diagnostics=set(), artifact=artifact,
                                         read_coff=B.OWNER.normalized_coff)
        paired = machine['paired_candidates']
        units = paired['units']
        symbols = {name for unit in units for k in ('exports', 'imports') for name in unit[k]}
        known, stubs = B.active_providers(build, banks, symbols)
        pairs = dict(B.ASM.classify(units, known, stubs), units=units, bytes=paired['Code_bytes'],
                     original_PCs=paired['original_PCs'])
    for ref in [*inputs, local_lock, local_jdk, inventory['blocked']]:
        checked(ref)
    return dict(status='method_dependencies_paired' if pairs else 'method_replay_blocked', method=uid, requests=rows,
                installed=installed, boundary=boundary, dependencies=[blocked[key] for key in wanted],
                inputs=inputs, manifests=[local_lock, local_jdk], inventory=translation['inventory'],
                artifacts=[artifact(path) for path in result['files']], replay=replay, paired=pairs, **B.FLAGS)
