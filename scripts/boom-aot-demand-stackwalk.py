"""Extend the installed x64 StackWalker service, frame directory and pool from a paired trace."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from struct import iter_unpack, pack
import shutil


spec = spec_from_file_location('demand_walk', Path(__file__).with_name('boom-aot-stackwalk.py'))
S = module_from_spec(spec)
spec.loader.exec_module(S)
B, W, R, COFF = S.B, S.W, S.R, S.COFF
E, Z = B._load('boom-aot-extension'), B._load('boom-aot-metadata')
D, C = B._load('boom-aot-demand-roots'), B._load('boom-aot-demand-cache')
EDIT = B._load('normal-lambda-runtime-append-source')
CALLERS = B._load('boom-aot-caller-frames')
read, write, checked, require = B.read, B.write, B.checked, B.require


def extend(old, prior, methods, types, epoch):
    """Replay interning in UID order. An existing offset is valid only at a string boundary."""
    rows, book, strings = bytearray(), bytearray(), {}
    names = sha256()

    def intern(data):
        if data not in strings:
            require(0 < len(data) <= 0x1fffe and len(data) % 2 == 0, 'Invalid frame text length')
            strings[data] = len(book)
            book.extend(data)
        return strings[data]

    def record(uid, cid, name, desc):
        names.update(pack('<II', uid, cid) + name + b'\0\0' + desc + b'\0\0')

    for uid, row in enumerate(iter_unpack('<4I4H', old['rows'])):
        cid, _, no, do, nl, dl, _, _ = row
        if cid == 0xffffffff:
            require(not any(row[1:]), 'Invalid unavailable frame')
            continue
        name, desc = old['text'][no:no + 2 * nl], old['text'][do:do + 2 * dl]
        require(cid < old['types'] and len(name) == nl * 2 and len(desc) == dl * 2
                and intern(name) == no and intern(desc) == do, 'Stale frame offset or declaring class')
        record(uid, cid, name, desc)
    require(book == old['text'] and names.hexdigest() == prior['method_text_stream_SHA256'],
            'Different installed StackWalker strings')
    for m in methods:
        name, desc = (m[k].encode('utf-16-le', 'surrogatepass') for k in ('name', 'descriptor'))
        require(0 < m['code_length'] <= 65535 and 0 <= m['frame_flags'] < 256
                and not (m['frame_flags'] & 32 or m['access'] & 0x100), 'Expected generated Java Code')
        rows.extend(pack('<4I4H', m['class_id'], m['member_flags'], intern(name), intern(desc),
                         len(name) // 2, len(desc) // 2, m['code_length'], m['frame_flags']))
        record(m['id'], m['class_id'], name, desc)
    model = COFF.domain(old['rows'] + bytes(rows), bytes(book), types, epoch)
    COFF.check_extension(old, model, methods)
    return model, names.hexdigest()


def trace_source(ctx, factory, objects, ns, previous):
    frames = factory['frames']
    unit = frames['unit']
    source, = [u for u in ctx.record['units'] if u['role'] == R.TRACE]
    old = ctx.machine['trace']
    require(frames['source'] == ctx.machine['source'] and old == unit['previous']
            and unit['complete_COFF_equal'] and objects.count(unit['object']) == 1 and old not in objects
            and unit['streamed_pair']['normalized_sha256'] == B.PAIR._normalized(checked(unit['object'])),
            'Detached sparse trace')
    ref = dict(digest=source['projected_digest'])
    step = EDIT.append_frames(dict(role=R.TRACE, assembly=ref, object=old), ns['new_normal_additions'],
                              original=Z.materialize(source))
    text = step.pop('text')
    require(step.pop('original_assembly') == ref and step == frames['delta']
            and step['detail']['original_rows'] == previous['actual_sparse_Trace_rows']
            and sha256(text.encode('ascii')).hexdigest() == unit['projected_sha256'],
            'Trace source differs from the assembled batch')
    return text


def trace(ctx, factory, objects, ns, previous):
    text = trace_source(ctx, factory, objects, ns, previous)
    rows, count = W.trace_rows(text, ns['method_capacity'])
    methods = S.declarations(ns)
    require([m['id'] for m in methods] == list(range(ctx.new['method_capacity'], ns['method_capacity']))
            and rows[ctx.new['method_capacity']:] == [
                (m['class_id'], m['frame_flags'], m['code_length'], True) for m in methods]
            and count == previous['actual_sparse_Trace_rows'] + len(methods), 'Unmatched generated trace rows')
    return methods, count, factory['frames']['unit']['projected_sha256']


def prepare(folder, allocation_ref):
    allocation = read(allocation_ref)
    members = read(allocation['members'])
    receivers = read(members['receivers'])
    roots = read(read(receivers['types'])['roots'])
    build = read(read(roots['observation'])['actual_build'])
    audit = read(build['callback_audit'])
    extension = read(audit['extension'])
    receipt = read(extension['details']['stackwalk'])
    proposal = read(roots['proposal'])
    factory = read(proposal['factory'])
    previous = read(allocation['guards'])
    objects = previous['objects']
    require(all(item['verified'] for item in (allocation, members, receivers, roots, build, audit, extension,
                                              proposal, factory, previous, receipt))
            and not any(item[k] for item in (allocation, members, receivers, roots, proposal) for k in B.FLAGS)
            and allocation['previous_storage'] == audit['storage'] == extension['source']
            and members['previous_members'] == audit['members']
            and audit['namespace'] == extension['namespace'] == roots['previous_namespace']
            and build['EXE'] == proposal['previous_image'] and not allocation['runtime_metadata_installed']
            and build['development_only'], 'Different StackWalker generation')
    ctx = E.Context(audit['storage'])
    require(ctx.machine_ref == audit['metadata'] and ctx.assembler == proposal['assembler']
            and ctx.record['namespace'] == audit['namespace'], 'Different installed service')
    for unit in extension['units']:
        if unit['role'] in S.SYMBOLS:
            E.physical_symbols(unit, ctx.assembler, S.SYMBOLS[unit['role']])
            require(objects.count(unit['object']) == build['objects'].count(unit['object']) == 1,
                    'StackWalker owner changed')
            ctx.capture(unit)
    require(ctx.units.keys() == S.SYMBOLS.keys(), 'Missing StackWalker service component')
    reserve = 2 << 30
    needed = reserve + (16 << 20) + sum(u['object']['digest']['size'] for u in ctx.units.values())
    if shutil.disk_usage(folder.parent).free < needed:
        return dict(deferred='disk_space', required_bytes=needed, **B.FLAGS)
    old, _ = S.verified_model(ctx, receipt)
    ns = D.restore(ctx.new, read(roots['namespace_delta']))
    D.exact_group(factory['group'], proposal, ns)
    require(ns['old_type_capacity'] == old['types'] and ns['old_method_capacity'] == old['methods']
            and members['virtual_rows'] == ns['method_capacity'], 'Unexpected frame directory capacity')
    methods, count, digest = trace(ctx, factory, objects, ns, receipt['projection'])
    model, names = extend(old, receipt['projection'], methods, ns['type_capacity'], int(digest[:16], 16) or 1)
    service = S.resize(checked(receipt['service']).read_text('ascii'), ctx.new, ns)
    pool = W.pool_assembly(read(receipt['domain']), model['epoch'])
    assembly = W.frame_assembly(model['rows'], model['text'], model['types'], model['epoch'])
    units, checked_refs = [], {}
    folder.mkdir()
    for role, text in ((S.FRAMES, assembly), (S.SERVICE, service), (S.POOL, pool)):
        owner = ctx.units[role]['object']
        unit = C.streamed(Z, folder, ctx.assembler, role, text.encode('ascii'), owner, reserve_bytes=reserve)
        if 'deferred' in unit:
            return unit
        E.physical_symbols(unit, ctx.assembler, S.SYMBOLS[role])
        obj = E.T.Object(checked(unit['object']).read_bytes())
        checked_refs[role] = COFF.verify(ctx.object(role), obj, role, old, model)
        units.append(unit)
        print('verified StackWalker component', role, checked_refs[role], flush=True)
    caller, proof = CALLERS.prepare(folder, build, ns, ctx.assembler, reserve)
    if 'deferred' in caller:
        return caller
    units.append(caller)
    plan = E.guard_plan(previous, units, S.SYMBOLS.keys() | CALLERS.SYMBOLS.keys())
    return write(folder / 'verification.json', dict(verified=True, allocation=allocation_ref, units=units,
                 caller_frames=proof,
                 previous=extension['details']['stackwalk'], trace_sha256=digest, relocations=checked_refs,
                 method_text_stream_SHA256=names, epoch=model['epoch'], rows=model['methods'], types=model['types'],
                 sparse=count, added=len(methods), strings=len(model['text']),
                 row_tail=R.save_bytes(folder / 'rows.bin', model['rows'][len(old['rows']):]),
                 text_tail=R.save_bytes(folder / 'strings.bin', model['text'][len(old['text']):]),
                 guards=write(folder / 'guards.json', plan), runtime_metadata_installed=False,
                 **B.FLAGS))
