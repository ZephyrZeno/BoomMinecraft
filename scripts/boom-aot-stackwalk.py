"""Rebuild the StackWalker domain from real Class and Trace records and check the AMD64 extension."""
from argparse import Namespace
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import tempfile


spec = spec_from_file_location('stack_batch', Path(__file__).with_name('original-server-batch.py'))
B = module_from_spec(spec)
spec.loader.exec_module(B)
R = B._load('boom-aot-registration')
W = B._load('stack-walk-general-source')
COFF = B._load('stack-walk-extension-coff')
SERVICE, FRAMES, POOL = COFF.SERVICE, COFF.FRAMES, COFF.POOL
SYMBOLS = {SERVICE: ['boom_provider_stack_walk_general_service', 'boom_stack_walk_general_identity_roots'],
           FRAMES: [COFF.FRAME_SYMBOL], POOL: [COFF.POOL_SYMBOL]}
LIMITS = ((' cmp DWORD PTR [r10+12],', 'method_capacity'), (' cmp DWORD PTR [r10+36],', 'type_capacity'),
          (' cmp DWORD PTR [r9+208],', 'type_capacity'), (' cmp DWORD PTR [r9+212],', 'method_capacity'))
read, write, checked, require = B.read, B.write, B.checked, B.require


def resize(source, old, new):
    """Change only the four checked dimensions of the real StackWalker service."""
    text, edits = source, []
    for prefix, key in LIMITS:
        left, right = (prefix + str(state[key]) + '\n' for state in (old, new))
        require(0 < old[key] < new[key] <= 0xffffffff and text.count(left) == 1 and right not in text,
                'Missing, ambiguous or stale StackWalker limit')
        edits.append((left, right))
        text = text.replace(left, right, 1)
    restored = text
    for left, right in reversed(edits):
        restored = restored.replace(right, left, 1)
    require(restored == source, 'StackWalker service edit failed to restore')
    return text


def baseline(ctx):
    ref = ctx.owner(SERVICE)['proof']
    machine = read(ref)
    state = read(machine['source'])
    previous, = [r for r in state['inputs'] if Path(r['path']) == checked(machine['source']).parent / 'metadata-intake.json']
    intake = read(previous)
    domain = read(state['Source_domain'])
    hand = read(state['formal_metadata_replay'])
    projection = read(hand['projection'])
    require(all(m['verified'] and m['namespace'] == ctx.record['previous_namespace'] for m in (state, machine, projection))
            and hand['verified'] and hand['inputs_before_after_equal'] and hand['assembly'] == projection['assembly']
            and intake['namespace'] == state['namespace'] and intake['abi_domain'] == state['Source_domain']
            and intake['current_trace_unit'] == projection['current_trace_unit']
            and projection['current_trace_unit']['object'] == ctx.owners[R.TRACE]['object']
            and projection['record_capacity'] == machine['records'] == ctx.old['method_capacity']
            and projection['record_bytes'] == 24, 'Unrelated StackWalker predecessor')
    for role, source in ((SERVICE, intake['service_source']), (FRAMES, hand['assembly']), (POOL, hand['pool'])):
        owner = ctx.owner(role)
        unit, = [u for u in machine['units'] if u['role'] == role]
        require(owner['proof'] == ref and owner['object'] == unit['object'] and owner['assembly'] == source,
                'Wrong StackWalker physical input')
        R.INC.check_pair(owner, ctx.assembler)
    require(domain['service_SHA256'] == ctx.owner(SERVICE)['projected_sha256']
            and W.pool_assembly(domain, projection['source_epoch']) == checked(hand['pool']).read_text('ascii'),
            'Wrong previous StackWalker ABI')
    model = COFF.domain(checked(projection['row_binary']).read_bytes(), checked(projection['UTF16_book']).read_bytes(),
                        ctx.old['type_capacity'], projection['source_epoch'])
    require(model['methods'] == ctx.old['method_capacity'] and len(model['text']) == projection['UTF16_bytes'],
            'Wrong previous frame data')
    return intake, domain, projection, model


def declarations(namespace):
    """Read the generated Class again, independently of the sparse trace table."""
    methods = []
    for record in namespace['new_normal_additions']:
        data = checked(record['class_file']).read_bytes()
        raw = R.Q.SOURCE.I.Source(data)
        require(record['class_mirror']['raw_access'] == raw.access and raw.name == record['contract']['generated_name']
                and len(raw.methods) == len(record['methods']), 'Unexpected generated Class shape')
        for member, method in zip(raw.methods, record['methods'], strict=True):
            code = raw.code(member)['bytes']
            require(all(member[k] == method[k] for k in ('name', 'descriptor', 'access'))
                    and method['class_id'] == record['type_id'] and method['code_length'] == len(code)
                    and method['code_sha256'] == sha256(code).hexdigest(), 'Changed callback Code or method identity')
            flags = W.member_flags(member['access'], member['name'], raw.access, method['frame_flags'])
            methods.append(dict(method, member_flags=flags))
    return methods


def check_counts(previous, current, methods):
    counts = dict(previous['coverage'])
    counts['derived'] += len(methods)
    counts['constructors'] += sum(m['name'] == '<init>' for m in methods)
    counts['class_initializers'] += sum(m['name'] == '<clinit>' for m in methods)
    require(current['coverage'] == counts and current['actual_sparse_Trace_rows']
            == previous['actual_sparse_Trace_rows'] + len(methods), 'Unexpected frame coverage change')


def assemble(ctx, folder):
    intake, domain, prior, old = baseline(ctx)
    methods = declarations(ctx.new)
    service = resize(checked(intake['service_source']).read_text('ascii'), ctx.old, ctx.new).encode('ascii')
    service_ref = R.save_bytes(folder / 'service.asm', service)
    binding = dict(namespace=ctx.record['namespace'], actual_parent=ctx.record['parent'],
                   **{k: ctx.new[k] for k in ('type_capacity', 'method_capacity', 'field_capacity', 'runtime_rows')})
    updated = dict(domain, service_SHA256=service_ref['digest']['sha256'], Source_parent_domain=intake['abi_domain'],
                   Source_capacity_binding=binding)
    domain_ref = write(folder / 'domain.json', updated)
    trace, = [u for u in ctx.record['units'] if u['role'] == R.TRACE]
    with tempfile.TemporaryDirectory(dir=folder, prefix='walk-') as temporary:
        path = Path(temporary)
        trace_ref = R.save_bytes(path / 'trace.asm', ctx.materialize(trace))
        require(trace_ref['digest'] == trace['projected_digest'], 'Different physical trace source')
        trace_unit = dict(role=R.TRACE, assembly=trace_ref, object=ctx.machine['trace'],
                          actual_current_object_in_parent=False, component_verification=ctx.machine_ref)
        request = dict(intake, namespace=ctx.record['namespace'], source_parent=ctx.record['parent'],
                       service_source=service_ref, abi_domain=domain_ref, current_trace_unit=trace_unit,
                       sample_uids=[m['id'] for m in methods])
        ref = write(path / 'intake.json', request)
        generator = R.CAP.PROFILE.private_module(W, I=W.SourceIO())
        generator.main(Namespace(repository=B.PAIR.ROOT.parent, intake=checked(ref),
                                 intake_sha256=ref['digest']['sha256'], output=path / 'out'))
        handoff = read(B.artifact(path / 'out' / 'handoff.json'))
        result = read(handoff['projection'])
        require(handoff['verified'] and handoff['inputs_before_after_equal'] and result['verified']
                and result['namespace'] == ctx.record['namespace'] and result['current_trace_unit'] == trace_unit
                and handoff['assembly'] == result['assembly'] and result['record_capacity'] == ctx.new['method_capacity'],
                'Incomplete frame metadata reconstruction')
        rows = checked(result['row_binary']).read_bytes()
        text = checked(result['UTF16_book']).read_bytes()
        model = COFF.domain(rows, text, ctx.new['type_capacity'], result['source_epoch'])
        check_counts(prior, result, methods)
        COFF.check_extension(old, model, methods)
        ctx.pair(FRAMES, checked(handoff['assembly']).read_bytes())
        pool = checked(handoff['pool']).read_bytes()
        require(pool == W.pool_assembly(updated, model['epoch']).encode('ascii'), 'Different StackWalker pool')
        summary = {key: result[key] for key in ('record_capacity', 'actual_sparse_Trace_rows', 'coverage',
                                                'source_epoch', 'method_text_stream_SHA256', 'samples')}
    ctx.pair(SERVICE, service)
    ctx.pair(POOL, pool)
    return dict(verified=True, previous=ctx.owner(SERVICE)['proof'], service=service_ref, domain=domain_ref,
                trace_sha256=trace_ref['digest']['sha256'], projection=summary,
                row_tail=R.save_bytes(folder / 'rows.bin', rows[len(old['rows']):]),
                text_tail=R.save_bytes(folder / 'strings.bin', text[len(old['text']):]), **B.FLAGS)


def verified_model(ctx, proof):
    intake, domain, previous, old = baseline(ctx)
    summary = proof['projection']
    methods = declarations(ctx.new)
    check_counts(previous, summary, methods)
    trace, = [u for u in ctx.record['units'] if u['role'] == R.TRACE]
    require(proof['verified'] and proof['previous'] == ctx.owner(SERVICE)['proof']
            and proof['trace_sha256'] == trace['projected_digest']['sha256']
            and summary['source_epoch'] == (int(proof['trace_sha256'][:16], 16) or 1)
            and summary['record_capacity'] == ctx.new['method_capacity'], 'Unexpected StackWalker generation')
    service = resize(checked(intake['service_source']).read_text('ascii'), ctx.old, ctx.new)
    current = read(proof['domain'])
    require(checked(proof['service']).read_text('ascii') == service
            and proof['service']['digest']['sha256'] == current['service_SHA256'] == ctx.units[SERVICE]['projected_sha256']
            and current['Source_parent_domain'] == intake['abi_domain']
            and current['Source_capacity_binding']['namespace'] == ctx.record['namespace']
            and W.pool_assembly(domain, summary['source_epoch']) == W.pool_assembly(current, summary['source_epoch']),
            'Different StackWalker sources')
    model = COFF.domain(old['rows'] + checked(proof['row_tail']).read_bytes(),
                        old['text'] + checked(proof['text_tail']).read_bytes(), ctx.new['type_capacity'],
                        summary['source_epoch'])
    COFF.check_extension(old, model, methods)
    results = {role: COFF.verify(ctx.object(role, previous=True), ctx.object(role), role, old, model) for role in SYMBOLS}
    checks = dict(rows=model['methods'], added=len(methods), sparse=summary['actual_sparse_Trace_rows'],
                  strings=len(model['text']), added_string_bytes=len(model['text']) - len(old['text']),
                  relocations=results, epoch=model['epoch'])
    return model, checks


def verify(ctx, proof):
    return verified_model(ctx, proof)[1]
