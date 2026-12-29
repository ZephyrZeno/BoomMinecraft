"""Join selected Java methods and hidden callback methods to the installed StackTraceElement table."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import tempfile


spec = spec_from_file_location('batch_frames', Path(__file__).with_name('boom-aot-demand-members.py'))
M = module_from_spec(spec)
spec.loader.exec_module(M)
A, P, B, R, Z = M.A, M.P, M.B, M.R, M.Z
W = B._load('boom-aot-demand-stackwalk')
SYMBOLS = {P.ROM: A.SYMBOLS[P.ROM]}
read, checked, require = B.read, B.checked, B.require


def cohorts(proof, originals, records, methods):
    """The entry, constructor and initializer paths all need original Java frame information."""
    ids = [r['UID'] for r in proof['promoted']['promoted']]
    for kind in ('<init>', '<clinit>'):
        ids.extend(proof['separate'][kind])
    generated = [m for r in records for m in r['methods']]
    ordered = sorted(ids) + [m['id'] for m in generated]
    require(ids and generated and len(ordered) == len(set(ordered)) and set(ids) == originals.keys()
            and ordered == sorted(ordered) and [r['uid'] for r in methods] == ordered,
            'Incomplete or overlapping frame cohorts')
    sources = {i: (m['Class'], m['Code_SHA256']) for i, m in originals.items()}
    sources.update({m['id']: (m['class_id'], m['code_sha256']) for m in generated})
    require(all(sources[row['uid']] == (row['class_id'], row['code_sha256']) for row in methods),
            'Frame does not match its original Code')
    return sorted('boom_trace_method' + str(i) for i in ordered)


def baseline(ctx, files, prefix, trace):
    active = ctx.active
    owner = ctx.owner(P.ROM)
    record = active.record
    runtime = read(active.build['runtime_adaptation'])
    original, = [u for u in read(runtime['guard_plan'])['protected_units'] if u['role'] == P.ROM]
    R.INC.check_pair(original, ctx.assembler)
    require(original['object'] == owner['previous'] and active.build['objects'].count(original['object']) == 1
            and owner['streamed_pair']['normalized_sha256'] == B.PAIR._normalized(checked(owner['object'])),
            'Unexpected installed frame owner')
    old, _ = R.method_bodies(files, read(record['methods']), read(record['factory']))
    text, restored = A.frame_source(ctx.folder, active.old, ctx.old, files, prefix, old, trace,
                                    original, runtime['frames']['detail']['new_rows'])
    require(restored == ctx.original_members['proof']['frames']
            and sha256(text.encode('ascii')).hexdigest() == owner['projected_sha256'],
            'Different installed frame directory')
    return text


def source(ctx):
    previous = read(ctx.stack['previous'])['projection']
    trace = W.trace_source(ctx.active, ctx.factory, ctx.previous['objects'], ctx.new, previous).encode('ascii')
    require(sha256(trace).hexdigest() == ctx.stack['trace_sha256'], 'Different StackWalker trace')
    member = ctx.original_members
    source, = [u for u in ctx.active.record['units'] if u['role'] == R.TRACE]
    inventory = read(ctx.feedback['inventory'])
    files = R.Q.Sources(inventory)
    try:
        prefix = R.original_domain(files, ctx.old, inventory)
        methods, _ = M.checkpoint_methods(files, inventory, ctx.feedback, ctx.build, ctx.proposal)
        originals = {m['UID']: m for m in methods}
        require(len(originals) == len(methods), 'Duplicate source method')
        with files.archive_scope(), tempfile.TemporaryDirectory(dir=ctx.folder, prefix='frames-') as tmp:
            prior = baseline(ctx, files, prefix, Z.materialize(source))
            rom = dict(ctx.owner(P.ROM), assembly=R.save_bytes(Path(tmp) / 'installed.asm', prior.encode('ascii')))
            text, proof = A.frame_source(ctx.folder, ctx.old, ctx.new, files, prefix, originals, trace, rom,
                                         member['coff']['frames']['total'])
    finally:
        files.close()
    imports = cohorts(ctx.members['proof'], originals, ctx.new['new_normal_additions'], proof['records'])
    return text, proof, trace, imports


def assemble(ctx):
    text, proof, _, imports = source(ctx)
    member = ctx.original_members
    unit = ctx.pair(P.ROM, text.encode('ascii'), SYMBOLS[P.ROM], imports=imports)
    result = A.STACK_COFF.verify(ctx.object(P.ROM, previous=True), ctx.object(P.ROM), proof['records'])
    change = proof['transition']
    require(result['verified'] and result['retained'] == change['old_rows'] == member['coff']['frames']['total']
            and result['total'] == change['new_rows'] and result['added'] == len(imports)
            and proof['trace_sha256'] == ctx.stack['trace_sha256'] and proof['generated_count'] == ctx.stack['added']
            and change['after_SHA256'] == unit['projected_sha256']
            and change['before_SHA256'] == ctx.owner(P.ROM)['projected_sha256'], 'Different frame table bytes')
    return dict(verified=True, proof=proof, coff=result, trace=ctx.factory['frames']['unit']['object'],
                checkpoint=ctx.feedback['checkpoint'], **B.FLAGS)
