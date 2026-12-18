"""Drive the original-method compiler from a verified Java entry stop and its dependency batch.

The launch preparation code supplies the pinned tool, input paths and original Class
reader. A compiler result is an unlinked candidate, even when every method emitted.
"""
from hashlib import sha256, sha1
import importlib.util
import json
from pathlib import Path
import re
import subprocess


spec = importlib.util.spec_from_file_location(
    'entry_replay_source', Path(__file__).with_name('original-method-replay-source.py'))
SOURCE = importlib.util.module_from_spec(spec)
spec.loader.exec_module(SOURCE)
require = SOURCE.require


def requests(stop, batch):
    """Preserve the dependency walk order and exact Class and Code identities."""
    require(stop['next_is_original_Java_Code_gap'] is True, 'Expected a direct Java method stop')
    rows = _verified_rows(stop, batch)
    methods = batch['original_method_roots']
    target = stop['target']
    require(methods[0] == dict(target, owner=target['Class'], loader=target['origin']['loader'])
            and stop['diagnostic']['canonical_symbol'] == f"boom_m{target['UID']}",
            'First compiler request must be the observed diagnostic target')
    return rows


def _verified_rows(stop, batch):
    """Check the common original Code protocol independently of the root selection policy."""
    require(stop['verified'] is True and batch['verified'] is True and batch['source_only'] is True,
            'Verified Java stop and source batch required')
    require(all(batch[k] == stop[k] for k in ('actual_build', 'actual_PE'))
            and batch['entry'] == stop['actual_observation'], 'Different observed program or entry')
    require(not batch['deferred_UIDs'] and all(batch[k] is False for k in (
        'dispatch_rows_pruned', 'compiled', 'linked', 'executed', 'execution_inferred', 'actual_graph_installed')),
        'Expected a complete uncompiled batch with full dispatch')
    methods = batch['original_method_roots']
    require(1 <= len(methods) <= 4096, 'Original replay batch size outside compiler limits')
    result, seen, owners = [], set(), {}
    for m in methods:
        uid, cid, origin = m['UID'], m['ClassID'], m['origin']
        require(type(uid) is int and uid >= 0 and uid not in seen and type(cid) is int and cid >= 0,
                'Expected unique nominal method IDs')
        require(m['loader'] == origin['loader'] and m['owner'] == m['Class'] and not origin.get('generated')
                and owners.setdefault(cid, (origin, m['Class'])) == (origin, m['Class']),
                'Original class or loader identity differs')
        require(m['already_selected_Code'] is False and not m['access'] & 0x500
                and type(m['Code_length']) is int and 0 < m['Code_length'] <= 65535,
                'Only unselected original Java bodies can enter replay')
        require(all(isinstance(d, str) and re.fullmatch('[0-9a-f]{64}', d)
                    for d in (origin['sha256'], m['Code_SHA256'])), 'Expected original SHA256 digests')
        seen.add(uid)
        result.append(dict(class_id=cid, method_id=uid, class_sha256=origin['sha256'],
                           code_sha256=m['Code_SHA256'], name=m['name'], descriptor=m['descriptor']))
    for edge in batch['calls']:
        require(edge['caller'] in seen and (edge['kind'] != 'original-code' or edge['target'] in seen),
                'Missing caller or direct Java dependency')
    return result


def expand_requests(stop, batch, select, *, max_methods=4096):
    """Close the verified entry batch over newly visible methods before invoking the compiler."""
    spec = importlib.util.spec_from_file_location(
        'entry_replay_closure', Path(__file__).with_name('original-entry-closure.py'))
    closure = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(closure)
    roots = requests(stop, batch)
    require(batch['compiler_requests'] == roots, 'Prepared requests differ from observed methods')
    require(type(max_methods) is int and 1 <= max_methods <= 4096, 'Invalid replay method budget')
    ids = [r['method_id'] for r in roots]
    pending = tuple(batch.get('pending_interface_targets', ()))
    require(all(type(i) is int and 0 <= i <= 0xffffffff for i in pending)
            and len(set(pending)) == len(pending) and set(pending).isdisjoint(ids),
            'Invalid pending interface targets')
    plan = closure.walk(ids, select, max_methods=max_methods)
    by_id = {r['method_id']: r for r in plan['requests']}
    require([by_id[i] for i in ids] == roots == requests(stop, batch) == batch['compiler_requests'],
            'Selector changed an observed Class or Code identity')
    require(set(pending) <= by_id.keys(), 'Missing interface implementation after selection')
    # Preserve the observed entry at the front even if a dependency has a lower method ID.
    added = sorted(by_id.keys() - set(ids))
    return dict(plan, requests=roots + [by_id[i] for i in added], added_method_ids=added)


def compile_batch(stop, batch, *, compiler, lock, jdk, ir, work, classes, read_class, workers=4,
                  select=None, max_methods=4096):
    """Optionally complete selection first, then compile once and verify every result."""
    if select is None:
        rows = requests(stop, batch)
        require(type(max_methods) is int and len(rows) <= max_methods <= 4096, 'Invalid replay method budget')
        plan = None
    else:
        plan = expand_requests(stop, batch, select, max_methods=max_methods)
        rows = plan['requests']
    result = _compile_rows(rows, compiler=compiler, lock=lock, jdk=jdk, ir=ir, work=work,
                           classes=classes, read_class=read_class, workers=workers)
    if plan is not None:
        result['selection_plan'] = plan
    return result


def _compile_rows(rows, *, compiler, lock, jdk, ir, work, classes, read_class, workers=4):
    require(type(workers) is int and 1 <= workers <= 64, 'Replay workers must be between 1 and 64')
    encoded = json.dumps(rows, ensure_ascii=False, separators=(',', ':')).encode('utf8')
    require(len(encoded) <= 4 * 1024 * 1024, 'Request file exceeds compiler limit')
    work = Path(work).absolute()
    work.mkdir()
    request = work / 'requests.json'
    stdout, stderr, child = (work / name for name in ('compiler.log', 'compiler.stderr.log', 'compiler.json'))
    emitted = work / 'emitted'
    with request.open('xb') as stream:
        stream.write(encoded)
    argv = [str(Path(compiler).resolve()), '--lock', str(lock), '--jdk-base', str(jdk), '--ir', str(ir),
            '--requests', str(request), '--output', str(emitted), '--workers', str(workers)]
    with stdout.open('xb') as out, stderr.open('xb') as err:
        process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                   creationflags=subprocess.CREATE_NO_WINDOW)
        with process:
            with child.open('x', encoding='utf8') as log:
                json.dump(dict(PID=process.pid, argv=argv, CreateNoWindow=True), log)
            status = process.wait()
    require(status == 0, f'Original compiler exited with {status}. See {stderr}')
    require(request.read_bytes() == encoded, 'Requests changed during compilation')
    receipt = json.loads(stdout.read_bytes())
    report_path = emitted / 'report.json'
    require(receipt['requests'] == len(rows) and receipt['runtime_admission_complete'] is False
            and Path(receipt['report']) == report_path, 'Unexpected original replay receipt')
    report = json.loads(report_path.read_bytes())
    require(all(report[k] == receipt[k] for k in ('requests', 'assembly_emitted', 'failed_methods')),
            'Receipt and report differ')
    files = [request, stdout, stderr, child, report_path]

    def read_assembly(ref):
        path = Path(ref['path'])
        if not path.is_absolute():
            path = emitted / path
        require(path.resolve().parent == emitted.resolve(), 'Assembly outside compiler output')
        raw = path.read_bytes()
        require(ref['digest'] == dict(size=len(raw), sha1=sha1(raw).hexdigest(), sha256=sha256(raw).hexdigest()),
                'Emitted assembly digest differs')
        files.append(path)
        return raw.decode('utf8').replace('\r\n', '\n')

    result = SOURCE.qualify(report, rows, classes, read_class, read_assembly)
    return dict(candidate=result, requests=request, report=report_path, files=files)
