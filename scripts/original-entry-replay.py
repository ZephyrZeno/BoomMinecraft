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
MAX_REQUESTS = 4096
MAX_WALK_METHODS = 1_000_000  # Nominal catalog ceiling. Each compiler invocation retains its own limits.
MAX_REQUEST_BYTES = 4 * 1024 * 1024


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


def _verified_rows(stop, batch, *, prefetch=False):
    """Check the common original Code protocol independently of the root selection policy."""
    require(stop['verified'] is True and batch['verified'] is True and batch['source_only'] is True,
            'Verified Java stop and source batch required')
    require(all(batch[k] == stop[k] for k in ('actual_build', 'actual_PE'))
            and batch['entry'] == stop['actual_observation'], 'Different observed program or entry')
    require(not batch['deferred_UIDs'] and all(batch[k] is False for k in (
        'dispatch_rows_pruned', 'compiled', 'linked', 'executed', 'execution_inferred', 'actual_graph_installed')),
        'Expected a complete uncompiled batch with full dispatch')
    methods = batch['original_method_roots']
    require(prefetch or not batch.get('prefetch_only'), 'Resolution prefetch cannot admit a method batch')
    require(1 <= len(methods) <= (MAX_WALK_METHODS if prefetch else MAX_REQUESTS),
            'Original replay batch size outside compiler limits')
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


def expand_requests(stop, batch, select, *, max_methods=MAX_REQUESTS):
    """Close the verified entry batch over newly visible methods before invoking the compiler."""
    spec = importlib.util.spec_from_file_location(
        'entry_replay_closure', Path(__file__).with_name('original-entry-closure.py'))
    closure = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(closure)
    roots = requests(stop, batch)
    require(batch['compiler_requests'] == roots, 'Prepared requests differ from observed methods')
    require(type(max_methods) is int and 1 <= max_methods <= MAX_REQUESTS, 'Invalid replay method budget')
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
                  select=None, max_methods=MAX_REQUESTS):
    """Optionally complete selection first, then compile once and verify every result."""
    if select is None:
        rows = requests(stop, batch)
        require(type(max_methods) is int and len(rows) <= max_methods <= MAX_REQUESTS, 'Invalid replay method budget')
        plan = None
    else:
        plan = expand_requests(stop, batch, select, max_methods=max_methods)
        rows = plan['requests']
    result = _compile_rows(rows, compiler=compiler, lock=lock, jdk=jdk, ir=ir, work=work,
                           classes=classes, read_class=read_class, workers=workers)
    if plan is not None:
        result['selection_plan'] = plan
    return result


def _encoded(value):
    return json.dumps(value, ensure_ascii=False, separators=(',', ':')).encode('utf8')


def _partitions(rows):
    """Respect both limits of boom-original-replay, including UTF-8 and JSON punctuation."""
    parts, part, size = [], [], 2
    for row in rows:
        width = len(_encoded(row))
        require(width + 2 <= MAX_REQUEST_BYTES, 'One original request exceeds compiler limit')
        if len(part) == MAX_REQUESTS or size + bool(part) + width > MAX_REQUEST_BYTES:
            parts.append(part)
            part, size = [], 2
        size += bool(part) + width
        part.append(row)
    if part:
        parts.append(part)
    return parts


def replay_partitions(stop, batch, closure):
    """Keep the observed roots first and split only after all dependency rounds agree."""
    roots = requests(stop, batch)
    require(roots == batch['compiler_requests'] and closure['verified'] is True
            and closure['fixed_point'] is True and closure['linked'] is closure['executed'] is False
            and closure['actual_parent'] == stop['actual_build'] and closure['actual_PE'] == stop['actual_PE'],
            'Expected a complete source selection for this observed program')
    ids = [row['method_id'] for row in roots]
    explicit, previous = ids.copy(), set()
    require(closure['rounds'], 'Missing original selection history')
    for index, step in enumerate(closure['rounds']):
        current = set(step['methods'])
        new = step['virtual'] + step['constructors']
        require(step['explicit'] == explicit and previous <= current and set(explicit) <= current
                and len(current) == len(step['methods']) and not current.intersection(new)
                and len(new) == len(set(new)) and bool(new) == (index + 1 < len(closure['rounds']))
                and all(type(i) is int and 0 <= i <= 0xffffffff for i in step['methods'] + new),
                'Discontinuous or incomplete original selection')
        explicit.extend(sorted(new))
        previous = current
    by_id = {row['method_id']: row for row in closure['requests']}
    require(len(by_id) == len(closure['requests']) and by_id.keys() == previous
            and all(type(i) is int for i in by_id) and [by_id[i] for i in ids] == roots,
            'Missing, duplicate or changed original requests')
    pending = batch.get('pending_interface_targets', ())
    require(len(pending) == len(set(pending)) and not set(pending).intersection(ids)
            and all(type(i) is int and i in by_id for i in pending), 'Missing interface implementation')
    owners = {}
    for row in by_id.values():
        cid, digest = row['class_id'], row['class_sha256']
        require(type(cid) is int and 0 <= cid <= 0xffffffff and owners.setdefault(cid, digest) == digest
                and all(isinstance(d, str) and re.fullmatch('[0-9a-f]{64}', d) for d in (digest, row['code_sha256']))
                and all(isinstance(row[k], str) and row[k] for k in ('name', 'descriptor')),
                'Inconsistent original method identity across replay partitions')
    return _partitions(roots + [by_id[i] for i in sorted(previous.difference(ids))])


def compile_expansion(stop, batch, closure, *, work, **options):
    """Compile one fixed point in bounded invocations. Failed methods remain explicit."""
    groups = replay_partitions(stop, batch, closure)
    return compile_partitions(groups, work=work, plan=closure, **options)


def compile_partitions(groups, *, work, plan, **options):
    """Share the launch compiler's count and encoded-byte limits across walks."""
    rows = [row for group in groups for row in group]
    require(rows and len(rows) == len({row['method_id'] for row in rows}) and groups == _partitions(rows),
            'Changed or overlapping compiler partitions')
    work = Path(work).absolute()
    work.mkdir()
    parts, methods, failed, missing = [], [], [], []
    for index, rows in enumerate(groups):
        part = _compile_rows(rows, work=work / f'part-{index:04d}', **options)
        result = part['candidate']
        emitted, rejected = result['original_methods'], result['failed_methods']
        require(result['verified'] is True and result['Source_only'] is True
                and result['nominal_ids_unchanged'] is True and result['method_machine_admitted'] is False
                and result['actual_graph_installed'] is False and result['full_game_ready'] is False
                and sorted(m['UID'] for m in emitted + rejected) == sorted(r['method_id'] for r in rows),
                'Replay partition did not account for every original method exactly once')
        methods.extend(emitted)
        failed.extend(rejected)
        missing.extend(result['missing_class_call_sites'])
        parts.append(part)
    candidate = dict(verified=True, Source_only=True, original_methods=methods, failed_methods=failed,
                     missing_class_call_sites=missing, nominal_ids_unchanged=True,
                     complete_classpath_negative_proven=False, unresolved_bridges_implemented=False,
                     method_machine_admitted=False, actual_graph_installed=False, full_game_ready=False)
    return dict(candidate=candidate, parts=parts, selection_plan=plan)


def _compile_rows(rows, *, compiler, lock, jdk, ir, work, classes, read_class, workers=4):
    require(type(workers) is int and 1 <= workers <= 64, 'Replay workers must be between 1 and 64')
    require(1 <= len(rows) <= MAX_REQUESTS, 'Original replay batch size outside compiler limits')
    encoded = _encoded(rows)
    require(len(encoded) <= MAX_REQUEST_BYTES, 'Request file exceeds compiler limit')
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
    return _qualify(rows, encoded, request, stdout, stderr, child, emitted, classes, read_class)


class ReplayStream:
    """Run dependent batches in a single build-only compiler process until the launch walk ends."""

    def __init__(self, *, compiler, lock, jdk, ir, work, classes, read_class, workers=4):
        require(type(workers) is int and 1 <= workers <= 64, 'Invalid replay worker budget')
        self.root = Path(work).absolute()
        self.output = self.root / 'emitted'
        self.argv = [str(Path(compiler).resolve()), '--lock', str(lock), '--jdk-base', str(jdk),
                     '--ir', str(ir), '--stream', '--output', str(self.output), '--workers', str(workers)]
        self.classes, self.read_class = classes, read_class
        self.child, self.stderr = self.root / 'compiler.json', self.root / 'compiler.stderr.log'
        self.process = None
        self.count = 0
        self.failed = False

    def __enter__(self):
        self.root.mkdir()
        with self.stderr.open('xb') as err:
            self.process = subprocess.Popen(self.argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                            stderr=err, creationflags=subprocess.CREATE_NO_WINDOW)
        try:
            with self.child.open('x', encoding='utf8') as log:
                json.dump(dict(PID=self.process.pid, argv=self.argv, CreateNoWindow=True), log)
        except BaseException:
            self._close(abort=True)
            raise
        return self

    def _close(self, *, abort):
        proc, self.process = self.process, None
        if abort and proc.poll() is None:
            proc.kill()
        try:
            proc.stdin.close()
        except BrokenPipeError:
            pass
        try:
            proc.stdout.close()
        finally:
            status = proc.wait()
        if not abort:
            require(status == 0, f'Replay compiler exited with {status}. See {self.stderr}')

    def __exit__(self, kind, value, traceback):
        self._close(abort=kind is not None or self.failed)
        if kind is None:
            require(not self.failed, 'Failed compiler session cannot be reused')

    def compile(self, rows):
        require(self.process is not None and not self.failed, 'Replay compiler is closed or failed')
        require(1 <= len(rows) <= MAX_REQUESTS and len({r['method_id'] for r in rows}) == len(rows),
                'Distinct bounded replay requests required')
        encoded = _encoded(rows)
        require(len(encoded) <= MAX_REQUEST_BYTES and b'\n' not in encoded, 'Invalid replay request size or format')
        name = f'batch-{self.count:04d}'
        folder = self.root / name
        request, stdout = folder / 'requests.json', folder / 'compiler.log'
        emitted = self.output / name
        self.failed = True
        folder.mkdir()
        with request.open('xb') as stream:
            stream.write(encoded)
        self.process.stdin.write(encoded + b'\n')
        self.process.stdin.flush()
        line = self.process.stdout.readline(65537)
        with stdout.open('xb') as stream:
            stream.write(line)
        require(line.endswith(b'\n') and len(line) <= 65536, f'Missing or invalid receipt. See {self.stderr}')
        result = _qualify(rows, encoded, request, stdout, self.stderr, self.child, emitted,
                          self.classes, self.read_class)
        self.count += 1
        self.failed = False
        return result


def _qualify(rows, encoded, request, stdout, stderr, child, emitted, classes, read_class):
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
