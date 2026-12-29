"""BoomAOT server preparation. Optionally link an isolated development candidate."""
import argparse
from collections import Counter, defaultdict, deque
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import zipfile


def _load(name):
    spec = importlib.util.spec_from_file_location('server_batch_' + name, Path(__file__).with_name(name + '.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


SOURCE = _load('original-source-delta')
PROVIDER = _load('constructor-provider-source')
REPLAY = _load('original-method-replay-source')
ASM = _load('original-replay-assembly')
PACK = _load('original-method-pack')
PAIR = _load('compact-assembly-pair')
SPANS = _load('batch-source')
COFF = _load('verify-batch-assembly')
OWNER = _load('jimage-owner-candidate')
BANKS = _load('original-stop-retirement-checks')
DLL = _load('diagnostic-closure')
require, artifact, checked = SOURCE.require, SOURCE.artifact, SOURCE.checked
SERVER = 'server/versions/1.21.1/server-1.21.1.jar'
METHOD = re.compile(r'boom_m(\d+)$')
SYMBOL = re.compile(rb'\bboom_[A-Za-z0-9_]+\b')
ADDRESS = re.compile(rb'^ [0-9a-fA-F]{4}:[0-9a-fA-F]+ (boom_\w+) ([0-9a-fA-F]{16}) ')
FLAGS = dict(linked=False, executed=False, actual_graph_installed=False, full_game_ready=False)


def read(ref):
    return json.loads(checked(ref).read_bytes())


def write(path, data):
    with path.open('x', encoding='utf-8', newline='\n') as f:
        json.dump(data, f, sort_keys=True, separators=(',', ':'), allow_nan=False)
        f.write('\n')
    return artifact(path)


def publish_json(folder, prefix, value):
    """Publish whole records and preserve stale files for diagnosis, even after an interrupted write."""
    folder.mkdir(parents=True, exist_ok=True)
    require(folder.resolve(strict=True) == folder, 'Unexpected cache location')
    raw = (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()
    digest = hashlib.sha256(raw).hexdigest()
    for attempt in range(64):
        suffix = '' if not attempt else f'-copy{attempt:02d}'
        path = folder / f'{prefix}{suffix}-{digest}.json'
        if not os.path.lexists(path):
            with tempfile.TemporaryDirectory(dir=folder) as scratch:
                draft = Path(scratch) / 'pending.json'
                draft.write_bytes(raw)
                try:
                    if os.name == 'nt':
                        draft.rename(path)  # Windows refuses an existing destination.
                    else:
                        path.hardlink_to(draft)
                except FileExistsError:
                    pass
        if path.is_file() and path.resolve() == path and path.stat().st_size == len(raw):
            ref = artifact(path)
            if ref['digest']['sha256'] == digest:
                return ref
    raise ValueError('Too many conflicting cache entries')


def local(ref, cache):
    """Resolve a migrated cache suffix only. The frozen digest remains mandatory."""
    return dict(ref, path=str(PROVIDER.cache_path(ref['path'], cache)))


def original_requests(cls, blob, cached):
    origin = cls['origin']
    require(origin['source_id'] == SERVER and cached['class_id'] == cls['id']
            and cached['source_sha256'] == origin['sha256'] == hashlib.sha256(blob).hexdigest(),
            'Wrong server class or source digest')
    raw = REPLAY.RAW.Source(blob)
    require(raw.name == cls['name'] == cached['name'] and raw.access == cls['access']
            and raw.parent == (cls['superclass'] or '') and raw.interfaces == cls['interfaces'],
            'Class hierarchy differs')
    for uid, original, method in zip(cls['method_ids'], raw.methods, cached['methods'], strict=True):
        code = raw.code(original)
        digest = hashlib.sha256(code['bytes']).hexdigest() if code else None
        require(uid == method['id'] and digest == method['code_sha256']
                and (original['name'], original['descriptor']) == (method['name'], method['descriptor']),
                f'Different original method {uid}')
        if not code:
            require(not method['assembly_emitted'], 'Non-Code method has assembly')
            continue
        request = dict(class_id=cls['id'], method_id=uid, class_sha256=origin['sha256'],
                       code_sha256=digest, name=method['name'], descriptor=method['descriptor'])
        yield request, method, original['access'], len(code['bytes'])


def imports_for(data, spans, uid):
    """Include same-unit direct calls that were absent from the EXTERN header."""
    name = f'boom_m{uid}'
    lo, end = spans[name]
    body, hi = spans[name + '_body']
    require(end <= body and body < hi, 'Original entry/body order differs')
    source = re.sub(rb';[^\r\n]*', b'', data[lo:hi])
    tokens = {token.decode('ascii') for token in SYMBOL.findall(source)}
    return {t for t in tokens if t != name and not t.startswith(name + '_')
            and t not in (f'boom_handlers{uid}', f'boom_handler_rows{uid}')}


def scan(summary, cache, classes, selected, jar):
    """Read each shard and each referenced assembly unit once, in bounded memory."""
    names = {f"classes/{c['id']:06}.json": c for c in classes if c['origin']['source_id'] == SERVER}
    rows, seen, inputs = {}, set(), []
    for shard in summary['shards']:
        ref = local(shard['zip'], cache)
        inputs.append(ref)
        by_unit = defaultdict(list)
        with zipfile.ZipFile(checked(ref)) as archive:
            for name in archive.namelist():
                if name not in names:
                    continue
                require(name not in seen, 'Duplicate server class')
                seen.add(name)
                cls = names[name]
                blob = jar.read(cls['origin']['jar_entry'])
                for req, method, access, size in original_requests(cls, blob, json.loads(archive.read(name))):
                    uid = req['method_id']
                    require(uid not in rows, 'Repeated server method')
                    current = selected.get(str(uid))
                    if current is not None:
                        require(current == dict(class_id=cls['id'], source_sha256=req['class_sha256'],
                                                name=req['name'], descriptor=req['descriptor'],
                                                code_sha256=req['code_sha256']), 'Selection identity differs')
                    row = rows[uid] = dict(request=req, selected=current is not None, size=size, access=access,
                                           calls=method['bindings'],
                                           bindings={b['label']: b['kind'] for b in method['bindings']},
                                           emitted=method['assembly_emitted'])
                    if row['emitted']:
                        require(method['operand_verified'] and method['stage'] == 'assembly_emitted_unlinked'
                                and method['diagnostic'] is None, 'Unverified original assembly')
                        by_unit[method['assembly_unit']].append(uid)
                    else:
                        require(method['diagnostic'] and current is None, 'Missing compiler diagnostic')
                        row['failure'] = method['diagnostic']
        units = {u['id']: u for u in shard['units']}
        for index, ids in by_unit.items():
            ref = local(units[index]['assembly'], cache)
            inputs.append(ref)
            data = checked(ref).read_bytes()
            spans = SPANS.procedure_spans(data)
            for uid in ids:
                row = rows[uid]
                row['procedure_sha256'] = hashlib.sha256(procedures(data, spans, uid)).hexdigest()
                row['imports'] = imports_for(data, spans, uid)
                row['handlers'] = f'boom_handlers{uid} '.encode() in data[spans[f'boom_m{uid}'][1]:
                                                                         spans[f'boom_m{uid}_body'][0]]
    require(seen and seen == names.keys(), 'Incomplete original class inventory')
    return rows, inputs


def providers(image_ref, image, pe, wanted):
    banks = BANKS.linked_banks(image_ref, pe, read=read)
    return active_providers(image, banks, wanted)


def active_providers(image, banks, wanted):
    require(set(banks.values()) == {BANKS.CTOR_BANK, BANKS.ORDINARY_BANK} and len(banks) == 2
            and banks.keys() <= {o['path'] for o in image['objects']}, 'Missing physical diagnostic banks')
    stubs = set()
    for ref in image['objects']:
        if ref['path'] in banks:
            labels, _ = COFF.link_symbols(checked(ref))
            require(labels and stubs.isdisjoint(labels), 'Duplicate diagnostic provider')
            stubs.update(labels)
    present = set(DLL.pe_exports(checked(image['runtime'])))
    # The iterative demand walk can request one complete index for this launch.
    if wanted is not None:
        wanted = {name.encode('ascii') for name in wanted | stubs}
    with checked(image['current_link_map']).open('rb') as f:
        for line in f:
            match = ADDRESS.match(line)
            if match and (wanted is None or match[1] in wanted):
                present.add(match[1].decode('ascii'))
    require(stubs and stubs <= present, 'Diagnostic bank missing from verified map')
    return present - stubs, stubs


def blocked_kind(symbol):
    if METHOD.fullmatch(symbol):
        return 'other_method'
    if symbol.startswith('boom_batch_initialize_'):
        return 'class_initializer'
    if symbol.startswith('boom_s') and symbol[6:7].isdigit():
        return 'static_storage'
    if symbol.startswith('boom_class'):
        return 'class_metadata'
    return 'provider'


def dispatch_adapter(call, request, selection):
    """Only the exact existing same-class CP site can implement a fresh call."""
    label, uid = call['label'], request['method_id']
    site = selection['selected_dispatch_sites'].get(label)
    if not site or call['kind'] != 'virtual_dispatch' or call['opcode'] not in (182, 185):
        return None
    fields = ('label', 'caller_class', 'constant', 'opcode', 'descriptor', 'resolved_method', 'dispatch')
    if (any(site[k] != call[k] for k in fields) or site['diagnostic'] is not None
            or site['class_sha256'] != request['class_sha256'] or call['caller_class'] != request['class_id']
            or site['caller_methods'].count(uid) != 1 or call['caller_method'] != uid
            or call['implemented'] is not False or call['dispatch'].get('receiver_constraint') is None
            or label != f"boom_batch_call_{call['caller_class']}_{call['constant']}_{call['opcode']}"):
        return None
    index = site['table']
    table = selection['selected_dispatch_tables'].get(str(index))
    if (not table or table['id'] != index or table['diagnostic'] is not None
            or table['resolved_method'] != call['resolved_method']
            or table['interface'] != site['dispatch']['interface'] or not table['rows']):
        return None
    names = (f'boom_batch_vtable{index}', 'boom_batch_vconstraints_' + label)
    data = selection['selected_dispatch_data_sha256']
    if label not in selection['selected_function_sha256'] or not all(n in data for n in names):
        return None
    targets = {row['target'] for row in table['rows']}
    targets.add(table['array_target'])
    targets.discard(None)
    if (not targets or any(type(uid) is not int or uid < 0 for uid in targets)
            or any(row['target'] is None and not row['error'] for row in table['rows'])):
        return None
    return dict(call=call, table=index, symbols=[label, *names, *(f'boom_m{i}' for i in sorted(targets))])


def find_adapters(rows, selection):
    """Compute required owners before the single link-map pass. Never invent a target."""
    proposed = {}
    for uid, row in rows.items():
        if row['selected'] or not row['bindings'] or set(row['bindings'].values()) != {'virtual_dispatch'}:
            continue
        calls = row['calls']
        if len(calls) != len(row['bindings']) or not row['bindings'].keys() <= row['imports']:
            continue
        adapters = [dispatch_adapter(call, row['request'], selection) for call in calls]
        if all(adapters):
            proposed[uid] = adapters
    return proposed


def bindings_ready(method, adapters):
    calls = method['bindings']
    return (len(calls) == len(adapters)
            and sorted(calls, key=lambda x: x['label']) == [a['call'] for a in sorted(
                adapters, key=lambda a: a['call']['label'])])


def dependencies(rows, states, known, stubs):
    """Classify external contracts separately from original method dependencies."""
    deps, causes, traces = {}, {}, {}
    for uid, item in rows.items():
        if item['selected']:
            continue
        req = item['request']
        deps[uid], causes[uid] = set(), {}
        label = f'boom_m{uid}'
        if label in known or label + '_body' in known:
            causes[uid]['existing_provider'] = label
        if not item['emitted']:
            causes[uid]['compiler'] = item['failure']
            continue
        if req['class_id'] not in states:
            causes[uid]['class_state'] = str(req['class_id'])
        if req['name'] == '<clinit>':
            causes[uid]['initializer_body'] = label
        if item['handlers']:
            causes[uid]['exception_table'] = label
        if item['access'] & 0x20:
            causes[uid]['monitor'] = label
        # Dispatch selection needs independent receiver and call-site evidence.
        if not item.get('adapters'):
            for symbol, kind in sorted(item['bindings'].items()):
                causes[uid].setdefault(kind, symbol)
        for symbol in sorted(item['imports'] - known):
            if symbol in item['bindings']:
                continue
            if symbol == f'boom_trace_method{uid}':
                traces[uid] = symbol
                continue
            match = METHOD.fullmatch(symbol)
            if match and int(match[1]) in rows and not rows[int(match[1])]['selected']:
                deps[uid].add(int(match[1]))
            else:
                causes[uid].setdefault(blocked_kind(symbol), symbol)
        item['retire'] = label in stubs
    return deps, causes, traces


def schedule(deps, causes, priority):
    """Propagate external blockers backwards. Keep each recursive group intact."""
    callers = defaultdict(set)
    for uid, children in deps.items():
        for child in children:
            callers[child].add(uid)
    failed = {uid: uid for uid in sorted(deps) if causes[uid]}
    queue = deque(failed)
    while queue:
        child = queue.popleft()
        for parent in sorted(callers[child]):
            if parent not in failed:
                failed[parent] = failed[child]
                queue.append(parent)
    # Iterative Kosaraju avoids Python recursion limits on deep call chains.
    active = deps.keys() - failed.keys()
    order, seen = [], set()
    for root in sorted(active, key=lambda i: (i not in priority, i)):
        stack = [(root, False)]
        while stack:
            uid, done = stack.pop()
            if done:
                order.append(uid)
            elif uid not in seen:
                seen.add(uid)
                stack.append((uid, True))
                stack.extend((child, False) for child in sorted(deps[uid]) if child not in seen)
    groups, seen = [], set()
    for root in reversed(order):
        if root in seen:
            continue
        group, queue = set(), [root]
        while queue:
            uid = queue.pop()
            if uid not in seen:
                seen.add(uid)
                group.add(uid)
                queue.extend(callers[uid] & active)
        groups.append(sorted(group))
    groups.reverse()
    require(seen == active, 'Lost method while scheduling')
    return groups, failed


def chunks(groups, limit):
    current = []
    for group in groups:
        if len(group) > limit:
            raise ValueError(f'Recursive group of {len(group)} methods exceeds batch size')
        if len(current) + len(group) > limit:
            yield current
            current = []
        current.extend(group)
    if current:
        yield current


def inventory(coverage_path, pe_path, *, adapt=False):
    coverage_ref, pe_ref = artifact(coverage_path), artifact(pe_path)
    coverage, pe = read(coverage_ref), read(pe_ref)
    image_ref = coverage['actual_build']
    image = read(image_ref)
    require(coverage['verified'] and not coverage['unconfirmed'] and coverage['body_must_have_executable_unwind_frame']
            and coverage['total'] == image['selected_original_methods'] and pe['actual_build'] == image_ref
            and image['inputs_before_after_equal'] and image['full_candidate_link'], 'Unmatched coverage and image')
    selection = read(coverage['selection'])
    selected = selection['selected_methods']
    require(len(selected) == coverage['total'] and selection['dispatch_rows_pruned'] is False,
            'Incomplete selection')
    directory = Path(selection['batch'])
    cache = directory.parents[1]
    require(cache.name == '.boom' and directory.resolve(strict=True) == directory, 'Invalid batch root')
    source = artifact(directory / 'summary.json')
    require(source['digest']['sha256'] == selection['source_batch_summary_sha256'], 'Wrong batch summary')
    summary = read(source)
    class_ref = artifact(Path(selection['plan']) / 'classes.jsonl')
    require(summary['ir_identity'] == selection['batch_ir_identity']
            and summary['input_fingerprint'] == selection['source_input_fingerprint']
            and class_ref['digest']['sha256'] == selection['source_classes_sha256'], 'Different IR or class plan')
    with checked(class_ref).open('rb') as f:
        classes = [json.loads(line) for line in f]
    jar_ref = local(summary['frames']['original_input_files'][SERVER], cache)
    with zipfile.ZipFile(checked(jar_ref)) as jar:
        rows, sources = scan(summary, cache, classes, selected, jar)
    stats = coverage['stats']['vanilla_server']
    installed = {uid for uid, row in rows.items() if row['selected']}
    require(len(rows) == stats['with_code'] and len(installed) == stats['linked'] == stats['selected']
            and sum(r['size'] for r in rows.values()) == stats['code_bytes'], 'Incomplete coverage')
    wanted = {f'boom_m{uid}{suffix}' for uid in rows for suffix in ('', '_body')}
    wanted.update(sym for row in rows.values() for sym in row.get('imports', ()))
    proposed = find_adapters(rows, selection) if adapt else {}
    wanted.update(s for adapters in proposed.values() for a in adapters for s in a['symbols'])
    known, stubs = providers(image_ref, image, pe, wanted)
    for uid, adapters in proposed.items():
        if all(known.issuperset(a['symbols']) for a in adapters):
            rows[uid]['adapters'] = adapters
    require(all(f'boom_m{uid}_body' in known for uid in installed), 'Missing linked method body')
    deps, causes, traces = dependencies(rows, {c['class_id'] for c in selection['selected_classes']}, known, stubs)
    roots = {uid for uid in deps if rows[uid].get('retire')}
    groups, blocked = schedule(deps, causes, roots)
    ready = [uid for group in groups for uid in group]
    counts = dict(methods=len(rows), assembly_emitted=sum(r['emitted'] for r in rows.values()),
                  linked=len(installed), pending=len(deps), batch_candidates=len(ready),
                  diagnostic_candidates=len(roots.intersection(ready)),
                  need_trace_records=len(traces.keys() & set(ready)),
                  blocked_direct=sum(bool(c) for c in causes.values()), blocked_total=len(blocked))
    require(counts['linked'] + len(ready) + len(blocked) == len(rows), 'Unaccounted methods')
    reasons = Counter(key for c in causes.values() for key in c)
    single = Counter(next(iter(c)) for uid, c in causes.items()
                     if len(c) == 1 and blocked.keys().isdisjoint(deps[uid]))
    record = dict(schema=1, coverage=coverage_ref, pe=pe_ref, image=image_ref, selection=coverage['selection'],
                  batch=source, catalog=class_ref, jar=jar_ref, source_units=sources,
                  input_fingerprint=summary['input_fingerprint'], ir_identity=summary['ir_identity'],
                  counts=counts, direct_reasons=dict(reasons), single_reason_without_blocked_callees=dict(single),
                  **FLAGS)
    if adapt:
        record['retained_dispatch_candidates'] = sum(bool(rows[uid].get('adapters')) for uid in ready)
    return record, classes, rows, deps, causes, traces, groups, blocked, known, stubs


def save_plan(folder, record, rows, deps, causes, traces, groups, blocked):
    request_path = folder / 'candidates.jsonl'
    with request_path.open('x', encoding='utf8', newline='\n') as f:
        for group in groups:
            for uid in group:
                row = dict(request=rows[uid]['request'], group=group[0], requires=sorted(deps[uid]),
                           diagnostic=rows[uid]['retire'], trace=traces.get(uid))
                if rows[uid].get('adapters'):
                    row['adapters'] = rows[uid]['adapters']
                f.write(json.dumps(row, separators=(',', ':')) + '\n')
    blocked_path = folder / 'blocked.jsonl'
    with blocked_path.open('x', encoding='utf8', newline='\n') as f:
        for uid, root in sorted(blocked.items()):
            row = dict(method_id=uid, blocked_by=root, causes=causes[root], requires=sorted(deps[uid]))
            f.write(json.dumps(row, separators=(',', ':'), sort_keys=True) + '\n')
    return write(folder / 'inventory.json', dict(record, candidates=artifact(request_path), blocked=artifact(blocked_path)))


def procedures(data, spans, uid):
    name = f'boom_m{uid}'
    return data[spans[name][0]:spans[name + '_body'][1]].replace(b'\r\n', b'\n')


def procedure_delta(uid, fresh, baseline_sha256):
    """Classify a code change without altering either input or discarding the guard."""
    if hashlib.sha256(fresh).hexdigest() == baseline_sha256:
        return 'identical', 0
    branch = f'    jne boom_m{uid}_body_throw\n'.encode('ascii')
    guard = b'    cmp QWORD PTR [r10+16], 0\n' + branch
    prior = fresh
    for space in (b'', b' '):
        prefix = b'    cmp DWORD PTR [r10],' + space + b'0\n' + branch
        prior = prior.replace(prefix + guard, prefix)
    if prior != fresh and hashlib.sha256(prior).hexdigest() == baseline_sha256:
        return 'pending_throwable', (len(fresh) - len(prior)) // len(guard)
    return 'review', 0


def review_batches(rows, receipts):
    """Reopen packed and deferred code and account for every successful translation."""
    stats = Counter()
    seen, review = set(), []
    guards = 0
    for ref in receipts:
        meta = read(ref)
        require(not any(meta[k] for k in FLAGS), 'Expected unlinked batches')
        for source in meta['artifacts']:
            checked(source)
        folder = Path(ref['path']).parent
        files = {Path(r['path']) for r in meta['artifacts']}
        require(folder / 'methods.zip' in files, 'Missing verified archive')
        data, spans = None, {}
        packed = set(meta['packed'])
        if packed:
            require(folder / 'methods.asm' in files, 'Missing verified pack')
            data = (folder / 'methods.asm').read_bytes()
            require(hashlib.sha256(data).hexdigest() == meta['pack']['pair']['projected_sha256'],
                    'Pack differs from paired objects')
            spans = SPANS.procedure_spans(data)
        with zipfile.ZipFile(folder / 'methods.zip') as archive:
            replay = json.loads(archive.read('replay.json'))
            methods = {m['UID']: m for m in replay['original_methods']}
            failed = {m['UID'] for m in replay['failed_methods']}
            require(len(methods) == len(replay['original_methods']) == meta['emitted']
                    and packed <= methods.keys() and methods.keys().isdisjoint(failed)
                    and methods.keys() | failed == set(meta['requested'])
                    and seen.isdisjoint(meta['requested']), 'Inconsistent translated method inventory')
            seen.update(meta['requested'])
            for uid, method in methods.items():
                row = rows[uid]
                request = row['request']
                require(not row['selected'] and method['Class'] == request['class_id']
                        and method['Class_SHA256'] == request['class_sha256']
                        and method['Code_SHA256'] == request['code_sha256'], 'Method origin changed')
                if uid in packed:
                    fresh = procedures(data, spans, uid)
                elif meta['kind'] == 'deferred':
                    unit = archive.read(f'method-{uid}.asm')
                    require(hashlib.sha256(unit).hexdigest() == method['assembly_SHA256'], 'Archive changed')
                    fresh = procedures(unit, SPANS.procedure_spans(unit), uid)
                else:
                    stats['machine_blocked'] += 1
                    continue
                change, count = procedure_delta(uid, fresh, row.get('procedure_sha256'))
                guards += count
                stats[change] += 1
                if change == 'review':
                    review.append(uid)
    return dict(counts=dict(stats), added_pending_checks=guards, review=sorted(review))


def read_coff(path):
    exports, imports = COFF.coff_symbols(path)
    return dict(exports=sorted(exports), imports=sorted(imports), normalized_sha256=PAIR._normalized(path))


def check_replay(report, record, requests, classes, jar, folder):
    require(report['input_fingerprint'] == record['input_fingerprint']
            and report['ir_identity'] == record['ir_identity'], 'Different compiler input epoch')

    def read_asm(ref):
        path = checked(ref)
        require(path.resolve(strict=True).parent == folder, 'Assembly outside the current replay')
        return path.read_text(encoding='ascii')

    return REPLAY.qualify(report, requests, classes,
                          lambda cls: jar.read(cls['origin']['jar_entry']), read_asm)


def filter_units(replay, units, known, earlier, rows=None):
    """Recompute the dependency closure from COFF. Never trust a plan as machine evidence."""
    exports = {}
    for unit in units:
        for symbol in unit['exports']:
            require(symbol not in exports and symbol not in known and symbol not in earlier, 'Duplicate provider')
            exports[symbol] = unit['UID']
    methods = {m['UID']: m for m in replay['original_methods']}
    deps, reasons = {}, {}
    for unit in units:
        uid = unit['UID']
        method = methods[uid]
        missing = set(unit['imports']) - known - earlier
        deps[uid] = {exports[s] for s in missing if s in exports}
        reasons[uid] = sorted(missing - exports.keys())
        adapters = rows[uid].get('adapters', []) if rows else []
        if not bindings_ready(method, adapters) or method['deferred_types'] or method['original_handlers']:
            reasons[uid].append('requires binding, type or exception qualification')
    groups, blocked = schedule(deps, reasons, set())
    kept = {uid for group in groups for uid in group}
    return kept, [dict(method_id=i, blocked_by=root, reasons=reasons[root]) for i, root in sorted(blocked.items())]


def pack_verified(work, replay, units, kept, assembler, reserve):
    members = [m for m in replay['original_methods'] if m['UID'] in kept]
    chosen = [u for u in units if u['UID'] in kept]
    pack = PACK.pack(members, chosen, lambda ref: checked(ref).read_text('ascii'), SPANS.procedure_spans)
    source = pack.pop('assembly').encode('ascii')
    expected = hashlib.sha256(source).hexdigest()
    pair = PAIR.build(checked(assembler), work / 'objects', source, expected_sha256=expected,
                      reserve_bytes=reserve, object_budget=max(8 << 20, len(source) * 2))
    (work / 'methods.asm').write_bytes(source)
    actual = read_coff(work / 'objects' / 'actual.obj')
    require(actual['normalized_sha256'] == pair['normalized_sha256'] == pair['paired_sha256']
            and actual['exports'] == sorted(pack['exports']) and actual['imports'] == pack['imports'],
            'Packed machine symbols differ')
    return dict(pack, pair=pair)


def prepare_batch(work, requests, context, report, folder, scratch, prior, assembler, reserve):
    record, classes, _, _, _, _, _, _, known, stubs = context
    with zipfile.ZipFile(checked(record['jar'])) as jar:
        replay = check_replay(report, record, requests, classes, jar, folder)
    units = []
    if replay['original_methods']:
        result = ASM.assemble_prefetch(replay, [report], checked=checked, assembler=assembler,
                                       work=scratch / 'single', known=known, diagnostics=stubs,
                                       artifact=artifact, read_coff=OWNER.normalized_coff)
        units = result['paired_candidates']['units']
    kept, blocked = filter_units(replay, units, known, prior, context[2])
    pack = pack_verified(work, replay, units, kept, assembler, reserve) if kept else None
    if pack:
        require(set(pack['imports']) <= known | prior, 'Packed unit has unresolved imports')
    methods = [dict(UID=u['UID'], assembly=u['assembly']['digest'], object=u['object']['digest'],
                    canonical=u['canonical_object']['digest']) for u in units]
    with zipfile.ZipFile(work / 'methods.zip', 'x', compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr('replay.json', json.dumps(replay, separators=(',', ':')))
        archive.writestr('pairs.json', json.dumps(methods, separators=(',', ':')))
    return dict(requested=[r['method_id'] for r in requests], emitted=len(units),
                failed=replay['failed_methods'], blocked=blocked, packed=sorted(kept),
                retire=sorted(set(pack['exports']) & stubs) if pack else [], pack=pack, **FLAGS)



def jobs(scope, groups, blocked, size):
    """Do not let a deferred method enter a machine pack via a later wave."""
    if scope in ('pending', 'candidates'):
        for ids in chunks(groups, size):
            yield 'candidates', ids
    if scope in ('pending', 'deferred'):
        ids = sorted(blocked)
        for start in range(0, len(ids), size):
            yield 'deferred', ids[start:start + size]


def archive_deferred(work, requests, context, report, folder):
    """Retain qualified, unlinked assembly for later binding, never temporary paths."""
    record, classes = context[:2]
    with zipfile.ZipFile(checked(record['jar'])) as jar:
        replay = check_replay(report, record, requests, classes, jar, folder)
    sources = {row['method']['id']: row['assembly'] for row in report['methods']}
    with zipfile.ZipFile(work / 'methods.zip', 'x', compression=zipfile.ZIP_DEFLATED, compresslevel=1) as archive:
        archive.writestr('replay.json', json.dumps(replay, separators=(',', ':')))
        for method in replay['original_methods']:
            uid = method['UID']
            text = checked(sources[uid]).read_text('ascii').encode('ascii')
            require(hashlib.sha256(text).hexdigest() == method['assembly_SHA256'], 'Deferred source changed')
            archive.writestr(f'method-{uid}.asm', text)
    return dict(requested=[r['method_id'] for r in requests], emitted=len(replay['original_methods']),
                failed=replay['failed_methods'], blocked=[], packed=[], retire=[], pack=None, **FLAGS)


def deferred_methods(receipt, expected_inventory, wanted):
    """Return only requested methods from a pinned, unlinked batch of the same epoch."""
    meta = read(receipt)
    require(meta['kind'] == 'deferred' and meta['inventory'] == expected_inventory
            and not any(meta[k] for k in FLAGS), 'Wrong deferred batch')
    ref, = meta['artifacts']
    with zipfile.ZipFile(checked(ref)) as archive:
        replay = json.loads(archive.read('replay.json'))
        methods = {r['UID']: r for r in replay['original_methods']}
        require(len(methods) == meta['emitted'] == len(replay['original_methods'])
                and set(wanted) <= methods.keys(), 'Missing or repeated deferred method')
        output = {}
        for uid in wanted:
            source = archive.read(f'method-{uid}.asm')
            require(hashlib.sha256(source).hexdigest() == methods[uid]['assembly_SHA256'],
                    'Stored assembly digest differs')
            output[uid] = (methods[uid], source)
        return output


def replay_manifests(lock, jdk, cache, temp):
    """Give Rust local paths for frozen cache entries. File and catalog hashes stay pinned."""
    inputs, catalog = read(lock), read(jdk)

    def moved(item):
        if '.boom' not in Path(item['path']).parts:
            return item
        current = local(item, cache)
        checked(current)
        return current

    require(inputs['side'] == 'server' and inputs['game_version'] == '1.21.1'
            and inputs['fingerprint'] == catalog['input_fingerprint'], 'Expected matching server inputs')
    inputs['files'] = [moved(f) for f in inputs['files']]
    if 'module_snapshot' in catalog:
        catalog['module_snapshot'] = moved(catalog['module_snapshot'])
    # Only application methods are requested. The compiler reads nominal JDK
    # metadata and the snapshot, never a JDK class relative to this manifest.
    lock_ref = write(temp / 'server.json', inputs)
    path = temp / 'jdk-classes.json'
    if temp.resolve().is_relative_to(cache.resolve()):
        # Keep the per-run filename expected by the replay tool. The catalog is
        # immutable, and its bytes include any paths rewritten after migration.
        shared = publish_json(cache.resolve() / 'boom-aot' / 'replay-manifests', 'jdk-classes', catalog)
        try:
            path.hardlink_to(checked(shared))
        except FileExistsError:
            raise
        except OSError:
            # A filesystem without hard links still supports an isolated replay.
            return lock_ref, write(path, catalog)
        current = artifact(path)
        require(current['digest'] == shared['digest'], 'Changed replay catalog')
        return lock_ref, current
    return lock_ref, write(path, catalog)


def reuse_packs(ref, context, inputs):
    """Revalidate immutable inputs and the complete current dependency cut of the cache."""
    cache = read(ref)
    if cache.get('linked'):
        require(cache['verified'] and cache.get('tool') == 'BoomAOT' and cache['development_only'],
                'Expected a BoomAOT candidate receipt')
        cache = read(cache['translation'])
    current, _, _, deps, _, _, groups, _, known, stubs = context
    keys = ('coverage', 'pe', 'image', 'selection', 'batch', 'catalog', 'jar', 'source_units',
            'input_fingerprint', 'ir_identity')
    verified = []

    def check_inventory(source):
        if source not in verified:
            inventory = read(source)
            require(all(inventory[k] == current[k] for k in keys), 'Incompatible BoomAOT cache')
            verified.append(source)

    require(cache['verified'] and all(not cache[k] for k in FLAGS), 'Expected unlinked packs')
    check_inventory(cache['inventory'])
    eligible = {uid for group in groups for uid in group}
    cached, receipts, previous = set(), [], set()
    for item in cache['batches']:
        meta = read(item)
        if not meta['packed']:
            continue
        ids = set(meta['packed'])
        check_inventory(meta['inventory'])
        require(meta['inputs'] == inputs
                and not meta['failed'] and not meta['blocked'] and ids <= eligible
                and len(ids) == len(meta['packed']) == len(meta['requested']) and ids == set(meta['requested'])
                and not ids & cached and all(deps[u] - ids <= cached for u in ids),
                'Cache does not cover a complete current dependency group')
        expected = {f'boom_m{u}{suffix}' for u in ids for suffix in ('', '_body')}
        pack = meta['pack']
        require(set(pack['exports']) == expected and set(pack['imports']) <= known | previous
                and set(meta['retire']) == stubs & expected, 'Stale cache ownership')
        previous.update(expected)
        receipts.append(item)
        cached.update(ids)
    require(cached, 'Cache contains no eligible machine packs')
    remaining = [[i for i in group if i not in cached] for group in groups]
    return [group for group in remaining if group], receipts, previous


def compile_batches(context, inventory_ref, args):
    record, _, rows, _, _, _, groups, blocked, _, _ = context
    compiler = read(read(record['image'])['current_compiler'])
    tool, ml = artifact(args.compiler), artifact(args.ml64)
    require(compiler['verified'] and compiler['original_replay_tool'] == tool, 'Different replay compiler')
    require(checked(ml).name.lower() == 'ml64.exe', 'ML64 required')
    inputs = [tool, ml, artifact(args.lock), artifact(args.jdk_base), artifact(args.ir / 'summary.json')]
    require(read(inputs[-1])['identity'] == record['ir_identity'], 'IR identity differs')
    out = args.output
    previous, receipts = set(), []
    if args.reuse:
        groups, receipts, previous = reuse_packs(args.reuse, context, inputs)
        print('reusing', len(receipts), 'packs', len(previous) // 2, 'methods', flush=True)
        if not groups and (args.scope == 'candidates' or not blocked):
            for ref in inputs:
                checked(ref)
            return receipts
    reserve = args.reserve_mib << 20
    limit = args.limit
    with tempfile.TemporaryDirectory(dir=out, prefix='replay-') as name:
        temp = Path(name)
        require(temp.resolve(strict=True).parent == out, 'Unexpected replay directory')
        root = temp / 'emitted'
        lock, jdk = replay_manifests(inputs[2], inputs[3], PAIR.ROOT, temp)
        command = [str(checked(tool)), '--lock', str(checked(lock)), '--jdk-base', str(checked(jdk)),
                   '--ir', str(args.ir), '--stream', '--workers', str(args.workers), '--output', str(root)]
        with (out / 'compiler.log').open('xb') as log, subprocess.Popen(
                command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log,
                env=dict(os.environ, TEMP=name, TMP=name, TMPDIR=name),
                creationflags=subprocess.CREATE_NO_WINDOW) as child:
            try:
                for index, (kind, ids) in enumerate(jobs(args.scope, groups, blocked, args.batch_size)):
                    if limit is not None and index >= limit:
                        break
                    require(shutil.disk_usage(out).free >= reserve + (512 << 20), 'Free space reserve reached')
                    requests = [rows[uid]['request'] for uid in ids]
                    line = json.dumps(requests, separators=(',', ':')).encode('ascii')
                    require(len(line) <= 4 << 20, 'Compiler request exceeds protocol limit')
                    child.stdin.write(line + b'\n')
                    child.stdin.flush()
                    reply = child.stdout.readline()
                    require(reply, 'Compiler stopped. Inspect compiler.log')
                    receipt = json.loads(reply)
                    folder = root / f'batch-{index:04d}'
                    require(Path(receipt['report']) == folder / 'report.json'
                            and receipt['requests'] == len(requests) and receipt['runtime_admission_complete'] is False,
                            'Unexpected compiler response')
                    report = json.loads((folder / 'report.json').read_bytes())
                    require(all(report[k] == receipt[k] for k in ('assembly_emitted', 'failed_methods')),
                            'Compiler result counts changed')
                    print('replayed', index, len(ids), flush=True)
                    work = out / f'batch-{index:04d}'
                    work.mkdir()
                    if kind == 'deferred':
                        data = archive_deferred(work, requests, context, report, folder)
                    else:
                        with tempfile.TemporaryDirectory(dir=temp, prefix='coff-') as scratch:
                            data = prepare_batch(work, requests, context, report, folder, Path(scratch),
                                                 previous, ml, reserve)
                    if data['pack']:
                        previous.update(data['pack']['exports'])
                    assets = [artifact(p) for p in sorted(work.rglob('*')) if p.is_file()]
                    ref = write(work / 'receipt.json', dict(data, kind=kind, inventory=inventory_ref, inputs=inputs,
                                                           artifacts=assets))
                    receipts.append(ref)
                    print(kind, index, data['emitted'], 'packed', len(data['packed']),
                          'total', len(previous) // 2, flush=True)
                checked(lock)
                checked(jdk)
                child.stdin.close()
                require(not child.stdout.read() and child.wait() == 0, 'Unexpected compiler exit')
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()
    for ref in inputs:
        checked(ref)
    return receipts


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--coverage', required=True, type=Path)
    p.add_argument('--pe', required=True, type=Path)
    p.add_argument('--output', required=True, type=Path)
    for name in ('compiler', 'ml64', 'lock', 'jdk-base', 'ir'):
        p.add_argument('--' + name, type=Path)
    p.add_argument('--scope', choices=('pending', 'candidates', 'deferred'), default='pending')
    p.add_argument('--batch-size', type=int, default=1024)
    p.add_argument('--workers', type=int, default=2)
    p.add_argument('--limit', type=int, help='Maximum number of whole batches to replay')
    p.add_argument('--reserve-mib', type=int, default=4096)
    p.add_argument('--linker', type=Path, help='Adapt and link an isolated x64 candidate with this link.exe')
    p.add_argument('--reuse', type=Path, help='Reuse matching unlinked packs from a prior verification.json')
    p.add_argument('--main-owner', type=Path, help='Reassemble the retained VM home and JIMAGE owner for this checkout')
    p.add_argument('--development-prefix', action='store_true',
                   help='Verify the full image and launch the original nogui entry in an isolated directory')
    p.add_argument('--timeout', type=int, default=120)
    args = p.parse_args()
    args.output = args.output.absolute()
    require(args.output.parent.resolve(strict=True).is_relative_to(PAIR.ROOT.resolve(strict=True))
            and args.output.resolve() == args.output and not os.path.lexists(args.output),
            'Expected a fresh output directory below .boom')
    tools = [args.compiler, args.ml64, args.lock, args.jdk_base, args.ir]
    require(all(tools) or not any(tools), 'Replay needs compiler, ML64, lock, JDK catalog and IR together')
    require(not args.linker or (all(tools) and args.scope != 'deferred' and args.linker.name.lower() == 'link.exe'),
            'BoomAOT linking requires the complete toolchain and candidate replay')
    require(not args.reuse or args.linker, 'Reused packs need runtime and machine verification')
    require(not args.main_owner or args.linker, 'A relocated VM home requires a new native link')
    require(not args.development_prefix or (args.main_owner and 1 <= args.timeout <= 3600),
            'Development launch requires a verified VM home and a timeout of 1..3600 seconds')
    if args.reuse:
        args.reuse = artifact(args.reuse)
    require(1 <= args.batch_size <= 4096 and 1 <= args.workers <= 32 and args.reserve_mib >= 0
            and (args.limit is None or args.limit > 0), 'Invalid replay limits')
    args.output.mkdir()
    context = inventory(args.coverage, args.pe, adapt=bool(args.linker))
    record, _, rows, deps, causes, traces, groups, blocked, _, _ = context
    plan = save_plan(args.output, record, rows, deps, causes, traces, groups, blocked)
    print('inventory', record['counts'], flush=True)
    receipts = compile_batches(context, plan, args) if args.compiler and (groups or blocked) else []
    audit = review_batches(rows, receipts)
    batches = [read(ref) for ref in receipts]
    result = dict(verified=True, inventory=plan, scope=args.scope, batches=receipts, counts=record['counts'],
                  procedure_review=audit,
                  replayed=sum(len(b['requested']) for b in batches), emitted=sum(b['emitted'] for b in batches),
                  packed=sum(len(b['packed']) for b in batches), retirement_candidates=sum(len(b['retire']) for b in batches),
                  compiler_failures=sum(len(b['failed']) for b in batches),
                  deferred=sum(b['emitted'] for b in batches if b.get('kind') == 'deferred'),
                  machine_blocked=sum(len(b['blocked']) for b in batches), **FLAGS)
    require(result['replayed'] == result['packed'] + result['deferred'] + result['compiler_failures'] + result['machine_blocked'],
            'Batch accounting mismatch')
    require(sum(audit['counts'].values()) == result['emitted'], 'Missing assembly comparison')
    if args.linker:
        require(result['packed'] and not audit['review'], 'No packs or unexplained assembly changes')
        result['reuse'] = args.reuse
        source = write(args.output / 'translation.json', result)
        result = _load('boom-aot-runtime').build(context, source, args)
    candidate = write(args.output / 'verification.json', result)
    print(candidate, flush=True)
    if args.development_prefix:
        entry = _load('boom-aot-entry')
        run = entry.start(candidate, args.output / 'launch', development_prefix=True, timeout=args.timeout)
        raise SystemExit(124 if run['timed_out'] else run['process_exit'])


if __name__ == '__main__':
    main()
