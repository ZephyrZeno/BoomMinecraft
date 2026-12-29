"""Translate a verified ordinary method stop and its outstanding original server dependencies."""
from collections import deque
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
import shutil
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


def stage_system_class(output, cls, catalog, blob):
    """Give Rust the exact system class at its catalog-relative path, independent of any JVM."""
    origin = cls['origin']
    module = origin['source_id'].removeprefix('jdk:')
    binary = cls['name'].replace('/', '.')
    parts = [module, *cls['name'].split('/')]
    require(origin['source_id'] == 'jdk:' + module and origin['binary_name'] == binary
            and catalog['classes'].get(binary) == origin and catalog['mode'] == 'resolved_system_classes'
            and origin['jar_entry'] == '/'.join(parts) + '.class'
            and all(part and part not in ('.', '..') and not part.endswith((' ', '.'))
                    and not any(c in part for c in '\\<>:"|?*/') for part in parts)
            and sha256(blob).hexdigest() == origin['sha256'], 'Different JDK class, module or file layout')
    path = output / 'image' / origin['jar_entry']
    require(path.is_absolute() and path.resolve() == path, 'Unexpected staged JDK class path')
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        with path.open('xb') as stream:
            stream.write(blob)
    ref = artifact(path)
    require(ref['digest']['sha256'] == origin['sha256'], 'Changed staged JDK class')
    return ref


def request_rows(sources, wanted, *, include_libraries=False, jdk_root=None):
    """Read pinned class inputs and keep native, abstract and out-of-scope targets pending."""
    found, skipped, paths = {}, {}, {}
    required = set(wanted)
    require(len(required) == len(wanted) and all(type(n) is int and n >= 0 for n in required),
            'Invalid or duplicate requested method')
    for cls in sources.classes:
        keys = required.intersection(cls['method_ids'])
        if not keys:
            continue
        origin = cls['origin']
        source = origin['source_id']
        library = source.startswith('server/libraries/') and source.endswith('.jar')
        require(keys.isdisjoint(found) and keys.isdisjoint(skipped), 'Duplicated method ownership')
        system = source.startswith('jdk:') and jdk_root is not None
        allowed = source == B.SERVER or (include_libraries and (library or system))
        if origin.get('generated') or origin.get('transformed') or not allowed:
            skipped.update({n: 'outside_server_inputs' for n in keys})
            continue
        blob = sources.files.read(cls)
        if system:
            paths[origin['jar_entry']] = stage_system_class(jdk_root, cls, sources.catalog, blob)
        else:
            require(source in sources.archive_records, 'Missing pinned server input')
            paths[source] = sources.archive_records[source]
        require(sha256(blob).hexdigest() == origin['sha256'], 'Different class in dependency walk')
        raw = B.REPLAY.RAW.Source(blob)
        require(raw.name == cls['name'] and raw.access == cls['access'], 'Different original method owner')
        for uid, method in zip(cls['method_ids'], raw.methods, strict=True):
            if uid not in required:
                continue
            code = raw.code(method)
            require(uid not in found and uid not in skipped, 'Repeated method definition')
            if method['access'] & 0x500:
                require(not code, 'Unexpected native or abstract Code')
                skipped[uid] = 'no_Java_Code'
                continue
            require(code, 'Missing original Code')
            found[uid] = dict(class_id=cls['id'], method_id=uid, name=method['name'], descriptor=method['descriptor'],
                              class_sha256=origin['sha256'], code_sha256=sha256(code['bytes']).hexdigest())
    require(found.keys() | skipped.keys() == required, 'Missing method in original catalog')
    return [found[uid] for uid in wanted if uid in found], skipped, paths


def root_rows(sources, wanted, cid, output, *, external):
    """A library or system method can itself be the first observed missing method."""
    require(wanted and type(cid) is int and 0 <= cid < len(sources.classes), 'Missing original method owner')
    cls = sources.classes[cid]
    require(cls['id'] == cid and wanted[0] in cls['method_ids'], 'Wrong original root declaration')
    if external:
        require(len(wanted) == 1, 'Library roots require independent discovery')
        if cls['origin']['source_id'] == B.SERVER:
            return [], {wanted[0]: 'unregistered_server_method'}, {}
        rows, skipped, archives = request_rows(sources, wanted, include_libraries=True, jdk_root=output)
    else:
        rows, skipped, archives = request_rows(sources, wanted)
    if skipped:
        require(external and not rows and set(skipped) == {wanted[0]}, 'Missing registered server method')
    else:
        require(rows and rows[0]['class_id'] == cid and [r['method_id'] for r in rows] == wanted,
                'Wrong registered method stop')
    return rows, skipped, archives


def observed_frame(receipt, physical, fields):
    """The feedback reader already verified the class failure report against the native process."""
    if receipt is None:
        return None
    observed = read(receipt)
    require(observed['verified'] and observed['natural_termination'] and not observed['timed_out']
            and observed['process_exit'] == 86 and read(observed['actual_build']) == physical
            and observed['main_source_row'] == observed['first_diagnostic_row'] == fields[0],
            'Different native dispatch observation')
    rows = observed['class_failures']['rows']
    if len(rows) < 2:
        return rows[0] if rows else None
    # The report is ordered by class ID. A tie at different call sites gives no unique caller.
    depth = max(row['depth'] for row in rows)
    deepest = [row for row in rows if row['depth'] == depth]
    sites = {(row['kind'], row['UID'], row['PC']) for row in deepest}
    return deepest[0] if len(sites) == 1 else None


def leaf_return(code):
    """Small constant returns need no field, method, or constant pool linkage."""
    if not code or code['handlers']:
        return False
    data = code['bytes']
    if len(data) == 2:
        value, ret = data
        return ((value == 1 and ret == 176) or (2 <= value <= 8 and ret == 172)
                or (9 <= value <= 10 and ret == 173) or (11 <= value <= 13 and ret == 174)
                or (14 <= value <= 15 and ret == 175))
    return (data == b'\xb1' or len(data) == 3 and data[0] == 16 and data[2] == 172
            or len(data) == 4 and data[0] == 17 and data[3] == 172)


def following_sites(selection, cls, raw, code, caller, pc):
    """Identify later virtual calls in the same original Code, using installed site identities."""
    later = {}
    for op in B.REPLAY.RAW.stream(code['bytes']):
        if op['pc'] <= pc or op['opcode'] not in (182, 185):
            continue
        cp, opcode = B.REPLAY.constant_index(op), op['opcode']
        label = f"boom_batch_call_{cls['id']}_{cp}_{opcode}"
        site = selection['selected_dispatch_sites'].get(label)
        if not site or site.get('diagnostic') is not None or caller not in site['caller_methods']:
            continue
        member = raw.symbol(cp)['Method']
        require(site['label'] == label and site['class_sha256'] == cls['origin']['sha256']
                and (site['caller_class'], site['constant'], site['opcode']) == (cls['id'], cp, opcode)
                and site['descriptor'] == member['descriptor'], 'Different subsequent dispatch site')
        later.setdefault(label, dict(PC=op['pc'], name=member['name']))
    return later


def comparison_site(selection, cls, raw):
    """Find one original Object.equals instruction in the observed hash caller's class."""
    for label, site in selection['selected_dispatch_sites'].items():
        if (site.get('caller_class') != cls['id'] or site['opcode'] != 182 or site.get('diagnostic') is not None
                or site['descriptor'] != '(Ljava/lang/Object;)Z'):
            continue
        member = raw.symbol(site['constant'])['Method']
        if (member['owner'], member['name']) != ('java/lang/Object', 'equals'):
            continue
        for uid in site['caller_methods']:
            host = selection['selected_methods'].get(str(uid))
            if not host or not host.get('code_sha256'):
                continue
            require(host['class_id'] == cls['id'] and host['source_sha256'] == cls['origin']['sha256']
                    and uid in cls['method_ids'], 'Different equality caller class')
            code = raw.code(raw.methods[cls['method_ids'].index(uid)])
            require(code and sha256(code['bytes']).hexdigest() == host['code_sha256'], 'Different equality caller')
            calls = following_sites(selection, cls, raw, code, uid, -1)
            require(label in calls, 'Missing equality instruction')
            return {label: dict(calls[label], caller=uid)}
    return {}


def field_reader(raw, method, code):
    """Accept only an exact instance field read with the matching return instruction."""
    if not code or code['handlers'] or not method['descriptor'].startswith('()'):
        return False
    data = code['bytes']
    if len(data) != 5 or data[:2] != b'\x2a\xb4':
        return False
    field = raw.symbol(int.from_bytes(data[2:4], 'big'))['Field']
    desc = field['descriptor']
    ret = {'J': 173, 'F': 174, 'D': 175, 'L': 176, '[': 176}.get(desc[0], 172)
    return (field['owner'] == raw.name and method['descriptor'] == '()' + desc and data[4] == ret
            and any(f['name'] == field['name'] and f['descriptor'] == desc and not f['access'] & 8 for f in raw.fields))


def local_receiver_sites(sources, selection, root):
    """Look for no-argument calls immediately following aload_0 in the requested body."""
    cls = sources.classes[root['class_id']]
    raw = sources.raw(cls)
    uid = root['method_id']
    method = raw.methods[cls['method_ids'].index(uid)]
    code = raw.code(method)
    if method['access'] & 8 or not code or len(code['bytes']) > 128:
        return {}
    require(sha256(code['bytes']).hexdigest() == root['code_sha256'], 'Different receiver or allocation caller')
    sites = following_sites(selection, cls, raw, code, uid, -1)
    loads = {op['pc'] + 1 for op in B.REPLAY.RAW.stream(code['bytes']) if op['opcode'] == 42}
    return {key: dict(row, caller=uid) for key, row in sites.items()
            if row['PC'] in loads and selection['selected_dispatch_sites'][key]['descriptor'].startswith('()')}


def receiver_requests(sources, selection, roots, origin_rows, classes, lookup, attempted, limit, carried, *,
                      later=None):
    """Collect bounded siblings on verified receiver rows, including one hop through a new object."""
    if limit <= 0 or selection.get('dispatch_rows_pruned'):
        return [], []
    anchor = sources.classes[roots[0]['class_id']]['origin']
    archive, loader = anchor['source_id'], anchor.get('loader')
    if not loader or not (archive == B.SERVER or archive.startswith('server/libraries/') and archive.endswith('.jar')):
        return [], []
    family = {}
    for cls in sources.classes:
        src = cls['origin']
        if (cls['id'] in classes and src.get('source_id') == archive and src.get('loader') == loader
                and not src.get('generated') and not src.get('transformed')):
            require(cls['name'] not in family, 'Ambiguous receiver class')
            family[cls['name']] = cls
    receivers = {r['class_id'] for r in roots
                 if any(row['receiver'] == r['class_id'] and row['target'] == r['method_id']
                        and not row['error'] for row in origin_rows)
                 and family.get(sources.classes[r['class_id']]['name']) == sources.classes[r['class_id']]}
    if not receivers:
        return [], []
    earlier = {}
    # A prior verified pack may have installed an operation on a second receiver of this site.
    for row in origin_rows:
        cid = row['receiver']
        if cid in receivers or row['error'] or row['target'] is None or cid not in classes:
            continue
        cls = sources.classes[cid]
        if family.get(cls['name']) != cls or row['target'] not in cls['method_ids']:
            continue
        prior = carried.intersection(cls['method_ids'])
        if prior and len(earlier) < 4:
            earlier[cid] = min(prior)
    requests, evidence = [], []
    seen = set(attempted) | carried
    allocated = {}

    def collect(batch, positions=None, *, readers=False):
        sites = {}
        for label, site in selection['selected_dispatch_sites'].items():
            if positions is not None and label not in positions:
                continue
            if site.get('diagnostic') is None and site.get('caller_methods') and site['opcode'] in (182, 185):
                sites.setdefault(site['table'], (label, site))
        candidates = {}
        for tid, (label, site) in sites.items():
            table = selection['selected_dispatch_tables'].get(str(tid))
            if not table or table.get('diagnostic') is not None:
                continue
            for row in table['rows']:
                uid, cid = row['target'], row['receiver']
                if (cid not in batch or row['error'] or uid is None or uid in seen
                        or str(uid) in selection['selected_methods']):
                    continue
                candidates.setdefault((uid, cid), (label, site, table))
        _, stops = lookup({f'boom_m{uid}' for uid, _ in candidates})
        for uid, cid in sorted(candidates):
            if len(requests) >= limit:
                break
            if uid in seen or f'boom_m{uid}' not in stops:
                continue
            label, site, table = candidates[uid, cid]
            require(site['label'] == label and table['id'] == site['table']
                    and table['resolved_method'] == site['resolved_method']
                    and table['interface'] == (site['opcode'] == 185), 'Different receiver dispatch')
            receiver = sources.classes[cid]
            owner = receiver
            if uid not in owner['method_ids']:
                owner = family.get(receiver['superclass'])
                if not owner or uid not in owner['method_ids']:
                    continue
            for cls in (receiver, owner):
                require(cls['origin']['sha256'] == classes[cls['id']], 'Different receiver class source')
            raw = sources.raw(owner)
            method = raw.methods[owner['method_ids'].index(uid)]
            if method['access'] & 0x52a or method['name'].startswith('<'):
                continue
            require(method['descriptor'] == site['descriptor']
                    and (positions is None or method['name'] == positions[label]['name']),
                    'Different receiver target descriptor')
            code = raw.code(method)
            if not code or not 0 < len(code['bytes']) <= 64:
                continue
            if readers and not (field_reader(raw, method, code) or leaf_return(code)):
                continue
            seen.add(uid)
            requests.append(dict(method_id=uid, class_id=owner['id'], name=method['name'], descriptor=method['descriptor'],
                                 class_sha256=classes[owner['id']], code_sha256=sha256(code['bytes']).hexdigest()))
            evidence.append(dict(method=uid, receiver=cid, site=label, table=table['id'],
                                 retained=earlier.get(cid), allocation=batch[cid]))
            if positions is not None:
                evidence[-1]['caller_PC'] = positions[label]['PC']
                if 'caller' in positions[label]:
                    evidence[-1]['caller_UID'] = positions[label]['caller']

    root = roots[0]
    host = sources.classes[root['class_id']]
    if family.get(host['name']) == host:
        sites = local_receiver_sites(sources, selection, root)
        if sites:
            inherited = {row['receiver'] for row in origin_rows if not row['error']
                         and row['target'] == root['method_id'] and row['receiver'] in classes
                         and family.get(sources.classes[row['receiver']]['name']) == sources.classes[row['receiver']]}
            collect(dict.fromkeys(inherited), sites, readers=True)
            if requests:
                return requests, evidence
    collect(dict.fromkeys(receivers | earlier.keys()), later)
    if later is None and len(requests) < limit:
        for request in [*roots, *requests]:
            owner = sources.classes[request['class_id']]
            if family.get(owner['name']) != owner:
                continue
            raw = sources.raw(owner)
            code = raw.code(raw.methods[owner['method_ids'].index(request['method_id'])])
            if not code or len(code['bytes']) > 64:
                continue
            require(sha256(code['bytes']).hexdigest() == request['code_sha256'], 'Different allocation caller')
            for op in B.REPLAY.RAW.stream(code['bytes']):
                if op['opcode'] != 187:
                    continue
                cp = B.REPLAY.constant_index(op)
                child = family.get(raw.symbol(cp)['Class'])
                if child and child['id'] not in receivers and child['id'] not in earlier:
                    allocated.setdefault(child['id'], dict(caller=request['method_id'], PC=op['pc'], constant=cp))
        if allocated:
            collect(allocated)
    return requests, evidence


def dispatch_peers(sources, selection, root, frame, lookup, attempted, limit, *, carried=None):
    """Start at an observed call, optionally walk verified dispatch rows on the same receivers."""
    if not frame or limit <= 0 or selection.get('dispatch_rows_pruned'):
        return None
    caller, pc = frame['UID'], frame['PC']
    host = selection['selected_methods'].get(str(caller))
    if not host or not host.get('code_sha256'):
        return None
    cls = sources.classes[host['class_id']]
    raw = sources.raw(cls)
    require(cls['id'] == host['class_id'] and caller in cls['method_ids'], 'Wrong dispatch caller class')
    method = raw.methods[cls['method_ids'].index(caller)]
    code = raw.code(method)
    if not code or not 0 <= pc < len(code['bytes']) or code['bytes'][pc] not in (182, 185):
        return None
    require(host['source_sha256'] == cls['origin']['sha256']
            and host['code_sha256'] == sha256(code['bytes']).hexdigest(), 'Different dispatch caller')
    ins = next((i for i in B.REPLAY.RAW.stream(code['bytes']) if i['pc'] == pc), None)
    if not ins:
        return None
    cp, opcode = B.REPLAY.constant_index(ins), ins['opcode']
    label = f"boom_batch_call_{cls['id']}_{cp}_{opcode}"
    site = selection['selected_dispatch_sites'].get(label)
    if not site or site.get('diagnostic') is not None or caller not in site['caller_methods']:
        return None
    member = raw.symbol(cp)['Method']
    if (member['name'], member['descriptor']) != (root['name'], root['descriptor']):
        return None
    table = selection['selected_dispatch_tables'].get(str(site['table']))
    if not table or table.get('diagnostic') is not None:
        return None
    require(site['label'] == label and site['class_sha256'] == host['source_sha256']
            and (site['caller_class'], site['constant'], site['opcode']) == (cls['id'], cp, opcode)
            and site['descriptor'] == member['descriptor'] and site['resolved_method'] == table['resolved_method']
            and table['id'] == site['table'] and table['interface'] == (opcode == 185),
            'Different selected dispatch site')
    rows = [row for row in table['rows'] if row['error'] == 0 and row['target'] is not None]
    if not any(row['target'] == root['method_id'] for row in rows):
        return None
    classes = {c['class_id']: c['source_sha256'] for c in selection['selected_classes']}
    targets = {r['target'] for r in rows if r['target'] not in attempted and r['receiver'] in classes}
    _, stops = lookup({f'boom_m{uid}' for uid in targets})
    archive = sources.classes[root['class_id']]['origin']['source_id']
    peers = {}
    for row in rows:
        uid, cid = row['target'], row['receiver']
        if cid not in classes or uid in peers or uid not in targets or f'boom_m{uid}' not in stops:
            continue
        owner = sources.classes[cid]
        origin = owner['origin']
        if (origin.get('generated') or origin.get('transformed') or uid not in owner['method_ids']
                or str(uid) in selection['selected_methods'] or origin['source_id'] != archive
                or origin.get('loader') != sources.classes[root['class_id']]['origin'].get('loader')):
            continue
        require(owner['id'] == cid and origin['sha256'] == classes[cid], 'Different selected receiver Class')
        java = sources.raw(owner)
        impl = java.methods[owner['method_ids'].index(uid)]
        if impl['access'] & 0x528 or (impl['name'], impl['descriptor']) != (root['name'], root['descriptor']):
            continue
        body = java.code(impl)
        if leaf_return(body):
            peers[uid] = dict(method_id=uid, class_id=cid, name=impl['name'], descriptor=impl['descriptor'],
                              class_sha256=classes[cid], code_sha256=sha256(body['bytes']).hexdigest())
    leaves = [peers[uid] for uid in sorted(peers)[:min(8, limit)]]
    extras, evidence = [], []
    if carried is not None:
        fixed_contract = (member.get('owner') == 'java/lang/Object' and
                          (member['name'], member['descriptor']) in (('hashCode', '()I'), ('equals', '(Ljava/lang/Object;)Z')))
        later = following_sites(selection, cls, raw, code, caller, pc) if not carried or fixed_contract else None
        if fixed_contract and member['name'] == 'hashCode':
            for key, row in comparison_site(selection, cls, raw).items():
                later.setdefault(key, row)
        extras, evidence = receiver_requests(sources, selection, [root, *leaves], rows, classes, lookup,
                                             set(attempted) | set(peers), limit - len(leaves), carried, later=later)
    if not leaves and not extras:
        return None
    result = dict(caller=caller, PC=pc, site=label, table=table['id'], observed=root['method_id'],
                  requests=leaves + extras)
    if evidence:
        result['receivers'] = evidence
    return result


def emit(output, session, ml, inventory, rows):
    result = session.compile(rows)
    replay, report = result['candidate'], read(artifact(result['report']))
    require(report['input_fingerprint'] == inventory['input_fingerprint']
            and report['ir_identity'] == inventory['ir_identity'], 'Mismatched compiler replay')
    paired = None
    if replay['original_methods']:
        machine = B.ASM.assemble_prefetch(replay, [report], checked=checked, assembler=ml, work=output / 'objects',
                                         known=set(), diagnostics=set(), artifact=artifact,
                                         read_coff=B.OWNER.normalized_coff)
        paired = machine['paired_candidates']
    return replay, paired, [artifact(path) for path in result['files']]


class ProviderIndex:
    """Read the verified physical map once per launch. Keep diagnostics distinct from real providers."""
    def __init__(self, build, banks):
        self.inputs = [build['current_link_map'], build['runtime'],
                       *(ref for ref in build['objects'] if ref['path'] in banks)]
        self.known, self.stops = B.active_providers(build, banks, None)

    def __call__(self, symbols):
        return self.known & symbols, self.stops & symbols

    def verify(self):
        for ref in self.inputs:
            checked(ref)


def providers(build, banks, units, lookup=None):
    symbols = {name for unit in units for k in ('exports', 'imports') for name in unit[k]}
    return lookup(symbols) if lookup else B.active_providers(build, banks, symbols)


def frontier(closure, attempted, budget, implicit=()):
    """An unavailable or rejected target stays in the closure, without blocking unrelated work."""
    remaining = set(closure['absent_imports']) | set(closure['diagnostic_imports'])
    methods = sorted(int(m[1]) for name in remaining if (m := B.METHOD.fullmatch(name)))
    require(len(remaining) == len(closure['absent_imports']) + len(closure['diagnostic_imports'])
            and all(f'boom_m{uid}' in remaining for uid in methods), 'Conflicting or invalid method import')
    available = sorted((set(methods) | set(implicit)) - attempted)
    limit = min(budget, REPLAY.MAX_REQUESTS)
    return available[:limit], available[limit:]


def finalize(output, build, banks, sources, storage, dispatch_ref, session, ml, inventory, methods, units,
             attempted, budget, lookup=None):
    """Check static data and prepare the initialization entries, even if other call sites remain open."""
    initializer = B._load('boom-aot-demand-initializers')
    if not storage or 'deferred' in storage:
        return dict(storage=storage, **B.FLAGS)
    require(read(storage)['dispatch'] == dispatch_ref, 'Class storage from another dispatch batch')
    work = read(read(dispatch_ref)['implicit'])
    missing = set(work['required_initializers']) - attempted
    extra = [row for row in work['requests'] if row['method_id'] in missing][:min(budget, REPLAY.MAX_REQUESTS)]
    prefetch = None
    if extra:
        folder = output / 'initializer-bodies'
        folder.mkdir()
        rows, skipped, archives = request_rows(sources, [r['method_id'] for r in extra], include_libraries=True, jdk_root=output)
        require(rows == [r for r in extra if r['method_id'] not in skipped]
                and all(r['name'] == '<clinit>' and r['descriptor'] == '()V' for r in rows),
                'Different final initializer requests')
        record = dict(requests=rows, skipped={str(k): v for k, v in skipped.items()}, archives=archives, **B.FLAGS)
        if rows:
            replay, paired, artifacts = emit(folder, session, ml, inventory, rows)
            record.update(replay=replay, artifacts=artifacts)
            if paired:
                record.update(units=paired['units'], bytes=paired['Code_bytes'], original_PCs=paired['original_PCs'])
                methods = methods + replay['original_methods']
                units = units + paired['units']
        for ref in archives.values():
            checked(ref)
        prefetch = B.write(folder / 'verification.json', record)
    result = initializer.prepare(output / 'initializers', storage, build, banks, sources, ml, methods, units,
                                 lookup=lookup)
    return dict(storage=storage, prefetch=prefetch, initializers=result, methods=len(methods), **B.FLAGS)


def extend(output, build, banks, sources, inventory, session, ml, root, pairs, *, max_batches=8, budget=512,
           restored=(), lookup=None, installed_banks=None, context=None):
    """Recheck all accumulated callers against the installed image after each independent batch."""
    require(type(max_batches) is int and max_batches > 0 and type(budget) is int and budget > 0,
            'Invalid dispatch expansion limits')
    adapters = B._load('boom-aot-demand-adapters')
    implicit = B._load('boom-aot-demand-implicit')
    groups = [(root, pairs), *restored]
    methods = [m for source, _ in groups for m in source['original_methods']]
    units = [u for _, machine in groups for u in machine['units']]
    attempted = {m['UID'] for m in methods}
    batches, steps = [], []
    if context is None:
        context = adapters.context(build, inventory, sources, ml)
    while True:
        index = len(batches)
        folder = output / f'dispatch-{index:03d}'
        folder.mkdir()
        if index or restored:
            known, stubs = providers(build, banks, units, lookup)
            pairs = dict(B.ASM.classify(units, known, stubs), units=units)
        extra = implicit.discover(adapters.F.LAMBDA, sources, context[2], groups, pairs['available_imports'])
        dispatch = adapters.prepare(folder, build, sources, context, methods, pairs, banks, ml, lookup,
                                    extra.get('dynamic', {}).get('sites'))
        pinned = {r['method_id']: r for r in extra['requests']}
        dispatch['implicit'] = B.write(folder / 'implicit.json', extra)
        ref = B.write(folder / 'verification.json', dispatch)
        closure = dispatch['closure']
        steps.append(dict(adapters=ref, methods=len(units), pending=len(closure['absent_imports']),
                          diagnostics=len(closure['diagnostic_imports'])))
        print('method expansion', index, steps[-1]['methods'], 'pending', steps[-1]['pending'],
              'diagnostics', steps[-1]['diagnostics'], flush=True)
        wanted, boundary = frontier(closure, attempted, budget, pinned)
        if not wanted:
            reason = 'method_limit' if boundary else 'no_new_methods'
            break
        if index >= max_batches:
            boundary = wanted + boundary
            reason = 'batch_limit'
            break
        if shutil.disk_usage(output).free < (1 << 30) + (256 << 20):
            boundary = wanted + boundary
            reason = 'disk_space'
            break
        path = output / f'targets-{index:03d}'
        path.mkdir()
        rows, skipped, archives = request_rows(sources, wanted, include_libraries=True, jdk_root=output)
        require(all(pinned.get(r['method_id'], r) == r for r in rows), 'Different implicit method source')
        record = dict(requested=wanted, requests=rows, archives=archives, adapters=ref,
                      skipped={str(k): reason for k, reason in skipped.items()}, **B.FLAGS)
        if rows:
            replay, paired, artifacts = emit(path, session, ml, inventory, rows)
            record.update(replay=replay, artifacts=artifacts)
            if paired:
                groups.append((replay, paired))
                methods.extend(replay['original_methods'])
                units.extend(paired['units'])
                record.update(units=paired['units'], bytes=paired['Code_bytes'], original_PCs=paired['original_PCs'])
        for item in archives.values():
            checked(item)
        batches.append(B.write(path / 'verification.json', record))
        budget -= len(wanted)
        attempted.update(wanted)
        if 'units' not in record:
            reason = 'no_emission'
            break
    classes = None
    if extra.get('required_class_states') and ('demand_audit' in build or 'record_audit' in build):
        # The callback-only storage builder cannot consume a replaced class directory.
        classes = dict(storage=dict(deferred='demand_class_storage', **B.FLAGS), **B.FLAGS)
    elif extra.get('required_class_states'):
        storage = B._load('boom-aot-demand-storage')
        proposal = storage.prepare(output / 'storage', build, banks, sources, context, ref, ml, lookup=lookup)
        classes = finalize(output, build, banks, sources, proposal, ref, session, ml, inventory, methods, units,
                           attempted, budget, lookup)
    factories = None
    if reason == 'no_new_methods' and classes and dispatch.get('status') == 'dispatch_paired':
        initializers = classes.get('initializers')
        pending = {site['label'] for site in dispatch['deferred_calls']}
        if (initializers and 'path' in initializers and pending and pending <= extra['dynamic']['sites'].keys()
                and not read(initializers)['pending_initializers']):
            generator = B._load('boom-aot-demand-factories')
            factories = generator.prepare(output / 'factories', build, banks, sources, context, methods, units,
                                          ref, initializers, ml, lookup=lookup)
    proposal = None
    if factories and 'path' in factories and read(factories)['closure']['all_imports_resolved']:
        linker = B._load('boom-aot-demand-link')
        proposal = linker.prepare(output / 'proposal', build, banks, sources, methods, units, factories, ml)
    result = dict(steps=steps, batches=batches, adapters=ref, boundary=boundary, reason=reason, classes=classes,
                  methods=len(units), closure=closure, factories=factories, proposal=proposal, **B.FLAGS)
    if (installed_banks and reason == 'no_new_methods' and not classes and not factories
            and dispatch['deferred_calls']):
        generator = B._load('boom-aot-demand-factories')
        nested = generator.project_nested(output / 'nested', sources, context, methods, units, ref)
        if nested:
            result['nested_factories'] = nested
    if (installed_banks and reason == 'no_new_methods' and not classes and not factories
            and not dispatch['deferred_calls'] and closure['all_imports_resolved']):
        linker = B._load('boom-aot-demand-link')
        result['ordinary_symbols'] = linker.prepare_ordinary(output / 'ordinary', build, sources, methods, units,
                                                              ref, ml, *installed_banks)
    return result


def requested_method(fields, factory=None):
    """Keep the original row as the cache identity, even for an unlinked implementation."""
    _, kind, cid, uid, operand, opcode = fields
    if factory is None:
        require((kind, operand, opcode) == (1, 0, 0), 'Expected an ordinary method diagnostic')
        return cid, uid
    member = factory['implementation_member']
    handle = factory['implementation']
    static = (handle['reference_kind'] == 6 and member['access'] & 0x508 == 8
              and not member['name'].startswith('<'))
    converted = (handle['reference_kind'] in (5, 8)
                 and B._load('original-captured-factories').boolean_function(factory))
    require((kind, opcode) == (3, 186) and factory['host']['class_id'] == cid and factory['constant'] == operand
            and factory['binding_label'] == f'boom_batch_call_{cid}_{operand}_186'
            and any(row['method'] == uid for row in factory.get('source_instructions', [factory['source_instruction']]))
            and (static or converted) and not factory['captures'] and member['code_sha256']
            and all(handle[k] == member[k] for k in ('owner', 'name', 'descriptor')),
            'Unrelated static or converted implementation request')
    return member['class_id'], member['method']


def compile_observed(output, build, fields, sources_type, owners, runtime, *, ordinary, receipt, retained=None):
    """Preserve the independently observed request if prefetch cannot produce a complete batch."""
    def compile_batch(path, receivers):
        return compile_methods(path, build, fields, sources_type, owners, runtime, ordinary=ordinary,
                               retained=retained, receipt=receipt, receivers=receivers)

    result = compile_batch(output, True)
    prefetch = result.get('dispatch_prefetch') or {}
    expansion = result.get('expansion') or {}
    if not prefetch.get('receivers') or 'path' in (expansion.get('ordinary_symbols') or {}):
        return result
    if expansion.get('reason') == 'disk_space':
        return result
    if expansion.get('classes') and B._load('boom-aot-cumulative').class_batch(expansion):
        return result
    trial = B.write(output / 'receiver-attempt.json', result)
    observed = compile_batch(output / 'observed', False)
    return dict(observed, deferred_receivers=trial)


def compile_methods(output, build, fields, sources_type, owners, runtime, *, ordinary=None, factory=None,
                    retained=None, receipt=None, receivers=False):
    cid, uid = requested_method(fields, factory)
    translation = read(build['translation'])
    inventory = read(translation['inventory'])
    with checked(inventory['blocked']).open('rb') as stream:
        blocked = {}
        for row in map(json.loads, stream):
            require(row['method_id'] not in blocked, 'Repeated blocked method')
            blocked[row['method_id']] = row
    external = uid not in blocked
    wanted, boundary = ([uid], []) if external else closure(blocked, uid, min(512, REPLAY.MAX_REQUESTS))
    change = owners[B.BANKS.ORDINARY_BANK]
    require(all(build['objects'].count(u['object']) == 1 for u in owners.values()),
            'Wrong linked method bank')
    banks = {u['object']['path']: role for role, u in owners.items()}
    candidates = {f'boom_m{key}' for key in [*wanted, *boundary]}
    lookup = ProviderIndex(build, banks)
    existing, stops = lookup(candidates)
    require(f'boom_m{uid}' not in existing and (factory is not None or f'boom_m{uid}' in stops),
            'Expected an unlinked implementation or an installed method stop')
    carried = set()
    if retained is not None:
        require(factory is None and ordinary is not None and retained['build']['translation'] == build['translation']
                and retained['build']['objects'].count(retained['bank']['object']) == 1,
                'Detached installed methods')
        carried = set(retained['methods'])
        require(uid not in carried, 'Observed method already present in the retained batch')
    installed = [key for key in wanted if f'boom_m{key}' in existing or key in carried]
    wanted = [key for key in wanted if key not in installed]
    inputs = read(translation['batches'][0])['inputs']
    tool, ml, lock, jdk, ir = inputs
    compiler = read(read(build['parent'])['current_compiler'])
    require(compiler['verified'] and compiler['original_replay_tool'] == tool
            and runtime['verified'] and runtime['assembler'] == ml
            and read(ir)['identity'] == inventory['ir_identity'], 'Different replay compiler or IR')
    output.mkdir()
    local_lock, local_jdk = B.replay_manifests(lock, jdk, B.PAIR.ROOT, output)
    sources = sources_type(inventory)
    cache = B._load('boom-aot-demand-cache')
    # A combined link uses the common predecessor. The new request and its cache
    # remain bound to the program that actually produced the diagnostic.
    physical, bank = (retained['build'], retained['bank']) if retained is not None else (build, change)
    key = cache.identity(physical, fields, bank, inputs, translation['inventory'])
    pairs = expansion = previous_cache = checkpoint = context = prefetch = None
    records, previous_groups = [], []
    try:
        if factory is not None:
            generator = B._load('boom-aot-demand-factories')
            with sources.archive_scope():
                require(generator.CAP.site(sources, sources.classes[fields[2]], fields[4]) == factory
                        and generator.CAP.domain(factory), 'Different original factory implementation')
        rows, skipped, archives = root_rows(sources, wanted, cid, output, external=external)
        if skipped:
            lookup.verify()
            for ref in archives.values():
                checked(ref)
            return dict(status='outside_server_inventory', method=uid, reason=skipped[uid])
        frame = observed_frame(receipt, physical, fields)
        if frame and ordinary is not None and len(rows) < REPLAY.MAX_REQUESTS:
            adapters = B._load('boom-aot-demand-adapters')
            context = adapters.context(build, inventory, sources, ml)
            with sources.archive_scope():
                prefetch = dispatch_peers(sources, context[2], rows[0], frame, lookup, carried.union(wanted),
                                          min(16, REPLAY.MAX_REQUESTS - len(rows)),
                                          carried=carried if receivers else None)
            if prefetch:
                peer_ids = [r['method_id'] for r in prefetch['requests']]
                additions, skipped, refs = request_rows(sources, peer_ids, include_libraries=True, jdk_root=output)
                require(not skipped and additions == prefetch['requests'], 'Different dispatch peer inputs')
                archives.update(refs)
                rows = rows + additions
        kept = []
        if retained is not None:
            kept = [cache.restore(read(g), sources, inputs, inventory) for g in retained['groups']]
            ids = [u['UID'] for _, group in kept for u in group['units']]
            require(len(ids) == len(carried) and set(ids) == carried
                    and not any(r['failed_methods'] for r, _ in kept), 'Incomplete retained method batch')
        hit = cache.resume(key, sources, inputs, inventory, rows)
        if hit:
            previous_cache, records, previous_groups = hit
            print('validated cached methods', cache.inventory_of(records), flush=True)
        with REPLAY.ReplayStream(work=output / 'compiler', compiler=checked(tool), lock=checked(local_lock),
                                 jdk=checked(local_jdk), ir=checked(ir).parent, classes=sources.classes,
                                 read_class=sources.files.read, workers=1) as session:
            if previous_groups:
                replay, paired = previous_groups[0]
                artifacts = records[0]['artifacts']
            else:
                replay, paired, artifacts = emit(output, session, ml, inventory, rows)
            if paired:
                units = paired['units']
                known, stubs = providers(build, banks, units, lookup)
                pairs = dict(paired, **B.ASM.classify(units, known, stubs), bytes=paired['Code_bytes'])
                if not replay['failed_methods']:
                    expansion = extend(output, build, banks, sources, inventory, session, ml, replay, pairs,
                                       restored=[*previous_groups[1:], *kept], lookup=lookup, context=context,
                                       installed_banks=(ordinary, owners) if ordinary is not None else None)
    finally:
        sources.close()
    lookup.verify()
    if expansion:
        checks = expansion['batches'].copy()
        if expansion['classes'] and expansion['classes'].get('prefetch'):
            checks.append(expansion['classes']['prefetch'])
        for batch in checks:
            for ref in read(batch).get('artifacts', []):
                checked(ref)
    for ref in [*inputs, local_lock, local_jdk, inventory['blocked'], *archives.values(), *artifacts]:
        checked(ref)
    if expansion:
        first = dict(artifacts=artifacts, paired=pairs)
        fresh = list(cache.groups(first, expansion, expansion['classes']))
        checkpoint = cache.store(key, [fresh[0], *records[1:], *fresh[1:]])
    return dict(status='method_dependencies_paired' if pairs else 'method_replay_blocked', method=uid, requests=rows,
                installed=installed, boundary=boundary, dependencies=[blocked[key] for key in wanted if key in blocked],
                root_archives=archives, external_root=external, dispatch_prefetch=prefetch,
                inputs=inputs, manifests=[local_lock, local_jdk], inventory=translation['inventory'],
                artifacts=artifacts, replay=replay, paired=pairs, expansion=expansion,
                previous_cache=previous_cache, reused_methods=cache.inventory_of(records) if records else 0,
                checkpoint=checkpoint, **B.FLAGS)
