"""Recover virtual calls from original Code when a compilation omitted callers.

Use the compiler's (resolved method, interface) table key. Keep constraints
specific to each constant pool entry. Preserve every receiver, including
unselected implementations, and leave the whole site pending in that case.
"""
from collections import defaultdict
from hashlib import sha256
import importlib.util
import json
import re
from pathlib import Path
from zipfile import ZipFile


def _load(name):
    spec = importlib.util.spec_from_file_location(
        'replayed_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


A = _load('original-call-adapter-selection')
X = _load('original-entry-closure')
T = A.T
require = T.require


def _key(row):
    return row['resolved_method'], row['dispatch']['interface']


def _same_package(a, b):
    return (a['origin']['loader'] == b['origin']['loader']
            and a['name'].rpartition('/')[0] == b['name'].rpartition('/')[0])


def _declared(sources, cls, signature):
    raw = sources.raw(cls)
    require(raw.name == cls['name'] and raw.access == cls['access'] and raw.parent == cls['superclass']
            and not cls['origin'].get('generated') and len(raw.methods) == len(cls['method_ids']),
            'Different virtual declaration inventory')
    matches = [(cls['id'], slot, m) for slot, m in enumerate(raw.methods)
               if (m['name'], m['descriptor']) == signature]
    require(len(matches) <= 1, 'Duplicate virtual declaration')
    return matches[0] if matches else None


def _resolve(sources, symbolic, signature):
    """Replay class lookup before choosing among maximally specific superinterfaces."""
    direct = _declared(sources, symbolic, signature)
    if direct:
        return direct
    ancestors = set(sources.types[symbolic['id']]['ancestors'])
    if symbolic['access'] & 0x200:
        root = sources.lookup('bootstrap', 'java/lang/Object')
        require(root is not None and root['id'] in ancestors, 'Missing original Object superclass')
        method = _declared(sources, root, signature)
        if method and method[2]['access'] & 9 == 1:
            return method
    else:
        cls, visited = symbolic, {symbolic['id']}
        while cls['superclass']:
            cls = sources.lookup(cls['origin']['loader'], cls['superclass'])
            require(cls is not None and cls['id'] in ancestors and cls['id'] not in visited
                    and not cls['access'] & 0x200, 'Invalid virtual superclass chain')
            visited.add(cls['id'])
            method = _declared(sources, cls, signature)
            if method:
                return method
    candidates, maximal = _maximal(sources, ancestors - {symbolic['id']}, signature)
    require(maximal, 'Missing inherited virtual declaration')
    concrete = [cid for cid in maximal if not candidates[cid][2]['access'] & 0x400]
    # Match hierarchy::resolve_method. Conflicts are handled by receiver selection.
    return candidates[concrete[0] if len(concrete) == 1 else maximal[0]]


def _maximal(sources, ancestors, signature):
    candidates = {}
    for cid in ancestors:
        cls = sources.classes[cid]
        if cls['access'] & 0x200:
            method = _declared(sources, cls, signature)
            if method and not method[2]['access'] & 10:
                candidates[cid] = method
    maximal = [cid for cid in sorted(candidates) if not any(
        cid != other and cid in sources.types[other]['ancestors'] for other in candidates)]
    return candidates, maximal


def _declaration(sources, row):
    d = row['dispatch']
    cid, cp = row['caller_class'], row['constant']
    owner, slot = d['resolved_owner'], d['resolved_index']
    require(all(type(i) is int and i >= 0 for i in (cid, cp, owner, slot, row['resolved_method'],
                                                    d['symbolic_owner'], d['receiver_constraint']))
            and max(cid, owner, d['symbolic_owner']) < len(sources.classes)
            and type(d['interface']) is bool and row['opcode'] == (185 if d['interface'] else 182),
            'Expected a virtual declaration and original receiver constraint')
    host = sources.classes[cid]
    raw = sources.raw(host)
    require(host['id'] == cid and not host['origin'].get('generated')
            and raw.name == host['name'] and 0 < cp < len(raw.cp) and raw.cp[cp]
            and raw.cp[cp][0] == (11 if d['interface'] else 10), 'Original virtual Methodref required')
    member = raw.member(cp)
    loader = host['origin']['loader']
    symbolic = sources.lookup(loader, member['owner'])
    require(symbolic is not None and symbolic == sources.classes[d['symbolic_owner']]
            and symbolic['id'] == d['symbolic_owner'] and symbolic['name'] == member['owner']
            and bool(symbolic['access'] & 0x200) == d['interface'] and not symbolic['access'] & 0x10
            and (symbolic['access'] & 1 or _same_package(host, symbolic))
            and member['interface'] is d['interface'] and member['descriptor'] == row['descriptor']
            and not member['name'].startswith('<'), 'Virtual symbolic owner, loader or signature changed')
    resolved, index, method = _resolve(sources, symbolic, (member['name'], member['descriptor']))
    cls = sources.classes[owner]
    require((resolved, index) == (owner, slot) and cls['id'] == owner
            and cls['method_ids'][slot] == row['resolved_method'], 'Wrong virtual owner or method slot')
    flags = method['access']
    require(not flags & 0x1a and (not d['interface'] or flags & 1),
            'Expected an overridable instance declaration')
    constraint = symbolic['id']
    if not flags & 1 and not _same_package(host, cls):
        require(flags & 4 and owner in sources.types[cid]['ancestors'], 'Inaccessible virtual method')
        constraint = cid
    require(d['receiver_constraint'] == constraint, 'Different protected receiver constraint')
    return method


def _receivers(sources, owners):
    """Reproduce the batch compiler's inverted ancestry pass over candidate layouts."""
    result = {cid: [] for cid in owners}
    count = 0
    metadata = sources.summary['runtime_metadata']
    with ZipFile(T.A.checked(metadata['index'])) as archive:
        seen = set()
        for line in archive.open('types.jsonl'):
            row = json.loads(line)
            require(row['id'] not in seen and sources.types.get(row['id']) == row,
                    'Different original type inventory')
            seen.add(row['id'])
        require(len(seen) == len(sources.types), 'Incomplete original type inventory')
    with T.A.checked(sources.summary['layouts']).open('rb') as layouts:
        for cls, line in zip(sources.classes, layouts, strict=True):
            record = json.loads(line)
            cid = cls['id']
            require(record['class_id'] == cid and record['name'] == cls['name']
                    and record['source_sha256'] == cls['origin']['sha256']
                    and record['defining_loader'] == cls['origin']['loader'],
                    'Different original layout or class identity')
            if record['candidate'] is None:
                continue
            count += 1
            require(record['candidate']['class'] == cid and not cls['access'] & 0x200,
                    'Invalid layout or interface receiver')
            ty = sources.types[cid]
            require(ty['kind'] == 1 and ty['name'] == cls['name']
                    and ty['defining_loader'] == record['defining_loader']
                    and ty['source_sha256'] == record['source_sha256'], 'Different receiver type')
            for owner in owners.intersection([cid, *ty['ancestors']]):
                result[owner].append(cid)
    require(count == sources.summary['candidate_layouts'], 'Missing original layout candidates')
    return result


def _interface_fallback(sources, receiver, chain, method, owner):
    """Verify the actual superinterfaces before emitting a default target or a JVM error row."""
    parents = set()
    todo = list(chain)
    while todo:
        cls = sources.classes[todo.pop()]
        raw = sources.raw(cls)
        require(raw.name == cls['name'] and raw.access == cls['access']
                and isinstance(cls.get('interfaces'), list) and raw.interfaces == cls['interfaces'],
                'Original interfaces required for full method selection')
        for name in raw.interfaces:
            base = sources.lookup(cls['origin']['loader'], name)
            require(base and base['name'] == name and base['access'] & 0x200
                    and base['id'] not in chain and not base['origin'].get('generated')
                    and base['id'] in sources.types[cls['id']]['ancestors']
                    and cls['id'] not in sources.types[base['id']]['ancestors'],
                    'Missing or cyclic receiver interface')
            if base['id'] not in parents:
                parents.add(base['id'])
                todo.append(base['id'])
    ancestors = set(sources.types[receiver]['ancestors']) - {receiver}
    require(owner in parents and parents == {i for i in ancestors if sources.classes[i]['access'] & 0x200},
            'Receiver interfaces and original ancestry differ')
    candidates, maximal = _maximal(sources, parents, (method['name'], method['descriptor']))
    require(maximal, 'Missing maximally specific receiver declaration')
    concrete = [candidates[i] for i in maximal if not candidates[i][2]['access'] & 0x400]
    # Keep exactly the outcomes of hierarchy::select_method and selection_row.
    if not concrete:
        return None, 14
    if len(concrete) > 1:
        return None, 13
    cid, slot, target = concrete[0]
    require(target['access'] & 1, 'Non-public default interface method')
    return sources.classes[cid]['method_ids'][slot], 0


def _implementation(sources, receiver, method, owner, *, interface=False):
    """Select a class implementation first, then the most specific interface default."""
    visited = set()
    cls = sources.classes[receiver]
    while cls is not None:
        cid = cls['id']
        require(cid not in visited and not cls['access'] & 0x200, 'Invalid receiver class chain')
        visited.add(cid)
        raw = sources.raw(cls)
        match = _declared(sources, cls, (method['name'], method['descriptor']))
        if match:
            _, slot, declaration = match
            flags = declaration['access']
            access = method['access']
            if flags & 0x400 and cls['access'] & 0x400:
                require(not flags & 10 and raw.code(declaration) is None, 'Invalid abstract override')
                return None, 14
            if interface and not flags & 0x40b:
                return None, 15
            require(not flags & 0x40a and (not access & 1 or flags & 1)
                    and (not access & 4 or flags & 5)
                    and (access & 5 or _same_package(cls, sources.classes[owner])),
                    'Concrete implementation with compatible access required')
            return cls['method_ids'][slot], 0
        if not raw.parent:
            break
        cls = sources.lookup(cls['origin']['loader'], raw.parent)
        require(cls and cls['name'] == raw.parent and cls['id'] in sources.types[receiver]['ancestors'],
                'Incomplete receiver superclass chain')
    require(sources.classes[owner]['access'] & 0x200, 'Missing original class implementation')
    return _interface_fallback(sources, receiver, visited, method, owner)


def _table(sources, identity, method, receivers, count):
    uid, interface = _key(identity)
    owner = identity['dispatch']['resolved_owner']
    # _receivers verified every layout and runtime type. As in the original
    # compiler, a declaration can have zero concrete layouts. Keep its typed
    # table and constraints so the runtime still rejects incompatible calls.
    require(sources.classes[owner]['name'] != 'java/lang/Object'
            and receivers == sorted(set(receivers)), 'Expected all non-Object class receivers')
    # Append a stable range after the complete, dense original table index.
    number = count + 2 * uid + int(interface)
    require(number <= 0xffffffff, 'Dispatch table index overflow')
    rows = []
    for receiver in receivers:
        target, error = _implementation(sources, receiver, method, owner, interface=interface)
        rows.append(dict(receiver=receiver, target=target, error=error))
    return dict(id=number, resolved_method=uid, interface=interface, diagnostic=None, assembly_unit=None,
                rows=rows, array_target=None, array_error=13)


def _indexed_callers(archive, labels):
    require(archive.namelist().count('sites.jsonl') == 1, 'Expected one virtual call index')
    sites = {}
    with archive.open('sites.jsonl') as stream:
        for line in stream:
            row = json.loads(line)
            label = row['label']
            if label in labels:
                require(label not in sites, 'Duplicate indexed caller')
                sites[label] = row
    return sites


def _index(contract, labels, keys):
    tables = {}
    with ZipFile(T.A.checked(contract['index'])) as archive:
        sites = _indexed_callers(archive, labels)
        count = 0
        for line in archive.open('tables.jsonl'):
            table = json.loads(line)
            require(table['id'] == count, 'Missing or reordered original dispatch table')
            count += 1
            key = table['resolved_method'], table['interface']
            if key in keys:
                require(key not in tables and table['diagnostic'] is None
                        and type(table['assembly_unit']) is int, 'Duplicate or unavailable dispatch table')
                tables[key] = table
    return sites, tables, count


def _targets(table, key, receivers):
    require(table['resolved_method'] == key[0] and table['interface'] is key[1]
            and table['diagnostic'] is None and table['array_target'] is None
            and table['array_error'] == 13, 'Wrong non-Object dispatch table or array handling')
    require([r['receiver'] for r in table['rows']] == receivers,
            'Missing, reordered or unexpected original receiver')
    targets = set()
    for row in table['rows']:
        target, error = row['target'], row['error']
        require(type(error) is int and ((target is None and error > 0)
                or (type(target) is int and target >= 0 and error == 0)), 'Invalid dispatch selection')
        if target is not None:
            targets.add(target)
    return targets


def _fingerprint(table):
    return sha256(json.dumps(table, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


class Discovery:
    """Expand missing source callers before the replay compiler has emitted their bindings.

    Keep the original index immutable. Recovered sites are scheduling data only.
    confirm_discovery must match them to the emitted Code, COFF and receiver source.
    """

    def __init__(self, sources, selection, index):
        self.sources = sources
        self.selection = selection
        self.index = index
        self.sites = {}
        self.indexed_callers = {}
        self.rebuilt = {}
        self.unresolved = {}
        self.fingerprints = {}
        self.by_key = None
        self.receivers = None

    def table(self, number):
        if number in self.rebuilt:
            return self.rebuilt[number]
        return self.index.table(number)

    def defer_interface(self, caller, raw, op):
        """Keep an unresolved symbolic owner out of virtual method selection.

        This is a request to check class resolution after compilation. Absence
        from the translation catalog does not prove runtime classpath absence.
        """
        cp = op['operand']['Interface']['constant']
        member = raw.member(cp)
        loader = caller['origin']['loader']
        if self.sources.lookup(loader, member['owner']) is not None:
            return False
        cid, uid = caller['ClassID'], caller['UID']
        host = self.sources.classes[cid]
        label = f'boom_batch_call_{cid}_{cp}_185'
        require(op['opcode'] == 185 and member['interface'] is True and not member['name'].startswith('<')
                and host['name'] == raw.name == caller['Class'] and host['origin'] == caller['origin']
                and not host['origin'].get('generated') and 0 < cp < len(raw.cp) and raw.cp[cp][0] == 11
                and self.index.find_site(label) is None and label not in self.selection['selected_dispatch_sites']
                and label not in self.selection['selected_function_sha256']
                and not any(cls['name'] == member['owner'] for cls in self.sources.classes),
                'Unresolved interface has a conflicting class or indexed site')
        key = uid, op['pc']
        require(key not in self.unresolved, 'Duplicate unresolved interface call')
        self.unresolved[key] = dict(UID=uid, PC=op['pc'], Class=cid, constant=cp,
                                    label=f'boom_batch_missing_class_{cid}_{cp}_185',
                                    member=member, Class_SHA256=host['origin']['sha256'],
                                    Code_SHA256=caller['Code_SHA256'])
        return True

    def _table_index(self):
        if self.by_key is not None:
            return self.by_key
        # A class and interface invocation may resolve to the same declaration.
        # Preserve the compiler's two-part key and the dense table ID space.
        result = {}
        for number, line in enumerate(self.index.tables.values()):
            table = json.loads(line)
            key = table['resolved_method'], table['interface']
            require(type(table['id']) is int and table['id'] == number and type(key[0]) is int
                    and key[0] >= 0 and type(key[1]) is bool and key not in result,
                    'Duplicate or reordered original dispatch table')
            result[key] = number
        self.by_key = result
        return result

    def site(self, label):
        return self.site_for(label, None)

    def site_for(self, label, caller):
        if label in self.sites:
            return self.sites[label]
        # An indexed constant may describe only some methods of its class.
        # Diagnostics and malformed records must still raise.
        lookup = getattr(self.index, 'find_site', None)
        if lookup is None:
            return self.index.site(label)
        indexed = lookup(label)
        if indexed is not None and (caller is None or caller in indexed['caller_methods']):
            return indexed
        source = self._source(label)
        require(caller is None or caller in source['caller_methods'], 'Caller lacks the original virtual call')
        declaration = _declaration(self.sources, source)
        owner = source['dispatch']['resolved_owner']
        key = _key(source)
        index = self._table_index()
        if self.receivers is None:
            # One original metadata/layout pass for all subsequent missing sites.
            self.receivers = _receivers(self.sources, set(range(len(self.sources.classes))))
        receivers = self.receivers[owner]
        if key in index:
            table = self.index.table(index[key])
            require(table['id'] == index[key], 'Different indexed receiver table')
        else:
            table = _table(self.sources, source, declaration, receivers, len(index))
            require(self.rebuilt.setdefault(table['id'], table) == table, 'Conflicting rebuilt table')
        number = table['id']
        _targets(table, key, receivers)
        if indexed is not None:
            prior = indexed['caller_methods']
            require(key in index and type(indexed['table']) is int and indexed['table'] == number
                    and type(indexed['assembly_unit']) is int and indexed['assembly_unit'] >= 0
                    and all(indexed.get(k) == v for k, v in source.items() if k != 'caller_methods')
                    and prior and all(type(uid) is int for uid in prior) and sorted(set(prior)) == prior
                    and set(prior) < set(source['caller_methods']),
                    'Only missing callers may extend an indexed original site')
            self.indexed_callers[label] = list(prior)
        installed = self.selection['selected_dispatch_tables'].get(str(number))
        require(installed is None or (key in index and installed == table), 'Different installed receiver table')
        digest = _fingerprint(table)
        require(self.fingerprints.setdefault(str(number), digest) == digest, 'Receiver table changed')
        row = dict(source, table=number, diagnostic=None, assembly_unit=None)
        self.sites[label] = row
        return row

    def _source(self, label):
        match = re.fullmatch(r'boom_batch_call_([0-9]+)_([0-9]+)_(182|185)', label)
        require(match and self.selection['dispatch_rows_pruned'] is False
                and label not in self.selection['selected_dispatch_sites']
                and label not in self.selection['selected_function_sha256'],
                'Expected an uninstalled original virtual call')
        cid, cp, opcode = map(int, match.groups())
        require(cid < len(self.sources.classes) and label == f'boom_batch_call_{cid}_{cp}_{opcode}',
                'Invalid original caller class or label')
        host = self.sources.classes[cid]
        raw = self.sources.raw(host)
        require(host['id'] == cid and not host['origin'].get('generated')
                and raw.name == host['name'] and raw.access == host['access']
                and 0 < cp < len(raw.cp) and raw.cp[cp] and raw.cp[cp][0] == (11 if opcode == 185 else 10),
                'Invalid original virtual caller or constant')
        member = raw.member(cp)
        symbolic = self.sources.lookup(host['origin']['loader'], member['owner'])
        require(symbolic and symbolic['name'] == member['owner'] and member['interface'] is (opcode == 185),
                'Original virtual owner or invocation kind differs')
        owner, slot, method = _resolve(self.sources, symbolic, (member['name'], member['descriptor']))
        declaring = self.sources.classes[owner]
        constraint = symbolic['id']
        if method['access'] & 4 and not _same_package(host, declaring):
            constraint = cid
        dispatch = dict(symbolic_owner=symbolic['id'], receiver_constraint=constraint,
                        resolved_owner=owner, resolved_index=slot, interface=member['interface'])
        calls = T._callers(host, raw, {(opcode, cp)})[opcode, cp]
        callers = [uid for uid, _, _, _ in calls]
        require(callers and len(callers) == len(set(callers))
                and all(str(uid) not in self.selection['selected_methods'] for uid in callers),
                'Missing, repeated or already installed unindexed caller')
        return dict(label=label, caller_class=cid, class_sha256=host['origin']['sha256'],
                    caller_methods=callers, constant=cp, opcode=opcode, descriptor=member['descriptor'],
                    resolved_method=declaring['method_ids'][slot], dispatch=dispatch)

    def pending(self):
        return dict(sites=self.sites, tables=self.fingerprints, rebuilt=sorted(self.rebuilt),
                    indexed_callers=self.indexed_callers)


def confirm_resolutions(sources, qualified, machine, expected, read_assembly):
    """Reconcile every deferred invocation with the compiler's actual missing-class bindings."""
    resolution = _load('class-resolution-replay-bindings-source')
    plan, code = resolution.project_batches([(qualified, machine)], sources.classes, read_assembly)
    records = {(row['UID'], row['PC']): row for row in qualified['missing_class_call_sites']}
    wanted = {(row['UID'], row['PC']) for row in (expected or ())}
    require((expected is None or wanted and len(wanted) == len(expected))
            and records and len(records) == len(qualified['missing_class_call_sites']),
            'Missing or duplicate deferred resolution site')
    methods = {m['UID']: m for m in qualified['original_methods']}
    for row in expected or ():
        key = row['UID'], row['PC']
        require(key in records, 'No emitted missing-class call for the deferred interface')
        call = records[key]
        binding = call['binding']
        method = methods[row['UID']]
        host = sources.classes[row['Class']]
        raw = sources.raw(host)
        member = raw.member(row['constant'])
        require(method['Class_SHA256'] == row['Class_SHA256'] == host['origin']['sha256']
                and method['Code_SHA256'] == row['Code_SHA256'] and call['Class'] == row['Class']
                and member == row['member'] and member['interface'] is True
                and sources.lookup(host['origin']['loader'], member['owner']) is None
                and call['label'] == row['label'] and binding['opcode'] == 185
                and binding['constant'] == row['constant'] and binding['protocol'] == member['owner']
                and binding['descriptor'] == member['descriptor'] and binding in method['bindings']
                and 'resolution_path' not in binding, 'Deferred interface resolution changed')
    return dict(plan=plan, assembly=code, deferred_interfaces=expected or [], calls=list(records.values()), linked=False,
                executed=False, negative_proof_qualified=False)


def _active_sites(sources, methods, pairs, pending, resolution_calls):
    """Classify unimported sites using original handlers and actual resolution calls.

    A missing-class exception can terminate a basic block, but its catch
    handler can still invoke the same constant. Only remove whole sites that
    have no live dispatch instruction in any paired caller.
    """
    imported = {label for unit in pairs.values() for label in unit['imports']}
    absent = pending['sites'].keys() - imported
    if not absent:
        return pending, {}
    by_id = {method['UID']: method for method in methods}
    recorded = {(row['UID'], row['PC']): row for row in resolution_calls}
    require(len(recorded) == len(resolution_calls), 'Duplicate resolution positions')
    inactive = {}
    for label in sorted(absent):
        site = pending['sites'][label]
        cid, cp, opcode = site['caller_class'], site['constant'], site['opcode']
        host = sources.classes[cid]
        raw = sources.raw(host)
        original = T._callers(host, raw, {(opcode, cp)})[opcode, cp]
        require(label == site['label'] == f'boom_batch_call_{cid}_{cp}_{opcode}'
                and host['origin']['sha256'] == site['class_sha256']
                and [uid for uid, *_ in original] == site['caller_methods'],
                'Different original caller for unimported site')
        points = []
        for uid, declaration, pcs, digest in original:
            if uid not in by_id:
                continue
            method = by_id[uid]
            body = raw.code(declaration)
            require(method['Class'] == cid and method['Class_SHA256'] == site['class_sha256']
                    and method['Code_SHA256'] == digest and body['bytes'].hex() == method['Code_hex']
                    and body.get('handlers', []) == method.get('original_handlers'),
                    'Unimported caller Code or exception table changed')
            active, stops = A.FLOW.reachable(method)
            live = {op['pc'] for op in active}
            require(all((uid, pc) in recorded and recorded[uid, pc]['binding'] == binding
                        and binding['label'] in pairs[uid]['imports'] for pc, binding in stops.items()),
                    'Unpaired resolution in original control flow')
            for pc in pcs:
                if pc in live:
                    binding = stops.get(pc)
                    require(binding and binding.get('resolution_path')
                            and binding['resolution_owner'] == raw.member(cp)['owner']
                            and binding['label'] == f'boom_batch_missing_class_{cid}_{cp}_{opcode}',
                            'Live virtual call has no machine import')
                    reason = 'class-resolution'
                else:
                    require(any(b['label'] == label for b in method['bindings']),
                            'Unreachable call has no original binding')
                    reason = 'not-emitted'
                points.append(dict(UID=uid, PC=pc, reason=reason))
        require(points, 'Unimported site has no paired caller')
        inactive[label] = points
    sites = {k: v for k, v in pending['sites'].items() if k in imported}
    tables = {row['table'] for row in sites.values()}
    return dict(sites=sites, tables={str(t): pending['tables'][str(t)] for t in tables},
                rebuilt=[t for t in pending['rebuilt'] if t in tables],
                indexed_callers={k: v for k, v in pending.get('indexed_callers', {}).items() if k in sites}), inactive


def confirm_discovery(sources, selection, methods, units, pending, *, resolution_calls=()):
    """Require independent compiler binding and complete machine evidence for each recovered site."""
    pairs = {unit['UID']: unit for unit in units}
    current = dict(selection, selected_methods=dict(selection['selected_methods']))
    for method in methods:
        uid = method['UID']
        require(uid in pairs and str(uid) not in current['selected_methods'], 'Expected fresh paired caller Code')
        current['selected_methods'][str(uid)] = X._paired_method(method, pairs[uid])
    require(pending['sites'] and len(pairs) == len(units) == len(methods), 'Expected paired dispatch callers')
    pending, inactive = _active_sites(sources, methods, pairs, pending, resolution_calls)
    if not pending['sites']:
        return dict(inactive=inactive, ready=[], records={}, parts={}, missing={}, requests=[], native={},
                    receiver_pruning=False, linked=False, executed=False, actual_graph_installed=False)
    result = prepare(sources, current, methods, units, sorted(pending['sites']))
    if inactive:
        result['inactive'] = inactive
    require(pending['sites'] and result['rebuilt'] == pending['rebuilt']
            and {str(k): _fingerprint(t) for k, t in result['tables'].items()} == pending['tables'],
            'Replayed receiver tables differ from discovery')
    indexed = {k: r['indexed_callers'] for k, r in result['records'].items() if r['indexed_callers'] is not None}
    require(indexed == pending.get('indexed_callers', {}), 'Original indexed callers changed')
    for label, record in result['records'].items():
        expected = {k: v for k, v in record.items() if k not in ('indexed_callers', 'selected_callers')}
        require(pending['sites'][label] == dict(expected, diagnostic=None, assembly_unit=None),
                'Replayed call differs from the unindexed source site')
    return result


def _check_callers(sources, selected, methods, units, labels):
    rows, positions = A.requests(methods, labels)
    objects = {unit['UID']: unit for unit in units}
    compiled = {m['UID']: m for m in methods}
    require(len(objects) == len(units) == len(compiled) and objects.keys() == compiled.keys(),
            'Expected one machine object per replayed method')
    imports, wanted, calls = defaultdict(set), defaultdict(set), {}
    for uid, unit in objects.items():
        for label in rows.keys() & set(unit['imports']):
            imports[label].add(uid)
    for label, row in rows.items():
        identity = row['identity']
        require('dispatch' in identity and row['callers'] == imports[label],
                'Virtual binding and original machine imports differ')
        wanted[identity['caller_class']].add((identity['opcode'], identity['constant']))
    for cid, keys in wanted.items():
        host = sources.classes[cid]
        calls[cid] = T._callers(host, sources.raw(host), keys)
    live = defaultdict(list)
    for pos in positions:
        live[pos['label'], pos['caller']].append(pos['PC'])
    records = {}
    for label, row in rows.items():
        identity = row['identity']
        cls = identity['caller_class']
        require(sources.classes[cls]['origin']['sha256'] == row['class_sha256'],
                'Virtual caller class changed')
        original = calls[cls][identity['opcode'], identity['constant']]
        callers = [uid for uid, _, _, _ in original]
        require(len(set(callers)) == len(callers) and row['callers'] <= set(callers),
                'Original virtual invocation absent or duplicated')
        for uid, method, pcs, digest in original:
            if str(uid) not in selected:
                require(uid not in row['callers'], 'Machine caller has no selected Code')
                continue
            item = dict(class_id=cls, name=method['name'], descriptor=method['descriptor'],
                        code_sha256=digest, source_sha256=row['class_sha256'])
            require(selected[str(uid)] == item and uid in compiled
                    and X._paired_method(compiled[uid], objects[uid]) == item,
                    'Different original virtual caller Code or assembly')
            active = set(compiled[uid]['emitted_PCs'])
            require([pc for pc in pcs if pc in active] == live[label, uid],
                    'Replayed caller positions differ from original Code')
        records[label] = dict(identity, label=label, class_sha256=row['class_sha256'],
                              caller_methods=callers, selected_callers=sorted(row['callers']))
    return records, positions


def partition(sources, selection, methods, units, labels):
    """Route virtual calls before emitting cached adapters or replaying missing callers.

    An unselected method can share the same constant pool entry. Check all
    original Code in its class, even when every current COFF caller is indexed.
    The producers must still verify tables, target methods and assembly.
    """
    require(selection['dispatch_rows_pruned'] is False
            and not set(labels).intersection(selection['selected_dispatch_sites'])
            and not set(labels).intersection(selection['selected_function_sha256']),
            'Expected new virtual sites and full original dispatch data')
    records, positions = _check_callers(sources, selection['selected_methods'], methods, units, labels)
    index = sources.summary['dispatch']['index']
    with ZipFile(T.A.checked(index)) as archive:
        sites = _indexed_callers(archive, records)
    cached, absent, incomplete = [], [], {}
    for label, record in sorted(records.items()):
        if label not in sites:
            absent.append(label)
            continue
        row = sites[label]
        require(row['diagnostic'] is None and type(row['table']) is int and row['table'] >= 0
                and type(row['assembly_unit']) is int and row['assembly_unit'] >= 0
                and all(row.get(k) == v for k, v in record.items()
                        if k not in ('caller_methods', 'selected_callers')),
                'Indexed virtual declaration differs from original call')
        original, indexed = record['caller_methods'], row['caller_methods']
        require(all(type(uid) is int for uid in indexed)
                and sorted(set(indexed)) == indexed and set(indexed) <= set(original),
                'Unexpected or duplicate indexed virtual caller')
        if original == indexed:
            cached.append(label)
        else:
            missing = sorted(set(original) - set(indexed))
            require(missing, 'Reordered original virtual callers')
            incomplete[label] = missing
    return dict(cached=cached, replay=sorted(absent + list(incomplete)), absent=absent,
                incomplete=incomplete, positions=positions, index=index, linked=False, executed=False)


def _requests(sources, targets):
    """Prepare the bodies needed by tables that have no existing provider."""
    rows, deferred = {}, {}
    for cls in sources.classes:
        for slot, uid in enumerate(cls['method_ids']):
            if uid not in targets:
                continue
            require(uid not in rows and uid not in deferred and not cls['origin'].get('generated'),
                    'Missing unique original implementation')
            raw = sources.raw(cls)
            method = raw.methods[slot]
            code = raw.code(method)
            require(not method['access'] & 0x40a, 'Expected an instance implementation')
            if method['access'] & 0x100:
                require(code is None, 'Native implementation contains Java Code')
                deferred[uid] = dict(class_id=cls['id'], name=method['name'], descriptor=method['descriptor'])
                continue
            require(code and code['bytes'], 'Original implementation has no Java body')
            rows[uid] = X._request(uid, dict(class_id=cls['id'], name=method['name'],
                descriptor=method['descriptor'], code_sha256=sha256(code['bytes']).hexdigest(),
                source_sha256=cls['origin']['sha256']))
    require(rows.keys() | deferred.keys() == targets, 'Missing original virtual implementation')
    return [rows[i] for i in sorted(rows)], deferred


def _parts(sites, tables, retained):
    """Emit call procedures and immutable data only for complete receiver tables."""
    if not sites:
        return {}
    constraints, external, types, targets = [], set(), set(), set()
    data, code = [], []
    for number, table in sorted(tables.items()):
        if number in retained:
            external.add(f'boom_batch_vtable{number}')
            continue
        data.append(T.D.table_source(table))
        targets.update(f"boom_m{row['target']}" for row in table['rows'] if row['target'] is not None)
    for label, row in sorted(sites.items()):
        constraints.append('boom_batch_vconstraints_' + label)
        types.update('boom_t' + str(row['dispatch'][k]) for k in ('symbolic_owner', 'receiver_constraint'))
        data.append(T.D.constraint_source(row))
        code.append(A._dispatch_body(label, row['table']))
    values = types | targets
    declarations = external | set(constraints) | {f'boom_batch_vtable{i}' for i in tables}
    prelude = 'option casemap:none\n'
    text = (prelude + ''.join(f'EXTERN {n}:BYTE\n' for n in sorted(declarations))
            + 'EXTERN boom_batch_virtual_invoke:PROC\n'
            + ''.join(f'PUBLIC {n}\n' for n in sorted(sites)) + '.code\n' + '\n'.join(code) + '\nEND\n')
    body = (prelude + ''.join(f'EXTERN {n}:BYTE\n' for n in sorted(values))
            + ''.join(f'PUBLIC {n}\n' for n in constraints) + '\n'.join(data) + '\nEND\n')
    return dict(adapters=dict(assembly=text, imports=sorted(declarations | {'boom_batch_virtual_invoke'}),
                              exports=sorted(sites)),
                dispatch=dict(assembly=body, imports=sorted(values), exports=sorted(declarations - external)))


def prepare(sources, selection, methods, units, labels):
    """Resolve gaps left by the original site index before linking replayed Code.

    selection includes any previously paired tables and the methods already
    checked for this candidate. Retained tables with outstanding methods stay
    deferred, even if their labels exist in the old diagnostic executable.
    """
    require(selection['dispatch_rows_pruned'] is False
            and not set(labels).intersection(selection['selected_dispatch_sites'])
            and not set(labels).intersection(selection['selected_function_sha256']),
            'Expected new virtual sites and full original dispatch data')
    selected = selection['selected_methods']
    records, positions = _check_callers(sources, selected, methods, units, labels)
    contract = sources.summary['dispatch']
    inputs = [contract['index'], sources.summary['layouts'], sources.summary['runtime_metadata']['index']]
    indexed, original, count = _index(contract, records, {_key(r) for r in records.values()})
    owners = {r['dispatch']['resolved_owner'] for r in records.values()}
    receivers = _receivers(sources, owners)
    cache = T.B.Sources()
    checked_units = {}
    def unit(row):
        slot = row['assembly_unit']
        require(type(slot) is int and 0 <= slot < len(contract['units']), 'Invalid cached virtual assembly')
        if slot not in checked_units:
            ref = contract['units'][slot]['assembly']
            checked_units[slot] = T.A.checked(ref)
            inputs.append(ref)
        return checked_units[slot]

    tables, pending, retained, rebuilt = {}, {}, set(), set()
    for label, record in sorted(records.items()):
        method = _declaration(sources, record)
        owner, key = record['dispatch']['resolved_owner'], _key(record)
        table = original.get(key)
        if table is None:
            require(label not in indexed, 'Indexed call has no original table')
            table = _table(sources, record, method, receivers[owner], count)
            rebuilt.add(table['id'])
        number = table['id']
        if label in indexed:
            prior = indexed[label]
            require(prior['diagnostic'] is None and prior['table'] == number
                    and all(prior[k] == v for k, v in record.items() if k not in ('caller_methods', 'selected_callers'))
                    and sorted(set(prior['caller_methods'])) == prior['caller_methods']
                    and set(prior['caller_methods']) < set(record['caller_methods']),
                    'Only missing original callers can extend an indexed site')
            path = unit(prior)
            fragment = T.D.constraint_source(record)
            require(cache.function(path, label) == A._dispatch_body(label, number)
                    and cache.fragment(path, 'boom_batch_vconstraints_' + label, fragment) == fragment,
                    'Cached virtual call or constraints differ')
        record.update(table=number, indexed_callers=indexed[label]['caller_methods'] if label in indexed else None)
        if number in tables:
            require(tables[number] == table, 'Conflicting shared dispatch table')
            continue
        tables[number] = table
        targets = _targets(table, key, receivers[owner])
        if number not in rebuilt:
            text = T.D.table_source(table)
            require(cache.fragment(unit(table), f'boom_batch_vtable{number}', text) == text,
                    'Complete cached receiver assembly differs')
        old = selection['selected_dispatch_tables'].get(str(number))
        if old is not None:
            require(old == table and number not in rebuilt, 'Retained receiver table differs')
            retained.add(number)
        missing = sorted(i for i in targets if str(i) not in selected)
        if missing:
            pending[number] = missing
    for ref in inputs:
        T.A.checked(ref)
    new_targets = {i for number, missing in pending.items() if number not in retained for i in missing}
    requests, native = _requests(sources, new_targets)
    ready = {name: site for name, site in records.items() if site['table'] not in pending}
    complete = {i: t for i, t in tables.items() if i not in pending}
    return dict(records=records, positions=positions, rebuilt=sorted(rebuilt), retained=sorted(retained),
                tables=tables, missing=pending, ready=sorted(ready), requests=requests, native=native,
                parts=_parts(ready, complete, retained), inputs=inputs, receiver_pruning=False,
                linked=False, executed=False, actual_graph_installed=False)
