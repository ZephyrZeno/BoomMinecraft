"""Check mixed callback dispatch tables and generated call targets in a linked image."""
from collections import Counter
import hashlib
import importlib.util
import struct
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


META = _load('original-callback-metadata')
LINK = _load('original-static-lambda-linked')
BRIDGE = _load('linked-consumer-bridge')
INTEGER = _load('original-integer-function-check')
FUNCTION = _load('normal-lambda-function-declarations')
require = META.require


def sam_declarations(sources, plan):
    """Keep the implemented interface separate from the owner of the erased method."""
    iface = plan['interface']
    direct = iface['class_id']
    rows = []
    for holder in sorted({direct, *sources.types[direct]['ancestors']}):
        cls = sources.classes[holder]
        raw = sources.raw(cls)
        require(cls['id'] == holder and cls['name'] == raw.name
                and len(cls['method_ids']) == len(raw.methods), 'Different callback declaring class')
        for uid, method in zip(cls['method_ids'], raw.methods):
            if ((method['name'], method['descriptor']) == (plan['sam_name'], plan['sam_descriptor'])
                    and method['access'] & 0x400 and not method['access'] & 8):
                rows.append(dict(UID=uid, holder=holder, name=method['name'], descriptor=method['descriptor'],
                                 access=method['access'], original_Class_SHA256=cls['origin']['sha256']))
    primary = [m['UID'] for m in rows if m['holder'] == direct]
    if not primary and len(rows) == 1:
        primary = [rows[0]['UID']]
    require(len(primary) == 1, 'Missing or ambiguous interface method')
    proof = dict(host_type_id=plan['host']['class_id'], interface_type_id=direct,
                 SAM_original_UID=primary[0], SAM_original_declarations=rows)
    _declaration(plan, proof, sources=sources)
    return proof


def _inherited_sam(sources, plan, declaration):
    """Replay a single direct superinterface edge and its unique abstract method."""
    iface = plan['interface']
    direct, holder = iface['class_id'], declaration['holder']
    require(sources is not None and type(holder) is int and holder >= 0
            and holder in sources.types[direct]['ancestors'], 'Unverified parent interface')
    child, parent = sources.classes[direct], sources.classes[holder]
    sub, base = sources.raw(child), sources.raw(parent)
    if not sub.access & 1:
        # The generated class inherits its host's package. A nonpublic child
        # still needs its own access proof, separate from the receiver class.
        package = _load('normal-lambda-package-instance-source')
        require(plan.get('rule') == package.BOUND_OWNER_RULE and plan.get('interface_package_access'),
                'Missing package access for the inherited callback')
        host = sources.classes[plan['host']['class_id']]
        require(host['origin'] == plan['host']['origin'] and host['name'] == plan['host']['name']
                and plan['interface_package_access'] == package.runtime_package_access(sources, host, child),
                'Changed host or callback interface package')
    require(child['id'] == direct and parent['id'] == holder
            and sub.name == child['name'] == iface['name'] and base.name == parent['name']
            and sub.access == child['access'] and base.access == parent['access']
            and sub.access & 0x600 == 0x600 and base.access & 0x601 == 0x601
            and child['origin']['sha256'] == iface['source_sha256']
            and parent['origin']['sha256'] == declaration['original_Class_SHA256']
            and list(sub.interfaces) == [base.name] and not base.interfaces
            and sources.ty(child['origin']['loader'], 'L' + base.name + ';')['id'] == holder,
            'Different original interface, loader or parent')
    signature = plan['sam_name'], plan['sam_descriptor']

    def relevant(method):
        return method['access'] & 0x400 or (method['name'], method['descriptor']) == signature

    require(not any(relevant(m) for m in sub.methods), 'Interface redeclares or shadows the inherited method')
    matches = [(uid, m) for uid, m in zip(parent['method_ids'], base.methods, strict=True) if relevant(m)]
    require(len(matches) == 1 and matches[0][0] == declaration['UID']
            and matches[0][1]['access'] == declaration['access'] == 0x401
            and (matches[0][1]['name'], matches[0][1]['descriptor']) == signature,
            'Different or ambiguous inherited method')


def _redeclared_sam(sources, plan, proof):
    """Check the child's own SAM and identical abstract declarations on direct parents."""
    iface = plan['interface']
    direct = iface['class_id']
    require(sources is not None, 'Original sources required for redeclared callbacks')
    child = sources.classes[direct]
    sub = sources.raw(child)
    require(child['name'] == sub.name == iface['name']
            and child['origin']['sha256'] == iface['source_sha256']
            and sub.interfaces and len(set(sub.interfaces)) == len(sub.interfaces),
            'Changed callback interface or parent list')
    parents = {}
    for name in sub.interfaces:
        cid = sources.ty(child['origin']['loader'], 'L' + name + ';')['id']
        require(cid in sources.types[direct]['ancestors'] and cid != direct and cid not in parents,
                'Missing or ambiguous callback parent')
        parents[cid] = name

    expected = []
    signature = plan['sam_name'], plan['sam_descriptor']
    for cid, name in sorted({**parents, direct: iface['name']}.items()):
        cls = sources.classes[cid]
        raw = sources.raw(cls)
        require(cls['id'] == cid and raw.name == cls['name'] == name
                and raw.access == cls['access'] and raw.access & 0x601 == 0x601
                and (cid == direct or not raw.interfaces)
                and len(raw.methods) == len(cls['method_ids']), 'Changed interface or indirect parent')
        matches = []
        for uid, m in zip(cls['method_ids'], raw.methods):
            same = (m['name'], m['descriptor']) == signature
            if not same and not m['access'] & 0x400:
                continue
            require(same and m['access'] == 0x401, 'Unrelated or non-abstract callback declaration')
            matches.append(dict(UID=uid, holder=cid, name=m['name'], descriptor=m['descriptor'],
                                access=m['access'], original_Class_SHA256=cls['origin']['sha256']))
        require(len(matches) <= 1, 'Repeated callback declaration')
        if cid == direct:
            require(matches and matches[0]['UID'] == proof['SAM_original_UID'],
                    'Missing direct callback declaration')
        expected.extend(matches)
    require(len(expected) > 1 and len({d['UID'] for d in expected}) == len(expected)
            and proof['SAM_original_declarations'] == expected, 'Different parent declarations')


def _declaration(p, proof, *, sources=None):
    interface = p['interface']
    declarations = proof['SAM_original_declarations']
    if 'function_declarations' in p:
        require(FUNCTION.matches(p), 'Invalid Function hierarchy')
        methods = p['function_declarations']
        require(proof['SAM_original_UID'] == methods['apply']['method']
                and len(declarations) == 2
                and len({m['UID'] for m in declarations}) == len(declarations),
                'Unexpected number or identity of Function declarations')
        for decl in declarations:
            member = methods['apply'] if decl['UID'] == proof['SAM_original_UID'] else methods['parent']
            require((decl['holder'], decl['UID'], decl['name'], decl['descriptor'],
                     decl['access'], decl['original_Class_SHA256']) ==
                    (member['class_id'], member['method'], *FUNCTION.APPLY, 0x401, member['class_sha256']),
                    'Unrelated Function.apply declaration')
        declarations = [m for m in declarations if m['UID'] == proof['SAM_original_UID']]
    elif len(declarations) > 1:
        _redeclared_sam(sources, p, proof)
        declarations = [m for m in declarations if m['holder'] == interface['class_id']]
    require(len(declarations) == 1, 'Ambiguous callback declaration')
    decl = declarations[0]
    require(proof['interface_type_id'] == interface['class_id']
            and decl['UID'] == proof['SAM_original_UID'] and decl['access'] & 0x409 == 0x401
            and (decl['name'], decl['descriptor']) == (p['sam_name'], p['sam_descriptor'])
            and proof['host_type_id'] == p['host']['class_id'], 'Callback declaration changed')
    if decl['holder'] == interface['class_id']:
        require(decl['original_Class_SHA256'] == interface['source_sha256'], 'Callback interface changed')
    else:
        _inherited_sam(sources, p, decl)
    return decl['UID']


def _inherited_target(record, uid, interface):
    """Keep the table's declared method separate from the concrete entry in each row."""
    plan = record['contract']
    if 'function_declarations' in plan:
        FUNCTION.check_object(require, plan, record['object_constructor'])
        members = plan['function_declarations']
        if uid == members['equals']['method']:
            require(interface, 'Function.equals needs an interface table')
            return members['inherited']['method']
        return uid
    proof = plan.get('comparator_declarations')
    if not proof or proof['equals']['method'] != uid:
        return uid
    declaration, target = proof['equals'], proof['inherited']
    obj = record['object_constructor']
    require(interface and plan['interface']['name'] == 'java/util/Comparator'
            and declaration['class_id'] == plan['interface']['class_id']
            and declaration['class_sha256'] == plan['interface']['source_sha256']
            and declaration['access'] == 0x401 and declaration['code_sha256'] is None
            and target['class_id'] == obj['class_id'] and target['class_sha256'] == obj['class_sha256']
            and target['access'] == 1 and target['code_sha256'] and target['method'] != uid
            and all((m['name'], m['descriptor']) == ('equals', '(Ljava/lang/Object;)Z')
                    for m in (declaration, target)), 'Wrong Comparator.equals inheritance')
    return target['method']


def _tables(records, declarations, changes, inherited, selected, before, after, *, parents=None):
    """Project only the receivers implementing each table's declaration."""
    by_id = {g['type_id']: g for g in records}
    require(len(by_id) == len(records) and list(by_id) == sorted(by_id), 'Repeated or unordered receiver')
    sam_ids = {cid: {declarations[cid]} for cid in by_id}
    for cid, methods in (parents or {}).items():
        require(cid in by_id and declarations[cid] not in methods, 'Unexpected parent method')
        sam_ids[cid].update(methods)
    for cid, record in by_id.items():
        plan = record['contract']
        if 'function_declarations' in plan:
            FUNCTION.check_object(require, plan, record['object_constructor'])
            proof = plan['function_declarations']
            require(declarations[cid] == proof['apply']['method'], 'Wrong primary Function declaration')
            sam_ids[cid].add(proof['parent']['method'])
    expected = Counter()
    virtual = set()
    tables = {}
    for change in changes:
        tid, uid = change['id'], change['resolved_method']
        table = selected[str(tid)]
        start, end = change['old_rows'], change['new_rows']
        ids = change['appended_receiver_types']
        require(tid not in tables and table['id'] == tid and table['resolved_method'] == uid
                and ids and ids == sorted(set(ids)) and set(ids) <= by_id.keys() and end == start + len(ids),
                'Wrong receiver interval or dispatch table')
        implementations = [cid for cid in by_id if uid in sam_ids[cid]]
        if implementations:
            require(table['interface'] and ids == implementations,
                    'Functional interface receiver set changed')
        rows = []
        for cid in ids:
            if uid in sam_ids[cid]:
                target = by_id[cid]['methods'][2]['id']
            else:
                target = _inherited_target(by_id[cid], uid, table['interface'])
                expected[cid, uid] += 1
                if not table['interface']:
                    virtual.add((cid, uid))
            rows.append(dict(receiver=cid, target=target))
        prefix = LINK.TABLES.S.table_prefix(before, tid, start)
        suffix = ''.join(f" DWORD {r['receiver']},0\n QWORD OFFSET boom_m{r['target']}\n" for r in rows)
        require(LINK.TABLES.S.table_prefix(after, tid, end) == prefix + suffix,
                'Dispatch prefix or appended method changed')
        tables[tid] = dict(id=tid, method=uid, old_rows=start, new_rows=end, appended=rows,
                           prefix_sha256=hashlib.sha256(prefix.encode()).hexdigest())
    sam = set(declarations.values())
    aliases = set().union(*sam_ids.values())
    require({t['method'] for t in tables.values()} >= sam
            and all(t['id'] in tables for t in selected.values() if t['resolved_method'] in aliases),
            'Missing functional interface table')
    actual = Counter()
    for row in inherited:
        cid, uid = row['type_id'], row['resolved_UID']
        require(cid in by_id and uid not in sam_ids[cid], 'Unexpected inherited receiver')
        record = by_id[cid]
        p, target, choice = record['contract'], row['selected_target'], row['selection']
        default = choice['kind'] == 'original-maximally-specific-interface'
        owner = p['interface']['class_id'] if default else record['object_constructor']['class_id']
        if default and 'function_declarations' in p:
            parent = p['function_declarations']['parent']
            require(target['original_Class_origin']['sha256'] == parent['class_sha256']
                    and row['original_Code_selected'] and target['Code_SHA256'],
                    'Unverified default method from the parent Function')
            owner = parent['class_id']
        concrete = _inherited_target(record, uid, (cid, uid) not in virtual)
        if concrete != uid:
            inherited_member = (p.get('function_declarations') or p['comparator_declarations'])['inherited']
            require(not default and row['original_Code_selected'] and target['access'] == 1
                    and (target['name'], target['descriptor']) == ('equals', '(Ljava/lang/Object;)Z')
                    and target['Code_SHA256'] == inherited_member['code_sha256']
                    and target['original_Class_origin']['sha256'] == inherited_member['class_sha256'],
                    'Different selected Object.equals implementation')
        # Interface invocation can resolve a public method inherited from Object.
        require((default or choice['kind'] == 'original-Object-superclass')
                and (not default or (cid, uid) not in virtual)
                and (row['host'], row['CP']) == (p['host']['class_id'], p['constant'])
                and choice['maximal'] == [concrete] and concrete in choice['candidates']
                and target['holder'] == owner and target['UID'] == concrete and not target['access'] & 0x408
                and row['entry'] == 'boom_m' + str(concrete) and row['normal_entry_not_body'],
                'Wrong inherited receiver target')
        actual[cid, uid] += 1
    require(expected == actual, 'Incomplete inherited receiver selection')
    return list(tables.values())


def _initializer_predicate(record):
    """Bind a generated predicate to the exact static member of its initializing interface."""
    p = record['contract']
    require(p.get('sam_result') == 'Z' and META.M.STATIC.F.OLD.F.interface_initializer_callback(p),
            'Expected a noncapturing interface initializer predicate')
    bridge, member = record['methods'][2], p['implementation_member']
    args = p['sam_arguments']
    require((bridge['name'], bridge['descriptor']) == (p['sam_name'], p['sam_descriptor'])
            and bridge['class_id'] == record['type_id'] and bridge['code_length'] == 2 * len(args) + 4
            and bridge['id'] != member['method'] and record['layout']['fields'] == [],
            'Different initializer predicate bridge')
    return dict(method=bridge['id'], owner=member['class_id'], target=member['method'],
                arguments=list(args))


def reference_mappers(sources, records):
    """Project object-returning IntFunctions for the linked code check."""
    return _int_mappers(sources, records, META.M.STATIC.F.OLD.F.reference_int_function)


def array_mappers(sources, records):
    """Project array factories and indexed reads, including bounded reads."""
    return _int_mappers(sources, records, META.M.STATIC.F.OLD.F.array_int_function)


def _static_bindings(sources, plan):
    interface = plan['interface']
    member = plan['implementation_member']
    loader = plan['host']['origin']['loader']
    bindings = {}
    for name, expected in ((interface['name'], interface['class_id']), (member['owner'], member['class_id'])):
        resolved = sources.lookup(loader, name)
        require(resolved and resolved['name'] == name and resolved['id'] == expected,
                'Different callback interface or implementation class')
        bindings[name] = resolved['id']
    return bindings


def _int_mappers(sources, records, matches):
    return [dict(record=r, bindings=_static_bindings(sources, r['contract']))
            for r in records if matches(r['contract'])]


def _narrowing_consumer(plan):
    return (META.M.STATIC.F.OLD.F.reference_consumer(plan)
            and plan['instantiated_arguments'] != plan['sam_arguments'])


def _captured_to_int(plan):
    return (plan.get('interface', {}).get('name') == 'java/util/function/ToIntFunction'
            and plan.get('captures') == ['I'] and META.M.STATIC.F.exact_callback(plan)
            and plan['instantiated_arguments'] != plan['sam_arguments'])


def _captured_predicate(plan):
    captures = plan.get('captures', [])
    return (plan.get('interface', {}).get('name') == 'java/util/function/Predicate'
            and META.M.STATIC.F.exact_callback(plan)
            and len(captures) == 1 and captures[0].startswith(('L', '['))
            and plan['instantiated_arguments'] != plan['sam_arguments'])


def _captured_function(plan):
    captures = plan.get('captures', [])
    args = plan.get('instantiated_arguments', [])
    return (plan.get('rule') == 'normal-lambda-static-reference-v1'
            and plan.get('interface', {}).get('name') == 'java/util/function/Function'
            and plan['implementation']['reference_kind'] == 6
            and len(captures) == len(args) == 1 and captures[0].startswith(('L', '['))
            and args != plan['sam_arguments'] and plan['implementation_arguments'] == captures + args
            and plan['instantiated_result'] == plan['implementation_result'])


def narrowing_consumers(sources, records, normal):
    """Bind the erased accept(Object) cast in the host loader, including array descriptors."""
    return _narrowing_sites(sources, records, normal, _narrowing_consumer)


def _narrowing_sites(sources, records, normal, matches):
    sites = []
    for record in records:
        plan = record['contract']
        if not matches(plan):
            continue
        arg, = plan['instantiated_arguments']
        resolved = sources.ty(plan['host']['origin']['loader'], arg)
        types = normal['per_record'][str(record['type_id'])]['type_ids']
        require(resolved and types.get(arg) == resolved['id'], 'Callback argument type differs from metadata')
        bindings = _static_bindings(sources, plan)
        name = arg if arg.startswith('[') else arg[1:-1]
        require(bindings.setdefault(name, resolved['id']) == resolved['id'], 'Inconsistent callback class binding')
        site = dict(record=record, bindings=bindings, argument_type=resolved['id'])
        if _captured_function(plan) or _captured_predicate(plan):
            capture, = plan['captures']
            captured = sources.ty(plan['host']['origin']['loader'], capture)
            require(captured and types.get(capture) == captured['id'], 'Capture type differs from metadata')
            key = capture if capture.startswith('[') else capture[1:-1]
            require(bindings.setdefault(key, captured['id']) == captured['id'], 'Inconsistent capture binding')
            site['capture_type'] = captured['id']
        sites.append(site)
    return sites


def project(sources, records, normal, selection, changes, inherited, before, after, *, read_class=None):
    """Bind direct callbacks to normal entries and overridable targets to dispatch adapters."""
    available = set(selection['selected_function_sha256'])
    declarations, targets, sites, dispatch, parents = {}, [], [], {}, {}
    conversions, predicates = [], []
    package = _load('normal-lambda-package-runtime') if read_class is not None else None
    virtual = {}
    for record in records:
        cid, p = record['type_id'], record['contract']
        package_ref = package is not None and package.domain(p)
        if package_ref:
            package.F.verify_contract(sources, p)
        else:
            META.M.verify_contract(sources, p)
            require(META._supported(p), 'Invalid callback')
        require(cid not in declarations, 'Repeated callback')
        proof = sam_declarations(sources, p)
        supplied = normal['per_record'][str(cid)]
        require(all(supplied.get(k) == v for k, v in proof.items()), 'Callback declarations changed')
        declarations[cid] = proof['SAM_original_UID']
        parents[cid] = {m['UID'] for m in proof['SAM_original_declarations']} - {declarations[cid]}
        ctor, factory, bridge = record['methods']
        member = p['implementation_member']
        if package_ref:
            binding = package.dispatch(sources, p, selection, available, read_class)
            dest = binding['names']['label']
            table = binding['table']
            require(virtual.setdefault(dest, table) == table, 'Conflicting virtual factory tables')
        elif META.CAPTURED.public_instance(p):
            binding = META.CAPTURED.route(sources, p, selection, available)
            dest = binding['label']
            if binding['kind'] == 'ordinary-original-dispatch':
                dispatch[dest] = binding['ordinary_dispatch']
        else:
            META.M.selected_member(member, selection, available)
            dest = 'boom_m' + str(member['method'])
        if META.CAPTURED.INTEGER.F.domain(p):
            META.M.selected_member(p['integer_adapter']['member'], selection, available)
            conversions.append(INTEGER.specification(p, bridge, dest))
        if 'host_initializer' in p and p['sam_result'] == 'Z':
            predicates.append(_initializer_predicate(record))
        for adapter in META.CAPTURED.CTOR.F.unbox_adapters(p):
            META.M.selected_member(adapter['member'], selection, available)
        META.M.selected_member(record['object_constructor'], selection, available)
        targets.extend([(ctor['id'], 'boom_m' + str(record['object_constructor']['method'])),
                        (factory['id'], 'boom_m' + str(ctor['id'])), (bridge['id'], dest)])
        callers = package.selected_callers if package_ref else META.M.selected_callers
        for row in callers(sources, p, selection):
            if package_ref or row['selected_original']:
                op = row['source_instruction']
                sites.append(dict(caller=op['method'], PC=op['pc'], end_PC=op['pc'] + 5,
                                  label=p['binding_label'], factory=factory['id']))
    require(records and len({uid for uid, _ in targets}) == 3 * len(records)
            and len({site['label'] for site in sites}) == len(records)
            and len({(site['caller'], site['PC']) for site in sites}) == len(sites),
            'Missing or repeated callback entry')
    tables = _tables(records, declarations, changes, inherited, selection['selected_dispatch_tables'],
                     before, after, parents=parents)
    result = dict(receivers=list(declarations), tables=tables, sites=sites, targets=targets, dispatch=dispatch)
    if virtual:
        result['package_dispatch'] = virtual
    if conversions:
        result['integer_conversions'] = conversions
    if predicates:
        result['initializer_predicates'] = predicates
    mappers = reference_mappers(sources, records)
    if mappers:
        result['reference_mappers'] = mappers
    arrays = array_mappers(sources, records)
    if arrays:
        result['array_mappers'] = arrays
    consumers = narrowing_consumers(sources, records, normal)
    if consumers:
        result['narrowing_consumers'] = consumers
    functions = _narrowing_sites(sources, records, normal, _captured_to_int)
    if functions:
        result['captured_to_int'] = functions
    captured = _narrowing_sites(sources, records, normal, _captured_function)
    if captured:
        result['captured_functions'] = captured
    predicates = _narrowing_sites(sources, records, normal, _captured_predicate)
    if predicates:
        result['captured_predicates'] = predicates
    return result


def expand_paths(original, plan):
    """Preserve every previously selected receiver and append each new bridge once."""
    tables, sites = original['tables'].copy(), original['sites'].copy()
    symbols = set(original['symbols'])
    for label, table in plan.get('package_dispatch', {}).items():
        names = _load('generated-virtual-dispatch-source').dispatch_symbols(table)
        require(names['label'] == label and table['array_target'] is None, 'Changed package dispatch')
        symbols.update((label, names['table'], 'boom_batch_virtual_invoke'))
        symbols.update('boom_t' + str(table[k]) for k in ('symbolic_owner', 'receiver_constraint'))
        symbols.update('boom_m' + str(row['target']) for row in table['rows'] if row['target'] is not None)
    for spec in plan.get('integer_conversions', ()):
        symbols.update((spec['cast'], spec['initialize'], spec['first'], spec['second'], 'boom_heap_ptr',
                        'boom_heap_contains', 'boom_runtime_type_map', 'boom_runtime_cast', 'boom_class_ensure32'))
    references = [*plan.get('captured_functions', ()), *plan.get('captured_predicates', ())]
    for spec in references:
        symbols.update(('boom_object_new', 'boom_t' + str(spec['capture_type'])))
    for spec in (*plan.get('captured_to_int', ()), *references):
        record = spec['record']
        symbols.update(('boom_heap_ptr', 'boom_heap_contains', 'boom_runtime_type_map', 'boom_runtime_cast',
                        'boom_class_ensure32', 'boom_trace_pool', 'boom_trace_leave',
                        'boom_t' + str(spec['argument_type']), 'boom_layout' + str(record['type_id']),
                        'boom_class' + str(record['contract']['implementation_member']['class_id']),
                        'boom_batch_field_record' + str(record['layout']['fields'][0]['id'])))
        symbols.update('boom_m' + str(m['id']) + '_body' for m in record['methods'])
    for spec in plan.get('initializer_predicates', ()):
        symbols.update(('boom_m' + str(spec['method']) + '_body', 'boom_m' + str(spec['target']),
                        'boom_class' + str(spec['owner']), 'boom_class_ensure32',
                        'boom_trace_pool', 'boom_trace_leave'))
    for label, dispatch in plan['dispatch'].items():
        site, table = dispatch['site'], dispatch['table']
        key = str(table['id'])
        require(site['label'] == label and site['opcode'] in (182, 185) and site['table'] == table['id']
                and table['interface'] is (site['opcode'] == 185)
                and site['resolved_method'] == table['resolved_method']
                and sites.setdefault(label, site) == site and tables.setdefault(key, table) == table,
                'Instance adapter differs from the original call table')
        symbols.update((label, 'boom_batch_vconstraints_' + label, 'boom_batch_vtable' + key))
        for field in ('symbolic_owner', 'receiver_constraint'):
            symbols.add('boom_t' + str(site['dispatch'][field]))
        symbols.update('boom_m' + str(row['target']) for row in table['rows'] if row['target'] is not None)
        if table['array_target'] is not None:
            symbols.add('boom_m' + str(table['array_target']))
    tables = expand_tables(tables, plan, symbols)
    return dict(original, tables=tables, sites=sites, symbols=sorted(symbols))


def expand_tables(original, plan, symbols=None):
    """Apply generated receivers to the tables shared with this set of callers."""
    tables = original.copy()
    seen = set()
    for change in plan['tables']:
        key = str(change['id'])
        if key not in tables:
            continue
        require(key not in seen, 'Duplicate callback table update')
        seen.add(key)
        table = tables[key]
        extra = [dict(row, error=0) for row in change['appended']]
        rows = table['rows'] + extra
        ids = [row['receiver'] for row in rows]
        require(extra and table['id'] == change['id'] and table['resolved_method'] == change['method']
                and len(table['rows']) == change['old_rows'] and len(rows) == change['new_rows']
                and ids == sorted(set(ids)) and all(r['receiver'] in plan['receivers']
                and type(r['target']) is int and r['target'] >= 0 for r in extra),
                'Invalid append to existing receiver table')
        tables[key] = dict(table, rows=rows)
        if symbols is not None:
            symbols.update('boom_m' + str(row['target']) for row in extra)
    return tables


def verify_array_callback(image, symbols, record, bindings, linked):
    """Verify an array IntFunction against the three resolved calls in a mixed batch."""
    plan = record['contract']
    require(META.M.STATIC.F.OLD.F.array_int_function(plan), 'Expected an array IntFunction')
    factory = _static_edges(symbols, record, linked)
    return BRIDGE.verify_array_int_function(image, symbols, record, bindings, factory)


def _static_edges(symbols, record, linked):
    plan = record['contract']
    ctor, create, apply = (m['id'] for m in record['methods'])
    expected = {ctor: record['object_constructor']['method'], create: ctor,
                apply: plan['implementation_member']['method']}
    require(len(expected) == 3, 'Overlapping generated callback methods')
    edges = []
    for edge in linked['edges']:
        caller = edge['caller']
        if caller not in expected:
            continue
        target = expected[caller]
        name = f'boom_m{target}'
        require(edge['callee'] == name and symbols.get(name) == edge['target_RVA'],
                'Static callback does not call the resolved original entry')
        edges.append(dict(edge, callee=target))
    require(Counter(e['caller'] for e in edges) == Counter(expected.keys()),
            'Missing or repeated static callback edge')
    return dict(edges=edges)


def _verify_bridges(image, symbols, plan, linked, key, seen):
    """Check the x64 bridge for each receiver once, even in a mixed batch."""
    reports = []
    for spec in plan[key]:
        record = spec['record']
        receiver = record['type_id']
        require(receiver in plan['receivers'] and receiver not in seen, 'Unexpected or repeated static callback receiver')
        seen.add(receiver)
        if key in ('narrowing_consumers', 'captured_to_int', 'captured_functions', 'captured_predicates'):
            if key == 'captured_functions':
                matches, check = _captured_function, BRIDGE.verify_captured_function
            elif key == 'captured_predicates':
                matches, check = _captured_predicate, BRIDGE.verify_captured_predicate
            elif key == 'captured_to_int':
                matches, check = _captured_to_int, BRIDGE.verify_captured_to_int
            else:
                matches, check = _narrowing_consumer, BRIDGE.verify
            require(matches(record['contract']), 'Unexpected narrowing callback contract')
            factory = _static_edges(symbols, record, linked)
            proof = check(image, symbols, record, spec['bindings'], factory)
            require(proof['type_id'] == spec['argument_type'], 'Linked callback cast type changed')
            if key in ('captured_functions', 'captured_predicates'):
                require(proof['capture_type'] == spec['capture_type'], 'Linked factory cast type changed')
        elif key == 'array_mappers':
            proof = verify_array_callback(image, symbols, record, spec['bindings'], linked)
        else:
            require(META.M.STATIC.F.OLD.F.reference_int_function(record['contract']), 'Expected an object IntFunction')
            factory = _static_edges(symbols, record, linked)
            proof = BRIDGE.verify_reference_int_function(image, symbols, record, spec['bindings'], factory)
        reports.append(proof)
    return reports


def _package_dispatch(image, symbols, label, table):
    """Check both RIP-relative loads, the virtual tail jump and all DSPV1 data."""
    names = _load('generated-virtual-dispatch-source').dispatch_symbols(table)
    require(names['label'] == label and table['normal_layout_domain_unpruned_by_selection']
            and table['array_target'] is None, 'Expected complete package dispatch')
    start, data = symbols[label], symbols[names['table']]
    rows = table['rows']
    require(rows and [r['receiver'] for r in rows] == sorted({r['receiver'] for r in rows}),
            'Incomplete or repeated package receiver')
    size = 40 + 16 * len(rows)
    constraints = data + size
    require(start > 0 and data > 0 and not data % 8
            and image.virtual_section(start, 19)['flags'] & 0xa0000000 == 0x20000000
            and not image.virtual_section(data, size + 16)['flags'] & 0xa0000000,
            'Invalid package dispatch sections')
    code = (b'\x4c\x8d\x05' + struct.pack('<i', data - start - 7)
            + b'\x4c\x8d\x0d' + struct.pack('<i', constraints - start - 14)
            + b'\xe9' + struct.pack('<i', symbols['boom_batch_virtual_invoke'] - start - 19))
    require(image.at(start, len(code)) == code, 'Different package dispatch thunk')
    expected = bytearray(struct.pack('<4I2Q2I', 0x56445350, 1, len(rows), 0, image.base + data + 40, 0, 13, 0))
    for row in rows:
        target = row['target']
        require(row['error'] in (0, 13, 14, 15) and (target is None) == bool(row['error']),
                'Different receiver error or target')
        address = 0 if target is None else image.base + symbols['boom_m' + str(target)]
        expected.extend(struct.pack('<2IQ', row['receiver'], row['error'], address))
    for key in ('symbolic_owner', 'receiver_constraint'):
        expected.extend(struct.pack('<Q', image.base + symbols['boom_t' + str(table[key])]))
    require(image.at(data, len(expected)) == expected, 'Different package receiver table or constraints')
    return dict(label=label, entry_RVA=start, table_RVA=data, receiver_count=len(rows))


def verify(image, symbols, plan, calls, materialized):
    """Match resolved callback sites to the already verified original instruction spans."""
    observed = {(r['caller'], r['PC']): r for r in calls}
    require(len(observed) == len(calls), 'Repeated original call site')
    required = []
    for site in plan['sites']:
        call = observed.get((site['caller'], site['PC']))
        require(call and call['label'] == site['label'] and call['end_PC'] == site['end_PC']
                and call['opcode'] == 186 and call['adapter_RVA'] == symbols[site['label']],
                'Original call does not reach the expected generated factory')
        required.append(dict(call, factory=site['factory']))
    rows, starts = [], set()
    for table in plan['tables']:
        start = symbols['boom_batch_vtable' + str(table['id'])]
        require(start not in starts, 'Aliased callback tables')
        starts.add(start)
        ids = [r['receiver'] for r in table['appended']]
        rows.extend(LINK.TABLES.verify(image, symbols, dict(tables=[table], receivers=ids)))
    result = LINK.verify_generated(image, symbols, plan['receivers'], required, plan['targets'], materialized)
    if plan.get('package_dispatch'):
        result['package_dispatch'] = [_package_dispatch(image, symbols, label, table)
                                      for label, table in plan['package_dispatch'].items()]
    seen = set()
    for key in ('reference_mappers', 'array_mappers', 'narrowing_consumers', 'captured_to_int', 'captured_functions', 'captured_predicates'):
        if plan.get(key):
            result[key] = _verify_bridges(image, symbols, plan, result, key, seen)
    if plan.get('integer_conversions'):
        result['integer_conversions'] = [
            INTEGER.verify_linked(image, symbols, materialized['runtime_functions'], spec)
            for spec in plan['integer_conversions']]
    if plan.get('initializer_predicates'):
        specs = plan['initializer_predicates']
        require(len({spec['method'] for spec in specs}) == len(specs), 'Repeated initializer predicate')
        result['initializer_predicates'] = [
            BRIDGE.verify_initializer_predicate(image, symbols, spec, result['edges']) for spec in specs]
    return dict(result, receiver_rows=rows)
