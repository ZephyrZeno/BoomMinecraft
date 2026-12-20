"""Check linked dispatch and direct calls for static factories."""
from collections import Counter
import hashlib
import importlib.util
from pathlib import Path
import struct


def _load(name):
    spec = importlib.util.spec_from_file_location('static_link_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CLOCK = _load('normal-lambda-system-clock')
TABLES = _load('normal-lambda-bound-supplier-tables')
CALLS = _load('original-dispatch-callers-linked')
STEPS = _load('original-method-steps-linked')
require = CALLS.require
APPLY = ('apply', '(Ljava/lang/Object;)Ljava/lang/Object;')
ACCEPT = ('accept', '(Ljava/lang/Object;)V')
CONSUMER = 'java/util/function/Consumer'
TO_INT = 'java/util/function/ToIntFunction'
INT_FUNCTION = 'java/util/function/IntFunction'
LONG_UNARY = 'java/util/function/LongUnaryOperator'
HANDLER = 'java/lang/Thread$UncaughtExceptionHandler'
THREAD_FACTORY = 'java/util/concurrent/ThreadFactory'
ACTION = 'java/security/PrivilegedAction'
SIGNATURES = {'java/util/function/Function': APPLY, CONSUMER: ACCEPT,
              ACTION: ('run', '()Ljava/lang/Object;'),
              INT_FUNCTION: ('apply', '(I)Ljava/lang/Object;'),
              TO_INT: ('applyAsInt', '(Ljava/lang/Object;)I'),
              LONG_UNARY: ('applyAsLong', '(J)J'),
              THREAD_FACTORY: ('newThread', '(Ljava/lang/Runnable;)Ljava/lang/Thread;'),
              HANDLER: ('uncaughtException', '(Ljava/lang/Thread;Ljava/lang/Throwable;)V')}


def _static_target(contract, proof, selection, signature):
    """Bind the original interface declaration and concrete target independently."""
    declarations = proof['SAM_original_declarations']
    require(len(declarations) == 1, 'Ambiguous functional method declaration')
    declaration = declarations[0]
    interface = contract['interface']
    if CLOCK.domain(contract):
        sam = contract['sam_declaration']
        require(declaration['UID'] == proof['SAM_original_UID'] == sam['method']
                and declaration['holder'] == sam['class_id']
                and declaration['original_Class_SHA256'] == sam['class_sha256']
                and (declaration['name'], declaration['descriptor']) == signature
                and declaration['access'] == sam['access'], 'Different inherited LongSupplier declaration')
        CLOCK.selected(contract['implementation_member'], selection, require)
        return
    require(declaration['UID'] == proof['SAM_original_UID'] and declaration['holder'] == interface['class_id']
            and declaration['original_Class_SHA256'] == interface['source_sha256']
            and (declaration['name'], declaration['descriptor']) == signature
            and declaration['access'] & 0x409 == 0x401, 'Functional method declaration differs')
    member = contract['implementation_member']
    target = selection['selected_methods'].get(str(member['method']))
    require(target and all(member[k] == contract['implementation'][k] for k in ('owner', 'name', 'descriptor'))
            and all(member[k] == target[k] for k in ('class_id', 'name', 'descriptor', 'code_sha256'))
            and member['class_sha256'] == target['source_sha256']
            and member['access'] & 0x508 == 8, 'Missing or different static implementation')


def project(records, normal, changes, inherited, selection, before, after):
    """Preserve old receiver rows and qualify all generated and inherited targets."""
    ids = [r['type_id'] for r in records]
    require(ids and ids == sorted(set(ids)), 'Expected distinct, ordered receiver classes')
    facts = normal['per_record']
    sam = facts[str(ids[0])]['SAM_original_UID']
    family = records[0]['contract']['interface']['name']
    clock = CLOCK.domain(records[0]['contract'])
    require(clock or family in SIGNATURES, 'Unexpected functional interface')
    signature = ('getAsLong', '()J') if clock else SIGNATURES[family]
    validate = CLOCK.domain if clock else None
    if not clock and family in (CONSUMER, TO_INT, INT_FUNCTION, LONG_UNARY, HANDLER, THREAD_FACTORY, ACTION):
        cohort = _load('normal-lambda-static-cohort-source')
        validate = {INT_FUNCTION: cohort.int_function, TO_INT: cohort.reference_to_int,
                    ACTION: cohort.privileged_action, LONG_UNARY: cohort.long_unary, CONSUMER: cohort.reference_consumer,
                    HANDLER: cohort.thread_handler, THREAD_FACTORY: cohort.thread_factory}[family]
    targets, fallback, sites, edges = {}, {}, [], []
    declarations, virtual = {}, set()
    for record in records:
        cid, p = record['type_id'], record['contract']
        interface = p['interface']
        proof = facts[str(cid)]
        ctor, factory, bridge = record['methods']
        host, cp = p['host']['class_id'], p['constant']
        label = f'boom_batch_call_{host}_{cp}_186'
        params = '(' + ''.join(p['captures']) + ')'
        require(interface['name'] == family and (family in (THREAD_FACTORY, INT_FUNCTION) or not p['captures'])
                and p['implementation']['reference_kind'] == 6 and p['implementation_member']['access'] & 8
                and proof['host_type_id'] == host and proof['interface_type_id'] == interface['class_id']
                and proof['SAM_original_UID'] == sam and p['binding_label'] == label
                and all(m['class_id'] == cid for m in record['methods'])
                and (ctor['name'], ctor['descriptor']) == ('<init>', params + 'V')
                and (factory['name'], factory['descriptor']) == ('$capture', f'{params}L{family};')
                and (bridge['name'], bridge['descriptor']) == (p['sam_name'], p['sam_descriptor']) == signature,
                'Inconsistent static Lambda factory')
        if clock:
            require(p['sam_declaration']['class_id'] in record['type']['ancestors']
                    and interface['class_id'] in record['type']['ancestors'],
                    'Clock receiver must implement the original interface and LongSupplier')
        if validate is not None:
            require(validate(p), 'Expected a supported static callback')
            _static_target(p, proof, selection, signature)
        origins = cohort.instructions(p) if family == HANDLER else [p['source_instruction']]
        for source in origins:
            uid, pc = source['method'], source['pc']
            caller = selection['selected_methods'].get(str(uid))
            require(caller and caller['class_id'] == host and caller['code_sha256'] == source['code_sha256']
                    and type(pc) is int and pc >= 0, 'Factory caller differs from original Code')
            sites.append(dict(caller=uid, PC=pc, end_PC=pc + 5, label=label, factory=factory['id']))
        targets[cid] = bridge['id']
        edges.extend([(ctor['id'], record['object_constructor']['method']),
                      (factory['id'], ctor['id']), (bridge['id'], p['implementation_member']['method'])])
        fallback[cid] = (host, cp, record['object_constructor']['class_id'], interface['class_id'])
    require(len({a for a, _ in edges}) == len(edges) and len({s['label'] for s in sites}) == len(ids)
            and len({(s['caller'], s['PC']) for s in sites}) == len(sites), 'Repeated factory or method')
    selected = selection['selected_dispatch_tables']
    wanted = {t['id'] for t in selected.values() if t['resolved_method'] == sam}
    supplied, expected, tables = set(), [], {}
    for change in changes:
        tid, method = change['id'], change['resolved_method']
        n, count = change['old_rows'], change['new_rows']
        table = selected[str(tid)]
        require(tid not in tables and table['id'] == tid and table['resolved_method'] == method
                and change['appended_receiver_types'] == ids and count == n + len(ids),
                'Receiver interval or table identity changed')
        if method == sam:
            require(table['interface'], 'Functional method requires an interface table')
            supplied.add(tid)
        else:
            # Interface bridges may resolve inherited Object members as well.
            if not table['interface']:
                virtual.add(method)
            expected.extend((cid, method) for cid in ids)
        rows = [dict(receiver=i, target=targets[i] if method == sam else method) for i in ids]
        prefix = TABLES.S.table_prefix(before, tid, n)
        suffix = ''.join(f" DWORD {r['receiver']},0\n QWORD OFFSET boom_m{r['target']}\n" for r in rows)
        require(TABLES.S.table_prefix(after, tid, count) == prefix + suffix,
                'Different retained prefix or appended Lambda target')
        tables[tid] = dict(id=tid, old_rows=n, new_rows=count, method=method, appended=rows,
                           prefix_sha256=hashlib.sha256(prefix.encode()).hexdigest())
    require(wanted and supplied == wanted, 'Incomplete functional method coverage')
    actual = []
    for row in inherited:
        cid, uid = row['type_id'], row['resolved_UID']
        host, cp, obj, iface = fallback[cid]
        decision = row['selection']
        default = decision['kind'] == 'original-maximally-specific-interface'
        require((default or decision['kind'] == 'original-Object-superclass')
                and decision['maximal'] == [uid] and uid in decision['candidates']
                and (row['host'], row['CP']) == (host, cp)
                and row['selected_target']['UID'] == uid and row['entry'] == f'boom_m{uid}'
                and row['selected_target']['holder'] == (iface if default else obj)
                and row['normal_entry_not_body'], 'Inconsistent inherited target')
        target = row['selected_target']
        require(declarations.setdefault(uid, target) == target and (not default or uid not in virtual)
                and not target['access'] & (8 | 1024) and uid != sam, 'Conflicting inherited declaration')
        actual.append((cid, uid))
    require(Counter(actual) == Counter(expected), 'Incomplete inherited rows')
    return dict(receivers=ids, interface=sam, tables=list(tables.values()), sites=sites, edges=edges)


def _jump(image, start, target):
    opcode = image.at(start, 1)
    require(opcode in (b'\xeb', b'\xe9'), 'Expected an unconditional direct jump')
    size = 2 if opcode == b'\xeb' else 5
    require(start > 0 and target > 0 and image.virtual_section(start, size)['flags'] & 0xa0000000 == 0x20000000
            and image.virtual_section(target, 1)['flags'] & 0xa0000000 == 0x20000000
            and start + size + int.from_bytes(image.at(start + 1, size - 1), 'little', signed=True) == target,
            'Unexpected factory or method entry target')


def verify(image, symbols, plan, materialized):
    """Bind calls to source PC intervals and to the emitted object's unwind intervals."""
    rows = TABLES.verify(image, symbols, plan)
    starts = {symbols[f"boom_m{s['caller']}_body"] for s in plan['sites']}
    spans = [r for r in image.frames if r[0] in starts]
    caller = plan.get('caller_trace')
    if caller is None:
        calls = CALLS.verify(image, symbols, dict(runtime_functions=spans), plan['sites'])
    else:
        # An initializer's PC 0 can also appear in the prologue's zero stores.
        # Match the entire Java PC sequence at the emitted trace slot.
        require(len(starts) == len(spans) == 1, 'Expected a single source-traced factory caller')
        calls = STEPS.verify(image, symbols, dict(runtime_functions=spans), caller['method'],
                             caller['assembly'], plan['sites'])
    edges = [(uid, 'boom_m' + str(target)) for uid, target in plan['edges']]
    result = verify_generated(image, symbols, plan['receivers'], calls, edges, materialized)
    for edge, (_, target) in zip(result['edges'], plan['edges'], strict=True):
        edge['callee'] = target
    return dict(result, receiver_rows=rows)


def verify_generated(image, symbols, receivers, calls, targets, materialized):
    """Check each factory, class initializer and generated call against its resolved symbol."""
    for site in calls:
        _jump(image, site['adapter_RVA'], symbols['boom_m' + str(site['factory'])])
    frames = materialized['runtime_functions']
    ends = {start: end for start, end, _ in frames}
    initializers = []
    for cid in receivers:
        at = symbols[f'boom_class{cid}']
        magic, version, state, flags, ptr, owner, pad, x, y, z, failure = struct.unpack(
            '<4IQ2I4Q', image.at(at, 64))
        init = ptr - image.base
        require((magic, version, state, flags, owner, pad, x, y, z) == (0x434c4153, 2, 0, 0, cid, 0, 0, 0, 0)
                and failure == image.base + symbols[f'boom_lambda_failure_root{cid}']
                and init in ends and ends[init] > init
                and image.virtual_section(init, ends[init] - init)['flags'] & 0xa0000000 == 0x20000000,
                'Class header, initializer or failure root changed')
        initializers.append(init)
    expected = initializers + [symbols[f'boom_m{uid}_body'] for uid, _ in targets]
    require(len(ends) == len(frames) == len(expected) and set(expected) == ends.keys(),
            'Unexpected generated method frames')
    edges = []
    for uid, target in targets:
        name = f'boom_m{uid}'
        start, dest = symbols[name + '_body'], symbols[target]
        _jump(image, symbols[name], start)
        require(start in ends and ends[start] > start and dest > 0
                and image.virtual_section(dest, 1)['flags'] & 0xa0000000 == 0x20000000,
                'Missing generated method or executable callee')
        body = image.at(start, ends[start] - start)
        hits = [start + i for i in range(len(body) - 4) if body[i] == 232
                and start + i + 5 + struct.unpack_from('<i', body, i + 1)[0] == dest]
        require(len(hits) == 1, 'Expected one direct call to the resolved entry')
        edges.append(dict(caller=uid, callee=target, call_RVA=hits[0], target_RVA=dest))
    return dict(calls=calls, edges=edges, initializer_RVAs=initializers, execution_inferred=False)
