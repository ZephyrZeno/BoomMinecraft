"""Resolve a stopped invokedynamic instruction and collect its original lambda implementations.

The diagnostic names an original factory call. An implementation method can be
scheduled from the metafactory contract, but is never treated as an observed
method stop. Installing the generated classes and factories is a separate step.
"""
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location('entry_lambda_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


D = _load('original-entry-diagnostic-batch')
STATIC = _load('normal-lambda-static-inventory-source')
PRIMITIVE = _load('normal-lambda-static-primitive-sam-source')
PRIVATE = _load('normal-lambda-private-interface-source')
CLOCK = _load('normal-lambda-system-clock')
INTEGER = _load('original-integer-function')
INTEGER_KIND = 'original-integer-function-factory'
OPERATOR_KIND = 'original-unbound-binary-operator-factory'
PRIVATE_KIND = 'original-private-interface-lambda-factory'
STATIC_KIND = 'original-static-lambda-factory'
Q = D.BATCH.Q
require = D.require


def _diagnostics(text, owner, labels, *, origins=None):
    """Only an exact, still installed canonical stop can identify a factory."""
    require(owner['role'] == 'remaining-original-diagnostics', 'Wrong diagnostic source owner')
    seen, rows = set(), {}
    for match in D.STUBS.PUBLIC.finditer(text):
        name = match[1]
        if name in labels:
            require(name not in seen, 'Duplicate factory public symbol')
            seen.add(name)
    for match in D.STUBS.STUB.finditer(text):
        label, row = match[1], int(match[2])
        if label in labels:
            require(row not in rows, 'Aliased factory stop')
            rows[row] = dict(row=row, canonical_symbol=label, canonical_stop=match[0], actual_owner=owner)
    require(len(rows) == len(labels) and {v['canonical_symbol'] for v in rows.values()} == seen == set(labels),
            'Missing canonical factory stop')
    found = {}
    for match in D.ROW.finditer(text):
        row = int(match[1])
        if row in rows:
            record = rows[row]
            name = record['canonical_symbol']
            words = [int(w) for w in match[2].split(',')]
            cid, uid, cp = labels[name]
            allowed = {uid} if origins is None else origins[name]
            require(name not in found and any(words == [row, 3, cid, source, cp, 186] for source in allowed)
                    and match[3] == f'OFFSET boom_diagnostic_label{row},OFFSET boom_diagnostic_source{row},0',
                    'Different factory source row, class, method or constant')
            found[name] = dict(record, DWORDs=words, pointers=match[3])
    require(found.keys() == seen, 'Factory row missing')
    return found


def _virtual_companion(raw, symbol):
    """Recognize a virtual method reference sharing a static factory's signature."""
    args = symbol['arguments']
    require(len(args) == 3 and all(type(i) is int and 0 < i < len(raw.cp)
                                   and raw.cp[i] is not None for i in args)
            and tuple(raw.cp[i][0] for i in args) == (16, 15, 16),
            'Expected two MethodTypes and a method handle')
    target = STATIC.C.handle(raw, args[1])
    kind = target['reference_kind']
    if kind not in (5, 9):
        return False
    require(target['interface'] == (kind == 9) and target['name'] not in ('<init>', '<clinit>'),
            'Invalid virtual method reference')
    return True


def _separate_result_adapter(first, raw, symbol):
    """A primitive predicate and a boxed predicate use different factories."""
    if first.get('rule') != STATIC.F.BOOLEAN_RULE:
        return False
    handle = STATIC.C.handle(raw, symbol['arguments'][1])
    return handle['reference_kind'] == 6 and handle['descriptor'].endswith(')Z')


def _private_interface(sources, host, raw, cp):
    """Only the lookup interface's own private method can bypass virtual dispatch here."""
    if not host['access'] & 0x200:
        return None
    symbol = raw.symbol(cp)['InvokeDynamic']
    if not _virtual_companion(raw, symbol):
        return None
    impl = STATIC.C.handle(raw, symbol['arguments'][1])
    if impl['reference_kind'] != 9 or impl['owner'] != host['name']:
        return None
    plan = PRIVATE.site(sources, host, cp)
    PRIVATE.verify_contract(sources, plan)
    member = plan['implementation_member']
    require(plan['implementation'] == impl and member['class_id'] == host['id']
            and member['access'] & 0x53f == 2 and plan['invocation']['receiver_source'] == 'capture0'
            and plan['invocation']['virtual_override_selection_required'] is False,
            'Expected an exact private implementation on the captured interface')
    return plan


def _integer_function(raw, host, cp, symbol):
    if symbol['descriptor'] != INTEGER.FACTORY or symbol['name'] != 'apply':
        return False
    args = symbol['arguments']
    return len(args) == 3 and INTEGER.candidate(raw, host, cp, STATIC.C.handle(raw, args[1]))


def _kind(calls):
    if calls[0]['contract'].get('rule') == OPERATOR_KIND:
        return OPERATOR_KIND
    if calls[0]['contract'].get('rule') == INTEGER.RULE:
        return INTEGER_KIND
    return PRIVATE_KIND if calls[0]['contract'].get('rule') == PRIVATE.RULE else STATIC_KIND


def primitive_callback(sources, host, raw, cp, symbol, *, void_only=False):
    """Select by the erased SAM, independently of the types of captured values."""
    if symbol['bootstrap'].get('owner') != STATIC.C.BOOTSTRAP:
        return None
    args = symbol['arguments']
    if len(args) != 3:
        return None
    parameters, result = STATIC.C.P.signature(STATIC.C.method_type(raw, args[0]))
    if not parameters:
        return None
    if result == 'V':
        captures, _ = STATIC.C.P.signature(symbol['descriptor'])
        if (not captures or not all(STATIC.C.reference(t) for t in captures)
                or any(t not in ('I', 'D') for t in parameters)):
            return None
        check = PRIMITIVE.exact_void_consumer
    elif not void_only and result == 'Z' and all(t in ('I', 'Z') for t in parameters):
        check = PRIMITIVE.exact_predicate
    elif (not void_only and parameters == ['Ljava/lang/Object;'] and result == 'I'
          and symbol['name'] == 'applyAsInt' and symbol['descriptor'] == '(I)Ljava/util/function/ToIntFunction;'):
        check = PRIMITIVE.exact_callback
    else:
        return None
    handle = STATIC.C.handle(raw, args[1])
    if handle['reference_kind'] != 6 or not handle['descriptor'].endswith(')' + result):
        return None
    # An interface Methodref can still be REF_invokeStatic. The source profile
    # checks the declared access, declaring class and original class digest.
    if handle['interface'] and not (check is PRIMITIVE.exact_callback
                                    and host.get('access', 0) & 0x200 and handle['owner'] == host['name']):
        return None
    plan = PRIMITIVE.site(sources, host, cp)
    PRIMITIVE.verify_contract(sources, plan)
    require(check(plan), 'Expected an exact primitive callback')
    return plan


def _instructions(contract):
    if contract.get('rule') == OPERATOR_KIND:
        return contract['instructions']
    if contract.get('rule') == INTEGER.RULE:
        return INTEGER.instructions(contract)
    return STATIC.instructions(contract)


def _stream_array_companion(first, raw, code, pc, at, symbol):
    """Recognize a captured mapToObj mapper followed by its typed array factory."""
    if (at != pc + 10 or not first.get('captures')
            or symbol['descriptor'] != '()Ljava/util/function/IntFunction;'
            or not STATIC.F.reference_int_function(first)):
        return False
    # Both invokeinterface instructions take the stream and one IntFunction.
    for offset, owner, name, result in (
            (pc + 5, 'IntStream', 'mapToObj', 'Ljava/util/stream/Stream;'),
            (at + 5, 'Stream', 'toArray', '[Ljava/lang/Object;')):
        call = code[offset:offset + 5]
        if len(call) != 5 or call[0] != 185 or call[3:] != b'\x02\x00':
            return False
        member = raw.member(int.from_bytes(call[1:3], 'big'))
        if (not member['interface'] or member['owner'] != 'java/util/stream/' + owner
                or member['name'] != name or member['descriptor'] != '(Ljava/util/function/IntFunction;)' + result):
            return False
    args = symbol['arguments']
    if len(args) != 3:
        return False
    target = STATIC.C.handle(raw, args[1])
    signature = '(I)[' + first['implementation_result']
    return (target['reference_kind'] == 6 and not target['interface']
            and target['descriptor'] == signature
            and STATIC.C.method_type(raw, args[0]) == first['sam_descriptor']
            and STATIC.C.method_type(raw, args[2]) == signature)


def _operator(sources, selection, host, raw, cp, caller, ops):
    """Bind the stopped factory to the declaration, leaving receiver dispatch open."""
    lookahead = _load('original-entry-callback-lookahead')
    target = lookahead.operator_declaration(D, STATIC.C, sources, selection, host, raw, cp)
    require(target is not None, 'Unsupported unbound binary operator')
    label = f"boom_batch_call_{host['id']}_{cp}_186"
    require(caller['already_selected_Code'] and label in selection['unprovided_diagnostic_symbols']
            and label not in selection['selected_function_sha256'], 'Expected a pending operator factory')
    symbol = raw.symbol(cp)['InvokeDynamic']
    handle = STATIC.C.handle(raw, symbol['arguments'][1])
    ref = 'L' + handle['owner'] + ';'
    member = dict(class_id=target['ClassID'], method=target['UID'], name=target['name'],
                  descriptor=target['descriptor'], access=target['access'], code_sha256=target['Code_SHA256'],
                  class_sha256=target['origin']['sha256'])
    instructions = [dict(method=caller['UID'], name=caller['name'], descriptor=caller['descriptor'],
                         pc=op['pc'], code_sha256=caller['Code_SHA256'])
                    for op in ops if op['operand']['Constant'] == cp]
    return dict(rule=OPERATOR_KIND, constant=cp, binding_label=label, instructions=instructions,
                bootstrap=symbol['bootstrap'], factory_descriptor=symbol['descriptor'],
                sam_name=symbol['name'], interface=dict(name='java/util/function/BinaryOperator'),
                sam_descriptor=STATIC.C.method_type(raw, symbol['arguments'][0]), captures=[],
                instantiated_arguments=[ref, ref], instantiated_result=ref,
                implementation=handle, implementation_member=member, receiver_argument=0,
                virtual_declaration=True, dispatch_resolved=False)


def _calls(sources, selection, uid, pc):
    selected = selection['selected_methods']
    require(str(uid) in selected, 'Original caller must already be selected')
    host = sources.classes[selected[str(uid)]['class_id']]
    require(host['method_ids'].count(uid) == 1, 'Ambiguous original caller')
    caller, raw, body = D.CODE._method(sources, host, host['method_ids'].index(uid), selected)
    require(body is not None and not host['origin'].get('generated'), 'Expected original Java Code')
    code = body['bytes']
    ops = [op for op in D.CODE.IR.stream(code) if op['opcode'] == 186]
    observed = [op for op in ops if op['pc'] == pc]
    require(len(observed) == 1, 'Stopped instruction is not invokedynamic')
    result, seen = [], set()
    for op in [*observed, *(op for op in ops if op['pc'] != pc)]:
        cp = op['operand']['Constant']
        at = op['pc']
        require(op['next'] == at + 5 and code[at:at+5] == b'\xba' + cp.to_bytes(2, 'big') + b'\0\0',
                'Malformed invokedynamic instruction')
        if cp in seen:
            continue
        symbol = raw.symbol(cp)['InvokeDynamic']
        companion = False
        if result:
            first = result[0]['contract']
            if (symbol['name'], symbol['bootstrap']) != (first['sam_name'], first['bootstrap']):
                continue
            if symbol['descriptor'] != first['factory_descriptor']:
                if not _stream_array_companion(first, raw, code, pc, at, symbol):
                    continue
                label = f"boom_batch_call_{host['id']}_{cp}_186"
                if label not in selection['unprovided_diagnostic_symbols']:
                    continue
                companion = True
            # A method reference and a static lambda can use the same SAM.
            # Only filter optional peers. The observed PC always needs a full contract.
            if first.get('rule') == INTEGER.RULE:
                if not _integer_function(raw, host, cp, symbol):
                    continue
            elif _virtual_companion(raw, symbol) or _separate_result_adapter(first, raw, symbol):
                seen.add(cp)
                continue
        contract = None
        if (not result and symbol['name'] == 'apply'
                and symbol['descriptor'] == '()Ljava/util/function/BinaryOperator;'
                and _virtual_companion(raw, symbol)):
            contract = _operator(sources, selection, host, raw, cp, caller, ops)
        elif (not result or _kind(result) == INTEGER_KIND) and _integer_function(raw, host, cp, symbol):
            contract = INTEGER.site(sources, host, cp)
            INTEGER.verify_contract(sources, contract)
        elif not result:
            contract = _private_interface(sources, host, raw, cp)
        if contract is None:
            contract = primitive_callback(sources, host, raw, cp, symbol)
        if contract is None:
            contract = STATIC.site(sources, host, cp)
            STATIC.verify_contract(sources, contract)
        if companion:
            require(STATIC.F.array_int_function(contract) and not contract['captures']
                    and contract['implementation_result'] == '[' + first['implementation_result'],
                    'Array factory differs from the stream mapper result')
        occurrence = dict(method=uid, name=caller['name'], descriptor=caller['descriptor'],
                          pc=at, code_sha256=caller['Code_SHA256'])
        require(_instructions(contract).count(occurrence) == 1 and contract['constant'] == cp
                and contract['binding_label'] == f"boom_batch_call_{host['id']}_{cp}_186",
                'Factory origin differs from the selected caller')
        seen.add(cp)
        result.append(dict(operation=op, contract=contract, observed=at == pc))
        if _kind(result) in (PRIVATE_KIND, OPERATOR_KIND):
            break
    return caller, result


def initializer_chain(sources, failures, cid, context):
    """A failed superclass initializer can report its PC on each waiting subclass."""
    require(failures and len({r['class_id'] for r in failures}) == len(failures)
            and all(r['kind'] == 0xb001 and type(r['class_id']) is int
                    and 0 <= r['class_id'] < len(sources.classes) for r in failures),
            'Invalid or duplicate class initialization failures')
    depth = max(r['depth'] for r in failures)
    tied = {r['class_id']: r for r in failures if r['depth'] == depth}
    require(cid in tied and depth > context['depth']
            and len({(r['UID'], r['PC']) for r in tied.values()}) == 1,
            'Conflicting factory locations')

    # Each edge must come from a direct superclass in the original loader.
    # A common ancestor alone would also admit unrelated sibling failures.
    children = {}
    loader = sources.classes[cid]['origin']['loader']
    for key in tied:
        cls = sources.classes[key]
        require(cls['id'] == key and cls['origin']['loader'] == loader
                and not cls['origin'].get('generated') and sources.lookup(loader, cls['name']) == cls,
                'Different original initializer source or loader')
        raw = sources.raw(cls)
        require(raw.name == cls['name'], 'Wrong initializer class')
        parent = sources.lookup(loader, raw.parent) if raw.parent else None
        if key == cid:
            require(not parent or parent['id'] not in tied, 'Factory owner is not the root')
            continue
        require(parent and parent['id'] in tied and sources.classes[parent['id']] == parent
                and parent['name'] == raw.parent and parent['id'] not in children,
                'Disconnected or branching class failures')
        children[parent['id']] = key
    chain = [cid]
    while chain[-1] in children:
        chain.append(children.pop(chain[-1]))
    require(len(chain) == len(tied) and not children, 'Cyclic class failures')
    return tied[cid], chain


def factory_site(context, failures, *, sources=None, selection=None):
    """Keep Main's context separate from the instruction inside a failed initializer."""
    if not failures:
        return context
    require(all(isinstance(row, dict) and row.get('kind') == 0xb001
                and all(type(row.get(k)) is int and row[k] >= 0 for k in ('class_id', 'UID', 'PC', 'depth'))
                for row in failures), 'Invalid factory failure location')
    require(len({row['class_id'] for row in failures}) == len(failures),
            'Conflicting class initialization failures')
    deepest = max(failures, key=lambda row: row['depth'])
    require(deepest['depth'] > context['depth'], 'Ambiguous nested factory call')
    if sum(row['depth'] == deepest['depth'] for row in failures) == 1:
        return deepest

    # Only the selected static initializer can identify the root of a propagated failure.
    # Keep every failure row so the original Code and the other runs can still be checked.
    require(sources is not None and selection is not None, 'Ambiguous nested factory call')
    method = selection['selected_methods'].get(str(deepest['UID']))
    require(method and method['name'] == '<clinit>' and method['descriptor'] == '()V',
            'Expected a shared static initializer')
    cid = method['class_id']
    site, _ = initializer_chain(sources, failures, cid, context)
    require(sources.classes[cid]['method_ids'].count(site['UID']) == 1,
            'Shared initializer belongs to another class')
    return site


def factory_failures(observation, *, sources=None, selection=None):
    report = observation.get('class_failures', {'failed': 0, 'rows': []})
    rows = report['rows']
    require(len(rows) == report['failed'], 'Incomplete factory failure report')
    factory_site(observation['original_Context'], rows, sources=sources, selection=selection)
    return sorted(rows, key=lambda row: row['class_id'])


def resolve(report, observation, receipt, owner, assembly, sources, selection):
    """Accept a matching original Main and process report and preserve the exact PC."""
    fields = D.ROUTE.rows(report)
    context = observation['original_Context']
    require(observation['verified'] and observation['natural_termination'] and not observation['timed_out']
            and observation['Main_stages'] == [1, 1, 0] and observation['process_exit'] == 86
            and not observation['context_row_drops'] and not fields['distinct']
            and observation['main_source_row'] == observation['first_diagnostic_row'] == fields['main']
            and all(context[k] == v for k, v in fields['context'].items()),
            'Conflicting or incomplete original run diagnostics')
    failures = factory_failures(observation, sources=sources, selection=selection)
    site = factory_site(context, failures, sources=sources, selection=selection)
    caller, calls = _calls(sources, selection, site['UID'], site['PC'])
    labels = {c['contract']['binding_label']: [caller['ClassID'], caller['UID'], c['contract']['constant']]
              for c in calls}
    require(len(labels) == len(calls), 'Repeated factory instruction')
    # A shared CP entry has one stub. Its source UID may name a different
    # invocation than the observed UID and PC checked against Code above.
    origins = {c['contract']['binding_label']: {r['method'] for r in _instructions(c['contract'])}
               for c in calls}
    records = _diagnostics(assembly, owner, labels, origins=origins)
    for call in calls:
        call['diagnostic'] = records[call['contract']['binding_label']]
    first = calls[0]
    require(first['diagnostic']['row'] == fields['main'], 'Observed factory differs from context PC')
    return dict(verified=True, actual_build=observation['actual_build'], actual_PE=observation['actual_PE'],
                actual_observation=receipt, actual_execution=observation['execution'], original_Context=context,
                site=site, failures=failures, diagnostic=first['diagnostic'],
                caller=dict(original=caller, operation=first['operation']),
                factories=calls, target=None, implementation_observed=False, next_is_original_Java_Code_gap=False,
                next_source_kind=_kind(calls), routing=fields,
                selected_caller_not_misclassified_as_missing_Code=True, full_game_ready=False)


def _predicate_target(sources, selection, plan, targets, limit):
    target = plan['implementation_member']
    owner = sources.classes[target['class_id']]
    target_id = target['method']
    require(owner['method_ids'].count(target_id) == 1, 'Ambiguous nested predicate target')
    item, _, code = D.CODE._method(sources, owner, owner['method_ids'].index(target_id),
                                   selection['selected_methods'])
    require(code and item['access'] & 8 and item['access'] == target['access']
            and item['origin']['sha256'] == target['class_sha256']
            and item['Code_SHA256'] == target['code_sha256']
            and (item['name'], item['descriptor']) == (target['name'], target['descriptor']),
            'Different nested predicate implementation')
    if not item['already_selected_Code']:
        require(targets.setdefault(target_id, item) == item and len(targets) <= limit,
                'Conflicting predicate method or exceeded method limit')
    return item


def _reference_predicates(sources, selection, batch, targets, limit, seen, replay=None):
    """Follow captured Predicate.test factories in reachable helper methods."""
    nested = []
    callers = {edge['caller'] for edge in batch['calls'] if edge['kind'] == 'invokedynamic'}
    for caller in batch['original_method_roots']:
        uid = caller['UID']
        if uid not in callers or uid in seen:
            continue
        seen.add(uid)
        host = sources.classes[caller['ClassID']]
        current, raw, body = D.CODE._method(sources, host, host['method_ids'].index(uid),
                                            selection['selected_methods'])
        require(body and current == {k: v for k, v in caller.items() if k not in ('owner', 'loader')},
                'Changed predicate factory caller')
        for op in D.CODE.dependency_instructions(caller, body, replay):
            if op['opcode'] != 186:
                continue
            cp = op['operand']['Constant']
            symbol = raw.symbol(cp)['InvokeDynamic']
            if (symbol['name'] != 'test' or symbol['bootstrap'].get('owner') != STATIC.C.BOOTSTRAP
                    or symbol['bootstrap'].get('name') != 'metafactory' or len(symbol['arguments']) != 3):
                continue
            captures, interface = STATIC.C.P.signature(symbol['descriptor'])
            if (interface != 'Ljava/util/function/Predicate;' or len(captures) != 1
                    or not STATIC.C.reference(captures[0])):
                continue
            handle = STATIC.C.handle(raw, symbol['arguments'][1])
            if handle['reference_kind'] != 6 or handle['interface']:
                continue
            pc = op['pc']
            require(op['next'] == pc + 5 and body['bytes'][pc:pc+5] == b'\xba' + cp.to_bytes(2, 'big') + b'\0\0',
                    'Malformed nested predicate instruction')
            plan = PRIMITIVE.site(sources, host, cp)
            PRIMITIVE.verify_contract(sources, plan)
            require(PRIMITIVE.exact_callback(plan) and plan['interface']['name'] == 'java/util/function/Predicate'
                    and plan['constant'] == cp and plan['implementation'] == handle
                    and plan['captures'] == captures and plan['bootstrap'] == symbol['bootstrap']
                    and plan['binding_label'] == f"boom_batch_call_{host['id']}_{cp}_186"
                    and plan['source_instruction'] == dict(method=uid, pc=pc, name=caller['name'],
                        descriptor=caller['descriptor'], code_sha256=caller['Code_SHA256']),
                    'Different captured predicate or caller')
            _predicate_target(sources, selection, plan, targets, limit)
            nested.append(dict(caller=uid, operation=op, contract=plan, observed=False))
    return nested


def _nested_predicates(sources, selection, seeds, targets, limit, seen, replay=None):
    """Check same-interface factories in original implementations and their consumers."""
    queue, nested = list(seeds), []
    for caller, parent in queue:
        uid = caller['UID']
        key = uid, parent['interface']['class_id'], parent['sam_name'], parent['sam_descriptor']
        if key in seen:
            continue
        seen.add(key)
        host = sources.classes[caller['ClassID']]
        current, raw, body = D.CODE._method(sources, host, host['method_ids'].index(uid),
                                             selection['selected_methods'])
        require(current == caller and body is not None, 'Changed predicate implementation')
        for op in D.CODE.dependency_instructions(caller, body, replay):
            if op['opcode'] != 186:
                continue
            cp = op['operand']['Constant']
            symbol = raw.symbol(cp)['InvokeDynamic']
            if (symbol['name'] != parent['sam_name'] or symbol['bootstrap'] != parent['bootstrap']
                    or STATIC.C.P.signature(symbol['descriptor'])[1] != 'L' + parent['interface']['name'] + ';'):
                continue
            at = op['pc']
            require(op['next'] == at + 5 and body['bytes'][at:at+5] == b'\xba' + cp.to_bytes(2, 'big') + b'\0\0',
                    'Malformed nested predicate instruction')
            plan = primitive_callback(sources, host, raw, cp, symbol)
            require(plan and plan['interface'] == parent['interface']
                    and plan['sam_descriptor'] == parent['sam_descriptor']
                    and plan['binding_label'] == f"boom_batch_call_{host['id']}_{cp}_186"
                    and plan['source_instruction'] == dict(method=uid, pc=at, name=caller['name'],
                        descriptor=caller['descriptor'], code_sha256=caller['Code_SHA256']),
                    'Different nested predicate or caller')
            item = _predicate_target(sources, selection, plan, targets, limit)
            if not item['already_selected_Code']:
                queue.append((item, plan))
            nested.append(dict(caller=uid, operation=op, contract=plan, observed=False))
    return nested


def _implementations(sources, selection, stop):
    require(stop['verified'] and stop['next_source_kind'] in (STATIC_KIND, PRIVATE_KIND, INTEGER_KIND, OPERATOR_KIND)
            and stop['target'] is None and not stop['next_is_original_Java_Code_gap'],
            'A verified factory stop is required')
    site = factory_site(stop['original_Context'], stop.get('failures', ()), sources=sources, selection=selection)
    require(stop.get('site', stop['original_Context']) == site and stop['routing']['context'] == stop['original_Context'],
            'Changed factory failure location or Main context')
    caller, calls = _calls(sources, selection, site['UID'], site['PC'])
    require(stop['next_source_kind'] == _kind(calls)
            and stop['caller'] == dict(original=caller, operation=calls[0]['operation'])
            and len(stop['factories']) == len(calls) and stop['diagnostic'] == stop['factories'][0]['diagnostic']
            and stop['diagnostic']['row'] == stop['routing']['main'] == stop['routing']['first_process'],
            'Factory origin differs from the observed source')
    targets = {}
    for record, call in zip(stop['factories'], calls):
        plan = call['contract']
        diag = record['diagnostic']
        require(record == dict(call, diagnostic=diag) and diag['canonical_symbol'] == plan['binding_label']
                and any(diag['DWORDs'] == [diag['row'], 3, caller['ClassID'], origin['method'], plan['constant'], 186]
                        for origin in _instructions(plan)),
                'Factory contract or diagnostic changed')
        member = plan['implementation_member']
        host = sources.classes[member['class_id']]
        uid = member['method']
        require(host['method_ids'].count(uid) == 1, 'Missing original lambda implementation')
        method, _, code = D.CODE._method(sources, host, host['method_ids'].index(uid), selection['selected_methods'])
        private = stop['next_source_kind'] == PRIVATE_KIND
        if not private and CLOCK.domain(plan):
            require(code is None and not method['already_selected_Code'] and method['access'] == member['access']
                    and method['origin']['sha256'] == member['class_sha256']
                    and (method['name'], method['descriptor']) == (member['name'], member['descriptor']),
                    'Different native System declaration')
            CLOCK.selected(member, selection, require)
            continue
        if stop['next_source_kind'] == INTEGER_KIND:
            require(INTEGER.domain(plan) and method['access'] == member['access']
                    and member['class_id'] == caller['ClassID']
                    and (method['name'], method['descriptor']) == (member['name'], member['descriptor']),
                    'Different integer Function implementation')
            # The JDK conversion is a real call, possibly another compiler root.
            wrapper = plan['integer_adapter']['member']
            cls = sources.classes[wrapper['class_id']]
            conversion, _, body = D.CODE._method(
                sources, cls, cls['method_ids'].index(wrapper['method']), selection['selected_methods'])
            require(body and conversion['Code_SHA256'] == wrapper['code_sha256']
                    and conversion['origin']['sha256'] == wrapper['class_sha256']
                    and conversion['access'] == wrapper['access']
                    and (conversion['name'], conversion['descriptor']) == (wrapper['name'], wrapper['descriptor']),
                    'Different java.base Integer conversion')
            if not conversion['already_selected_Code']:
                key = conversion['UID']
                require(targets.setdefault(key, conversion) == conversion, 'Conflicting Integer conversion')
        elif stop['next_source_kind'] == OPERATOR_KIND:
            require(method['access'] == member['access'] and not method['access'] & 0x50a
                    and (method['name'], method['descriptor']) == (member['name'], member['descriptor'])
                    and plan['implementation']['reference_kind'] == 5 and plan['receiver_argument'] == 0
                    and plan['virtual_declaration'] and not plan['dispatch_resolved'],
                    'Different virtual operator declaration')
        elif private:
            require(method['access'] == member['access'] and method['access'] & 0x53f == 2
                    and method['ClassID'] == caller['ClassID']
                    and (method['name'], method['descriptor']) == (member['name'], member['descriptor']),
                    'Different private interface implementation')
        else:
            require(method['access'] & 8, 'Expected static implementation')
        require(code and method['Code_SHA256'] == member['code_sha256']
                and method['origin']['sha256'] == member['class_sha256'], 'Different implementation body')
        if not method['already_selected_Code']:
            require(targets.setdefault(uid, method) == method, 'Conflicting implementation identity')
    return targets


def _inherited_dependency(site, groups, implementations):
    """Prefer a declared receiver's body without narrowing virtual dispatch."""
    inherited = site.get('inherited')
    if not inherited or site['error_rows']:
        return None
    target = inherited['resolved_method']
    if target not in groups:
        return None
    if len(groups) == 1:
        return target

    # The first parameter of a static lambda is a compilation hint. It does
    # not prove the runtime type. Keep every override in the original table.
    caller = implementations.get(site['caller'])
    if (caller and caller['access'] & 8
            and caller['descriptor'].startswith('(L' + site['member']['owner'] + ';')
            and inherited['symbolic_owner'] in groups[target]):
        return target
    return None


def _factory_argument(site, results):
    """An immediately preceding factory supplies the last argument on its fall-through edge."""
    if not results:
        return None
    contract = results.get((site['caller'], site['PC']))
    if contract is None:
        return None
    parameters, _ = STATIC.C.P.signature(site['member']['descriptor'])
    if parameters[-1:] == ['L' + contract['interface']['name'] + ';']:
        return contract
    return None


def _switch_initializers(sources, selection, batch, limit):
    """Close static field reads invisible to the method invocation walker."""
    ordinals = {}
    for edge in batch['calls']:
        if (edge['kind'] == 'selected' and edge['opcode'] == 182
                and (edge.get('inherited_final') or 'final_receiver' in edge)
                and (edge['member']['name'], edge['member']['descriptor']) == ('ordinal', '()I')):
            ordinals.setdefault(edge['caller'], []).append(edge)
    if not ordinals:
        return batch
    methods = batch['original_method_roots']
    known = {m['UID'] for m in methods}
    initializers, maps = {}, []
    for method in methods:
        if method['UID'] not in ordinals:
            continue
        target = {k: v for k, v in method.items() if k not in ('owner', 'loader')}
        result = D.CODE.enum_switch_initializer(sources, selection, target, ordinals[method['UID']])
        if result is None:
            continue
        init, source = result
        uid = init['UID']
        if uid not in known:
            require(initializers.setdefault(uid, init) == init, 'Conflicting switch initializer identity')
            maps.append(source)
    if not initializers:
        return batch
    # Keep existing roots in discovery order. Only append a closed batch of
    # initializers whose Java calls are already available in this image.
    extra = D.CODE.discover_roots(sources, selection, initializers.values(), max_methods=len(initializers))
    if extra['deferred_UIDs'] or any(c['kind'] != 'selected' for c in extra['calls']):
        return batch
    require(len(methods) + len(initializers) <= limit, 'Switch initializers exceed the method budget')
    return dict(batch, original_method_roots=methods + extra['original_method_roots'],
                calls=batch['calls'] + extra['calls'], switch_maps=maps,
                implicit_initializer_ids=list(initializers), initializer_method_ids=list(initializers))


def _requests(roots):
    return [dict(class_id=m['ClassID'], method_id=m['UID'], name=m['name'], descriptor=m['descriptor'],
                 class_sha256=m['origin']['sha256'], code_sha256=m['Code_SHA256']) for m in roots]


class DependencyLimit(ValueError):
    """The bounded dependency walk exhausted its capacity before closure."""

    def __init__(self, deferred):
        super().__init__('Incomplete implementation dependency batch')
        self.deferred = list(deferred)


def prepare(sources, selection, stop, *, max_methods=512, on_methods=None, replay=None):
    """Walk direct and retained virtual edges from distinct implementation IDs.

    A launch compiler may stage new Code as each layer becomes available.
    Staged rows cannot authorize linking. Only the completed plan below can.
    """
    require(replay is None or on_methods is not None, 'Resolution-aware walks are for precompilation only')
    limit = D.REPLAY.MAX_REQUESTS if on_methods is None else D.REPLAY.MAX_WALK_METHODS
    require(selection['dispatch_rows_pruned'] is False and type(max_methods) is int and 1 <= max_methods <= limit,
            'Full dispatch and a positive compiler budget required')
    implementations = _implementations(sources, selection, stop)
    if not implementations:
        # Retained Java bodies and registered native entries need no bytecode replay.
        plans = [r['contract'] for r in stop['factories']]
        return dict(verified=True, factory_only=True, actual_build=stop['actual_build'],
                    actual_PE=stop['actual_PE'], entry=stop['actual_observation'],
                    retained_implementation_ids=list(dict.fromkeys(
                        p['implementation_member']['method'] for p in plans)),
                    factory_labels=[p['binding_label'] for p in plans], original_method_roots=[],
                    compiler_requests=[], dispatch_rows_pruned=False, execution_inferred=False,
                    actual_graph_installed=False, factories_installed=False)
    dispatch = _load('original-replayed-dispatch')
    cache = dispatch.Discovery(sources, selection, Q.V.I._cache(sources))
    pending = set(selection.get('unprovided_diagnostic_symbols', ()))
    seeds = []
    for factory in stop['factories']:
        contract = factory['contract']
        uid = contract['implementation_member']['method']
        if uid in implementations and PRIMITIVE.exact_predicate(contract):
            seeds.append((implementations[uid], contract))
    # A captured ToIntFunction can delegate to a helper which builds a
    # Predicate for a stream. The helper need not be a lambda implementation.
    follow_references = any(PRIMITIVE.exact_callback(f['contract'])
                            and f['contract']['interface']['name'] == 'java/util/function/ToIntFunction'
                            for f in stop['factories'])
    scanned, reference_callers, nested, results = set(), set(), [], {}
    extra, visited, sites, evidence = {}, set(), [], []
    # A reference callback may simply return a static field of a class that
    # has no other method in the graph. Keep its initializer separate from
    # the observed factory and from dispatch targets, and walk its Code too.
    requirements, initializers = None, {}
    if any('host_initializer' in f['contract'] and STATIC.C.reference(f['contract']['sam_result'])
           for f in stop['factories']):
        require('selected_classes' in selection, 'Interface callback requires the installed class states')
        requirements = _load('original-entry-class-batch').ClassRequirements(D, sources, selection)
    staged = {}

    def stage(methods, *, partial=False):
        if on_methods is None:
            return []
        fresh, overflow = [], []
        for row in _requests(methods):
            uid = row['method_id']
            if uid in staged:
                require(staged[uid] == row, 'Original method changed between dependency layers')
            elif partial and len(staged) == max_methods:
                # New roots can move old transitive dependencies past the BFS
                # cutoff. Preserve earliest discovery order across all layers.
                overflow.append(uid)
            else:
                staged[uid] = row
                fresh.append(dict(row))
        require(len(staged) <= max_methods, 'Staged methods exceed the common budget')
        if fresh:
            on_methods(fresh)
        return overflow

    final_calls = {}
    while True:
        for child in _nested_predicates(sources, selection, seeds, implementations, max_methods, scanned, replay):
            key = child['caller'], child['operation']['next']
            require(key not in results, 'Duplicate predicate factory instruction')
            results[key] = child['contract']
            nested.append(child)
        seeds = []
        roots = [*implementations.values(), *extra.values(), *initializers.values()]
        batch = D.CODE.discover_roots(sources, selection, roots, max_methods=max_methods, replay=replay)
        waiting = batch['deferred_UIDs']
        overflow = stage(batch['original_method_roots'], partial=bool(waiting))
        if waiting:
            raise DependencyLimit(overflow + [uid for uid in waiting if uid not in staged])
        if follow_references:
            before = len(implementations)
            for child in _reference_predicates(sources, selection, batch, implementations,
                                               max_methods, reference_callers, replay):
                key = child['caller'], child['operation']['next']
                require(key not in results, 'Duplicate predicate factory instruction')
                results[key] = child['contract']
                nested.append(child)
            if len(implementations) != before:
                # Rebuild before dispatch so direct dependencies of each
                # newly admitted implementation count toward the same budget.
                for uid in implementations.keys() & extra.keys():
                    require(extra.pop(uid) == implementations[uid], 'Conflicting predicate target')
                continue
        layer = [m for m in batch['original_method_roots'] if m['UID'] not in visited]
        visited.update(m['UID'] for m in layer)
        previous_initializers = len(initializers)
        if requirements is not None:
            for method in requirements.collect(_requests(batch['original_method_roots']), layer, replay=replay):
                uid = method['UID']
                require(uid not in visited and uid not in initializers, 'Duplicate interface dependency initializer')
                initializers[uid] = method
            require(len(visited | initializers.keys()) <= max_methods, 'Interface dependencies exceed method budget')
        pending_finals = {}
        calls, methods = Q._dispatch_layer(sources, selection, cache, layer, True, True,
                                           final_calls=final_calls, pending_finals=pending_finals,
                                           defer_interface=cache.defer_interface, replay=replay)
        previous = len(extra)
        # As in the direct batch, visit inherited final bodies before closing
        # the queue. They can introduce further calls and class initializers.
        for uid, item in pending_finals.items():
            if uid not in visited:
                require(extra.setdefault(uid, item) == item, 'Conflicting inherited final target')
        for site in calls:
            require(not site['site_selected'] or site['table_selected'], 'Installed site has no table')
            groups = site.pop('groups')
            dependency = _inherited_dependency(site, groups, implementations)
            # A previously installed table may still point to diagnostic entries.
            # Queue all Java consumers without guessing which receiver will run.
            predicate = _factory_argument(site, results)
            for uid, receivers in groups.items():
                item, code = methods[uid]
                require((item['name'], item['descriptor']) == (site['member']['name'], site['member']['descriptor'])
                        and not item['access'] & 0x40a
                        and (not site['member']['interface'] or item['access'] & 1),
                        'Invalid original dispatch target')
                if item['already_selected_Code']:
                    status = 'selected'
                elif code is None:
                    status = 'native'
                elif uid in visited:
                    status = 'direct' if uid not in extra else 'request'
                elif site['table_selected'] and f'boom_m{uid}' in pending and uid != dependency and not predicate:
                    status = 'retained'
                else:
                    require(extra.setdefault(uid, item) == item, 'Conflicting receiver method')
                    if predicate and PRIMITIVE.exact_predicate(predicate):
                        seeds.append((item, predicate))
                    status = 'request'
                evidence.append(dict(caller=site['caller'], PC=site['PC'], site=site['site'], table=site['table'],
                                     UID=uid, receivers=receivers, status=status))
            sites.append(site)
        if len(extra) == previous and len(initializers) == previous_initializers and not seeds:
            break
    # Another site can require a body that an earlier table already referenced.
    for row in evidence:
        if row['status'] == 'retained' and row['UID'] in visited:
            row['status'] = 'request' if row['UID'] in extra else 'direct'
    finals = Q.bind_inherited_finals(batch['calls'], final_calls)
    batch = _switch_initializers(sources, selection, batch, max_methods)
    visited.update(batch.get('implicit_initializer_ids', ()))
    if requirements is not None:
        batch = requirements.attach(batch)
        require(set(batch.get('required_initializers', ())) <= visited, 'Missing interface dependency initializer')
    requests = _requests(batch['original_method_roots'])
    require(len(requests) == len(visited) and set(extra) <= visited, 'Missing or duplicate dependency')
    if on_methods is not None:
        stage(batch['original_method_roots'])  # Includes implicit switch initializers.
        require(staged.keys() == visited, 'Staged methods differ from the final plan')
    if nested:
        edges = {(r['caller'], r['PC']): r for r in batch['calls'] if r['kind'] == 'invokedynamic'}
        for child in nested:
            op = child['operation']
            edge = edges.get((child['caller'], op['pc']))
            require(edge and edge['operand'] == op['operand'], 'Missing nested predicate edge')
        batch['nested_factories'] = nested
    if replay is not None:
        batch['prefetch_only'] = True
    if cache.unresolved:
        batch['deferred_interfaces'] = list(cache.unresolved.values())
    if cache.sites:
        batch['unindexed_dispatch'] = cache.pending()
    return dict(batch, implementation_ids=list(implementations), additional_virtual_ids=list(extra),
                virtual_sites=sites, dispatch_sources=evidence, dispatch_rows_pruned=False, compiler_requests=requests,
                inherited_final_calls=finals, dispatch_emitted=False,
                required_sites=sorted({s['site'] for s in sites if not s['site_selected']}),
                required_tables=sorted({s['table'] for s in sites if not s['table_selected']}),
                actual_build=stop['actual_build'], actual_PE=stop['actual_PE'], entry=stop['actual_observation'],
                execution_inferred=False, actual_graph_installed=False, factories_installed=False)


def compile_batch(stop, batch, *, report, observation, receipt, owner, assembly, sources, selection,
                  max_methods=4096, prefetch_initializers=False, **compiler_options):
    """Replay the observed factory and rebuild its implementation requests before compiling any Code."""
    actual = resolve(report, observation, receipt, owner, assembly, sources, selection)
    require(stop.get('implementation_observed') is False and stop.get('next_is_original_Java_Code_gap') is False
            and all(k in stop and stop[k] == v for k, v in actual.items()),
            'Factory observation or original instruction changed')
    plan = prepare(sources, selection, actual, max_methods=max_methods)
    require(not plan.get('factory_only'), 'Retained implementations need factory lowering only')
    require(all(batch.get(k) == v for k, v in plan.items()), 'Factory implementation dependency batch changed')
    rows = D.REPLAY._verified_rows(actual, batch)
    require(rows == plan['compiler_requests'], 'Implementation requests differ from original Code')
    replay = plan
    if prefetch_initializers:
        lookahead = _load('original-entry-callback-lookahead')
        replay = lookahead.initializer_batch(D, STATIC.C, sources, selection, actual, plan, assembly, max_methods)
    result = D.REPLAY._compile_rows(replay['compiler_requests'], **compiler_options)
    if replay is not plan:
        result['replay_batch'] = replay
    return dict(result, implementation_ids=plan['implementation_ids'], implementation_observed=False,
                factories_installed=False, dispatch_emitted=False)
