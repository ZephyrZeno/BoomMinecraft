"""Resolve original, zero-capture constructor factories with an installed target."""
from hashlib import sha256
from itertools import chain
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re


def _load(name):
    spec = spec_from_file_location('constructor_entry_' + name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ENTRY = _load('original-entry-next-batch')
LAMBDA = _load('original-entry-lambda-batch')
CAPTURED = _load('original-captured-factories')
require = ENTRY.require


def matches(sources, host, cp):
    raw = sources.raw(host)
    entry = raw.symbol(cp)['InvokeDynamic']
    args = entry['arguments']
    if (len(args) != 3 or entry['bootstrap']['owner'] != CAPTURED.M.C.BOOTSTRAP
            or entry['bootstrap']['name'] != 'metafactory' or not entry['descriptor'].startswith('()L')):
        return False
    return CAPTURED.M.C.handle(raw, args[1])['reference_kind'] == 8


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
            'Conflicting constructor factory locations')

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


def _factory_location(sources, failures, cid, context):
    if any(row['class_id'] == cid for row in failures):
        return initializer_chain(sources, failures, cid, context)
    # A class failure records the initializing class separately from the
    # instruction that raised the diagnostic. Bind that instruction to its host.
    site = LAMBDA.factory_site(context, failures)
    require(failures and all(row['class_id'] < len(sources.classes) for row in failures)
            and sources.classes[cid]['method_ids'].count(site['UID']) == 1,
            'Expected an unambiguous helper method in the factory host')
    return site, []


def helper_site(stop, host_id):
    """Distinguish a static helper's Code owner from the class being initialized."""
    site, plan = stop['site'], stop['contract']
    if site['class_id'] == host_id:
        return False
    record = stop.get('caller')
    failures = stop.get('failures')
    locations = stop.get('class_failure_locations')
    key = site['class_id']
    require(isinstance(record, dict) and isinstance(record.get('original'), dict)
            and isinstance(record.get('operation'), dict) and isinstance(locations, dict)
            and isinstance(failures, list) and failures,
            'Missing original caller or initializer failure evidence')
    caller, op = record['original'], record['operation']
    require(plan.get('rule') == CAPTURED.CTOR.F.PUBLIC_INT_FUNCTION_RULE
            and CAPTURED.CTOR.F.conversion_shape(plan) and stop.get('initializer_chain') == []
            and stop.get('initializer_callback') is None and stop.get('implementation_observed') is False
            and site['kind'] == 0xb001 and site['depth'] > stop['original_Context']['depth']
            and [r for r in failures if r['depth'] >= site['depth']] == [site]
            and len({r['class_id'] for r in failures}) == len(failures)
            and all(r['class_id'] != host_id for r in failures)
            and locations.get(key, locations.get(str(key))) == record,
            'Ambiguous initializer or missing IntFunction helper location')
    require(caller['ClassID'] == host_id and caller['UID'] == site['UID']
            and caller['already_selected_Code'] and caller['access'] & 8 and caller['name'] != '<clinit>'
            and op['opcode'] == 186 and op['pc'] == site['PC'] and op['next'] == site['PC'] + 5
            and op['operand']['Constant'] == plan['constant'],
            'Different static helper or constructor instruction')
    return True


def _reports(sources, runs, argc, cid):
    identity = None
    receipts = {}
    for tag, receipt, obs, report in ENTRY._entries(runs, 86, argc):
        fields = ENTRY.DIAG.ROUTE.rows(report)
        require(not fields['distinct'] and fields['main'] == obs['first_diagnostic_row']
                == obs['main_source_row'] and fields['context'] == obs['original_Context'],
                'Constructor factory diagnostic and Main disagree')
        failures = ENTRY._failures(obs, 0xb001)
        require(len(failures) == obs['class_failures']['failed'], 'Mixed initialization failures')
        current = obs['actual_build'], obs['actual_PE'], fields, failures
        if identity is None:
            identity = current
        require(identity == current, 'Different constructor factory stops across executions')
        receipts[tag] = receipt
    build, image, fields, failures = identity
    site, chain = _factory_location(sources, failures, cid, fields['context'])
    return dict(verified=True, actual_build=build, actual_PE=image, original_Context=fields['context'],
                site=site, failures=failures, initializer_chain=chain, routing=fields, corroboration=receipts,
                actual_observation=next(iter(receipts.values())), before_main=False,
                implementation_observed=False, full_game_ready=False)


def _initializer_callback(sources, selection, namespace, host, caller, assembly, *, diagnostics=None):
    """Prove a selected synthetic body belongs to a factory in this class initializer."""
    require(namespace and caller['access'] & 0x100a == 0x100a
            and caller['name'] not in ('<init>', '<clinit>'), 'Expected private static synthetic callback')
    source = CAPTURED.CTOR.F.BASE.C
    candidates = []
    for record in namespace['all_normal_additions']:
        plan = record.get('contract') or {}
        if (plan.get('rule') == source.RULE and plan['host']['class_id'] == host['id']
                and plan['source_instruction']['name'] == '<clinit>'
                and plan['implementation_member']['method'] == caller['UID']):
            candidates.append(record)
    require(len(candidates) == 1, 'Missing or ambiguous initializer callback')
    record = candidates[0]
    plan = record['contract']
    require(source.site(sources, host, plan['constant']) == plan and not plan['captures']
            and plan['implementation']['reference_kind'] == 6,
            'Initializer factory differs from original bootstrap')
    target = plan['implementation_member']
    require(target['class_id'] == host['id'] and target['class_sha256'] == host['origin']['sha256']
            and target['name'] == caller['name'] and target['descriptor'] == caller['descriptor']
            and target['access'] == caller['access'] and target['code_sha256'] == caller['Code_SHA256'],
            'Initializer callback differs from original method')
    origin = plan['source_instruction']
    selected = selection['selected_methods'].get(str(origin['method']))
    require(selected and selected['class_id'] == host['id'] and selected['name'] == '<clinit>'
            and selected['descriptor'] == origin['descriptor'] == '()V'
            and selected['source_sha256'] == host['origin']['sha256']
            and selected['code_sha256'] == origin['code_sha256'], 'Expected selected initializer')
    # The original selection predates generated factories. Check the current diagnostic object.
    label = plan['binding_label']
    if diagnostics is None:
        diagnostics = _diagnostic_labels(assembly)
    require(label not in diagnostics, 'Initializer callback still bound to a diagnostic')
    return dict(type_id=record['type_id'], label=plan['binding_label'], initializer=origin,
                implementation=caller['UID'], execution_inferred=False)


def _diagnostic_labels(assembly):
    return {match[1] for pattern in (LAMBDA.D.STUBS.PUBLIC, LAMBDA.D.STUBS.STUB)
            for match in pattern.finditer(assembly)}


def retained_methods(contract):
    methods = [contract['implementation_member']['method']]
    if contract.get('rule') in CAPTURED.CTOR.F.UNBOX_RULES:
        methods.append(contract['constructor_unbox']['member']['method'])
    return methods


def _initializer_factory(sources, selection, host, seed, pending):
    """Find a pending reference to the allocating class's own selected constructor."""
    raw = sources.raw(host)
    slots = [i for i, method in enumerate(raw.methods) if method['name'] == '<clinit>']
    if not slots:
        return None
    require(len(slots) == 1, 'Duplicate initializer')
    selected = selection['selected_methods']
    caller, raw, body = ENTRY.DIAG.CODE._method(sources, host, slots[0], selected)
    if not caller['already_selected_Code']:
        return None
    require(caller['descriptor'] == '()V' and caller['access'] & 8 and body, 'Invalid initializer')
    # The observed class can contain other factories. Never substitute a nearby site.
    observed = host['id'] == seed['host']['class_id']
    for op in ENTRY.DIAG.CODE.IR.stream(body['bytes']):
        if op['opcode'] != 186 or (observed and op['pc'] != seed['source_instruction']['pc']):
            continue
        item = _initializer_instruction(sources, selection, host, seed, pending, raw, caller, op)
        if item is not None:
            return item
    return None


def _callback_factory(sources, selection, host, stop, pending, namespace, assembly, wrappers, diagnostics):
    """Follow a retained initializer lambda to a selected private static implementation."""
    seed = stop['contract']
    observed = host['id'] == seed['host']['class_id']
    for uid in wrappers.get(host['id'], ()):
        if observed and uid != stop['site']['UID']:
            continue
        require(host['method_ids'].count(uid) == 1, 'Missing initializer callback method')
        caller, raw, body = ENTRY.DIAG.CODE._method(
            sources, host, host['method_ids'].index(uid), selection['selected_methods'])
        if not caller['already_selected_Code'] or not body:
            continue
        for op in ENTRY.DIAG.CODE.IR.stream(body['bytes']):
            if op['opcode'] != 186 or (observed and op['pc'] != stop['site']['PC']):
                continue
            item = _initializer_instruction(sources, selection, host, seed, pending, raw, caller, op)
            if item is None:
                continue
            proof = _initializer_callback(sources, selection, namespace, host, caller, assembly,
                                          diagnostics=diagnostics)
            if observed:
                require(proof == stop['initializer_callback'] and caller == stop['caller']['original'],
                        'Different observed initializer callback')
            return dict(item, initializer_callback=proof, callback_method=caller)
    return None


def _erased_arity(descriptor):
    """The constructor emitter fits the receiver and up to fifteen reference arguments."""
    if descriptor == '()Ljava/util/function/BiFunction;':
        return 2
    match = re.fullmatch(r'\(\)Lcom/mojang/datafixers/util/Function([3-9]|1[0-5]);', descriptor)
    return int(match[1]) if match else None


def _initializer_signature(plan):
    """Recognize the reference-only allocation paths supported by the batch emitter."""
    descriptor = plan['factory_descriptor']
    args = plan['instantiated_arguments']
    if descriptor == '()Ljava/util/function/Function;':
        return len(args) == 1
    arity = _erased_arity(descriptor)
    if arity is None:
        return False
    # Primitive adapters need separate unboxing bindings.
    return (not plan['captures'] and 'constructor_unbox' not in plan
            and descriptor == '()L' + plan['interface']['name'] + ';'
            and plan['sam_name'] == 'apply'
            and plan['sam_descriptor'] == '(' + 'Ljava/lang/Object;' * arity + ')Ljava/lang/Object;'
            and len(args) == arity and all(re.fullmatch(r'L[^;]+;', arg) for arg in args)
            and plan.get('implementation_arguments') == args
            and plan['implementation']['descriptor'] == '(' + ''.join(args) + ')V')


def _initializer_instruction(sources, selection, host, seed, pending, raw, caller, op):
    """Validate the actual instruction independently of its position in the initializer."""
    cp = op['operand']['Constant']
    selected = selection['selected_methods']
    label = f"boom_batch_call_{host['id']}_{cp}_186"
    if label not in pending:
        return None
    entry = raw.symbol(cp)['InvokeDynamic']
    if entry['descriptor'] != seed['factory_descriptor'] or not matches(sources, host, cp):
        return None
    handle = CAPTURED.M.C.handle(raw, entry['arguments'][1])
    descriptor = handle['descriptor']
    # Each erased interface can have different concrete casts in each host.
    arity = _erased_arity(seed['factory_descriptor'])
    if handle['owner'] != host['name']:
        return None
    if arity is not None:
        if not re.fullmatch(rf'\((?:L[^;]+;){{{arity}}}\)V', descriptor):
            return None
    elif descriptor != seed['implementation']['descriptor']:
        return None
    target = CAPTURED.M.C.source_member(sources, host, '<init>', descriptor)
    if str(target['method']) not in selected:
        return None
    plan = CAPTURED.site(sources, host, cp)
    if (not _initializer_signature(plan)
            or plan['interface'] != seed['interface'] or plan['sam_name'] != seed['sam_name']
            or plan['sam_descriptor'] != seed['sam_descriptor']
            or plan['implementation']['descriptor'] != descriptor
            or (arity is None and plan['instantiated_arguments'] != seed['instantiated_arguments'])
            or plan['instantiated_result'] != 'L' + host['name'] + ';'):
        return None
    require(CAPTURED.reference_constructor(plan) and not plan['captures'] and plan['binding_label'] == label
            and plan['implementation_member'] == target, 'Constructor changed during discovery')
    occurrences = CAPTURED.CTOR.F.verify_contract(sources, plan)
    if len(occurrences) != 1:
        return None
    origin, = occurrences
    require((origin['method'], origin['pc'], origin['code_sha256']) ==
            (caller['UID'], op['pc'], caller['Code_SHA256']), 'Different initializer instruction')
    CAPTURED.PROFILE.selected_callers(sources, plan, selection)
    return dict(contract=plan, binding=CAPTURED._target(sources, plan, selection), operation=op)


def initializer_batch(sources, selection, stop, assembly, namespace, *, max_methods, include_single=False):
    """Use later NEW operands as compilation hints. Only the seed has an execution report."""
    require(type(max_methods) is int and 1 <= max_methods <= 4096, 'Invalid method budget')
    seed, site = stop['contract'], stop['site']
    nested = stop['caller']['original']['name'] != '<clinit>'
    if (not namespace or max_methods < (3 if include_single else 6)
            or (nested and (not stop.get('initializer_callback')
                            or _erased_arity(seed['factory_descriptor']) is None))
            or site['PC'] != seed['source_instruction']['pc'] or site['UID'] != seed['source_instruction']['method']
            or not _initializer_signature(seed)
            or seed['implementation']['owner'] != seed['host']['name']
            or len(seed['source_instructions']) != 1):
        return None
    parents = [row for row in stop['failures'] if row['depth'] == site['depth'] - 1]
    if len(parents) != 1:
        return None
    parent, = parents
    loc = stop['class_failure_locations'][parent['class_id']]
    caller, first = loc['original'], loc['operation']
    if (caller['name'] != '<clinit>' or parent['class_id'] != caller['ClassID'] or first['opcode'] != 187):
        return None
    outer = sources.classes[caller['ClassID']]
    loader = outer['origin']['loader']
    if loader != seed['host']['origin']['loader']:
        return None
    require(stop['verified'] and not stop['implementation_observed'] and selection['dispatch_rows_pruned'] is False
            and parent['UID'] == caller['UID'] and parent['PC'] == first['pc']
            and outer['method_ids'].count(parent['UID']) == 1, 'Inconsistent outer initializer')
    actual, raw, body = ENTRY.DIAG.CODE._method(sources, outer, outer['method_ids'].index(parent['UID']),
                                               selection['selected_methods'])
    require(actual == caller and actual['already_selected_Code'] and actual['descriptor'] == '()V'
            and actual['access'] & 8 and body, 'Different outer initializer')
    ops = ENTRY.DIAG.CODE.IR.stream(body['bytes'])
    require(next((op for op in ops if op['pc'] >= parent['PC']), None) == first,
            'Allocation PC differs from original initializer')
    if raw.class_name(first['operand']['Constant']) != seed['host']['name']:
        return None

    pending = set(selection['unprovided_diagnostic_symbols'])
    require(len(pending) == len(selection['unprovided_diagnostic_symbols']), 'Duplicate unresolved symbol')
    # The original method selection predates generated factories. A previously
    # installed callback can still be listed among its diagnostic symbols.
    wrappers = {}
    for record in namespace['all_normal_additions']:
        plan = record.get('contract') or {}
        pending.discard(plan.get('binding_label'))
        if (nested and plan.get('rule') == CAPTURED.CTOR.F.BASE.C.RULE
                and plan['source_instruction']['name'] == '<clinit>' and not plan['captures']
                and plan['implementation']['reference_kind'] == 6):
            wrappers.setdefault(plan['host']['class_id'], []).append(plan['implementation_member']['method'])
    diagnostics = _diagnostic_labels(assembly) if nested else None
    seen, labels, items = set(), {}, []
    for op in chain((first,), ops):
        if op['opcode'] != 187:
            continue
        name = raw.class_name(op['operand']['Constant'])
        if name in seen:
            continue
        seen.add(name)
        host = sources.lookup(loader, name)
        if (not host or host['origin']['loader'] != loader or host['origin'].get('generated')
                or host['origin']['source_id'] != seed['host']['origin']['source_id']):
            continue
        require(host['name'] == name and sources.classes[host['id']] == host, 'Inconsistent allocation owner')
        if nested:
            item = _callback_factory(sources, selection, host, stop, pending, namespace, assembly,
                                     wrappers, diagnostics)
        else:
            item = _initializer_factory(sources, selection, host, seed, pending)
        if item is None:
            continue
        plan = item['contract']
        label = plan['binding_label']
        require(label not in labels, 'Duplicate constructor factory')
        labels[label] = host['id'], plan['source_instruction']['method'], plan['constant']
        items.append(dict(item, allocation=op, observed=op == first))
        if len(items) == max_methods // 3:
            break
    require(items and items[0]['observed'] and items[0]['contract'] == seed
            and items[0]['operation'] == stop['caller']['operation'], 'Missing observed initializer factory')
    if len(items) == 1 and not include_single:
        return None
    owner = stop['diagnostic']['actual_owner']
    require(sha256(assembly.encode('utf8')).hexdigest() == owner['assembly_sha256'],
            'Different diagnostic assembly')
    found = LAMBDA._diagnostics(assembly, owner, labels)
    require(found[seed['binding_label']] == stop['diagnostic'], 'Seed diagnostic changed')
    for item in items:
        item['diagnostic'] = found[item['contract']['binding_label']]
    return dict(verified=True, actual_build=stop['actual_build'], actual_PE=stop['actual_PE'],
                outer_initializer=caller, factories=items, generated_method_count=3 * len(items),
                requests=[[cid, cp] for cid, _, cp in labels.values()], observed_count=1,
                original_method_roots=[], compiler_requests=[], execution_inferred=False,
                factories_installed=False, linked=False, executed=False, full_game_ready=False)


def prepare(sources, selection, runs, owner, assembly, read_class, *, cid, cp, argc=1, max_methods=512,
            namespace=None):
    require(selection['dispatch_rows_pruned'] is False and type(max_methods) is int and 1 <= max_methods <= 4096,
            'Full dispatch and a positive compiler budget required')
    stop = _reports(sources, runs, argc, cid)
    site = stop['site']
    locations = ENTRY._locations(sources.classes, selection, stop['failures'], read_class)
    loc = locations[site['class_id']]
    op, caller = loc['operation'], loc['original']
    require(all(locations[key] == loc for key in stop['initializer_chain'])
            and caller['ClassID'] == cid and caller['UID'] == site['UID']
            and op['opcode'] == 186 and op['pc'] == site['PC'] and op['next'] == op['pc'] + 5
            and op['operand']['Constant'] == cp, 'Expected original initializer invokedynamic')
    host = sources.classes[cid]
    if not stop['initializer_chain']:
        require(caller['already_selected_Code'] and caller['access'] & 8 and caller['name'] != '<clinit>',
                'Expected an installed static helper in another class')
    elif caller['name'] == '<clinit>':
        require(caller['descriptor'] == '()V' and caller['access'] & 8, 'Invalid class initializer')
    else:
        stop['initializer_callback'] = _initializer_callback(sources, selection, namespace, host, caller, assembly)
    require(matches(sources, host, cp), 'Expected zero-capture constructor handle')
    contract = CAPTURED.site(sources, host, cp)
    rows = CAPTURED.CTOR.F.verify_contract(sources, contract)
    if not stop['initializer_chain']:
        require(contract['rule'] == CAPTURED.CTOR.F.PUBLIC_INT_FUNCTION_RULE,
                'Only the exact primitive IntFunction constructor is supported in a foreign helper')
    require(CAPTURED.reference_constructor(contract) and any(
        (r['method'], r['pc'], r['code_sha256']) == (site['UID'], site['PC'], caller['Code_SHA256'])
        for r in rows), 'Missing constructor factory occurrence')
    CAPTURED.PROFILE.selected_callers(sources, contract, selection)
    label = contract['binding_label']
    require(label in selection['unprovided_diagnostic_symbols'], 'Expected unresolved constructor factory')
    diagnostic = LAMBDA._diagnostics(assembly, owner, {label: (cid, site['UID'], cp)},
                                     origins={label: {r['method'] for r in rows}})[label]
    require(diagnostic['row'] == stop['routing']['main'], 'Different constructor factory diagnostic')
    binding = CAPTURED._target(sources, contract, selection)
    stop.update(diagnostic=diagnostic, caller=loc, class_failure_locations=locations, contract=contract,
                factories=[dict(contract=contract, operation=op, diagnostic=diagnostic, observed=True)],
                target=None, next_source_kind='original-reference-constructor-factory',
                next_is_original_Java_Code_gap=False, direct_caller_inferred=False)
    request = dict(verified=True, actual_build=stop['actual_build'], actual_PE=stop['actual_PE'],
                   entry=stop['actual_observation'], factory_only=True, factory_labels=[label],
                   retained_implementation_ids=retained_methods(contract), binding=binding,
                   original_method_roots=[], compiler_requests=[], dispatch_rows_pruned=False,
                   execution_inferred=False, actual_graph_installed=False, factories_installed=False,
                   linked=False, executed=False, full_game_ready=False)
    result = dict(kind='reference-constructor-factory', stop=stop, request=request,
                  routing=stop['routing'], native=None)
    group = initializer_batch(sources, selection, stop, assembly, namespace,
                              max_methods=max_methods, include_single=True)
    if group is not None:
        result['initializer_batch'] = group
    return result
