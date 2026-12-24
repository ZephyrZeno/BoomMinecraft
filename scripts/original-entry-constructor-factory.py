"""Resolve original, zero-capture constructor factories with an installed target."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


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
    site, chain = initializer_chain(sources, failures, cid, fields['context'])
    return dict(verified=True, actual_build=build, actual_PE=image, original_Context=fields['context'],
                site=site, failures=failures, initializer_chain=chain, routing=fields, corroboration=receipts,
                actual_observation=next(iter(receipts.values())), before_main=False,
                implementation_observed=False, full_game_ready=False)


def _initializer_callback(sources, selection, namespace, host, caller, assembly):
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
    require(not any(match[1] == label for match in LAMBDA.D.STUBS.PUBLIC.finditer(assembly))
            and not any(match[1] == label for match in LAMBDA.D.STUBS.STUB.finditer(assembly)),
            'Initializer callback still bound to a diagnostic')
    return dict(type_id=record['type_id'], label=plan['binding_label'], initializer=origin,
                implementation=caller['UID'], execution_inferred=False)


def retained_methods(contract):
    methods = [contract['implementation_member']['method']]
    if contract.get('rule') == CAPTURED.CTOR.F.PRIVATE_INT_RULE:
        methods.append(contract['constructor_unbox']['member']['method'])
    return methods


def prepare(sources, selection, runs, owner, assembly, read_class, *, cid, cp, argc=1, max_methods=512,
            namespace=None):
    require(selection['dispatch_rows_pruned'] is False and type(max_methods) is int and 1 <= max_methods <= 4096,
            'Full dispatch and a positive compiler budget required')
    stop = _reports(sources, runs, argc, cid)
    site = stop['site']
    locations = ENTRY._locations(sources.classes, selection, stop['failures'], read_class)
    loc = locations[cid]
    op, caller = loc['operation'], loc['original']
    require(all(locations[key] == loc for key in stop['initializer_chain'])
            and caller['ClassID'] == cid and caller['UID'] == site['UID']
            and op['opcode'] == 186 and op['pc'] == site['PC'] and op['next'] == op['pc'] + 5
            and op['operand']['Constant'] == cp, 'Expected original initializer invokedynamic')
    host = sources.classes[cid]
    if caller['name'] == '<clinit>':
        require(caller['descriptor'] == '()V' and caller['access'] & 8, 'Invalid class initializer')
    else:
        stop['initializer_callback'] = _initializer_callback(sources, selection, namespace, host, caller, assembly)
    require(matches(sources, host, cp), 'Expected zero-capture constructor handle')
    contract = CAPTURED.site(sources, host, cp)
    rows = CAPTURED.CTOR.F.verify_contract(sources, contract)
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
    return dict(kind='reference-constructor-factory', stop=stop, request=request,
                routing=stop['routing'], native=None)
