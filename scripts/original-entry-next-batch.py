"""Turn matching original Main stops into a compiler batch without a hand-picked method ID."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from types import SimpleNamespace


spec = spec_from_file_location('next_entry_diagnostics', Path(__file__).with_name('original-entry-diagnostic-batch.py'))
DIAG = module_from_spec(spec)
spec.loader.exec_module(DIAG)
GAME = DIAG._load('vm-game-entry')
require = DIAG.require


def _lambda_location(sources, record, method, pc):
    """Rebuild a generated instance method reference from its original bootstrap site."""
    generator = DIAG._load('normal-lambda-instance-source')
    plan = record['contract']
    cid = plan['host']['class_id']
    require(plan.get('rule') == generator.RULE and type(cid) is int and 0 <= cid < len(sources.classes),
            'Unsupported generated failure origin')
    host = sources.classes[cid]
    require(host['id'] == cid and plan == generator.instance_site(sources, host, plan['constant']),
            'Different original instance reference')
    blob = generator.generated_class(plan)
    digest = sha256(blob).hexdigest()
    origin = record['origin']
    require(record['class_file']['digest'] == dict(size=len(blob), sha256=digest)
            and origin['sha256'] == digest and origin['binary_name'] == plan['generated_name']
            and origin['loader'] == host['origin']['loader']
            and origin['generated']['generator'] == generator.RULE,
            'Different generated failure class')
    raw = DIAG.CODE.IR.Source(blob)
    slots = [i for i, m in enumerate(raw.methods) if
             (m['name'], m['descriptor']) == (plan['sam_name'], plan['sam_descriptor'])]
    require(len(slots) == 1 and len(record['methods']) == len(raw.methods)
            and record['methods'][slots[0]] == method and method['original'] is False
            and method['class_id'] == record['class_id'] == record['type_id'],
            'Expected a unique generated functional method')
    entry = raw.methods[slots[0]]
    code = raw.code(entry)['bytes']
    require(all(entry[key] == method[key] for key in ('name', 'descriptor', 'access'))
            and method['code_length'] == len(code) and method['code_sha256'] == sha256(code).hexdigest(),
            'Different generated method Code')
    calls = [op for op in DIAG.CODE.IR.stream(code) if op['opcode'] in (182, 185)]
    require(len(calls) == 1 and calls[0]['pc'] == pc and calls[0]['opcode'] == plan['invocation']['opcode'],
            'Failure PC outside generated instance invocation')
    op, = calls
    member = raw.member(DIAG.REPLAY.SOURCE.constant_index(op))
    require(all(plan['implementation'][k] == member[k] for k in ('owner', 'name', 'descriptor', 'interface')),
            'Different generated instance invocation')
    return dict(generated=method, operation=op, member=member, host=plan['host'],
                source_instruction=plan['source_instruction'], class_sha256=digest)


def _locations(classes, selection, failures, read_class, *, sources=None, namespace=None):
    """Resolve class initialization failure sites independently of the outer Main context."""
    wanted = {row['UID'] for row in failures}
    methods = {}
    if not wanted:
        return {}
    for cls in classes:
        hits = wanted.intersection(cls['method_ids'])
        if not hits:
            continue
        blob = read_class(cls)
        require(sha256(blob).hexdigest() == cls['origin']['sha256'], 'Failed initializer class bytes differ')
        raw = DIAG.CODE.IR.Source(blob)
        source = SimpleNamespace(raw=lambda _: raw)
        for uid in hits:
            require(uid not in methods and cls['method_ids'].count(uid) == 1, 'Ambiguous failure location')
            slot = cls['method_ids'].index(uid)
            methods[uid] = DIAG.CODE._method(source, cls, slot, selection['selected_methods'])
    missing = wanted - methods.keys()
    generated = {}
    if missing and sources is not None and namespace is not None:
        for record in namespace['all_normal_additions']:
            for method in record['methods']:
                uid = method['id']
                if uid in missing:
                    require(uid not in generated and str(uid) not in selection['selected_methods'],
                            'Ambiguous generated failure location')
                    generated[uid] = record, method
    require(generated.keys() == missing, 'Missing original failure method')
    locations = {}
    for row in failures:
        cid = row['class_id']
        if row['UID'] in generated:
            require(cid not in locations, 'Duplicate failed class')
            locations[cid] = _lambda_location(sources, *generated[row['UID']], row['PC'])
            continue
        item, raw, body = methods[row['UID']]
        require(cid not in locations and item['already_selected_Code'] and body,
                'Expected a selected Java method for each failed class')
        op = next((x for x in DIAG.CODE.IR.stream(body['bytes']) if x['pc'] == row['PC']), None)
        require(op is not None, 'Class failure is outside an original instruction')
        member = None
        if 178 <= op['opcode'] <= 185:
            cp = DIAG.REPLAY.SOURCE.constant_index(op)
            require(cp is not None, 'Missing member operand at class failure')
            member = raw.member(cp)
        locations[cid] = dict(original=item, operation=op, member=member)
    return locations


def _failures(observation, kind):
    records = observation['class_failures']
    require(len(records['rows']) == records['failed'], 'Incomplete class failure report')
    return sorted((row for row in records['rows'] if row['kind'] == kind), key=lambda r: r['class_id'])


def _entries(runs, exit_code, argc, *, allow_initialization=False):
    require(runs, 'At least one entry report is required')
    executions, receipts = [], []
    for tag, run in runs.items():
        receipt, obs, report = run['receipt'], run['observation'], run['report']
        require(receipt and receipt not in receipts and obs['execution'] and obs['execution'] not in executions,
                'Repeated execution or observation')
        entered = obs['main_called'] and obs['Main_stages'] == [1, 1, 0]
        initializing = (allow_initialization and exit_code == 86 and not obs['main_called']
                        and obs['Main_stages'] == [0, 0, 0] and obs.get('System_stages') == [1, 1, 1])
        require(obs['verified'] and obs['natural_termination'] and not obs['timed_out']
                and (entered or initializing) and not obs['main_returned']
                and obs['process_exit'] == exit_code and not obs['context_row_drops'] and not obs['full_game_ready'],
                'Expected a diagnostic from an unfinished server entry')
        progress = DIAG.ROUTE.progress(report, obs['heap'], argc)
        require(progress['Main_stages'] == obs['Main_stages'] and progress['main_context'] == obs['original_Context']
                and progress['System_stages'] == [1, 1, 1]
                and progress['process_context'] == obs['original_Context'], 'Inconsistent Main or process context')
        executions.append(obs['execution'])
        receipts.append(receipt)
        yield tag, receipt, obs, report


def _runtime_stop(runs, sources, selection, read_class, argc):
    """Locate a rowless runtime stop. Its outer PC alone cannot identify a native call."""
    baseline, observations = None, {}
    for tag, receipt, obs, report in _entries(runs, 70, argc):
        context = obs['original_Context']
        require(context['kind'] == 20 and context['depth'] == 0
                and not obs['first_diagnostic_row'] and not obs['main_source_row']
                and not any(report[28:36] + report[312:320]), 'Expected a runtime stop without a source row')
        failures = _failures(obs, context['kind'])
        identity = (obs['actual_build'], obs['actual_PE'], context, failures)
        if baseline is None:
            baseline = identity
        require(identity == baseline, 'Inconsistent image, entry or initializer failures')
        observations[tag] = receipt

    classes = [c for c in sources.classes if c is not None]
    locations = _locations(classes, selection, [dict(context, class_id=None), *failures], read_class)
    outer = locations.pop(None)
    result = dict(verified=True, actual_build=baseline[0], actual_PE=baseline[1], corroboration=observations,
                  context_location=outer, class_failure_locations=locations, request=None, native=None,
                  execution_inferred=False, full_game_ready=False)
    # A failed initializer can propagate the same virtual call context to Main.
    # Its receiver and the original failing service are absent from this report.
    dispatch = outer['operation']['opcode'] in (182, 185)
    if dispatch and failures:
        class_ids = {cls['id'] for cls in classes}
        require(outer['member'] and locations.keys() <= class_ids
                and all(location == outer for location in locations.values()),
                'Inconsistent class failure at a virtual call')
    if not failures or dispatch:
        return dict(result, kind='runtime-context', original_Context=context)

    field = outer['member']
    require(outer['operation']['opcode'] == 178 and field, 'Expected getstatic at the outer context')
    candidates = [c for c in classes if c['id'] in locations and c['name'] == field['owner']]
    require(len(candidates) == 1, 'Ambiguous or absent failing field owner')
    owner, = candidates
    resolved = sources.lookup(outer['original']['origin']['loader'], field['owner'])
    require(resolved == owner, 'Field owner differs from the caller loader resolution')
    blob = read_class(owner)
    require(sha256(blob).hexdigest() == owner['origin']['sha256'], 'Initializer class bytes differ')
    raw = DIAG.CODE.IR.Source(blob)
    require(raw.name == owner['name'] and raw.access == owner['access'] and raw.access & 0x200,
            'Expected the original interface')
    slots = [i for i, f in enumerate(raw.fields) if f['name'] == field['name']
             and f['descriptor'] == field['descriptor'] and f['access'] & 8]
    initializers = [i for i, m in enumerate(raw.methods)
                    if m['name'] == '<clinit>' and m['descriptor'] == '()V' and m['access'] & 8]
    require(len(slots) == len(initializers) == 1, 'Missing declared static field or initializer')
    init, _, code = DIAG.CODE._method(SimpleNamespace(raw=lambda _: raw), owner, initializers[0],
                                    selection['selected_methods'])
    require(code and init['already_selected_Code'], 'Expected a selected interface initializer')
    return dict(result, kind='interface-initialization', holder=owner['id'], field_slot=slots[0], initializer=init)


def resolve(runs, owner, assembly, classes, selection, read_class, *, argc=1, sources=None, namespace=None):
    """Read one immutable diagnostic bank per image and validate every independent VM report.

    Each run supplies its verified receipt, observation and raw VM report. Distinct process
    and Main stops still require separate routing. A class initialization failure may
    move the reported outer context far away from the method needing compilation.
    """
    require(runs and owner['role'] == 'remaining-original-diagnostics', 'Expected original program diagnostics')
    classes = [row for row in classes if row is not None]
    observations, routes = {}, {}
    baseline = None
    for tag, receipt, obs, report in _entries(runs, 86, argc, allow_initialization=True):
        fields = DIAG.ROUTE.rows(report)
        require(not fields['distinct'] and fields['main'] == obs['main_source_row'],
                'Separate process and Main stops require independent routing')
        failures = _failures(obs, 0xb001)
        before_main = not obs['main_called']
        identity = (obs['actual_build'], obs['actual_PE'], fields, failures, before_main)
        if baseline is None:
            baseline = identity
            resolved = DIAG.resolve(report, obs, receipt, owner, assembly, classes, selection, read_class)
            source = resolved['sources'][fields['main']]
            route = resolved['routing']
        else:
            require(identity == baseline, 'Different linked program, diagnostic, context or class failure')
            # Reuse only declarations from the same image. Bind the new execution independently.
            row = dict(source, actual_observation=receipt, actual_execution=obs['execution'])
            route = DIAG.ROUTE.plan(report, obs, {fields['main']: row})
        require(route['verified'] and len(route['requests']) == 1 and not route['caller_inferred'],
                'Expected one original method request')
        routes[tag] = route
        observations[tag] = receipt

    if before_main:
        # The propagated context names the failed instruction, which can belong
        # to a JDK class. Only the diagnostic row identifies the missing method.
        owners = [c['id'] for c in classes if c['name'] == GAME.OWNER
                  and c['origin']['loader'] == GAME.LOADER and not c['origin'].get('generated')]
        require(len(owners) == 1 and fields['context']['depth'] == 0
                and dict(fields['context'], class_id=owners[0]) in failures,
                'Missing matching dedicated-server Main initialization failure')
    locations = _locations(classes, selection, failures, read_class, sources=sources, namespace=namespace)
    stop = dict(source, corroboration=observations, failures=failures, class_failure_locations=locations,
                direct_caller_inferred=False, context_location=resolved['context_location'], caller=None,
                before_main=before_main)
    if locations and all(item == next(iter(locations.values())) for item in locations.values()):
        stop['class_failure_location'] = next(iter(locations.values()))
    return dict(stop=stop, routing=routes)


def prepare(sources, selection, runs, owner, assembly, read_class, *, argc=1, max_methods=512, namespace=None):
    """Resolve source diagnostics or locate a runtime stop without inventing a compiler request."""
    require(runs, 'Expected at least one original Main report')
    if next(iter(runs.values()))['observation']['process_exit'] == 70:
        return _runtime_stop(runs, sources, selection, read_class, argc)
    result = resolve(runs, owner, assembly, sources.classes, selection, read_class, argc=argc,
                     sources=sources, namespace=namespace)
    stop = result['stop']
    if stop['next_is_original_Java_Code_gap']:
        request = DIAG.prepare(sources, selection, stop, max_methods=max_methods)
        require(request['compiler_requests'] == DIAG.REPLAY.requests(stop, request),
                'Dependency selection changed the original compiler request')
        return dict(result, kind='bytecode', request=request, native=None)
    return dict(result, kind='native', request=None, native=stop['target'])
