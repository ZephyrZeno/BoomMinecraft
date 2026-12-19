"""Resolve serializable comparing and comparingInt factories from original Code.

The same constant is used by the public factory and the compiler's deserialization
helper. The diagnostic row identifies the shared adapter. Only the VM report
identifies the executed caller. No hidden class or serialization is emulated.
"""
import importlib.util
from pathlib import Path


spec = importlib.util.spec_from_file_location(
    'comparator_entry', Path(__file__).with_name('original-entry-lambda-batch.py'))
L = importlib.util.module_from_spec(spec)
spec.loader.exec_module(L)
D = L.D
require = L.require
OWNER = 'java/util/Comparator'
FUNCTION = 'Ljava/util/function/Function;'
FACTORY = f'({FUNCTION})L{OWNER};'
OBJECT = 'Ljava/lang/Object;'
SAM = f'({OBJECT}{OBJECT})I'
IMPL = f'({FUNCTION}{OBJECT}{OBJECT})I'
TO_INT = 'Ljava/util/function/ToIntFunction;'
INT_FACTORY = f'({TO_INT})L{OWNER};'
INT_IMPL = f'({TO_INT}{OBJECT}{OBJECT})I'
OVERLOADS = {FACTORY: ('comparing', FUNCTION, IMPL),
             INT_FACTORY: ('comparingInt', TO_INT, INT_IMPL)}
DESERIALIZE = f'(Ljava/lang/invoke/SerializedLambda;){OBJECT}'
ALT = dict(owner='java/lang/invoke/LambdaMetafactory', name='altMetafactory',
           descriptor='(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;'
                      '[Ljava/lang/Object;)Ljava/lang/invoke/CallSite;', interface=False, reference_kind=6)


def overload(descriptor):
    require(isinstance(descriptor, str) and descriptor in OVERLOADS, 'Unsupported Comparator factory')
    return OVERLOADS[descriptor]


def contract(raw, cp):
    """Admit exactly FLAG_SERIALIZABLE | FLAG_BRIDGES with zero extra signatures."""
    require(type(cp) is int and 0 < cp < len(raw.cp) and raw.cp[cp] and raw.cp[cp][0] == 18,
            'Expected original InvokeDynamic')
    dynamic = raw.symbol(cp)['InvokeDynamic']
    args = dynamic['arguments']
    name, capture, signature = overload(dynamic['descriptor'])
    require(dynamic['name'] == 'compare' and dynamic['bootstrap'] == ALT
            and len(args) == 5 and all(type(k) is int and 0 < k < len(raw.cp) and raw.cp[k] for k in args)
            and [raw.cp[k][0] for k in args] == [16, 15, 16, 3, 3], 'Unexpected alternate metafactory')
    erased, handle, inst, flags, bridges = [raw.symbol(k) for k in args]
    require(erased == inst == {'MethodType': SAM} and flags == {'Int': 5} and bridges == {'Int': 0},
            'Unexpected comparator adaptation, flags or bridges')
    impl = handle['Handle']
    require(impl['name'].startswith(f'lambda${name}$') and impl['owner'] == OWNER and impl['interface']
            and impl['reference_kind'] == 6 and impl['descriptor'] == signature,
            'Expected a static comparator implementation in the lookup host')
    return dict(constant=cp, bootstrap=dynamic, sam_descriptor=SAM, implementation=impl,
                captures=[capture], flags=5, serializable=True, bridges=[], additional_marker_interfaces=[])


def _code(raw, method):
    body = raw.code(method)
    return [] if body is None else list(D.CODE.IR.stream(body['bytes']))


def project(sources, selection, uid, pc):
    selected = selection['selected_methods']
    host = sources.classes[selected[str(uid)]['class_id']]
    require(host['name'] == OWNER and host['origin']['loader'] == 'bootstrap'
            and host['origin']['source_id'] == 'jdk:java.base' and host['method_ids'].count(uid) == 1,
            'Expected the original bootstrap Comparator')
    caller, raw, code = D.CODE._method(sources, host, host['method_ids'].index(uid), selected)
    name, capture, signature = overload(caller['descriptor'])
    require((caller['name'], caller['access']) == (name, 9),
            'Different Comparator overload')
    ops = list(D.CODE.IR.stream(code['bytes']))
    require([op['opcode'] for op in ops] == [42, 184, 87, 42, 186, 192, 192, 176]
            and ops[4]['pc'] == pc and raw.member(ops[1]['operand']['Constant']) == dict(
                owner='java/util/Objects', name='requireNonNull', descriptor=f'({OBJECT}){OBJECT}', interface=False)
            and [raw.class_name(op['operand']['Constant']) for op in ops[5:7]] == ['java/io/Serializable', OWNER],
            'Unexpected Function capture or cast sequence')
    cp = ops[4]['operand']['Constant']
    spec = contract(raw, cp)
    require(spec['captures'] == [capture], 'Factory descriptor differs from the original caller')
    label = f"boom_batch_call_{host['id']}_{cp}_186"
    require(selection['unprovided_diagnostic_symbols'].count(label) == 1, 'Expected one unresolved shared factory')
    shared, targets = [], []
    for i, method in enumerate(raw.methods):
        if (method['name'], method['descriptor']) == (spec['implementation']['name'], signature):
            targets.append(i)
        for op in _code(raw, method):
            if op['opcode'] != 186 or op['operand']['Constant'] != cp:
                continue
            info, _, body = D.CODE._method(sources, host, i, selected)
            start = op['pc']
            require(info['already_selected_Code'] and op['next'] == start + 5
                    and body['bytes'][start:start+5] == b'\xba' + cp.to_bytes(2, 'big') + b'\0\0',
                    'Invalid shared factory instruction')
            shared.append(dict(caller=info['UID'], method=info, label=label, PC=start,
                               end_PC=op['next'], observed=info['UID'] == uid and start == pc))
    require(len(targets) == 1 and len(shared) == 2 and sum(s['observed'] for s in shared) == 1,
            'Expected both original uses of one factory and a unique implementation')
    other, = [r['method'] for r in shared if not r['observed']]
    require((other['name'], other['descriptor'], other['access']) == ('$deserializeLambda$', DESERIALIZE, 0x100a),
            'Unknown second use of the original factory')
    target, _, _ = D.CODE._method(sources, host, targets[0], selected)
    require(target['already_selected_Code'] and target['access'] == 0x100a, 'Expected selected private static Code')
    steps = _code(raw, raw.methods[targets[0]])
    opcodes = [op['opcode'] for op in steps]
    result = dict(caller=dict(original=caller, operation=ops[4]), shared_sites=shared, binding_label=label,
                  contract=spec, implementation=target, interface_calls=[])
    if capture == TO_INT:
        require(opcodes == [42, 43, 185, 42, 44, 185, 184, 172]
                and raw.member(steps[6]['operand']['Constant']) == dict(
                    owner='java/lang/Integer', name='compare', descriptor='(II)I', interface=False),
                'Expected two key extractions followed by Integer.compare')
        integer = sources.lookup('bootstrap', 'java/lang/Integer')
        integer_raw = sources.raw(integer)
        slots = [i for i, m in enumerate(integer_raw.methods)
                 if (m['name'], m['descriptor']) == ('compare', '(II)I')]
        require(len(slots) == 1 and integer['origin']['source_id'] == 'jdk:java.base',
                'Expected the original Integer.compare declaration')
        compare, _, _ = D.CODE._method(sources, integer, slots[0], selected)
        require(compare['already_selected_Code'] and compare['access'] == 9, 'Missing static Integer.compare')
        result['static_call'] = dict(caller=target['UID'], PC=steps[6]['pc'], end_PC=steps[6]['next'],
                                     label=f"boom_m{compare['UID']}", target=compare)
        extractor = ('java/util/function/ToIntFunction', 'applyAsInt', f'({OBJECT})I')
        positions = (2, 5)
    else:
        require(opcodes == [42, 43, 185, 192, 42, 44, 185, 185, 172]
                and raw.class_name(steps[3]['operand']['Constant']) == 'java/lang/Comparable',
                'Unexpected original comparison body')
        extractor = ('java/util/function/Function', 'apply', f'({OBJECT}){OBJECT}')
        positions = (2, 6, 7)
    for pos in positions:
        op = steps[pos]
        arg = op['operand']['Interface']
        index = arg['constant']
        expected = (('java/lang/Comparable', 'compareTo', f'({OBJECT})I') if pos == 7
                    else extractor)
        name = f"boom_batch_call_{host['id']}_{index}_185"
        site = selection['selected_dispatch_sites'][name]
        member = raw.member(index)
        require(arg['count'] == 2 and member == dict(zip(('owner', 'name', 'descriptor'), expected), interface=True)
                and site['caller_methods'].count(target['UID']) == 1 and site['opcode'] == 185
                and site['class_sha256'] == target['origin']['sha256'] and site['diagnostic'] is None,
                'Original comparator dispatch does not match its interface')
        result['interface_calls'].append(dict(caller=target['UID'], PC=op['pc'], end_PC=op['next'],
                                              label=name, table=site['table'], member=member))
    return result


def resolve(report, observation, receipt, owner, assembly, sources, selection):
    fields = D.ROUTE.rows(report)
    context = observation['original_Context']
    require(observation['verified'] and observation['natural_termination'] and not observation['timed_out']
            and observation['Main_stages'] == [1, 1, 0] and observation['process_exit'] == 86
            and not fields['distinct'] and not observation['context_row_drops']
            and observation['main_source_row'] == observation['first_diagnostic_row'] == fields['main']
            and all(context[k] == v for k, v in fields['context'].items()), 'Conflicting original entry reports')
    failures = L.factory_failures(observation)
    site = L.factory_site(context, failures)
    plan = project(sources, selection, site['UID'], site['PC'])
    cid, label = plan['caller']['original']['ClassID'], plan['binding_label']
    aliases = {r['caller'] for r in plan['shared_sites']}
    matching = [m for m in D.ROW.finditer(assembly) if int(m[1]) == fields['main']]
    require(len(matching) == 1, 'Expected one diagnostic row for the shared constant')
    words = [int(v) for v in matching[0][2].split(',')]
    require(len(words) == 6 and words[3] in aliases, 'Diagnostic owner does not use this constant')
    labels = {label: [cid, words[3], plan['contract']['constant']]}
    diagnostic = L._diagnostics(assembly, owner, labels)[label]
    require(diagnostic['row'] == fields['main'], 'Factory stop does not match the original entry')
    return dict(plan, verified=True, actual_build=observation['actual_build'], actual_PE=observation['actual_PE'],
                actual_observation=receipt, actual_execution=observation['execution'], original_Context=context,
                site=site, failures=failures, implementation_observed=False,
                diagnostic=diagnostic, routing=fields, target=None, next_is_original_Java_Code_gap=False,
                next_source_kind='original-serializable-comparator-factory', factory_installed=False,
                serialization_verified=False, full_game_ready=False)
