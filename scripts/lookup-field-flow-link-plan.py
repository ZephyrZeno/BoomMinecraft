"""Bind a compiled hidden entry to its loading directory and link selection."""
from pathlib import Path
import importlib.util


def load(name):
    spec = importlib.util.spec_from_file_location('field_link_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


R = load('lookup-field-flow-runtime-source')
ARCHIVE = load('lookup-flow-archive-source')
LINK = load('lookup-flow-link-plan')
archive_names, require = ARCHIVE.archive_names, R.require


def original_calls(proof):
    shape = proof['entry_shape']
    order = R.F.getter(shape)['original_call_PCs']
    bindings = {row['constant']: row for row in proof['method_bindings']}
    require(len(bindings) == len(proof['method_bindings']) == len(order) + 1
            and set(bindings) == {proof['classdata_constant'], *(row['constant'] for row in shape['calls'])},
            'Expected every original getter call and one ClassData initializer')
    entry = []
    for pc, item in zip(order, shape['calls'], strict=True):
        row = bindings[item['constant']]
        uid = row['method_uid']
        require(row['member'] == item['member'] and row['opcode'] == item['opcode']
                and row['native_provider_required'] == (item['opcode'] == 182), 'Wrong field invocation binding')
        target = (f"boom_derived_virtual_{row['holder']}_{uid}" if item['opcode'] == 182 else f'boom_m{uid}')
        entry.append((pc, target))
    init = bindings[proof['classdata_constant']]
    require(init['opcode'] == 184 and init['Java_body_required'] and init['member']['name'] == 'classData',
            'Original ClassData method required')
    init_call, = [op for op in proof['original_initializer_program'] if op['opcode'] == 184]
    require(init_call['operand'] == dict(Constant=proof['classdata_constant']), 'Wrong ClassData call operand')
    return {'invoke': entry, '<clinit>': [(init_call['pc'], 'boom_m' + str(init['method_uid']))]}


def calls(slots, methods, reviewed):
    """Use original bytecode order. Repeated targets in different slots remain distinct."""
    require(slots and set(methods) == {'invoke', '<clinit>'} and len(methods['invoke']) in (4, 5)
            and len(methods['<clinit>']) == 1 and all(
                [m['name'] for m in slot['methods']] == ['invoke', '<clinit>'] for slot in slots),
            'Expected complete getter call inventory')
    expected = [(m['id'], pc, label) for slot in slots for m in slot['methods'] for pc, label in methods[m['name']]]
    return _check_order(expected, reviewed)


def _check_order(expected, reviewed):
    require(expected and len(reviewed) == len(expected)
            and len(set((uid, pc) for uid, pc, _ in expected)) == len(expected), 'Incomplete call inventory')
    seen, previous = set(), -1
    for (uid, pc, target), row in zip(expected, reviewed, strict=True):
        offset = row['offset']
        relative = row['relative_to_function']
        require((row['method'], row['pc'], row['symbol']) == (uid, pc, target)
                and type(offset) is int and type(relative) is int and 0 <= relative <= offset
                and offset >= previous and (uid, relative) not in seen, 'Wrong call order, target or instruction location')
        seen.add((uid, relative))
        previous = offset + 5
    return [dict(r, body=f"boom_m{r['method']}_body") for r in reviewed]


def special_calls(proof, slots, compiled_slots, reviewed):
    """Derive the per-caller wrapper and both helper calls from original instructions."""
    shape = proof['entry_shape']
    descriptor = '(' + ''.join(shape['parameter_descriptors']) + ')' + shape['entry_result_descriptor']
    require(proof['signature_kind'] == 3 and R.F.ROUTE.SPECIAL.wide_proof(proof)
            and proof['special_declaration']['declaration_uid'] == 46749
            and len(slots) == len(compiled_slots) > 0, 'Expected original special entry with long or double')
    init = [op for op in proof['original_initializer_program'] if op['opcode'] == 184]
    require(len(init) == 1 and init[0]['operand'] == dict(Constant=proof['classdata_constant']),
            'Expected one original ClassData call')
    methods, keys = [], []
    for slot, compiled in zip(slots, compiled_slots, strict=True):
        require(len(compiled['call_sites']) == 1 and len(slot['methods']) == 2,
                'A special entry requires a complete pair and its own site')
        entry, clinit = slot['methods']
        site = compiled['call_sites'][0]
        typ, cp = slot['type_id'], proof['special_constant']
        label = f'boom_batch_call_{typ}_{cp}_184'
        symbol = f'boom_mhn_sigpoly_key_{typ}_{cp}_184'
        model = site['key_model']
        raw = R.D.SPECIAL.D.validate_model(model)
        require(entry['name'] == 'invokeSpecial' and clinit['name'] == '<clinit>'
                and entry['descriptor'] == descriptor and site['label'] == model['label'] == label
                and model['key_symbol'] == site['key_symbol'] == symbol and model['caller']['id'] == typ
                and model['descriptor'] == shape['target_descriptor'] and site['constant'] == model['constant'] == cp
                and site['occurrences'] == [dict(method_ordinal=0, PC=shape['special_PC'], opcode=184)],
                'The target, original PC and key must belong to this exact caller')
        methods.extend([(entry['id'], shape['internal_PC'], 'boom_m' + str(proof['internal_member']['method'])),
                        (entry['id'], shape['special_PC'], label),
                        (clinit['id'], init[0]['pc'], 'boom_m' + str(proof['classdata_member']['method']))])
        keys.append(dict(caller=entry['id'], pc=shape['special_PC'], label=label, symbol=symbol,
                         packet=raw.hex(), handler=model['handler']))
    require(len({k['symbol'] for k in keys}) == len(slots), 'Duplicate special key')
    return _check_order(methods, reviewed), keys


def bound_calls(proof, slots, compiled_slots, reviewed, table, *, family='bound_double'):
    """Bind original invokeBasic occurrences and the real ClassData initializer."""
    shape = R.F.check_typed_definition(family, proof)
    api = R.TYPED_HANDLES[family]
    result_descriptor = shape['entry_result_descriptor']
    entry_descriptor = '(' + ''.join(shape['parameter_descriptors']) + ')' + result_descriptor
    terminal = {'D': 175, 'J': 173, 'I': 172, 'V': 177, api.F.OBJECT: 176}
    require(result_descriptor in terminal
            and proof['invoke_declaration'] == dict(holder=4941, declared_slot=4, declaration_uid=46746)
            and proof['classdata_member']['method'] == 47111 and len(slots) == len(compiled_slots) > 0,
            'Expected a qualified typed method and the original invokeBasic declaration')
    init = [op for op in proof['original_initializer_program'] if op['opcode'] == 184]
    calls = [(op['pc'], op['operand']['Constant']) for op in shape['program'] if op['opcode'] == 182]
    require(len(init) == 1 and init[0]['operand'] == dict(Constant=proof['classdata_constant'])
            and calls and [pc for pc, _ in calls] == shape['invoke_PCs']
            and shape['program'][-1]['opcode'] == terminal[result_descriptor] and calls[-1][0] + 3 == shape['return_PC'],
            'Expected invokeBasic followed by its exact return and one original ClassData call')
    types = api.T
    if family == 'bound_long':
        require(table['canonical_type_ids'].get('J') == types.LONG_ID, 'Wrong canonical long identity')
    require(all(table['canonical_type_ids'][k] == v for k, v in types.TYPE_IDS.items()),
            'Wrong canonical signature types')
    descriptors = {s['constant']: s['invocation_descriptor'] for s in shape['invoke_sites']}
    require(len(descriptors) == len(shape['invoke_sites']) and set(descriptors) == {cp for _, cp in calls}
            and types.return_type_id(descriptors[calls[-1][1]]) == types.return_type_id(entry_descriptor),
            'Expected a distinct declaration per CP and the original terminal result')
    methods, sites = [], []
    for slot, compiled in zip(slots, compiled_slots, strict=True):
        entry, clinit = slot['methods']
        cid = slot['type_id']
        by_cp = {s['constant']: s for s in compiled['call_sites']}
        require(compiled['definition']['runtime_type_id'] == cid and entry['descriptor'] == entry_descriptor
                and clinit['name'] == '<clinit>' and len(by_cp) == len(compiled['call_sites'])
                and by_cp.keys() == descriptors.keys(), 'Missing or duplicate bound site')
        for cp, descriptor in descriptors.items():
            label = f'boom_derived_basic_{cid}_{cp}'
            args = types.argument_types(descriptor, allow_zero_user=True)
            result = types.return_type_id(descriptor)
            pcs = [pc for pc, index in calls if index == cp]
            expected = dict(label=label, mode=2, source_opcode=182, invocation_descriptor=descriptor,
                            raw_parameter_type_ids=[4941, *args], raw_argument_count=len(args) + 1,
                            user_parameter_type_ids=args, user_argument_count=len(args), return_type_id=result,
                            caller_type_id=cid, original_declaration_uid=46746,
                            occurrences=[dict(method_ordinal=0, PC=pc, opcode=182) for pc in pcs],
                            entry_point='boom_mhn_invoke_exact_external')
            require(all(by_cp[cp].get(k) == v for k, v in expected.items()),
                    'The signature and original occurrences must match this bound caller')
            sites.append(dict(caller=entry['id'], pcs=pcs, label=label, class_id=cid, constant=cp,
                              arguments=args, result=result, epoch=table['source_epoch'], token=table['namespace_token']))
        methods.extend((entry['id'], pc, by_cp[cp]['label']) for pc, cp in calls)
        methods.append((clinit['id'], init[0]['pc'], 'boom_m47111'))
    require(len({s['label'] for s in sites}) == len(sites), 'Duplicate bound method wrapper')
    return _check_order(methods, reviewed), sites


def interface_calls(proof, slots, compiled_slots, reviewed, pool, linked):
    """Associate each original invocation with the key emitted for that definition."""
    inspector = load('lookup-typed-call-review')
    methods, keys = [], []
    for original, compiled in zip(slots, compiled_slots, strict=True):
        entry, init = original['methods']
        require(entry['name'] == 'invokeInterface' and init['name'] == '<clinit>'
                and compiled['definition']['runtime_type_id'] == original['type_id'],
                'Wrong interface slot')
        calls = inspector.interface_source_calls(proof, compiled, slots[0]['type_id'])
        for method, occurrences in zip((entry, init), calls, strict=True):
            methods.extend((method['id'], pc, symbol) for pc, symbol in occurrences)
        site, = compiled['call_sites']
        model = site['key_model']
        checked = R.INTERFACE.bind_key(model, pool, proof['shape'], linked)
        require(checked == model and model['source_epoch'] == pool['source_epoch']
                and model['namespace_token'] == pool['namespace_token']
                and model['caller']['id'] == original['type_id'] and model['constant'] == site['constant']
                and model['caller']['method_ids'] == [entry['id'], init['id']]
                and model['caller']['origin']['sha256'] == original['source_sha256']
                and model['key_symbol'] == site['key_symbol'] and model['handler'] == site['entry_point'],
                'Wrong signature key owner, lifetime or handler')
        keys.append(dict(symbol=site['key_symbol'], label=site['label'], packet=model['canonical_BSGN_hex'],
                         handler=site['entry_point'], caller=entry['id'], pc=proof['shape']['interface_PC']))
    require(keys and len({k['symbol'] for k in keys}) == len(slots), 'Duplicate interface key')
    return _check_order(methods, reviewed), keys


def direct_link_inputs(io, context, prep, proof, review):
    """Rebind the generated object pair to the read-only observations before linking."""
    refs = context['candidate_Source_proofs']
    target, pe = context['actual_parent_ref'], context['current_PE']
    receipt = refs['direct_assembly']
    pair = io.read(receipt)
    generated = pair['generated']
    require(pair['verified'] and pair['complete_COFF_equal'] and not pair['actual_graph_installed']
            and not pair['Native_executed'] and pair['actual_parent'] == target and pair['actual_PE'] == pe
            and pair['family'] in ('long', 'field') and pair['machine'] == refs['machine']
            and pair['original_call_relocations'] == review['original_calls']
            and generated['namespace'] == context['namespace_ref']
            and generated['preparation'] == refs['preparation']
            and all(r in pair['inputs'] for r in (*generated.values(), refs['machine'])),
            'Direct definition needs the exact reviewed object pair and original call sites')
    emission = io.read(generated['emission'])
    require(emission['verified'] and emission['family'] == pair['family']
            and emission['source_preparation'] == generated['preparation']
            and emission['namespace'] == generated['namespace']
            and emission['compiler_receipt'] == prep['compiler_receipt'] == context['current_compiler']
            and emission['slots'] == pair['carrier'] == io.read(refs['machine'])['compiler_slots']
            and emission['independent_reference_long_maps_equal'],
            'Direct definition lost its compiler slots or reference maps')
    flight = io.read(generated['preflight'])
    if pair['family'] == 'field' and 'validated_preflight' not in flight:
        original = generated['preflight']
    else:
        original = flight['validated_preflight']
        require(flight == dict(io.read(original), validated_preflight=original),
                'Preflight no longer matches the original definition')
    require(flight['proof'] == proof and flight['selected_PE'] == pe
            and original in prep['inputs'] and generated['preflight'] in prep['inputs']
            and flight.get('direct_observations'), 'Missing original direct preflight')
    R.F.DIRECT.definition(io, flight, target, prep['capture'], pair['family'])
    samples = flight['direct_observations']
    first = io.read(samples[0])['observation']
    require(io.read(first)['timeline'] == prep['raw_observation']
            and all(r in prep['inputs'] for r in (*samples, prep['raw_observation'])),
            'Direct definition observations changed after compilation')
    return [receipt, generated['emission'], generated['preflight'], original, pe,
            prep['raw_observation'], *samples, io.artifact(R.F.DIRECT.__file__)]


def plan(io, context):
    refs = context['candidate_Source_proofs']
    prep = io.read(refs['preparation'])
    ns = context['master']
    target, nsref = context['actual_parent_ref'], context['namespace_ref']
    machine, review = io.read(refs['machine']), io.read(refs['call_review'])
    proof = io.read(prep['definition_source'])
    interface = ns['definition_profile'] == R.INTERFACE.PROFILE
    direct = 'direct_assembly' in refs
    require(context['candidate']['verified'] and context['candidate']['actual_parent'] == target
            and context['candidate']['namespace'] == nsref and not context['candidate']['linked']
            and ns['old_namespace'] == context['old_ref'] and ns['parent'] == target
            and all(row['verified'] and row['namespace'] == nsref and row['actual_parent'] == target
                    for row in (prep, machine, review))
            and review['original_PCs_and_relative_calls_checked'] and refs['machine'] in review['inputs']
            and proof['verified'] and proof['class_file'] == ns['class_file'] and proof['capture'] == prep['capture']
            and (proof['parent_build'] == target) == (interface or direct)
            and not (interface and direct),
            'Entry must retain the selected parent and capture origin')
    capacity = None
    if interface:
        family = 'interface'
        capacity = io.read(refs['capacity_binding'])
        request = io.read(prep['capture'])
        require(request['verified'] and request['complete_original_arguments_observed']
                and request['parent_build'] == target and request['parent_PE'] == context['current_PE']
                and request['classfile'] == ns['class_file'] and not request['guest_code_Context_and_data_written'],
                'Require the unmodified definition request from this image')
    else:
        family, = ns['source_families']
    origin = []
    if direct:
        require(family in ('long', 'field') and io.read(refs['direct_assembly'])['family'] == family,
                'Direct assembly must match the verified method handle family')
        origin = direct_link_inputs(io, context, prep, proof, review)
    require(family in R.FAMILY_SOURCES, 'Unsupported original method handle family')
    profile = R.FAMILY_SOURCES[family][0].PROFILE
    site_count = (len(proof['entry_shape']['invoke_sites']) if family in R.TYPED_HANDLES
                  else int(family in ('special', 'interface')))
    view = R.group_view(ns, prep, refs['preparation'], family=family, capacity=capacity)
    part, = R.R.FLOW.BASE.partition(view)
    index = part['template_index']
    require(index == len(context['old']['templates']) and part['slots'] == ns['slots']
            and len(machine['units']) == 2 and machine['complete_COFF_equal'], 'One complete new template required')
    carrier = io.read(machine['compiler_slots'])
    require(carrier['raw_Classfile'] == proof['class_file'] and carrier['namespace'] == nsref
            and carrier['actual_parent'] == target and carrier['template'] == prep['template']
            and len(carrier['slots']) == len(ns['slots']), 'Wrong compiler carrier')
    for slot, compiled in zip(ns['slots'], carrier['slots'], strict=True):
        require(compiled['definition']['runtime_type_id'] == slot['type_id'] and len(compiled['call_sites']) == site_count
                and slot['definition_profile'] == profile
                and [(m['id'], m['name'], m['descriptor']) for m in slot['methods']] ==
                    [(m['method_uid'], m['name'], m['descriptor']) for m in compiled['methods']],
                'Compiler identities differ from the selected class slots')
    additions = []
    for u in machine['units']:
        require(not u.get('previous') and u['role'] not in context['units'] and u['object'] not in context['objects']
                and u['complete_COFF_equal'] and context['candidate']['new_units'].count(u) == 1,
                'Both new objects must be included exactly once')
        additions.append(dict(role=u['role'], object=u['object']))
    extra = {}
    if family in R.TYPED_HANDLES or family == 'special' or interface or direct:
        inspector = load('lookup-typed-call-review')
        discovered = inspector.review(io, view, carrier, machine['units'][0], proof)
        require(discovered == review['original_calls'], 'Recorded calls differ from original assembly or COFF')
    if interface:
        tables = io.read(refs['capacity'])
        require(tables['verified'] and tables['namespace'] == nsref and tables['actual_parent'] == target,
                'Signature pool is for another namespace')
        linked_calls, keys = interface_calls(proof, ns['slots'], carrier['slots'], discovered,
                                             io.read(tables['new_BSPC']), io.read(context['current_PE'])['typed_interface'])
        extra['interface_keys'] = keys
        extra['receiver'] = R.INTERFACE.receiver_dispatch(
            io.read(context['selection_ref']), proof, 'boom_derived_check_receiver_' + str(ns['old_type_capacity']))
    elif family in R.TYPED_HANDLES:
        linked_calls, sites = bound_calls(proof, ns['slots'], carrier['slots'], discovered,
                                          io.read(prep['new_BSPC']), family=family)
        extra['bound_sites'] = sites
    elif family == 'special':
        linked_calls, keys = special_calls(proof, ns['slots'], carrier['slots'], discovered)
        extra['special_keys'] = keys
    else:
        methods = original_calls(proof)
        linked_calls = calls(ns['slots'], methods, review['original_calls'])
        extra['field_calls'] = [[m['id'], pc, symbol] for slot in ns['slots'] for m in slot['methods']
                                for pc, symbol in methods[m['name']]]
    inputs = [*origin, context['candidate_ref'], refs['preparation'], refs['machine'], refs['call_review'],
              nsref, target, context['old_ref'], machine['compiler_slots'], prep['definition_source'],
              prep['capture'], proof['class_file'], io.artifact(__file__), io.artifact(R.__file__),
              io.artifact(R.F.__file__), io.artifact(LINK.__file__), io.artifact(ARCHIVE.__file__)]
    if interface:
        inputs.extend([refs['capacity_binding'], refs['capacity'], context['selection_ref'],
                       context['current_PE'], io.artifact(R.INTERFACE.__file__)])
    if direct and family == 'field':
        code = machine['units'][0]
        inputs.extend([code['assembly'], code['object'], code['canonical_object'],
                       io.artifact(inspector.__file__), io.artifact(inspector.COFF.__file__),
                       io.artifact(inspector.COFF.O.__file__)])
    elif family in R.TYPED_HANDLES or family == 'special' or interface:
        code = machine['units'][0]
        inputs.extend([tables['new_BSPC'] if interface else prep['new_BSPC'],
                       code['assembly'], code['object'], code['canonical_object'],
                       io.artifact(inspector.__file__), io.artifact(inspector.COFF.__file__),
                       io.artifact(inspector.COFF.O.__file__)])
    if family in R.TYPED_HANDLES:
        api = R.TYPED_HANDLES[family]
        inputs.extend([io.artifact(api.T.__file__), io.artifact(api.F.__file__)])
    elif family == 'special':
        inputs.append(io.artifact(R.D.SPECIAL.D.__file__))
    for ref in inputs:
        io.checked(ref)
    return dict(verified=True, parent=target, namespace=nsref, parent_objects=len(context['objects']),
                template_index=index, profile=profile, slots=len(ns['slots']),
                additions=additions, ordinary_calls=linked_calls, inputs=inputs, linked=False, full_game_ready=False, **extra)


def project(io, context, plan_ref):
    recorded = io.read(plan_ref)
    require(recorded == plan(io, context), 'Template declarations or object selection changed')
    return {recorded['template_index']: recorded['profile']}, [plan_ref, *recorded['inputs']]
