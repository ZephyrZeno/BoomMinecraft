"""Project captured field-backed and special entries into the existing hidden class runtime.

A diagnostic build supplies only the definition request. The selected server's
namespace, kernel, Java methods, native dispatch and capacity govern admission.
"""
import importlib.util
from pathlib import Path
from types import SimpleNamespace


def load(name):
    spec = importlib.util.spec_from_file_location('field_runtime_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


D = load('lookup-field-flow-support')
R = load('lookup-flow-capture-runtime-source')
T = load('lookup-flow-tables-source')
K = load('lookup-retained-kernel-source')
F, clone, require = D.FLOW, D.TOOLS.clone, D.require
KEY = 'ordinary_field_dataflow_source'
SPECIAL_KEY = 'special_entry_source'
INTERFACE = load('derived-lambdaform-interface-source')
INTERFACE_KEY = 'interface_entry_source'
REFERENCE_KEY = 'typed_reference_dataflow_source'
REFERENCE = load('derived-lambdaform-reference-typed-integration-source')
BOUND_KEY = 'typed_bound_dataflow_source'
BOUND = load('derived-lambdaform-bound-typed-integration-source')
LONG = load('derived-lambdaform-reference-long-integration-source')
TYPED_HANDLES = {'long': LONG, 'bound_double': BOUND, 'bound_long': BOUND, 'reference_double': REFERENCE, 'typed': REFERENCE}
FAMILY_SOURCES = {'field': (F.FIELD, KEY), 'special': (F.ROUTE.SPECIAL, SPECIAL_KEY),
                  'interface': (INTERFACE, INTERFACE_KEY),
                  'bound_double': (F.ROUTE.BOUND, BOUND_KEY),
                  'bound_long': (F.ROUTE.BOUND, BOUND_KEY),
                  'typed': (F.ROUTE.TYPED, REFERENCE_KEY),
                  'long': (F.ROUTE.F, REFERENCE_KEY),
                  'reference_double': (F.ROUTE.TYPED, REFERENCE_KEY)}


def group_view(ns, prep, preparation, *, family="field", capacity=None):
    """Build a transient one-group view without changing the sealed namespace."""
    index = len(ns['templates']) - 1
    require(family in FAMILY_SOURCES, 'Unsupported hidden definition')
    reader, key = FAMILY_SOURCES[family]
    if family == 'interface':
        # The original compiler reservation predates the physical kernel check.
        # Keep both inputs immutable and join them only for this projection.
        require(capacity and capacity['verified'] and capacity['actual_build'] == ns['parent']
                and capacity['namespace'] == ns['old_namespace'] and capacity['actual_PE'] == prep['current_PE']
                and len(ns['templates']) == capacity['installed_templates'] + 1 <= capacity['template_limit']
                and len(ns['all_slots']) == capacity['installed_slots'] + len(ns['slots']) <= capacity['slot_limit']
                and ns['definition_profile'] == reader.PROFILE and ns['slots']
                and 'native_capacity_binding' not in ns and 'source_families' not in ns,
                'Interface reservation requires the selected kernel, namespace and free slots')
        ns = dict(ns, native_capacity_binding=capacity, source_families=[family])
    require(ns['source_families'] == [family] and ns['definition_source'] == prep['definition_source']
            and ns['parent'] == prep['actual_parent'] and ns['capture'] == prep['capture']
            and ns['templates'][index][key] == ns['definition_source']
            and all(slot[key] == ns['definition_source'] for slot in ns['slots']),
            'One verified source must own every new slot')
    group = dict(ordinal=0, template_index=index, family=family, profile=reader.PROFILE,
                 preparation=preparation, namespace=prep['namespace'], local_namespace=prep['namespace'],
                 Classfile=ns['class_file'], **{k: prep[k] for k in ('capture', 'template', 'definition_source')})
    view = dict(ns, batch_only=True, actual_parent_namespace_unchanged=True, batch_groups=[group])
    for key in ('class_file', 'definition_source', 'capture'):
        del view[key]
    R.FLOW.BASE.partition(view)
    return view


def check_objects(io, context, machine, emission_ref, prep, index, *, family='field'):
    source, support = (io.read(machine[k]) for k in ('Code_Source', 'support_Source'))
    require(machine['verified'] and machine['complete_COFF_equal'] and len(machine['units']) == 2
            and source['original_emission'] == emission_ref and support['source'] == prep['definition_source']
            and support['normal_ClassData_initializer_preserved'] and source['original_PC_and_reference_maps_retained'],
            'Both original Code and its initializer are required')
    if family == 'field':
        require(support['no_polymorphic_call_sites'] and support['category2_locals_are_not_roots'],
                'Getter support must preserve non-reference long slots')
    elif family in TYPED_HANDLES:
        proof = io.read(prep['definition_source'])
        shape = F.check_typed_definition(family, proof)
        require(support['entry_result_descriptor'] == shape['entry_result_descriptor'] == proof['entry_result_descriptor']
                and support['reference_result_is_GC_reference'] == (shape['entry_result_descriptor'] == F.OBJECT)
                and (family != 'long' or (support.get('category2_local_and_logical_operand_maps_checked') is True
                                          and support.get('primitive_arguments_are_GC_references') is False))
                and (family != 'bound_long' or 'J' not in shape['parameter_descriptors']
                     or (support.get('category2_local_and_logical_operand_maps_checked') is True
                         and support.get('long_arguments_are_GC_references') is False))
                and (family == 'long' or 'I' not in shape['parameter_descriptors']
                     or support['int_arguments_are_GC_references'] is False)
                and ('D' not in shape['parameter_descriptors'] or support['double_arguments_are_GC_references'] is False)
                and not support['synthetic_reference_result'] and support['ordered_call_expressions_preserved'],
                'Expected original invokeBasic order, parameter roots and exact result type')
    else:
        proof = io.read(prep['definition_source'])
        result = proof['entry_result_descriptor']
        require(family == 'special' and support['signature_kind'] == 3 and F.ROUTE.SPECIAL.wide_proof(proof)
                and support['entry_result_descriptor'] == result
                and ('D' not in proof['entry_shape']['parameter_descriptors'] or support['exact_double_arguments_preserved'])
                and ('J' not in proof['entry_shape']['parameter_descriptors'] or support.get('exact_long_arguments_preserved'))
                and (result != 'J' or support.get('long_result_is_GC_reference') is False)
                and support['MemberName_control_from_original_helper'] and not support['double_result_is_GC_reference']
                and support['reference_result_is_GC_reference'] == (result == F.OBJECT),
                'Expected exact long or double special arguments and return roots')
    inputs = [machine['Code_Source'], machine['support_Source']]
    roles = ('derived-hidden-original-Code-template', 'derived-Class-TYPE-static-init-literal-template')
    for part, unit, prefix in zip((source, support), machine['units'], roles, strict=True):
        require(part['verified'] and part['namespace'] == prep['namespace']
                and part['actual_parent'] == prep['actual_parent'] and part['compiler_slots'] == machine['compiler_slots']
                and unit['role'] == prefix + str(index) and unit['role'] not in context['units']
                and unit['complete_COFF_equal'] and unit['object'] != unit['canonical_object']
                and unit['object'] not in context['objects'] and io.checked(part['assembly']).read_bytes() ==
                io.checked(unit['assembly']).read_bytes() == io.checked(unit['canonical_assembly']).read_bytes(),
                'Fresh paired objects must correspond to the compiler and ClassData assembly')
        inputs.extend(unit[k] for k in ('assembly', 'canonical_assembly', 'object', 'canonical_object'))
    return inputs


def replay(io, context, sources, kernel_origin, preflight_ref, preparation, providers, emission_ref, machine_ref):
    prep, provider, emission, machine = map(io.read, (preparation, providers, emission_ref, machine_ref))
    target = context['actual_parent_ref']
    require(prep['verified'] and prep['source_only'] and prep['compiler_receipt'] == context['current_compiler']
            and emission['verified'] and emission['inputs_before_after_equal']
            and emission['all_actual_canonical_emission_JSON_equal'] and emission['independent_reference_long_maps_equal']
            and emission['original_Code_CP_PC_sequences_preserved'] and emission['source_preparation'] == preparation
            and emission['slots'] == machine['compiler_slots'] and prep['compiler'] == emission['compiler']
            and prep['actual_parent'] == machine['actual_parent'] == emission['actual_parent'] == target
            and prep['namespace'] == machine['namespace'] == emission['namespace'],
            'One original source, compiler, complete emission and destination required')
    native = io.read(provider['native_machine_provider'])
    require(provider['verified'] and native['verified'] and native['actual_build'] == target
            and not native['Java_body_provided'] and native['machine_native_body_provided']
            and native['original_Java_Code_bytes'] is None and native['native_unit']['object'] == native['linked_object']
            and native['linked_object'] != provider['retained_dispatch']
            and all(context['objects'].count(obj) == 1 for obj in (native['linked_object'], provider['retained_dispatch'])),
            'Ordinary virtual call requires its retained dispatch and assembly provider')
    ns = io.read(prep['namespace'])
    recorded = ns['native_capacity_binding']
    binding = K.admit(io, context, kernel_origin, recorded['evidence'])
    require(binding == recorded and ns == F.reserve(io, sources, context, preflight_ref,
            prep['definition_source'], binding, prep['metadata_view'], capacity=len(ns['slots'])),
            'Capacity or clean slot assignment changed')
    proof = io.read(prep['definition_source'])
    F.static_dependencies(proof, context['selection'])
    carrier = io.read(machine['compiler_slots'])
    require(carrier['actual_parent'] == target and carrier['namespace'] == prep['namespace']
            and carrier['template'] == prep['template'] and carrier['raw_Classfile'] == proof['class_file'],
            'The retained compiler slots must derive from this template')
    D.adapter(io, preflight_ref).validate(sources, ns, carrier, prep['definition_source'])
    view = group_view(ns, prep, preparation)
    inputs = [preflight_ref, preparation, providers, emission_ref, machine_ref, machine['compiler_slots'],
              prep['namespace'], prep['definition_source'], prep['template'], prep['capture'], proof['class_file'],
              provider['native_machine_provider'], provider['retained_dispatch'], native['linked_object'],
              *machine['inputs'], *emission['inputs'], *prep['inputs'], *provider['inputs'], *binding['inputs']]
    inputs.extend(check_objects(io, context, machine, emission_ref, prep, len(ns['templates']) - 1))
    inputs.extend(io.artifact(m.__file__) for m in (K, T, T.T, D, D.SUPPORT, F, F.FIELD, R, R.FLOW, R.FLOW.BASE))
    inputs.append(io.artifact(__file__))
    for ref in inputs:
        io.checked(ref)
    return view, inputs


def project_units(io, context, sources, preparation, view, inputs, *, progress=None):
    """Use the retained ordinary/named metadata writer with complete original frames."""
    group, = view['batch_groups']
    ref = group['Classfile']
    blob = io.checked(ref).read_bytes()
    raw = R.F.C.I.Source(blob)
    name, frames = R.F.F.original_methods(blob)
    expected = {'field': 'java/lang/invoke/LambdaForm$MH', 'special': 'java/lang/invoke/LambdaForm$DMH',
                'interface': 'java/lang/invoke/LambdaForm$DMH',
                'bound_double': F.ROUTE.BOUND.BOUND, 'bound_long': F.ROUTE.BOUND.BOUND,
                'reference_double': F.ROUTE.TYPED.OWNER,
                'typed': F.ROUTE.TYPED.OWNER, 'long': F.ROUTE.TYPED.OWNER}
    require(group['family'] in expected and name == raw.name == expected[group['family']]
            and len(frames) == len(raw.methods) == 2 and group['preparation'] == preparation,
            'Expected the captured method and its class initializer')
    classes = {ref['digest']['sha256']: (blob, raw, frames)}

    def validated(actual_sources, actual_old, actual):
        require(actual_sources is sources and actual_old is context['namespace'] and actual is view,
                'Only the current retained image can use this projection')
        return classes, inputs

    producer, inverse = R._project, R.FLOW.PRODUCER_INVERSE
    if group['family'] in ('special', 'interface', 'bound_double', 'bound_long', 'long'):
        # Preserve named fields and derive the bootstrap identity from this class.
        reader = ('derived-lambdaform-special-source' if group['family'] == 'special'
                  else 'derived-lambdaform-interface-source' if group['family'] == 'interface'
                  else 'derived-lambdaform-reference-long-source' if group['family'] == 'long'
                  else 'derived-lambdaform-bound-typed-source')
        changes = [(row['before'], row['after'].replace(
            "F=load('derived-lambdaform-reference-typed-source')",
            f"F=load('{reader}')")) for row in inverse['edits']]
        if name != F.ROUTE.TYPED.OWNER:
            changes.append(("owner==raw.name=='java/lang/invoke/LambdaForm$MH'", f"owner==raw.name=='{name}'"))
        producer, inverse = T.H.project(R.FLOW.R.BASE.project_units, changes, dict(
            append_named_fields=R.FLOW.NAMED.append_named_fields, load=R._checker))
    run = clone(producer, validate_batch=validated)
    plans, model = run(sources, context['summary'], context['prefix'], context['namespace'], view,
                       context['units'], progress=progress)
    retained = context['namespace']['all_normal_additions']
    ids = [r['type_id'] for r in retained if r['contract']['rule'] == R.CAPTURE.F.RULE]
    model.update(original_Class_sha256=ref['digest']['sha256'], original_Classfiles=[ref],
                 independently_qualified_templates=1, named_instance_fields_reconstructed=True,
                 retained_int_capture_predicates=ids, batch_producer_Source_inverse=inverse,
                 all_Code_and_frames_qualified_per_Class=True, actual_graph_installed=False, full_game_ready=False)
    model['Source_APIs'].extend(io.artifact(m.__file__) for m in
                                (R.CAPTURE, R.CAPTURE.OLD, R.CAPTURE.F, R.FLOW.R, R.FLOW.R.BASE, R.FLOW.R.FLAGS))
    model['Source_APIs'] += inputs
    return plans, model


def special_sites(io, context, slots, ns, proof, table):
    """Bind every compiled call to the captured constant and the current primitive sort table."""
    shape = proof['entry_shape']
    ids = table['canonical_type_ids']
    sorts = io.checked(table['type_sort_table']).read_bytes()
    result = shape['entry_result_descriptor']
    require(F.ROUTE.SPECIAL.wide_proof(proof) and result in (F.OBJECT, 'I', 'J', 'D', 'V')
            and table['type_capacity'] == len(sorts) == ns['type_capacity'] and sorts[ids['D']] == 9
            and (('J' not in shape['parameter_descriptors'] and result != 'J') or sorts[ids['J']] == 7)
            and len(slots) == len(ns['slots']) > 0, 'Expected a complete set of special entry slots')
    inputs, labels = [table['type_sort_table']], set()
    for slot, reserved in zip(slots, ns['slots'], strict=True):
        require(len(slot['call_sites']) == 1 and len(slot['methods']) == 2,
                'Exactly one special site per entry is required')
        site = slot['call_sites'][0]
        model = site['key_model']
        D.SPECIAL.D.validate_model(model)
        require(io.read(site['key_source']) == model and model['label'] == site['label']
                and model['label'] not in labels and model['caller']['id'] == reserved['type_id']
                and model['constant'] == site['constant'] == proof['special_constant']
                and model['descriptor'] == site['invocation_descriptor'] == shape['target_descriptor']
                and model['full_return_type_ID'] == site['return_type_id'] == ids['Object' if result == F.OBJECT else result]
                and all(model[k] == table[k] for k in ('source_epoch', 'namespace_token', 'type_capacity'))
                and all(ids[k] == v for k, v in model['canonical_type_ids'].items()),
                'The original special key must be unique and bound to the current namespace')
        labels.add(model['label'])
        inputs.extend((site['key_source'], slot['emission'], slot['canonical_emission'], slot['assembly']))
        emitted = io.read(slot['emission'])
        require(emitted == io.read(slot['canonical_emission'])
                and emitted['assembly'] == io.checked(slot['assembly']).read_text('utf8')
                and [m['method_uid'] for m in emitted['methods']] == [m['id'] for m in reserved['methods']]
                and emitted['methods'][0]['reference_maps'] == slot['methods'][0]['reference_maps'],
                'Retained translation and its original reference maps are required')
        for binding in slot['bindings']:
            if binding['kind'] != 'NormalStatic':
                continue
            source = io.read(binding['source_proof'])
            uid = str(binding['method_uid'])
            require(source['actual_parent'] == context['actual_parent_ref']
                    and source['source_closure'] == context['selection_ref']
                    and uid in context['selection']['selected_methods']
                    and source['compiled_original_functions'] == {
                        name: context['selection']['selected_function_sha256'][name]
                        for name in ('boom_m' + uid, 'boom_m' + uid + '_body')},
                    'An original helper has changed since compilation')
            inputs.append(binding['source_proof'])
    return inputs


def replay_special(io, context, sources, kernel_origin, preflight_ref, preparation, emission_ref, machine_ref):
    return replay_handle(io, context, sources, kernel_origin, preflight_ref, preparation, emission_ref,
                         machine_ref, family='special')


def replay_double(io, context, sources, kernel_origin, preflight_ref, preparation, emission_ref, machine_ref, *, family):
    require(family in ('special', 'bound_double', 'reference_double'), 'Expected an entry using double')
    return replay_handle(io, context, sources, kernel_origin, preflight_ref, preparation, emission_ref,
                         machine_ref, family=family)


def replay_handle(io, context, sources, kernel_origin, preflight_ref, preparation, emission_ref, machine_ref, *, family):
    """Replay the exact source family, parent image, emitted instructions and call metadata."""
    require(family == 'special' or family in TYPED_HANDLES, 'Expected a qualified method handle')
    prep, emission, machine = map(io.read, (preparation, emission_ref, machine_ref))
    target = context['actual_parent_ref']
    if family == 'special':
        reserve = F.reserve_special
        original = io.read(prep['definition_source'])
        shape = original['entry_shape']
        require(F.ROUTE.SPECIAL.wide_proof(original)
                and ('J' not in shape['parameter_descriptors'] or
                     (emission.get('real_long_arguments_preserved') and
                      emission.get('long_arguments_not_references_in_all_maps')))
                and (shape['entry_result_descriptor'] != 'J' or emission.get('terminal_long_results_untraced'))
                and ('D' not in shape['parameter_descriptors'] or
                     (emission.get('real_double_arguments_preserved') and
                      emission.get('double_arguments_not_references_in_all_maps')))
                and (shape['entry_result_descriptor'] != 'D' or
                     (emission.get('real_double_result_preserved') and
                      emission.get('double_result_not_reference_in_all_maps')))
                and emission['compiler_receipt'] == prep['compiler_receipt'], 'Expected a verified special emission')
    else:
        reserve = F.TYPED_RESERVATIONS[family]
        shape = F.check_typed_definition(family, io.read(prep['definition_source']))
        require(emission.get('family', family) == family
                and ('D' not in shape['parameter_descriptors'] or
                     (emission.get('real_double_arguments_preserved') and
                      emission.get('double_arguments_not_references_in_all_maps')))
                and (shape['entry_result_descriptor'] != 'D' or emission.get('terminal_double_results_untraced'))
                and (family != 'bound_long' or (emission.get('family') == family
                     and ('J' not in shape['parameter_descriptors'] or
                          (emission.get('real_long_arguments_preserved')
                           and emission.get('long_arguments_not_references_in_all_maps')))
                     and (shape['entry_result_descriptor'] != 'J' or emission.get('terminal_long_results_untraced'))))
                and (family != 'long' or (emission.get('family') == family
                                          and emission.get('independent_reference_long_maps_equal')
                                          and (shape['entry_result_descriptor'] != 'J'
                                               or emission.get('terminal_long_results_untraced'))))
                and (shape['entry_result_descriptor'] != 'V' or emission.get('real_void_return_preserved'))
                and emission['intermediate_and_result_reference_maps_checked']
                and emission['all_discovered_reference_fields_preserved'] and emission['all_original_invocations_preserved']
                and io.read(prep['compiler_receipt'])['tool'] == emission['compiler'],
                'Expected a verified typed emission from the selected compiler')
    require(prep['verified'] and prep['source_only'] and prep['compiler_receipt'] == context['current_compiler']
            and emission['verified'] and emission['inputs_before_after_equal']
            and emission['all_actual_canonical_emission_JSON_equal'] and emission['original_Code_CP_PC_sequences_preserved']
            and emission['source_preparation'] == preparation and emission['slots'] == machine['compiler_slots']
            and prep['compiler'] == emission['compiler']
            and prep['actual_parent'] == machine['actual_parent'] == emission['actual_parent'] == target
            and prep['namespace'] == machine['namespace'] == emission['namespace'],
            'The candidate must derive from this compiler and server build')
    ns = io.read(prep['namespace'])
    recorded = ns['native_capacity_binding']
    binding = K.admit(io, context, kernel_origin, recorded['evidence'])
    require(binding == recorded and ns == reserve(io, sources, context, preflight_ref,
            prep['definition_source'], binding, prep['metadata_view'], capacity=len(ns['slots'])),
            'Invalid method handle reservation or changed parent capacity')
    proof = io.read(prep['definition_source'])
    carrier = io.read(machine['compiler_slots'])
    require(carrier['actual_parent'] == target and carrier['namespace'] == prep['namespace']
            and carrier['template'] == prep['template'] and carrier['raw_Classfile'] == proof['class_file'],
            'Compiled slots belong to a different class')
    D.adapter(io, preflight_ref, family=family).validate(sources, ns, carrier, prep['definition_source'])
    view = group_view(ns, prep, preparation, family=family)
    inputs = [preflight_ref, preparation, emission_ref, machine_ref, machine['compiler_slots'],
              prep['namespace'], prep['definition_source'], prep['template'], prep['capture'], proof['class_file'],
              prep['new_BSPC'], prep['original_bindings'], *machine['inputs'], *emission['inputs'],
              *prep['inputs'], *binding['inputs']]
    table = io.read(prep['new_BSPC'])
    if family == 'special':
        inputs.extend(special_sites(io, context, carrier['slots'], ns, proof, table))
    else:
        sorts = table['type_sort_table']
        asm = machine['units'][1]['assembly']
        api = TYPED_HANDLES[family]
        rows = api.review_sites(proof['entry_shape'], carrier, ns, table, io.checked(sorts).read_bytes(),
                                io.checked(asm).read_text(encoding='utf8'))
        require(rows and len(rows) == len(ns['slots']) * len(proof['entry_shape']['invoke_sites'])
                and all(row['mode'] == 2 for row in rows), 'Missing typed invokeBasic signature')
        inputs.extend([sorts, asm, io.artifact(api.__file__), io.artifact(api.F.__file__),
                       io.artifact(api.T.__file__)])
    inputs.extend(check_objects(io, context, machine, emission_ref, prep, len(ns['templates']) - 1, family=family))
    inputs.extend(io.artifact(m.__file__) for m in (K, T, T.T, D, D.SPECIAL, D.SPECIAL.D, F, F.ROUTE.SPECIAL,
                                                    R, R.FLOW, R.FLOW.BASE))
    inputs.append(io.artifact(__file__))
    # Repeated ancestry chains can contain the same large image many times.
    # Never coalesce different digests for the same path.
    distinct = {}
    for ref in inputs:
        identity = (ref['path'], ref['digest']['sha256'])
        require(identity not in distinct or distinct[identity] == ref, 'Inconsistent replay metadata')
        distinct[identity] = ref
    for ref in distinct.values():
        io.checked(ref)
    return view, list(distinct.values())
