"""Emit a qualified BMH, MH or DMH class using the selected original server build."""
import importlib.util
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location('typed_emit_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BATCH = load('emit-lookup-hidden-batch')
SUPPORT = load('lookup-field-flow-support')
PLAN = load('lookup-typed-invoke-plan')
require = SUPPORT.require
RESERVE = dict(SUPPORT.FLOW.TYPED_RESERVATIONS, special=SUPPORT.FLOW.reserve_special)


def _check_inputs(context, family, prep, ns, proof, template, originals, fields, normal):
    target = context['actual_parent_ref']
    require(family in RESERVE and prep['verified'] and prep['source_only'] and prep['actual_parent'] == target
            and prep['compiler_receipt'] == context['current_compiler']
            and ns['parent'] == target and ns['old_namespace'] == context['namespace_ref']
            and ns['source_families'] == [family] and ns['slots']
            and ns['all_slots'] == context['namespace']['all_slots'] + ns['slots'],
            'Expected only the new slots on the selected parent')
    origin = template['provenance']
    require(proof['verified'] and template['input']['class_file'] == ns['class_file'] == proof['class_file']
            and template['input']['capture'] == prep['capture'] == proof['capture']
            and template['name'] == proof['raw_class_name']
            and origin['hidden'] and origin['class_data_present'] and origin['definition_flags'] == 10
            and origin['loader'] == 'bootstrap' and origin['module'] == 'java.base',
            'Incorrect class identity or definition request')
    member = proof['classdata_member']
    require(originals['verified'] and originals['definition_source'] == prep['definition_source']
            and (fields is None if family == 'special' else fields == proof['field_bindings'])
            and normal['original_member'] == member
            and normal['actual_parent'] == target and normal['normal_entry_provided'] and normal['normal_body_provided']
            and normal['method_uid'] == member['method'] == 47111 and normal['code_sha256'] == member['code_sha256'],
            'Original field bindings and the selected MethodHandles.classData implementation required')


def _bindings(io, folder, ordinal, row, prep, proof, originals, fields, normal, *, special=None):
    typ = row['type_id']
    bindings = [
        dict(kind='ClassLiteral', constant=proof['self_class_constant'], represented_type=typ,
             class_type=4484, label=f'boom_derived_class_literal{typ}'),
        dict(kind='OwnStaticField', constant=proof['static_field_constant'], declared_slot=0,
             field_id=row['static_field']['id'])]
    if special is not None:
        return special.bindings(folder, ordinal, row, bindings)
    bindings.append(dict(kind='NormalStatic', constant=proof['classdata_constant'], holder=proof['classdata_member']['class_id'],
             declared_slot=6, method_uid=normal['method_uid'], code_sha256=normal['code_sha256'],
             source_proof=originals['classdata_source']))
    sites = []
    for witness, binding, site in PLAN.plan(proof, typ, prep['definition_source']):
        ref = io.save(folder / f"site-{ordinal}-{site['constant']}.json", witness)
        bindings.append(dict(binding, source_proof=ref))
        sites.append(site)
    for index, field in enumerate(fields):
        keys = ('constant', 'holder', 'declared_slot', 'field_id', 'offset', 'storage_bytes')
        bindings.append(dict(kind='InstanceField', **{k: field[k] for k in keys},
                             metadata=originals['field_bindings'], metadata_pointer=f'/rows/{index}'))
    return bindings, sites


def emit(io, context, sources, preflight_ref, preparation, binding, output):
    """Replay the reservation and emit every slot twice before accepting its assembly."""
    target = context['actual_parent_ref']
    output = Path(output).resolve()
    require(output.is_relative_to(ROOT / '.boom') and not output.exists(), 'Fresh isolated output required')
    prep = io.read(preparation)
    family = io.read(preflight_ref)['family']
    ns, template, proof, originals = [io.read(prep[k]) for k in
                                     ('namespace', 'template', 'definition_source', 'original_bindings')]
    if family == 'special':
        fields = None
        dependencies = list(originals['normal_sources'].values())
        normal = io.read(originals['normal_sources']['classdata_member'])
    else:
        fields = io.read(originals['field_bindings'])['rows']
        dependencies = [originals['field_bindings'], originals['classdata_source']]
        normal = io.read(originals['classdata_source'])
    _check_inputs(context, family, prep, ns, proof, template, originals, fields, normal)
    support = SUPPORT.adapter(io, preflight_ref, family=family)
    require(binding == ns['native_capacity_binding'] and ns == RESERVE[family](
        io, sources, context, preflight_ref, prep['definition_source'], binding, prep['metadata_view'],
        capacity=len(ns['slots'])), 'Slot assignment changed')
    files = [ROOT / 'Cargo.toml', ROOT / 'Cargo.lock'] + sorted((ROOT / 'src').rglob('*.rs'))
    files += sorted((ROOT / 'native').rglob('*.inc')) + sorted((ROOT / 'native').rglob('*.asm'))
    gate = BATCH.STATIC.G.require_current_compiler(io.read(context['current_compiler']),
                                                  [io.artifact(p) for p in files], io.artifact)
    require(gate['tool'] == prep['compiler'], 'Preparation used a different compiler')
    compiler = io.checked(gate['tool'])
    types = [dict(runtime_type_id=int(cid), class_file=r['class_file']) for cid, r in originals['types'].items()]
    inputs = [preparation, preflight_ref, prep['compiler_receipt'], prep['compiler'], prep['namespace'],
              prep['template'], prep['definition_source'], prep['original_bindings'], prep['metadata_view'],
              *dependencies, *[r['class_file'] for r in types],
              io.artifact(__file__), *[io.artifact(m.__file__) for m in
                                      (BATCH, BATCH.STATIC.G, PLAN, PLAN.TYPES, PLAN.LONG, SUPPORT, SUPPORT.FLOW, support.F)]]
    special = None
    if family == 'special':
        module = load('lookup-special-invoke-plan')
        special = module.SpecialPlan(io, context, support.F, prep, proof, originals, inputs)
    for ref in inputs:
        io.checked(ref)
    output.mkdir()
    profile = support.F.PROFILE
    source_key = 'special_dataflow_source' if special else 'reference_dataflow_source'
    domain = io.save(output / 'domain.json', dict(template_key=template['key'], loader='bootstrap', module='java.base',
        lookup_host_sha256=template['provenance']['lookup_host']['digest']['sha256'], definition_flags=10,
        profile=profile, original_dependencies=prep['original_bindings'],
        runtime_authorization_remains_independent=True, **{source_key: prep['definition_source']}))
    shape = proof['entry_shape']
    commands, slots, whole = [], [], []
    for ordinal, row in enumerate(ns['slots']):
        typ = row['type_id']
        pos = len(context['namespace']['all_slots']) + ordinal
        definition = dict(key=f'definition:bootstrap:0:{pos+1}:{template["name"]}', template=template['key'],
            loader='bootstrap', loader_generation=0, nonce=pos+1, logical_class_id=context['summary']['classes']+pos,
            runtime_type_id=typ, methods=[m['id'] for m in row['methods']], fields=[row['static_field']['id']],
            symbols=[], class_data_present=True)
        reservation = io.save(output / f'reservation-{ordinal}.json', dict(definition=definition,
            namespace=prep['namespace'], scope='Original typed composition following the previous namespace'))
        bindings, sites = _bindings(io, output, ordinal, row, prep, proof, originals, fields, normal,
                                    special=special)
        plan = io.save(output / f'link-plan-{ordinal}.json', dict(schema=1, template_key=template['key'],
            definition_key=definition['key'], object_type=4591, original_types=types, retained_arrays=[],
            bindings=bindings, domain_contract=domain))
        current, refs = BATCH._compile(io, output, compiler, prep['template'], reservation, plan, ordinal, commands)
        methods = BATCH._methods(current, row, template, shape)
        asm = io.save(output / f'definition-{ordinal}.asm', current['assembly'])
        whole.append(current['assembly'])
        slots.append(dict(slot=pos, local_slot=ordinal, definition=definition, reservation=reservation,
            link_plan=plan, emission=refs[0], canonical_emission=refs[1], assembly=asm, methods=methods,
            bindings=bindings, retained_arrays=[], ordinary_static_calls=[], call_sites=sites,
            static_symbol=f'boom_s{typ}_0', class_literal_symbol=f'boom_derived_class_literal{typ}',
            initializer_body=f'boom_m{row["methods"][1]["id"]}_body'))
    carrier = io.save(output / 'slots.json', dict(schema=2, profile=profile,
        actual_parent=target, raw_Classfile=ns['class_file'], namespace=prep['namespace'],
        template=prep['template'], source_epoch=template['parent']['source_epoch'], definition_flags=10,
        initialize=1, lookup_type_id=4925, class_data_type_id=4925, slots=slots, native_runtime_admission_complete=False))
    support.validate(sources, ns, io.read(carrier), prep['definition_source'])
    extra = {}
    if special:
        models = [slot['call_sites'][0]['key_model'] for slot in slots]
        extra['independent_kind3_keys'] = io.save(output / 'key-models.json', dict(
            verified=True, models=models, current_type_source=prep['new_BSPC']))
        extra.update(production_ASM_canonicalizer=context['basic_signature_machine'],
                     canonicalizer_calls=2*len(models), real_double_result_preserved=shape['entry_result_descriptor'] == 'D',
                     double_result_not_reference_in_all_maps=shape['entry_result_descriptor'] == 'D')
    assembly = io.save(output / 'definitions.asm', '\n'.join(whole))
    for ref in inputs:
        io.checked(ref)
    wide = 'D' in shape['parameter_descriptors']
    return io.save(output / 'verification.json', dict(verified=True, actual_parent=target, family=family,
        namespace=prep['namespace'], compiler=prep['compiler'], compiler_gate=gate, source_preparation=preparation,
        compiler_receipt=prep['compiler_receipt'], real_long_arguments_preserved='J' in shape['parameter_descriptors'],
        long_arguments_not_references_in_all_maps='J' in shape['parameter_descriptors'],
        slots=carrier, assembly=assembly, all_actual_canonical_emission_JSON_equal=True,
        original_Code_CP_PC_sequences_preserved=True, all_discovered_reference_fields_preserved=True,
        all_original_invocations_preserved=True, intermediate_and_result_reference_maps_checked=True,
        real_double_arguments_preserved=wide, double_arguments_not_references_in_all_maps=wide,
        independent_reference_long_maps_equal=family == 'long',
        terminal_long_results_untraced=shape['entry_result_descriptor'] == 'J',
        terminal_double_results_untraced=shape['entry_result_descriptor'] == 'D',
        real_void_return_preserved=shape['entry_result_descriptor'] == 'V',
        new_ordinary_Code0_bodies=False, compiler_commands=commands, inputs=inputs, inputs_before_after_equal=True,
        ML_LINK_Native=False, full_game_ready=False, **extra))
