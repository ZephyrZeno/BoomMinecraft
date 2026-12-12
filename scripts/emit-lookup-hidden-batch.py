"""Emit verified Lookup batches through the project's bytecode compiler."""
from pathlib import Path
import importlib.util
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location('lookup_emit_'+name, ROOT/'scripts'/(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


B = load('lookup-hidden-batch-source')
STATIC = load('emit-static-long-classes')
S, require = B.SPREAD, B.require


def replay(io, context, sources, batch):
    """Derive identities anew before using any batch-provided binding."""
    old = io.read(context['namespace_ref'])
    require(batch['verified'] and batch['source_only'] and batch['actual_parent'] == context['actual_parent_ref']
            and batch['actual_namespace'] == context['namespace_ref'] and old == context['namespace']
            and len(batch['groups']) == len(B.FAMILIES), 'One complete current source batch required')
    for ref in batch['inputs']:
        io.checked(ref)
    binding = B.CAP.admit(io, context)
    locals_ = []
    for i, (row, family) in enumerate(zip(batch['groups'], B.FAMILIES)):
        local, prep = B._replay(io, context, sources, binding, family, row['preparation'])
        require(row['ordinal'] == i and row['profile'] == family[0].PROFILE
                and all(row[k] == prep[k] for k in ('capture', 'template', 'definition_source')),
                'Group must identify the original independent preparation')
        locals_.append(local)
    expected, groups, inverse = B._combine(old, locals_, binding)
    require(expected == io.read(batch['namespace']) and inverse == batch['combine_inverse']
            and all(group == io.read(row['namespace']) for group, row in zip(groups, batch['groups'])),
            'Combined and per-template identities must replay exactly')
    return groups


def _calls(io, output, ordinal, typ, proof, source, originals, bindings):
    helper = io.read(originals['static_call_source'])
    calls, sites = [], []
    for entry in proof['static_call_members']:
        member = entry['member']
        require(helper['method_uid'] == member['method'] and helper['code_sha256'] == member['code_sha256'],
                'Original ordinary static method required')
        values = dict(constant=entry['constant'], holder=member['class_id'], declared_slot=entry['declared_slot'],
                      method_uid=member['method'], code_sha256=member['code_sha256'])
        bindings.append(dict(kind='NormalStatic', **values, source_proof=originals['static_call_source']))
        calls.append(dict(**values, method_name=member['name'], invocation_descriptor=member['descriptor'],
                          source_opcode=184, occurrences=[dict(method_ordinal=0, PC=pc, opcode=184)
                                                        for pc in entry['PCs']]))
    for sig in proof['entry_shape']['invoke_sites']:
        cp, desc = sig['constant'], sig['invocation_descriptor']
        label = f'boom_derived_basic_{typ}_{cp}'
        args = S.argument_types(desc, allow_zero_user=True)
        pin = io.save(output/f'site-{ordinal}-{cp}.json', dict(declaration_uid=46746,
            invocation_descriptor=desc, source_opcode=182, source_callsite_mode=2, label=label,
            original_declaration=proof['invoke_declaration'], original_source=source,
            source_PC_occurrences=sig['invoke_PCs']))
        bindings.append(dict(kind='SignaturePolymorphic', constant=cp, holder=4941, declared_slot=4,
                             declaration_uid=46746, label=label, source_proof=pin))
        sites.append(dict(constant=cp, label=label, mode=2, source_opcode=182,
            user_parameter_type_ids=args, user_argument_count=len(args), raw_parameter_type_ids=[4941]+args,
            raw_argument_count=len(args)+1, return_type_id=S.return_type_id(desc), caller_type_id=typ,
            original_declaration_uid=46746, invocation_descriptor=desc,
            occurrences=[dict(method_ordinal=0, PC=pc, opcode=182) for pc in sig['invoke_PCs']],
            entry_point='boom_mhn_invoke_exact_external'))
    return calls, sites


def _methods(emission, reserved, template, shape):
    methods = []
    require(len(emission['methods']) == len(template['methods']) == len(reserved['methods']) == 2,
            'Exactly one original entry and one ClassData initializer required')
    for index, method in enumerate(emission['methods']):
        raw, owner = template['methods'][index], reserved['methods'][index]
        require(method['ordinal'] == index and method['method_uid'] == owner['id']
                and method['original_code_sha256'] == owner['code_sha256'] == raw['code_sha256']
                and method['original_pcs'] == [op['pc'] for op in raw['body']['instructions']]
                and all(method[k] == owner[k] for k in ('name', 'descriptor', 'access')),
                'Every method must match its original declaration, Code and instruction sequence')
        methods.append(dict(method_uid=method['method_uid'], ordinal=index, name=method['name'],
            descriptor=method['descriptor'], access=method['access'], code_sha256=raw['code_sha256'],
            code_length=raw['body']['code_length'], original_PC_sequence=method['original_pcs'],
            reference_maps=method['reference_maps'], clinit_uses_body_entry=method['clinit_uses_body_entry']))
    maps = [{k: row[k] for k in ('pc', 'local_slots', 'operand_values')} for row in methods[0]['reference_maps']]
    require(maps == shape['expected_reference_maps'], 'Spread reference maps differ from original dataflow')
    return methods


def _compile(io, output, compiler, template, reservation, plan, ordinal, commands):
    refs = []
    for variant in ('actual', 'canonical'):
        target = output/f'emission-{ordinal}-{variant}.json'
        args = [str(compiler), 'emit', template['path'], reservation['path'], plan['path'], str(target)]
        log_path = output/f'emit-{ordinal}-{variant}.log'
        with log_path.open('xb') as log:
            result = subprocess.run(args, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT,
                                    timeout=45, creationflags=subprocess.CREATE_NO_WINDOW)
        require(result.returncode == 0, 'Emission failed. See '+str(log_path))
        commands.append(dict(argv=args, exit_code=0))
        refs.append(io.artifact(target))
    current = io.read(refs[0])
    require(current == io.read(refs[1]), 'Independent compiler outputs differ')
    return current, refs


def _spread(io, context, sources, preparation, ns, output, gate):
    prep = io.read(preparation)
    template, proof, originals = [io.read(prep[key]) for key in ('template', 'definition_source', 'original_bindings')]
    compiler = io.checked(prep['compiler'])
    fields = io.read(originals['field_bindings'])['rows']
    normal = io.read(originals['classdata_source'])
    types = [dict(runtime_type_id=int(cid), class_file=r['class_file']) for cid, r in originals['types'].items()]
    array = proof['retained_array']
    arrays = [dict(descriptor=array['descriptor'], runtime_type_id=array['runtime_type_id'],
                   component_type_id=array['component_type_id'], source_proof=originals['retained_array_source'],
                   metadata_pointer='/retained_arrays/0')]
    inputs = [preparation, io.artifact(__file__), io.artifact(S.__file__), prep['compiler'], prep['namespace'],
              prep['template'], prep['definition_source'], prep['original_bindings'], *[r['class_file'] for r in types]]
    inputs.extend(originals[k] for k in ('field_bindings', 'classdata_source', 'static_call_source', 'retained_array_source'))
    for ref in inputs:
        io.checked(ref)
    output.mkdir()
    domain = io.save(output/'domain.json', dict(template_key=template['key'], loader='bootstrap', module='java.base',
        lookup_host_sha256=template['provenance']['lookup_host']['digest']['sha256'], definition_flags=10,
        profile=S.F.PROFILE, original_dependencies=prep['original_bindings'],
        reference_dataflow_source=prep['definition_source'], runtime_authorization_remains_independent=True))
    commands, slots, whole = [], [], []
    for ordinal, row in enumerate(ns['slots']):
        typ, pos = row['type_id'], ns['all_slots'].index(row)
        definition = dict(key=f'definition:bootstrap:0:{pos+1}:{template["name"]}', template=template['key'],
            loader='bootstrap', loader_generation=0, nonce=pos+1, logical_class_id=context['summary']['classes']+pos,
            runtime_type_id=typ, methods=[m['id'] for m in row['methods']], fields=[row['static_field']['id']],
            symbols=[], class_data_present=True)
        reservation = io.save(output/f'reservation-{ordinal}.json', dict(definition=definition,
            namespace=prep['namespace'], scope='Original array spread after all prior definitions'))
        bindings = [
            dict(kind='ClassLiteral', constant=proof['self_class_constant'], represented_type=typ,
                 class_type=4484, label=f'boom_derived_class_literal{typ}'),
            dict(kind='OwnStaticField', constant=proof['static_field_constant'], declared_slot=0,
                 field_id=row['static_field']['id']),
            dict(kind='NormalStatic', constant=proof['classdata_constant'], holder=proof['classdata_member']['class_id'],
                 declared_slot=6, method_uid=normal['method_uid'], code_sha256=normal['code_sha256'],
                 source_proof=originals['classdata_source'])]
        calls, sites = _calls(io, output, ordinal, typ, proof, prep['definition_source'], originals, bindings)
        for index, field in enumerate(fields):
            keys = ('constant', 'holder', 'declared_slot', 'field_id', 'offset', 'storage_bytes')
            bindings.append(dict(kind='InstanceField', **{k: field[k] for k in keys},
                                 metadata=originals['field_bindings'], metadata_pointer=f'/rows/{index}'))
        plan = io.save(output/f'link-plan-{ordinal}.json', dict(schema=1, template_key=template['key'],
            definition_key=definition['key'], object_type=4591, original_types=types, retained_arrays=arrays,
            bindings=bindings, domain_contract=domain))
        current, refs = _compile(io, output, compiler, prep['template'], reservation, plan, ordinal, commands)
        methods = _methods(current, row, template, proof['entry_shape'])
        asm = io.save(output/f'definition-{ordinal}.asm', current['assembly'])
        whole.append(current['assembly'])
        slots.append(dict(slot=pos, local_slot=ordinal, definition=definition, reservation=reservation,
            link_plan=plan, emission=refs[0], canonical_emission=refs[1], assembly=asm, methods=methods,
            bindings=bindings, retained_arrays=arrays, ordinary_static_calls=calls, call_sites=sites,
            static_symbol=f'boom_s{typ}_0', class_literal_symbol=f'boom_derived_class_literal{typ}',
            initializer_body=f'boom_m{row["methods"][1]["id"]}_body'))
    carrier = io.save(output/'slots.json', dict(schema=2, profile=S.F.PROFILE,
        actual_parent=context['actual_parent_ref'], raw_Classfile=ns['class_file'], namespace=prep['namespace'],
        template=prep['template'], source_epoch=template['parent']['source_epoch'], definition_flags=10,
        initialize=1, lookup_type_id=4925, class_data_type_id=4925, slots=slots, native_runtime_admission_complete=False))
    S.validate(sources, ns, io.read(carrier), prep['definition_source'])
    assembly = io.save(output/'definitions.asm', '\n'.join(whole))
    for ref in inputs:
        io.checked(ref)
    return io.save(output/'verification.json', dict(verified=True, actual_parent=context['actual_parent_ref'],
        namespace=prep['namespace'], compiler=prep['compiler'], compiler_gate=gate, source_preparation=preparation,
        slots=carrier, assembly=assembly, all_actual_canonical_emission_JSON_equal=True,
        original_Code_CP_PC_sequences_preserved=True, all_discovered_reference_fields_preserved=True,
        all_original_invocations_preserved=True, intermediate_and_result_reference_maps_checked=True,
        new_ordinary_Code0_bodies=False, compiler_commands=commands, inputs=inputs, inputs_before_after_equal=True,
        ML_LINK_Native=False, full_game_ready=False))


def emit(io, context, batch_ref, output):
    """Emit both groups in their exact order. Image-wide keys still need final binding."""
    output = Path(output).resolve()
    require(output.is_relative_to(ROOT/'.boom') and not output.exists(), 'Fresh isolated output required')
    batch = io.read(batch_ref)
    paths = context['prefix']['base']
    files = [ROOT/'Cargo.toml', ROOT/'Cargo.lock'] + sorted((ROOT/'src').rglob('*.rs'))
    files += sorted((ROOT/'native').rglob('*.inc')) + sorted((ROOT/'native').rglob('*.asm'))
    gate = STATIC.G.require_current_compiler(io.read(context['current_compiler']),
                                             [io.artifact(p) for p in files], io.artifact)
    with B.STATIC.C.S.base_scope(Path(paths['batch']), Path(paths['plan'])):
        sources = B.STATIC.C.Sources(Path(paths['batch']), Path(paths['plan']))
        groups = replay(io, context, sources, batch)
        output.mkdir(parents=True)
        preps = []
        for index, row in enumerate(batch['groups']):
            local = io.read(row['preparation'])
            view = dict(local, namespace=row['namespace'], original_local_preparation=row['preparation'],
                        batch=batch_ref, identity_rebase_only=True, actual_authority_unchanged=True)
            if index == 1:
                view.update(template_index=groups[index]['templates'][-1]['index'],
                            previous_dimensions=S.BASE.dimensions(groups[index-1]),
                            candidate_dimensions=S.BASE.dimensions(groups[index]))
            preps.append(io.save(output/f'preparation-{index}.json', view))
        spread = _spread(io, context, sources, preps[1], groups[1], output/'spread', gate)
    static = STATIC.emit(io, context, preps[0], output/'static')
    inputs = [batch_ref, batch['namespace'], *preps, static, spread, context['current_compiler']]
    inputs.extend(io.artifact(m.__file__) for m in (B, STATIC, S, STATIC.G))
    inputs.append(io.artifact(__file__))
    methods = []
    for ref, group in zip((static, spread), groups):
        emission = io.read(ref)
        carrier = io.read(emission['slots'])
        require(emission['verified'] and emission['all_actual_canonical_emission_JSON_equal']
                and io.read(carrier['namespace']) == group
                and [s['definition']['runtime_type_id'] for s in carrier['slots']] == [s['type_id'] for s in group['slots']],
                'One emitted body for every qualified identity required')
        methods.extend(m['method_uid'] for slot in carrier['slots'] for m in slot['methods'])
        inputs.extend((emission['assembly'], emission['slots']))
    ids = [m['id'] for s in io.read(batch['namespace'])['slots'] for m in s['methods']]
    require(methods == ids and len(set(ids)) == len(ids), 'Unique ordered method coverage required')
    for ref in inputs:
        io.checked(ref)
    return io.save(output/'verification.json', dict(verified=True, actual_parent=context['actual_parent_ref'],
        namespace=batch['namespace'], batch=batch_ref, static=static, spread=spread, methods=ids, inputs=inputs,
        signature_rebinding_pending=True, linked=False, executed=False, full_game_ready=False))
