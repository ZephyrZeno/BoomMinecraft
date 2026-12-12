"""Emit original MH flows in one selected namespace, retaining family-specific checks."""
from pathlib import Path
import importlib.util


def load(name):
    spec = importlib.util.spec_from_file_location('emit_flow_'+name, Path(__file__).with_name(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


M = load('lookup-flow-batch-source')
E = load('emit-lookup-hidden-batch')
B, H, F, require = M.B, M.H, M.ROUTE.F, M.require


def replay(io, context, sources, batch, binding):
    require(batch['verified'] and batch['source_only'] and batch['actual_parent'] == context['actual_parent_ref']
            and batch['actual_namespace'] == context['namespace_ref'] == binding['namespace']
            and binding['actual_build'] == batch['actual_parent'] and binding['actual_PE'] == context['current_PE']
            and io.read(binding['evidence'])['actual_build'] == binding['actual_build'],
            'Exact retained kernel and clean namespace required')
    selected = M.select(io, context, batch['request_groups'])
    require(len(selected) == len(batch['groups']), 'Every observed group must be represented')
    for pin in batch['inputs']:
        io.checked(pin)
    locals_ = []
    for ordinal, (row, (family, group_ref)) in enumerate(zip(batch['groups'], selected)):
        local, prep = M.BASE._replay(io, context, sources, binding, M.contract(family), row['preparation'])
        require(row['ordinal'] == ordinal and row['family'] == family and row['request_group'] == group_ref
                and row['profile'] == M.PROFILE and prep['current_capture'] == io.read(group_ref)['captures'][0]
                and all(row[k] == prep[k] for k in ('capture', 'template', 'definition_source')),
                'Ordered request and independent compilation inputs must agree')
        locals_.append(local)
    result, groups, inverse = M.combine(context['namespace'], locals_, binding, [f for f, _ in selected])
    require(result == io.read(batch['namespace']) and batch['combine_inverse'] == inverse
            and all(io.read(row['namespace']) == ns for row, ns in zip(batch['groups'], groups)),
            'Complete namespace and every independent projection must replay exactly')
    return groups


def support(family):
    original = M.SUPPORT[family]
    entry, _, _ = M.contract(family)
    if family == 'spread':
        validate = B.clone(original.validate, F=entry)
    else:
        validate = B.clone(original._validate, F=entry)
    initializer = B.clone(original._assembly, F=entry, validate=validate)
    render = B.clone(original.assembly, _assembly=initializer, F=entry)
    return B.shadow(original, F=entry, validate=validate, assembly=render)


def array_bindings(proof, originals):
    if proof['flow_family'] != 'spread':
        require(not any(key in proof for key in ('static_call_members', 'retained_array'))
                and not any(key in originals for key in ('static_call_source', 'retained_array_source')),
                'Only array-spread forms may bind an array or an ordinary helper')
        return []
    array = proof['retained_array']
    return [dict(descriptor=array['descriptor'], runtime_type_id=array['runtime_type_id'],
                 component_type_id=array['component_type_id'], source_proof=originals['retained_array_source'],
                 metadata_pointer='/retained_arrays/0')]


def emitter(family):
    api = support(family)
    calls, call_inverse = H.project(E._calls, [
        ("helper = io.read(originals['static_call_source'])",
         "helper = io.read(originals['static_call_source']) if is_spread else None"),
        ("for entry in proof['static_call_members']:",
         "for entry in (proof['static_call_members'] if is_spread else ()):")],
        dict(S=api, is_spread=family == 'spread'))
    arrays = """array = proof['retained_array']
    arrays = [dict(descriptor=array['descriptor'], runtime_type_id=array['runtime_type_id'],
                   component_type_id=array['component_type_id'], source_proof=originals['retained_array_source'],
                   metadata_pointer='/retained_arrays/0')]"""
    emit, inverse = H.project(E._spread, [
        (arrays, 'arrays = array_bindings(proof, originals)'),
        ("inputs.extend(originals[k] for k in ('field_bindings', 'classdata_source', 'static_call_source', 'retained_array_source'))",
         """inputs.extend([originals['field_bindings'], originals['classdata_source']])
    if arrays:
        inputs.extend([originals['static_call_source'], originals['retained_array_source']])"""),
        ("scope='Original array spread after all prior definitions'", "scope='Original MH after all prior definitions'")],
        dict(S=api, _calls=calls, array_bindings=array_bindings))
    return emit, dict(calls=call_inverse, emitter=inverse)


def emit(io, context, kernel_origin, evidence, batch_ref, output, *, progress=None):
    root = Path(__file__).resolve().parents[1]
    output = Path(output).resolve()
    require(output.is_relative_to(root/'.boom') and not output.exists(), 'Fresh ignored project output required')
    files = [root/'Cargo.toml', root/'Cargo.lock'] + sorted((root/'src').rglob('*.rs'))
    files += sorted((root/'native').rglob('*.inc')) + sorted((root/'native').rglob('*.asm'))
    gate = E.STATIC.G.require_current_compiler(io.read(context['current_compiler']),
                                              [io.artifact(path) for path in files], io.artifact)
    binding = M.K.admit(io, context, kernel_origin, evidence)
    batch = io.read(batch_ref)
    paths = context['prefix']['base']
    rows = []
    with F.C.S.base_scope(Path(paths['batch']), Path(paths['plan'])):
        sources = F.C.Sources(Path(paths['batch']), Path(paths['plan']))
        groups = replay(io, context, sources, batch, binding)
        output.mkdir(parents=True)
        prior = context['namespace']
        for row, group in zip(batch['groups'], groups):
            i, family = row['ordinal'], row['family']
            if progress:
                progress(i, family)
            local = io.read(row['preparation'])
            prep = dict(local, namespace=row['namespace'], original_local_preparation=row['preparation'],
                        batch=batch_ref, identity_rebase_only=True, actual_authority_unchanged=True,
                        template_index=group['templates'][-1]['index'],
                        previous_dimensions=M.COMMON.dimensions(prior), candidate_dimensions=M.COMMON.dimensions(group))
            prep_ref = io.save(output/f'preparation-{i}.json', prep)
            generate, inverse = emitter(family)
            emission = generate(io, context, sources, prep_ref, group, output/f'group-{i}', gate)
            result = io.read(emission)
            require(result['verified'] and result['all_actual_canonical_emission_JSON_equal']
                    and result['namespace'] == row['namespace'] and result['compiler'] == local['compiler'],
                    'Identical paired output from selected compiler required')
            rows.append(dict(group=row, family=family, preparation=prep_ref, emission=emission,
                             carrier=result['slots'], emitter_source_inverse=inverse))
            prior = group
    inputs = [batch_ref, batch['namespace'], evidence, context['current_compiler'], io.artifact(__file__)]
    inputs.extend(io.artifact(m.__file__) for m in (M, E, E.STATIC, E.STATIC.G, *M.SUPPORT.values()))
    inputs.extend(row[key] for row in rows for key in ('preparation', 'emission', 'carrier'))
    for ref in inputs:
        io.checked(ref)
    return io.save(output/'verification.json', dict(verified=True, actual_parent=context['actual_parent_ref'],
        namespace=batch['namespace'], batch=batch_ref, groups=rows, inputs=inputs, compiler_gate=gate,
        all_original_Code_CP_PC_preserved=True, linked=False, executed=False, full_game_ready=False))
