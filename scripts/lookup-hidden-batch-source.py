"""Requalify and allocate static Object and Object[] spread LambdaForms together.

The two independent inputs each refer to the same clean image. Only the
second group's identities move. Each group keeps its own source contract.
"""
from pathlib import Path
from types import SimpleNamespace
import importlib.util


def load(name):
    spec = importlib.util.spec_from_file_location('lookup_batch_'+name, Path(__file__).with_name(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SPREAD = load('lookup-hidden-spread-source')
STATIC = load('derived-lambdaform-static-reference-source')
MIX = load('derived-lambdaform-reference-projection-source')
CAP, H, require = SPREAD.CAP, SPREAD.H, SPREAD.require
BATCH = CAP.B.BATCH
FAMILIES = ((STATIC, 'static_reference_source', 'current_actual_static_reference_intake'),
            (SPREAD.F, 'typed_reference_dataflow_source', 'current_authority_Object_array_spread_intake'))


def _replay(io, context, sources, binding, family, ref):
    module, key, kind = family
    prep = io.read(ref)
    target = context['actual_parent_ref']
    require(prep['verified'] and prep['kind'] == kind and prep['source_only']
            and prep['actual_parent'] == target and prep['native_capacity_binding'] == binding
            and prep['compiler_receipt'] == context['current_compiler']
            and prep['compiler'] == io.read(context['current_compiler'])['tool'],
            'Independent preparation must use the admitted compiler and actual image')
    for item in prep['inputs']:
        io.checked(item)
    proof = io.read(prep['definition_source'])
    template = io.read(prep['template'])
    require(proof['schema'] == module.SCHEMA and proof['target_build'] == target
            and proof['class_file'] == template['input']['class_file']
            and proof['capture'] == prep['capture'], 'Original class and diagnostic capture required')
    # Replay both full qualification and the reservation from original bytes.
    reserve, inverse = H.project(module.L.reserve,
        [("len(old['templates'])<64", "len(old['templates'])<NATIVE_TEMPLATE_LIMIT")],
        dict(qualify=module.qualify, PROFILE=module.PROFILE, NATIVE_TEMPLATE_LIMIT=binding['template_limit'],
             M=SimpleNamespace(occupancy=MIX.mixed_occupancy)))
    local = reserve(sources, target, context['namespace_ref'], prep['capture'], prep['definition_source'],
                    prep['metadata_view'], capacity=prep['reservation_capacity'])
    for row in [*local['slots'], local['templates'][-1]]:
        row[key] = row.pop('leaf_integer_getter_source')
    original = io.read(prep['namespace'])
    local.update(named_additions=[], new_named_classes=0, new_named_methods=0, new_named_fields=0,
                 native_capacity_binding=binding, native_capacity_reservation_Source_inverse=inverse)
    for name in ('batch_only', 'batch_groups'):
        local.pop(name, None)
    for name, value in local.items():
        if name != 'scope':
            require(original[name] == value, 'Local reservation replay differs at '+name)
    local['scope'] = kind
    return local, prep


def _combine(previous, locals_, binding):
    profiles = [family[0].PROFILE for family in FAMILIES]
    require(len(locals_) == len(profiles) and all(
        local['native_capacity_binding'] == binding and local['old_namespace'] == binding['namespace']
        and local['parent'] == binding['actual_build'] and local['definition_profile'] == profile
        for local, profile in zip(locals_, profiles)), 'Exact ordered families and one admitted base required')
    require(len(previous['all_slots'])+sum(len(row['slots']) for row in locals_) <= binding['slot_limit'],
            'Combined hidden definition capacity exceeded')
    combine, inverse = H.project(BATCH.combine, [
        ("len(previous['templates'])+len(local_namespaces)<=64",
         "len(previous['templates'])+len(local_namespaces)<=NATIVE_TEMPLATE_LIMIT"),
        ("local['definition_profile']==F.PROFILE", "local['definition_profile']==profiles[ordinal]")],
        dict(NATIVE_TEMPLATE_LIMIT=binding['template_limit'], profiles=profiles))
    result, groups = combine(previous, locals_)
    result.update(native_capacity_binding=binding, definition_profiles=profiles,
                  definition_profile='lookup-static-reference-and-spread', scope='Two qualified hidden templates')
    for namespace in [*groups, result]:
        namespace['total_definition_root_cells'] = 2*sum('static_field' in s for s in namespace['all_slots'])
        require(namespace['all_named_additions'] == previous['all_named_additions']
                and namespace['all_normal_additions'] == previous['all_normal_additions'],
                'Complete named and ordinary prefixes must be unchanged')
        MIX.mixed_occupancy(namespace)
    require(groups[0]['slots'] == locals_[0]['slots'] and groups[-1]['all_slots'] == result['all_slots']
            and groups[-1]['templates'] == result['templates'], 'Contiguous, ordered identities required')
    return result, groups, inverse


def prepare(io, context, static_ref, spread_ref, output):
    output = Path(output).resolve()
    require(output.is_relative_to(Path(__file__).resolve().parents[1]/'.boom') and not output.exists(),
            'Fresh project output required')
    binding = CAP.admit(io, context)
    previous = io.read(context['namespace_ref'])
    require(previous == context['namespace'], 'Exact current namespace required')
    refs = [static_ref, spread_ref]
    paths = context['prefix']['base']
    with STATIC.C.S.base_scope(Path(paths['batch']), Path(paths['plan'])):
        sources = STATIC.C.Sources(Path(paths['batch']), Path(paths['plan']))
        pairs = [_replay(io, context, sources, binding, family, ref)
                 for family, ref in zip(FAMILIES, refs)]
    result, groups, inverse = _combine(previous, [pair[0] for pair in pairs], binding)
    output.mkdir(parents=True)
    rows = []
    for index, (ref, group, (_, prep)) in enumerate(zip(refs, groups, pairs)):
        ns = io.save(output/f'namespace-{index}.json', group)
        rows.append(dict(ordinal=index, preparation=ref, namespace=ns, definition_source=prep['definition_source'],
                         capture=prep['capture'], template=prep['template'], profile=group['definition_profile']))
    namespace = io.save(output/'namespace.json', result)
    inputs = [*refs, context['namespace_ref'], context['current_PE'], context['actual_parent_ref'], namespace,
              *binding['inputs'], *(row['namespace'] for row in rows)]
    inputs.extend(io.artifact(m.__file__) for m in (STATIC, SPREAD, MIX, CAP, BATCH, H))
    inputs.append(io.artifact(__file__))
    for ref in inputs:
        io.checked(ref)
    return io.save(output/'verification.json', dict(verified=True, actual_parent=context['actual_parent_ref'],
        actual_namespace=context['namespace_ref'], namespace=namespace, groups=rows, inputs=inputs,
        combine_inverse=inverse, source_only=True, actual_authority_unchanged=True,
        compiled=False, linked=False, executed=False, full_game_ready=False))
