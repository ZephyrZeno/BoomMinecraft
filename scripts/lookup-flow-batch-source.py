"""Prepare observed MH bytecode flows against a clean, retained native kernel.

Each original is qualified against the process that actually requested it.
The compiler and all template and slot IDs belong to the clean program. No
individual diagnostic process can supply a replacement type namespace.
"""
from pathlib import Path
from types import SimpleNamespace
import importlib.util


def load(name):
    spec = importlib.util.spec_from_file_location('lookup_flow_'+name, Path(__file__).with_name(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ROUTE = load('lookup-request-preflight-source')
BASE = load('lookup-hidden-batch-source')
SUPPORT = {
    'long': load('derived-lambdaform-reference-long-support-source'),
    'typed': load('derived-lambdaform-reference-typed-support-source'),
    'spread': load('derived-lambdaform-spread-support-source'),
}
K = ROUTE.GROUPS.K
B, H, require = K.CAP.B, BASE.H, BASE.require
COMMON = BASE.SPREAD.BASE
PROFILE = ROUTE.F.PROFILE
KEY = 'typed_reference_dataflow_source'
KINDS = dict(long='lookup_long_flow_intake', typed='lookup_typed_flow_intake',
             spread='current_authority_Object_array_spread_intake')


def select(io, context, groups_ref):
    observed = io.read(groups_ref)
    require(observed['verified'] and observed['actual_build'] == context['actual_parent_ref']
            and observed['actual_PE'] == context['current_PE'] and observed['group_refs']
            and [io.read(r)['digest'] for r in observed['group_refs']] ==
                [g['digest'] for g in observed['groups']], 'Exact current request group inventory required')
    selected, seen = [], {t['class_file']['digest']['sha256'] for t in context['namespace']['templates']}
    for ref in observed['group_refs']:
        group = io.read(ref)
        cls = group['original_classes'][0]
        require(cls['digest'] == group['digest'] and not group['matching_template_indices'] and
                cls['digest']['sha256'] not in seen and group['observed_build'] == observed['observed_build']
                and group['observed_PE'] == observed['observed_PE'], 'Duplicate, installed or foreign template')
        seen.add(cls['digest']['sha256'])
        raw = ROUTE.F.C.I.Source(io.checked(cls).read_bytes())
        family = ROUTE.family_for_raw(raw)
        require(raw.name == group['original_name'] == 'java/lang/invoke/LambdaForm$MH'
                and family in KINDS, 'Unsupported hidden flow family')
        selected.append((family, ref))
    return selected


def contract(family):
    original = ROUTE.FAMILIES[family]

    def qualify(sources, target, capture):
        io = SimpleNamespace(read=original.N.read, checked=original.N.checked, artifact=original.A.artifact)
        observed, inputs, inverse = K.verify_record(io, target, capture)
        proof = original.qualify(sources, observed, capture)
        raw = original.C.I.Source(io.checked(proof['class_file']).read_bytes())
        require(proof['schema'] == original.SCHEMA and proof['parent_build'] == observed != target
                and proof['class_file'] == io.read(capture)['classfile']
                and ROUTE.family_for_raw(raw) == family, 'Full original declaration and call flow required')
        return dict(proof, target_build=target, observed_in_distinct_process=True, flow_family=family,
                    retained_kernel_inverse=inverse,
                    inputs=[*proof['inputs'], *inputs, io.artifact(__file__), io.artifact(ROUTE.__file__)])

    return B.shadow(original, qualify=qualify), KEY, KINDS[family]


def check_capacity(binding, group_count, capacity):
    require(type(group_count) is int and group_count > 0 and type(capacity) is int and capacity > 0
            and binding['installed_templates'] + group_count <= binding['template_limit']
            and binding['installed_slots'] + group_count*capacity <= binding['slot_limit'],
            'The complete request set must fit the tested native definition bank')


def _prepare_one(io, context, family, source, binding, folder, prototypes, capacity):
    module, _, kind = contract(family)
    capture = source['captures'][0]
    support = SUPPORT[family]
    limit = binding['template_limit']
    dimensions, dims_inverse = H.project(COMMON.planned_dimensions,
        [("before['templates']<64", "before['templates']<NATIVE_TEMPLATE_LIMIT")],
        dict(NATIVE_TEMPLATE_LIMIT=limit))
    leaf, inverse = H.project(module.L.reserve,
        [("len(old['templates'])<64", "len(old['templates'])<NATIVE_TEMPLATE_LIMIT")],
        dict(module._reserve.__globals__, NATIVE_TEMPLATE_LIMIT=limit, qualify=module.qualify))
    original_reserve = B.clone(module.reserve, _reserve=leaf)

    def reserve(*args, **kwargs):
        local = original_reserve(*args, **kwargs)
        return dict(local, native_capacity_binding=binding, native_capacity_reservation_Source_inverse=inverse)

    core, prep_inverse = H.project(COMMON.prepare, [
        ("previous=io.read(context['state']['next_definition_source']);request=io.read(previous['capture'])",
         "request=io.read(verified_capture)"),
        ("request['parent_build']==parent and previous['class_file']==request['classfile']",
         "request['parent_build']==observed_build and parent==target_build and request['classfile']==observed_class"),
        ("kind='current_authority_reference_void_intake'", "kind=flow_kind")],
        dict(F=B.shadow(module, reserve=reserve), planned_dimensions=dimensions, verified_capture=capture,
             observed_build=source['observed_build'], target_build=context['actual_parent_ref'],
             observed_class=source['original_classes'][0], flow_kind=kind))
    ref = core(io, context, folder, *prototypes, capacity)
    result = io.read(ref)
    require(result['capture']['digest'] == capture['digest'] and result['actual_parent'] == source['actual_build']
            and result['compiler_receipt'] == context['current_compiler'] and result['analyze_exit_code'] == 0,
            'Compiler must analyze the complete unchanged observation')
    unit = context['units']['mhn-intrinsic-basic-signature-pool']
    canonical = support.check_current_types(io.checked(unit['assembly']).read_text('utf8'),
                                            context['namespace']['type_capacity'])
    result.update(current_canonical_types=canonical, current_BSPC_Source=unit['assembly'],
                  current_capture=capture, observed_build=source['observed_build'], target_build=source['actual_build'],
                  original_preparation=ref, preparation_inverse=prep_inverse, dimension_inverse=dims_inverse,
                  native_capacity_binding=binding)
    result['inputs'] += [ref, capture, unit['assembly'], *binding['inputs'], io.artifact(__file__),
                         io.artifact(module.__file__), io.artifact(support.__file__), io.artifact(ROUTE.__file__)]
    ref = io.save(folder/'verified-flow.json', result)
    if family == 'spread':
        return BASE.SPREAD.SPREAD.augment_preparation(io, context, ref, folder)
    return ref


def combine(previous, local, binding, families):
    specs = [contract(name) for name in families]
    require(all(s[0].PROFILE == PROFILE for s in specs), 'Static MH entries only')
    combine_all = B.clone(BASE._combine, FAMILIES=specs)
    ns, groups, inverse = combine_all(previous, local, binding)
    ns.update(definition_profile=PROFILE, scope='Original request groups over one immutable namespace',
              source_families=list(families))
    for item in [ns, *groups]:
        # A prior single named-holder template is part of the immutable prefix.
        # Its private resolver does not describe any of the new templates.
        item.pop('named_holder_origin', None)
    return ns, groups, inverse


def prepare(io, context, kernel_origin, evidence, groups_ref, output, prototypes, *, capacity=8, progress=None):
    output = Path(output).resolve()
    require(output.is_relative_to(Path(__file__).resolve().parents[1]/'.boom') and not output.exists(),
            'Fresh ignored project directory required')
    binding = K.admit(io, context, kernel_origin, evidence)
    selected = select(io, context, groups_ref)
    check_capacity(binding, len(selected), capacity)
    output.mkdir(parents=True)
    refs = []
    for i, (family, source_ref) in enumerate(selected):
        if progress:
            progress('analyze', i, family)
        refs.append(_prepare_one(io, context, family, io.read(source_ref), binding, output/f'input-{i}',
                                 prototypes, capacity))
    paths = context['prefix']['base']
    with ROUTE.F.C.S.base_scope(Path(paths['batch']), Path(paths['plan'])):
        sources = ROUTE.F.C.Sources(Path(paths['batch']), Path(paths['plan']))
        pairs = []
        for i, ((family, source_ref), ref) in enumerate(zip(selected, refs)):
            if progress:
                progress('replay', i, family)
            source = io.read(source_ref)
            verified = ROUTE.qualify(io, sources, source, context['actual_parent_ref'], context['current_PE'])
            local, prep = BASE._replay(io, context, sources, binding, contract(family), ref)
            require(verified['family'] == family and verified['proof']['class_file'] == local['class_file']
                    and source['captures'][0] == prep['current_capture'], 'Wrong original replay')
            pairs.append((local, prep))
    ns, groups, inverse = combine(context['namespace'], [pair[0] for pair in pairs], binding,
                                   [f for f, _ in selected])
    rows = []
    for i, (group, (_, prep), (family, source_ref), ref) in enumerate(zip(groups, pairs, selected, refs)):
        group_ref = io.save(output/f'group-{i}.json', group)
        rows.append(dict(ordinal=i, family=family, request_group=source_ref, preparation=ref, namespace=group_ref,
                         definition_source=prep['definition_source'], capture=prep['capture'],
                         template=prep['template'], profile=group['definition_profile']))
    namespace = io.save(output/'namespace.json', ns)
    inputs = [groups_ref, *refs, namespace, context['namespace_ref'], context['current_PE'],
              context['actual_parent_ref'], *binding['inputs'], io.artifact(__file__)]
    inputs.extend(r[k] for r in rows for k in ('namespace', 'request_group', 'definition_source', 'capture', 'template'))
    inputs.extend(io.artifact(m.__file__) for m in (BASE, K, ROUTE, COMMON, BASE.BATCH, H))
    for ref in inputs:
        io.checked(ref)
    return io.save(output/'verification.json', dict(verified=True, actual_parent=context['actual_parent_ref'],
        actual_namespace=context['namespace_ref'], namespace=namespace, groups=rows, inputs=inputs,
        combine_inverse=inverse, request_groups=groups_ref, source_only=True, actual_authority_unchanged=True,
        compiled=False, linked=False, executed=False, full_game_ready=False))
