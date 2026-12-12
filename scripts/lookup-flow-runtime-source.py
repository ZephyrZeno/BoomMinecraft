"""Project MH request batches without dropping retained named field layouts."""
from pathlib import Path
import importlib.util


def load(name):
    spec = importlib.util.spec_from_file_location('flow_runtime_'+name, Path(__file__).with_name(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


E = load('emit-lookup-flow-batch')
BASE = load('generated-hidden-batch-coupling-source')
DIM = load('generated-hidden-batch-integration-source')
ARRAY = load('generated-spread-batch-coupling-source')
NAMED = load('named-generated-class-runtime-source')
FLOW = E.M
R = FLOW.B.RUNTIME
H, F, require = E.H, E.F, E.require
M, HDR, Q, FRAMES, ROOTS, CP = BASE.M, BASE.HDR, BASE.Q, BASE.FRAMES, BASE.ROOTS, BASE.CP
plan = DIM.plan
project_queries, project_frames, project_members = BASE.project_queries, BASE.project_frames, BASE.project_members
project_roots, append_constant_pool = BASE.project_roots, BASE.append_constant_pool


def partition(namespace):
    parts = BASE.partition(namespace)
    require(namespace['definition_profile'] == FLOW.PROFILE and
            [p['group']['family'] for p in parts] == namespace['source_families'],
            'Every projected template requires its own family')
    for part in parts:
        group = part['group']
        template = namespace['templates'][part['template_index']]
        require(group['family'] in FLOW.KINDS and
                group['template_index'] == template['index'] == part['template_index']
                and group['profile'] == template['definition_profile'] == FLOW.PROFILE
                and template[FLOW.KEY] == group['definition_source']
                and all(s[FLOW.KEY] == group['definition_source'] for s in part['slots']),
                'Wrong original source for hidden slots')
    return parts


def view(io, batch_ref):
    batch = io.read(batch_ref)
    ns = io.read(batch['namespace'])
    require(batch['verified'] and batch['source_only'] and ns['parent'] == batch['actual_parent']
            and ns['old_namespace'] == batch['actual_namespace'] and 'batch_groups' not in ns,
            'Preserve the complete immutable namespace')
    groups = []
    first = len(ns['templates'])-len(batch['groups'])
    for index, row in enumerate(batch['groups']):
        prep = io.read(row['preparation'])
        proof = io.read(row['definition_source'])
        require(row['ordinal'] == index and proof['flow_family'] == row['family']
                and proof['target_build'] == ns['parent'] != proof['parent_build']
                and proof['schema'] == FLOW.ROUTE.FAMILIES[row['family']].SCHEMA
                and all(row[k] == prep[k] for k in ('capture', 'definition_source', 'template')),
                'Unchanged diagnostic origin and clean target required')
        groups.append(dict(row, template_index=first+index, Classfile=proof['class_file'],
                           local_namespace=prep['namespace']))
    result = dict(ns, batch_groups=groups)
    partition(result)
    return result


def validate(io, context, sources, batch_ref, namespace):
    batch = io.read(batch_ref)
    require(namespace == view(io, batch_ref), 'Current batch and projected consumer view must match')
    groups = E.replay(io, context, sources, batch, namespace['native_capacity_binding'])
    classes, flags, inputs = {}, [], [batch_ref, *batch['inputs']]
    for part, group in zip(partition(namespace), groups, strict=True):
        ref = part['class_file']
        blob = io.checked(ref).read_bytes()
        raw = F.C.I.Source(blob)
        name, frames = F.F.original_methods(blob)
        require(group['slots'] == part['slots'] and group['class_file'] == ref
                and raw.name == name == 'java/lang/invoke/LambdaForm$MH' and len(frames) == len(raw.methods) == 2,
                'Original Code, Class and annotation frames required for each slot')
        classes[ref['digest']['sha256']] = blob, raw, frames
        flags.append(R.FLAGS.original(blob))
        inputs.extend(part['group'][k] for k in ('local_namespace', 'Classfile', 'definition_source', 'capture'))
    require(len(classes) == len(groups) and flags and all(v == flags[0] for v in flags),
            'Identical original ClassFlags required for the common metadata prototype')
    inputs.extend(io.artifact(m.__file__) for m in (BASE, DIM, ARRAY, NAMED, E, FLOW, R, R.BASE, R.FLAGS))
    inputs.append(io.artifact(__file__))
    return classes, inputs


_edits = [(row['before'], row['after']) for row in R.PRODUCER_SOURCE_INVERSE['edits']]
_edits.append(("need(record['type_id']==len(ranges)and not record['own_instance_fields'],",
               "if record['own_instance_fields']:\n"
               "                append_named_fields(rows,arena,ranges,record,N);continue\n"
               "            need(record['type_id']==len(ranges)and not record['own_instance_fields'],"))
_project, PRODUCER_INVERSE = H.project(R.BASE.project_units, _edits,
                                       dict(append_named_fields=NAMED.append_named_fields))


def project_units(io, context, sources, batch_ref, *, progress=None):
    ns = view(io, batch_ref)
    old = context['namespace']
    classes, inputs = validate(io, context, sources, batch_ref, ns)

    def validated(actual_sources, actual_old, actual):
        require(actual_sources is sources and actual_old is old and actual is ns,
                'Only the fully replayed batch is eligible for projection')
        return classes, inputs

    run = E.B.clone(_project, validate_batch=validated)
    plans, model = run(sources, context['summary'], context['prefix'], old, ns, context['units'], progress=progress)
    model.update(original_Class_sha256=None, original_Classfiles=[g['Classfile'] for g in ns['batch_groups']],
                 independently_qualified_templates=len(classes), named_instance_fields_reconstructed=True,
                 batch_producer_Source_inverse=PRODUCER_INVERSE, all_Code_and_frames_qualified_per_Class=True,
                 actual_graph_installed=False, full_game_ready=False)
    model['Source_APIs'] += inputs
    return plans, model


def resolver(sources, namespace, *, read):
    spread = []
    for part in partition(namespace):
        group = part['group']
        if group['family'] == 'spread':
            proof = read(group['definition_source'])
            module, _, _ = FLOW.contract('spread')
            require(proof == module.qualify(sources, namespace['parent'], group['capture']),
                    'The complete array source must replay against the current target')
            spread.append(group)
    if spread:
        reader, inverse = H.project(ARRAY.resolver, [
            ("proof['parent_build']==namespace['parent']",
             "proof['target_build']==namespace['parent'] and proof['parent_build']!=namespace['parent']")], {})
        resolve, model = reader(sources, dict(namespace, batch_groups=spread), read=read)
        model['array_source_inverse'] = inverse
    else:
        def resolve(name):
            require(not name.startswith('['), 'Array identity requires a spread source')
            row = sources.lookup('bootstrap', name)
            require(row is not None, 'Unresolved original bootstrap class')
            return row['id']
        model = dict(verified=True, definition_sources=[], Source_APIs=[], array_Class_bindings={},
                     original_array_identity_retained=True, array_Object_alias=False, new_array_layout=False)
    model.update(source_families=namespace['source_families'], array_family_group_count=len(spread),
                 complete_batch_group_count=len(namespace['batch_groups']))
    model['Source_APIs'] += [F.A.artifact(__file__), F.A.artifact(ARRAY.__file__)]
    return resolve, model
