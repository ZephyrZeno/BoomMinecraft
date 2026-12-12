"""Bind Lookup static-reference and array-spread classes to the same image.

The original proof and signature of each method remain per family. Class
queries can share the absence of attributes after checking both raw classes.
"""
from pathlib import Path
import importlib.util
from types import SimpleNamespace


def load(name):
    spec = importlib.util.spec_from_file_location('lookup_coupling_'+name, Path(__file__).with_name(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


R = load('lookup-hidden-runtime-source')
BASE = load('generated-hidden-batch-coupling-source')
ARRAY = load('generated-spread-batch-coupling-source')
DIM = load('generated-hidden-batch-integration-source')
E, B, H, require = R.E, R.B, R.H, R.require
clone = B.CAP.B.clone
M, HDR, Q, FRAMES, ROOTS, CP = BASE.M, BASE.HDR, BASE.Q, BASE.FRAMES, BASE.ROOTS, BASE.CP
PROFILES = tuple(m.PROFILE for m, _, _ in B.FAMILIES)
OWNERS = dict(zip(PROFILES, R.OWNERS))


def view(io, batch):
    """Add only consumer references. Keep the original namespace artifact immutable."""
    ns = io.read(batch['namespace'])
    require(batch['verified'] and batch['source_only'] and ns['batch_only']
            and ns['definition_profile'] == R.PROFILE and ns['parent'] == batch['actual_parent']
            and ns['old_namespace'] == batch['actual_namespace'] and 'batch_groups' not in ns
            and len(batch['groups']) == len(PROFILES), 'Qualified two-template Lookup batch required')
    groups = []
    for ordinal, row in enumerate(batch['groups']):
        prep = io.read(row['preparation'])
        original = io.read(row['definition_source'])
        require(row['ordinal'] == ordinal and row['profile'] == PROFILES[ordinal]
                and original['schema'] == B.FAMILIES[ordinal][0].SCHEMA and original['verified']
                and original['target_build'] == prep['actual_parent'] == ns['parent']
                and original['capture'] == row['capture'] == prep['capture']
                and row['template'] == prep['template'] and row['definition_source'] == prep['definition_source'],
                'Every prepared group must retain its own capture and compilation target')
        groups.append(dict(row, local_namespace=prep['namespace'], Classfile=original['class_file'],
                           template_index=len(ns['templates'])-len(PROFILES)+ordinal))
    return dict(ns, batch_groups=groups)


def partition(namespace):
    """Require paired declaration ownership before any physical table write."""
    views = BASE.partition(namespace)
    require(namespace['definition_profile'] == R.PROFILE and len(views) == len(PROFILES),
            'Mixed Lookup families must be complete')
    for i, part in enumerate(views):
        group, index = part['group'], part['template_index']
        profile, key = PROFILES[i], B.FAMILIES[i][1]
        template = namespace['templates'][index]
        require(template['index'] == group['template_index'] == index
                and template['definition_profile'] == group['profile'] == profile
                and template[key] == group['definition_source'], 'Exact per-template source required')
        for slot in part['slots']:
            cid = slot['type_id']
            require(slot['definition_profile'] == profile and slot[key] == template[key]
                    and slot['runtime_class_name'] == OWNERS[profile].replace('/', '.')+'/0x'+format(cid, '016x')
                    and [m['name'] for m in slot['methods']] == [('invokeStatic', 'invoke')[i], '<clinit>'],
                    'Hidden class name, original entry and initializer must agree with the source')
    return views


def validate(io, context, sources, batch_ref, namespace):
    batch = io.read(batch_ref)
    require(namespace == view(io, batch), 'Consumer namespace differs from its complete original batch')
    groups = E.replay(io, context, sources, batch)
    classes, _ = R._classes(io, sources, batch, groups)
    inputs = [batch_ref, *batch['inputs']]
    for group, part in zip(groups, partition(namespace)):
        require(group['slots'] == part['slots'] and group['class_file'] == part['class_file'],
                'Independent reservations must exactly reproduce every consumer slot')
        inputs.extend(part['group'][k] for k in ('local_namespace', 'Classfile', 'definition_source', 'capture'))
    inputs += [io.artifact(m.__file__) for m in (BASE, ARRAY, DIM, E, B, R, R.NAMED)]
    inputs.append(io.artifact(__file__))
    for ref in inputs:
        io.checked(ref)
    return classes, inputs


def plan(previous, namespace, *args, **kwargs):
    partition(namespace)
    return DIM.plan(previous, namespace, *args, **kwargs)


project_members = clone(BASE.project_members, partition=partition)
append_constant_pool = clone(BASE.append_constant_pool, partition=partition)
project_roots = clone(BASE.project_roots, partition=partition)
_cohort, COHORT_INVERSE = H.project(BASE._query_cohort, [
    ("raw.name=='java/lang/invoke/LambdaForm$MH'", "raw.name==OWNERS[view['group']['profile']]"),
    ("g.get('definition_profile')=='lambdaform-mh-static-entry'",
     "g.get('definition_profile')==view['group']['profile']")],
    dict(partition=partition, OWNERS=OWNERS))
_queries = clone(BASE._queries, cohort=_cohort)
_query_units = clone(BASE._query_units, _project=_queries)
project_queries = clone(BASE.project_queries, partition=partition, _query_units=_query_units)

hidden_records, FRAME_INVERSE = H.project(FRAMES.hidden_records, [
    ("g.get('definition_profile')=='lambdaform-mh-static-entry'and raw.name=='java/lang/invoke/LambdaForm$MH'",
     "g.get('definition_profile') in OWNERS and raw.name==OWNERS[g['definition_profile']]")],
    dict(OWNERS=OWNERS))
_frames = clone(FRAMES.project, hidden_records=hidden_records)
project_frames = clone(BASE.project_frames, partition=partition, FRAMES=SimpleNamespace(project=_frames))


def resolver(sources, namespace, *, read):
    """Resolve the unique original Object[] without making it an Object alias."""
    _, spread = partition(namespace)
    group = spread['group']
    proof = read(group['definition_source'])
    require(proof == B.SPREAD.qualify(sources, namespace['parent'], group['capture'])
            and proof['target_build'] == namespace['parent'] and proof['parent_build'] != namespace['parent'],
            'The original diagnostic spread must replay against the actual target')
    resolve_array, inverse = H.project(ARRAY.resolver, [
        ("proof['parent_build']==namespace['parent']",
         "proof['parent_build']==observed and proof['target_build']==namespace['parent']")],
        dict(observed=proof['parent_build']))
    resolve, model = resolve_array(sources, dict(namespace, batch_groups=[group]), read=read)
    model.update(array_source_inverse=inverse, observed_build=proof['parent_build'],
                 complete_batch_group_count=2, array_family_group_count=1, source_families=list(PROFILES))
    model['Source_APIs'] += [B.STATIC.A.artifact(__file__), B.STATIC.A.artifact(ARRAY.__file__)]
    return resolve, model
