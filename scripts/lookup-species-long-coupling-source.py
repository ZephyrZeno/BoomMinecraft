"""Resolve original CP Class constants for a hidden form using a named Species."""
from pathlib import Path
import importlib.util


def load(name):
    spec = importlib.util.spec_from_file_location('species_coupling_'+name, Path(__file__).with_name(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


R = load('lookup-species-long-runtime-source')
BASE = load('generated-hidden-batch-coupling-source')
DIM = load('generated-hidden-batch-integration-source')
F, SOURCE, require = R.F, R.M, R.require
M, HDR, Q, FRAMES, ROOTS, CP = BASE.M, BASE.HDR, BASE.Q, BASE.FRAMES, BASE.ROOTS, BASE.CP
partition, plan = BASE.partition, DIM.plan
project_queries, project_frames, project_members = BASE.project_queries, BASE.project_frames, BASE.project_members
project_roots, append_constant_pool = BASE.project_roots, BASE.append_constant_pool


def view(io, prep_ref):
    """Use the existing batch consumers without editing the single-template reservation."""
    prep = io.read(prep_ref)
    ns = io.read(prep['namespace'])
    proof, raw = R.original(ns)
    require(prep['verified'] and prep['definition_source'] == ns['definition_source']
            and prep['capture'] == proof['capture'] == ns['capture']
            and proof['target_build'] == ns['parent'] == prep['actual_parent']
            and proof['class_file'] == ns['class_file'] and proof['schema'] == SOURCE.SCHEMA
            and ns['definition_profile'] == F.PROFILE and raw.name == 'java/lang/invoke/LambdaForm$MH',
            'Single original hidden MH template required')
    group = dict(ordinal=0, profile=F.PROFILE, template_index=len(ns['templates'])-1,
                 preparation=prep_ref, local_namespace=prep['namespace'], namespace=prep['namespace'],
                 Classfile=ns['class_file'], capture=ns['capture'], definition_source=ns['definition_source'],
                 template=prep['template'])
    result = {k: v for k, v in ns.items() if k not in ('class_file', 'capture', 'definition_source')}
    result.update(batch_groups=[group], batch_only=True, actual_parent_namespace_unchanged=True)
    part, = partition(result)
    require(part['slots'] == ns['slots'] and part['template_index'] == group['template_index'],
            'Single consumer view must retain every slot')
    return result


def validate(io, context, sources, prep_ref, namespace):
    require(namespace == view(io, prep_ref) and context['actual_parent_ref'] == namespace['parent']
            and namespace['old_namespace'] == context['namespace_ref'],
            'Consumer reservation must remain tied to the selected clean image')
    group, = namespace['batch_groups']
    proof = io.read(group['definition_source'])
    require(proof == SOURCE.qualify(sources, namespace['parent'], group['capture'],
                                    namespace['named_holder_origin']), 'Original Species source replay differs')
    ref = group['Classfile']
    blob = io.checked(ref).read_bytes()
    raw = F.C.I.Source(blob)
    owner, frames = F.F.original_methods(blob)
    require(raw.name == owner and len(frames) == 2, 'Complete original hidden Class required')
    inputs = [prep_ref, group['namespace'], group['definition_source'], group['capture'], ref]
    inputs.extend(io.artifact(m.__file__) for m in (BASE, DIM, R, SOURCE, F))
    inputs.append(io.artifact(__file__))
    return {ref['digest']['sha256']: (blob, raw, frames)}, inputs


def resolve_class(sources, name, holder, limit):
    row = sources.lookup('bootstrap', name)
    if name == SOURCE.HOLDER:
        require(row is None and holder['name'] == name and holder['origin']['loader'] == 'bootstrap'
                and holder['origin']['generated'] and holder['origin']['sha256'] == holder['class_file']['digest']['sha256'],
                'Unique generated bootstrap holder required')
        row = holder
    else:
        require(row is not None and row['name'] == name and row['origin']['loader'] == 'bootstrap'
                and not row['origin'].get('generated'), 'Expected an original bootstrap Class')
    require(type(row['id']) is int and 0 <= row['id'] < limit, 'Class must predate the hidden append')
    return row['id']


def resolver(sources, namespace, *, read):
    part, = partition(namespace)
    group = part['group']
    proof = read(group['definition_source'])
    require(proof == SOURCE.qualify(sources, namespace['parent'], group['capture'],
                                    namespace['named_holder_origin']), 'Unverified named constant-pool holder')
    holder = proof['original_field_holder']
    named, = [record for record in namespace['all_named_additions'] if record['raw_class_name'] == SOURCE.HOLDER]
    require(named['type_id'] == holder['id'] and named['class_file'] == holder['class_file']
            and named['source_sha256'] == holder['origin']['sha256'],
            'The retained named class and qualified field holder must be identical')

    def resolve(name):
        return resolve_class(sources, name, holder, namespace['old_type_capacity'])

    require(resolve(SOURCE.HOLDER) == holder['id'], 'Named class is not uniquely resolvable')
    return resolve, dict(generated_bootstrap_holder=holder, definition_sources=[group['definition_source']],
                         Source_APIs=[F.A.artifact(__file__), F.A.artifact(SOURCE.__file__)])
