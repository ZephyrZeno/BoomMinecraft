"""Replay one named-holder MH append without changing previous field layouts."""
from pathlib import Path
import importlib.util


def load(name):
    spec = importlib.util.spec_from_file_location('named_runtime_'+name, Path(__file__).with_name(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SUPPORT = load('lookup-species-long-support-source')
BASE = load('derived-hidden-after-named-runtime-source')
NAMED = load('named-generated-class-runtime-source')
IMAGE = load('derived-lambdaform-reference-long-integration-source')
M, F, B = SUPPORT.M, SUPPORT.F, SUPPORT.B
require = F.require

# Retain the single-template writer. A previously installed generated class
# may also own instance fields, which require their existing address maps.
_project, RUNTIME_INVERSE = F.H.project(BASE.project_units, [
    ("need(record['type_id']==len(ranges)and not record['own_instance_fields'],",
     "if record['own_instance_fields']:\n"
     "                append_named_fields(rows,arena,ranges,record,N);continue\n"
     "            need(record['type_id']==len(ranges)and not record['own_instance_fields'],")],
    dict(append_named_fields=NAMED.append_named_fields))

_api = B.shadow(F, SCHEMA=M.SCHEMA, entry_shape=M.entry_shape)
original = B.clone(IMAGE.original, F=_api)
plan = B.clone(IMAGE.plan, original=original)
hidden_records = B.clone(IMAGE.hidden_records, original=original)
project_frames = B.clone(IMAGE.project_frames, hidden_records=hidden_records)
cohort = B.clone(IMAGE.cohort, original=original)
_queries = B.clone(IMAGE._queries, cohort=cohort)
_query_units = B.clone(IMAGE._query_units, _project=_queries)
_project_queries = B.clone(IMAGE._project_queries, F=_api, _query_units=_query_units)
project_queries = B.clone(IMAGE.project_queries, _project_queries=_project_queries, __file__=__file__)
_review_sites = B.clone(IMAGE._review_sites, original=original)
review_sites = B.clone(IMAGE.review_sites, _review_sites=_review_sites)


def project_units(io, context, sources, prep_ref, *, progress=None):
    prep = io.read(prep_ref)
    ns, old = io.read(prep['namespace']), context['namespace']
    proof, raw = original(ns)
    binding = ns['native_capacity_binding']
    require(prep['verified'] and prep['target_build'] == ns['parent'] == context['actual_parent_ref']
            and prep['definition_source'] == ns['definition_source'] and prep['capture'] == ns['capture']
            and prep['compiler_receipt'] == context['current_compiler'] and prep['analyze_exit_code'] == 0
            and ns['old_namespace'] == context['namespace_ref'] and proof['target_build'] == ns['parent']
            and prep['observed_build'] == proof['parent_build'] != ns['parent']
            and proof['named_holder_origin'] == ns['named_holder_origin']
            and binding == prep['native_capacity_binding'] and binding['actual_build'] == ns['parent']
            and binding['actual_PE'] == context['current_PE'] and binding['namespace'] == ns['old_namespace']
            and binding['installed_templates'] == len(old['templates']) < len(ns['templates']) <= binding['template_limit']
            and binding['installed_slots'] == len(old['all_slots']) < len(ns['all_slots']) <= binding['slot_limit'],
            'Exact compiler, target, ingress, native capacity and source declaration required')

    def replay(src, parent, capture):
        return M.qualify(src, parent, capture, ns['named_holder_origin'])

    def producer_load(name):
        if name == 'derived-lambdaform-reference-projection-source':
            return B.shadow(_api, qualify=replay)
        return BASE.load(name)

    project = B.clone(_project, load=producer_load)
    plans, model = project(sources, context['summary'], context['prefix'], old, ns,
                           context['units'], progress=progress)
    model.update(original_Class_sha256=proof['class_file']['digest']['sha256'],
                 original_Classfiles=[proof['class_file']], named_instance_fields_reconstructed=True,
                 native_capacity_binding=binding, independent_templates=1, runtime_Source_inverse=RUNTIME_INVERSE,
                 all_Code_and_frames_qualified_per_Class=True, full_game_ready=False)
    model['Source_APIs'] += [io.artifact(m.__file__) for m in (BASE, NAMED, IMAGE, M, SUPPORT)]
    model['Source_APIs'] += [io.artifact(__file__), prep_ref, *prep['inputs']]
    return plans, model
