"""Bind reflection queries and Java stack frames to a qualified method handle."""
import importlib.util
from pathlib import Path
from types import SimpleNamespace


spec = importlib.util.spec_from_file_location('special_metadata_runtime',
                                               Path(__file__).with_name('lookup-field-flow-runtime-source.py'))
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)
BASE = R.R.FLOW.BASE
PROFILE = R.F.ROUTE.SPECIAL.PROFILE
OWNER = 'java/lang/invoke/LambdaForm$DMH'


def _signature(family, descriptor):
    if family == 'special':
        return R.F.ROUTE.SPECIAL.wide_signature(descriptor)
    if family == 'interface':
        source = R.INTERFACE
        params, result = source.C.P.signature(descriptor)
        return (2 <= len(params) <= 32 and params[:2] == [source.OBJECT, source.OBJECT]
                and all(t in source.TYPES for t in params) and result in source.RETURNS)
    return R.F.typed_signature(family, descriptor)


def _partition(namespace, family, profile, key, entry_name):
    views = BASE.partition(namespace)
    R.require(len(views) == 1 and namespace['source_families'] == [family]
              and namespace['definition_profile'] == profile, 'Expected a single matching definition')
    view = views[0]
    group = view['group']
    template = namespace['templates'][view['template_index']]
    source = group['definition_source']
    R.require(group['family'] == family and group['profile'] == template['definition_profile'] == profile
              and template[key] == source and group['Classfile'] == template['class_file']
              and all(slot[key] == source and slot['definition_profile'] == profile
                      and slot['class_file'] == template['class_file']
                      and [m['name'] for m in slot['methods']] == [entry_name, '<clinit>']
                      and _signature(family, slot['methods'][0]['descriptor']) for slot in view['slots']),
              'Method handle metadata cannot borrow another class or initializer')
    return views


def partition(namespace):
    return _partition(namespace, 'special', PROFILE, R.SPECIAL_KEY, 'invokeSpecial')


def interface_partition(namespace):
    return _partition(namespace, 'interface', R.INTERFACE.PROFILE, R.INTERFACE_KEY, 'invokeInterface')


def _typed_partition(namespace, family):
    R.require(namespace['slots'], 'Expected a typed method handle definition')
    name = namespace['slots'][0]['methods'][0]['name']
    R.require(name and not name.startswith('<'), 'Expected a static method handle entry')
    reader, key = R.FAMILY_SOURCES[family]
    return _partition(namespace, family, reader.PROFILE, key, name)


def bound_partition(namespace):
    return _typed_partition(namespace, 'bound_double')


def bound_long_partition(namespace):
    return _typed_partition(namespace, 'bound_long')


def reference_partition(namespace):
    return _typed_partition(namespace, 'reference_double')


def long_partition(namespace):
    return _typed_partition(namespace, 'long')


def typed_partition(namespace):
    return _typed_partition(namespace, 'typed')


def _renderers(partition, owner, profile):
    # Keep the original attribute and frame checks local to each bootstrap class.
    cohort, query_inverse = R.T.H.project(BASE._query_cohort, [
        ("raw.name=='java/lang/invoke/LambdaForm$MH'", 'raw.name==OWNER'),
        ("g.get('definition_profile')=='lambdaform-mh-static-entry'", "g.get('definition_profile')==PROFILE")],
        dict(partition=partition, OWNER=owner, PROFILE=profile))
    queries = R.clone(BASE._queries, cohort=cohort)
    query_units = R.clone(BASE._query_units, _project=queries)
    project_queries = R.clone(BASE.project_queries, partition=partition, _query_units=query_units)

    records, frame_inverse = R.T.H.project(BASE.FRAMES.hidden_records, [
        ("g.get('definition_profile')=='lambdaform-mh-static-entry'and raw.name=='java/lang/invoke/LambdaForm$MH'",
         "(g.get('definition_profile')==PROFILE and raw.name==OWNER)")],
        dict(OWNER=owner, PROFILE=profile))
    frames = R.clone(BASE.FRAMES.project, hidden_records=records)
    project_frames = R.clone(BASE.project_frames, partition=partition, FRAMES=SimpleNamespace(project=frames))
    return project_queries, project_frames, query_inverse, frame_inverse


project_queries, project_frames, QUERY_INVERSE, FRAME_INVERSE = _renderers(partition, OWNER, PROFILE)
interface_queries, interface_frames, INTERFACE_QUERY_INVERSE, INTERFACE_FRAME_INVERSE = _renderers(
    interface_partition, OWNER, R.INTERFACE.PROFILE)
bound_queries, bound_frames, BOUND_QUERY_INVERSE, BOUND_FRAME_INVERSE = _renderers(
    bound_partition, R.F.ROUTE.BOUND.BOUND, R.F.ROUTE.BOUND.PROFILE)
bound_long_queries, bound_long_frames, LONG_QUERY_INVERSE, LONG_FRAME_INVERSE = _renderers(
    bound_long_partition, R.F.ROUTE.BOUND.BOUND, R.F.ROUTE.BOUND.PROFILE)
reference_queries, reference_frames, REFERENCE_QUERY_INVERSE, REFERENCE_FRAME_INVERSE = _renderers(
    reference_partition, R.F.ROUTE.TYPED.OWNER, R.F.ROUTE.TYPED.PROFILE)
long_queries, long_frames, MH_LONG_QUERY_INVERSE, MH_LONG_FRAME_INVERSE = _renderers(
    long_partition, R.F.ROUTE.TYPED.OWNER, R.F.ROUTE.F.PROFILE)
typed_queries, typed_frames, TYPED_QUERY_INVERSE, TYPED_FRAME_INVERSE = _renderers(
    typed_partition, R.F.ROUTE.TYPED.OWNER, R.F.ROUTE.TYPED.PROFILE)
