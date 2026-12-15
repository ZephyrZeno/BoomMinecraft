"""Bind reflection queries and Java stack frames to the same special DMH definition."""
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


def partition(namespace):
    views = BASE.partition(namespace)
    R.require(len(views) == 1 and namespace['source_families'] == ['special']
              and namespace['definition_profile'] == PROFILE, 'Expected a single special definition')
    view = views[0]
    group = view['group']
    template = namespace['templates'][view['template_index']]
    source = group['definition_source']
    R.require(group['family'] == 'special' and group['profile'] == template['definition_profile'] == PROFILE
              and template[R.SPECIAL_KEY] == source and group['Classfile'] == template['class_file']
              and all(slot[R.SPECIAL_KEY] == source and slot['definition_profile'] == PROFILE
                      and slot['class_file'] == template['class_file']
                      and [m['name'] for m in slot['methods']] == ['invokeSpecial', '<clinit>']
                      and slot['methods'][0]['descriptor'].endswith(')D') for slot in view['slots']),
              'Special metadata cannot borrow another class or initializer')
    return views


# The ordinary batch renderer checks absence of class-level attributes and
# derives frames from the original Code. Only the qualified owner changes.
_cohort, QUERY_INVERSE = R.T.H.project(BASE._query_cohort, [
    ("raw.name=='java/lang/invoke/LambdaForm$MH'", 'raw.name==OWNER'),
    ("g.get('definition_profile')=='lambdaform-mh-static-entry'", "g.get('definition_profile')==PROFILE")],
    dict(partition=partition, OWNER=OWNER, PROFILE=PROFILE))
_queries = R.clone(BASE._queries, cohort=_cohort)
_query_units = R.clone(BASE._query_units, _project=_queries)
project_queries = R.clone(BASE.project_queries, partition=partition, _query_units=_query_units)

_records, FRAME_INVERSE = R.T.H.project(BASE.FRAMES.hidden_records, [
    ("g.get('definition_profile')=='lambdaform-mh-static-entry'and raw.name=='java/lang/invoke/LambdaForm$MH'",
     "(g.get('definition_profile')==PROFILE and raw.name==OWNER)")],
    dict(OWNER=OWNER, PROFILE=PROFILE))
_frames = R.clone(BASE.FRAMES.project, hidden_records=_records)
project_frames = R.clone(BASE.project_frames, partition=partition, FRAMES=SimpleNamespace(project=_frames))
