"""Replay hidden-class metadata after predicates with a captured int.

Use the validator which emitted the existing capture layout. Keep the
original projection local to this batch so callers sharing the source
reader cannot inherit another batch's eligibility rules.
"""
import importlib.util
from pathlib import Path


def _load(name):
    path = Path(__file__).with_name(name + '.py')
    spec = importlib.util.spec_from_file_location('flow_capture_' + name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


FLOW = _load('lookup-flow-runtime-source')
CAPTURE = _load('normal-lambda-int-capture-runtime-source')
F = FLOW.F
clone = FLOW.E.B.clone


def _checker(name):
    if name == 'normal-lambda-retained-int-predicate-fields-source':
        return CAPTURE
    return FLOW.R.BASE.load(name)


_project = clone(FLOW._project, load=_checker)
_run = clone(FLOW.project_units, _project=_project)


def project_units(io, context, sources, batch_ref, *, progress=None):
    plans, model = _run(io, context, sources, batch_ref, progress=progress)
    retained = context['namespace']['all_normal_additions']
    ids = [r['type_id'] for r in retained if r['contract']['rule'] == CAPTURE.F.RULE]
    model['retained_int_capture_predicates'] = ids
    model['Source_APIs'].extend(io.artifact(m.__file__) for m in
                                (CAPTURE, CAPTURE.OLD, CAPTURE.F, FLOW))
    model['Source_APIs'].append(io.artifact(__file__))
    return plans, model
