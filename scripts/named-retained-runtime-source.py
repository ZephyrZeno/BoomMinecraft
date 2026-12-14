"""Append a named class after retained predicates with integer captures.

Use a private producer for each request. A retained field must be validated
by its original layout reader before it can contribute to the new prefix.
"""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


def _module(name):
    path = Path(__file__).with_name(name + '.py')
    spec = spec_from_file_location('named_retained_' + name, path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CAPTURE = _module('normal-lambda-int-capture-runtime-source')
NAMED = CAPTURE.NAMED


def _load(name):
    if name == 'normal-lambda-retained-int-predicate-fields-source':
        return CAPTURE
    return NAMED.load(name)


def project_units(summary, prefix, old, namespace, emission, members, current_units, **options):
    project = CAPTURE.clone(NAMED.project_units, load=_load)
    plans, model, support = project(summary, prefix, old, namespace, emission, members,
                                    current_units, **options)
    model['retained_int_capture_predicates'] = [
        row['type_id'] for row in old['all_normal_additions']
        if row['contract']['rule'] == CAPTURE.F.RULE
    ]
    model['Source_APIs'].extend(CAPTURE.OLD.A.artifact(module.__file__)
                                for module in (NAMED, CAPTURE.OLD, CAPTURE.F))
    return plans, model, support
