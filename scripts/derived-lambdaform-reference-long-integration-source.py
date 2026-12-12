"""Couple original long MH source, metadata and raw MHSI vectors."""
from pathlib import Path
import importlib.util
import types

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT/'scripts'/filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def clone(function, **values):
    result = types.FunctionType(function.__code__, dict(function.__globals__, **values),
                                function.__name__, function.__defaults__, function.__closure__)
    result.__kwdefaults__ = function.__kwdefaults__
    return result


F = load('reference_long_image_contract', 'derived-lambdaform-reference-long-source.py')
T = load('reference_long_image_types', 'derived-lambdaform-reference-long-support-source.py')
BASE = load('reference_long_image_retained', 'derived-lambdaform-reference-typed-integration-source.py')
R, S, Q, H, require = BASE.R, BASE.S, BASE.Q, F.H, F.require
original = clone(BASE.original, F=F)
plan = clone(BASE.plan, original=original)
hidden_records = clone(BASE.hidden_records, original=original)
project_frames = clone(BASE.project_frames, hidden_records=hidden_records)
cohort = clone(BASE.cohort, original=original)
_queries = clone(BASE._queries, cohort=cohort)
_query_units = clone(BASE._query_units, _project=_queries)
_project_queries = clone(BASE.project_queries, F=F, T=T, _query_units=_query_units)
_review_sites = clone(BASE.review_sites, F=F, T=T, original=original)


def project_queries(namespace, current_units):
    plans, model = _project_queries(namespace, current_units)
    model['typed_reference_Source_inputs'] += [F.A.artifact(__file__), F.A.artifact(BASE.__file__)]
    return plans, model


def review_sites(shape, carrier, namespace, bspc, sorts, assembly):
    require(sorts[bspc['canonical_type_ids']['J']] == 7,
            'Actual canonical long sort must remain non-reference category2')
    return _review_sites(shape, carrier, namespace, bspc, sorts, assembly)
