"""Retire a qualified constructor cohort, or prove an exact empty-cohort no-op.

An empty selection leaves the whole diagnostic bank unchanged. It does not
provide constructor Code, alter a Class state, or satisfy a missing callback.
Nonempty cohorts still use the maintained retirement writer and inverse.
"""
from pathlib import Path
import hashlib
import importlib.util


def load(name):
    spec = importlib.util.spec_from_file_location(
        'constructor_batch_' + name.replace('-', '_'), Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


OLD = load('original-constructor-pending-retirement-source')
CANONICAL = load('original-constructor-pending-append-source')
restore = OLD.restore


def retire(previous, model, supplied_methods):
    OLD.require(isinstance(model, dict) and model.get('verified') is True
                and model.get('diagnostic_only') is True
                and type(model.get('provided_Java_methods')) is int
                and model['provided_Java_methods'] == 0,
                'Qualified original diagnostic-only model required')
    OLD.require(isinstance(supplied_methods, (list, tuple)),
                'Explicit ordered constructor selection required')
    rows = model['rows']
    OLD.require(isinstance(rows, list) and previous == CANONICAL._canonical_pending(rows),
                'Complete canonical original constructor bank required')
    if supplied_methods:
        text, proof = OLD.retire(previous, model, supplied_methods)
        return text, dict(proof, empty_cohort_no_op=False)
    digest = hashlib.sha256(previous.encode('utf8')).hexdigest()
    proof = dict(verified=True, retired=[], edits=[], retained_constructor_stops=len(rows),
                 shared_helper_and_all_other_PROCs_exact=True, whole_Source_inverse=True,
                 provided_Java_methods=0, previous_Source_SHA256=digest,
                 new_Source_SHA256=digest, empty_cohort_no_op=True, Native_executed=False)
    OLD.require(restore(previous, proof) == previous, 'Exact empty-cohort inverse required')
    return previous, proof
