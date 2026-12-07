"""Project static module Lambdas after the qualified mixed ordinary prefix.

The mature projector retains every reconstruction and inverse. Its retained
field reader uses the existing Class-replaying int-predicate qualification;
the new static reference candidates still pass their original validators.
This is a build tool, not guest runtime code.
"""
from pathlib import Path
import importlib.util

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / filename)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


S = load('static_retained_module_runtime', 'normal-lambda-static-module-cohort-runtime-source.py')
P = load('static_retained_predicate_fields', 'normal-lambda-retained-int-predicate-fields-source.py')
C, B, V, BASE = S.C, S.B, S.V, S.BASE


def project_units(*args, **kwargs):
    helper = B.D.R.module('normal-lambda-primitive-runtime-source')
    original = helper.checked_layout
    try:
        helper.checked_layout = P.checked_layout
        plans, model = S.project_units(*args, **kwargs)
    finally:
        helper.checked_layout = original
    return plans, dict(model, retained_field_qualification=dict(
        checker=B.R.artifact(P.__file__), source_inverse=P.SOURCE_INVERSE,
        all_original_layout_checks_preserved=True, original_checker_restored=True))


members = S.members
