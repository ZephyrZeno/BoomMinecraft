"""Append an exact-int LF while preserving every retained game/runtime method.

The common producer reconstructs complete old metadata and emits append-only
Class/Type/member/static metadata. It installs neither Code nor a running image.
"""
from pathlib import Path
import importlib.util

ROOT = Path(__file__).resolve().parents[1]


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


F = load('int_reference_runtime_contract', 'derived-reference-lambdaform-int-source.py')
D = load('int_reference_runtime_previous', 'derived-hidden-after-named-runtime-source.py')
_project, CONTRACT_SOURCE_INVERSE = F.H.project(D.project_units, [
    ("F=load('derived-lambdaform-reference-projection-source')", "F=load('derived-reference-lambdaform-int-source')"),
], {})


def project_units(*args, **kwargs):
    plans, model = _project(*args, **kwargs)
    model.update(reference_int_contract=True, int_result_is_GC_reference=False,
                 contract_source_inverse=CONTRACT_SOURCE_INVERSE)
    model['Source_APIs'] += [F.A.artifact(__file__), F.A.artifact(D.__file__)]
    return plans, model
