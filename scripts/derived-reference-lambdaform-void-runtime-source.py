"""Append original void compositions while preserving the full retained graph."""
from pathlib import Path
import importlib.util

ROOT = Path(__file__).resolve().parents[1]


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


F = load('void_reference_runtime_contract', 'derived-reference-lambdaform-void-source.py')
D = load('void_reference_runtime_previous', 'derived-hidden-after-named-runtime-source.py')
_project, CONTRACT_SOURCE_INVERSE = F.H.project(D.project_units, [
    ("F=load('derived-lambdaform-reference-projection-source')", "F=load('derived-reference-lambdaform-void-source')"),
], {})


def project_units(*args, **kwargs):
    plans, model = _project(*args, **kwargs)
    model.update(reference_void_contract=True, contract_source_inverse=CONTRACT_SOURCE_INVERSE)
    model['Source_APIs'] += [F.A.artifact(__file__), F.A.artifact(D.__file__)]
    return plans, model
