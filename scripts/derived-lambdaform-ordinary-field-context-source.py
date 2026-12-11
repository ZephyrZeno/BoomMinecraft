"""Retain first failure across original field-LF static/native virtual calls."""
from pathlib import Path
import importlib.util

ROOT = Path(__file__).resolve().parents[1]


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


L = load('ordinary_field_existing_context', 'derived-lambdaform-leaf-context-source.py')
H = load('ordinary_field_context_projection', 'normal-lambda-initializer-source.py')
project, SOURCE_INVERSE = H.project(L.project, [
    (r'derived_class_literal\d+|m\d+', r'class_ensure32|derived_class_literal\d+|derived_virtual_\d+_\d+|m\d+')
], {})
