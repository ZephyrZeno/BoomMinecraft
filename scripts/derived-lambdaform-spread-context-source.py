"""Keep the first Context32 failure across emitted array/static call paths."""
from pathlib import Path
import importlib.util
ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
L=load('spread_Context_retained','derived-lambdaform-leaf-context-source.py')
H=load('spread_Context_Source_projection','normal-lambda-initializer-source.py')
project,SOURCE_INVERSE=H.project(L.project,[(r'derived_class_literal\d+|m\d+',r'derived_class_literal\d+|derived_basic_\d+_\d+|covariant_array|m\d+')],{})
