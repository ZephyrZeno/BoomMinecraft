"""Protect Context and pending failures at the new static-key raw wrapper."""
import importlib.util
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
L=load('static_init_Context_original','derived-lambdaform-leaf-context-source.py')
H=load('static_init_Context_projection','normal-lambda-initializer-source.py')
project,SOURCE_INVERSE=H.project(L.project,[
    (r'derived_class_literal\d+|m\d+',r'derived_class_literal\d+|derived_static_init_\d+_\d+|m\d+')],{})
