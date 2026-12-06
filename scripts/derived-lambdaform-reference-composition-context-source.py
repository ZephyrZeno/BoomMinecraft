"""Preserve pending exceptions across both source-bound reference call thunks."""
from pathlib import Path
import importlib.util
ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
L=load('reference_composition_retained_Context','derived-lambdaform-leaf-context-source.py')
H=load('reference_composition_Context_projection','normal-lambda-initializer-source.py')
project,SOURCE_INVERSE=H.project(L.project,[
    (r'derived_class_literal\d+|m\d+',r'derived_class_literal\d+|derived_basic_\d+_\d+|m\d+')],{})
