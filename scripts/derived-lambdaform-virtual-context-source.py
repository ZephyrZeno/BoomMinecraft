"""Protect pending-only failures of the actual emitted virtual-key wrapper."""
import importlib.util
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
L=load('virtual_Context_existing_pass','derived-lambdaform-leaf-context-source.py')
H=load('virtual_Context_source_projection','normal-lambda-initializer-source.py')
project,SOURCE_INVERSE=H.project(L.project,[
    (r'derived_class_literal\d+|m\d+',r'derived_class_literal\d+|derived_virtual_\d+_\d+|m\d+')],{})
