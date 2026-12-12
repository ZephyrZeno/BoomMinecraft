"""Retain exact original declarations and raw typed MH-site image checks.

Only the qualification/type-source globals select the separately checked
spread family. The complete declaration and MHSI validation code is unchanged.
"""
from pathlib import Path
import importlib.util,types
ROOT=Path(__file__).resolve().parents[1]

def load(name,file):
    s=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file)
    m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m

F=load('spread_image_original_Source','derived-lambdaform-spread-source.py')
T=load('spread_image_types','derived-lambdaform-spread-support-source.py')
BASE=load('spread_image_retained_validation','derived-lambdaform-reference-typed-integration-source.py')
H,require=F.H,F.require
original=types.FunctionType(BASE.original.__code__,dict(BASE.original.__globals__,F=F),BASE.original.__name__)
review_sites=types.FunctionType(BASE.review_sites.__code__,dict(BASE.review_sites.__globals__,F=F,T=T,original=original),BASE.review_sites.__name__)
SOURCE_INPUTS=[F.A.artifact(m.__file__) for m in (F,T,BASE,BASE.BASE)]
