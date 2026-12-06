"""Preserve already qualified int-predicate field metadata in later batches.

Only the existing int-predicate rule gains an independent actual-Class replay.
The maintained layout checker still verifies every width, offset and declaration.
Old primitive and private-Z domains retain their original checks unchanged.
"""
from pathlib import Path
import importlib.util

ROOT=Path(__file__).resolve().parents[1]
def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
F=load('retained_predicate_original_contract','normal-lambda-int-predicate-cohort-source.py')
V=load('retained_predicate_independent_Class','verify-normal-lambda-exact-primitive-source.py')
U=load('retained_predicate_original_field_shapes','normal-lambda-primitive-runtime-source.py')
A=load('retained_predicate_actual_bytes','original-source-delta.py')

def retained_predicate(generated,declarations):
    plan=generated['contract']
    F.require(plan['rule']==F.RULE and F.domain(plan),'Only the published exact int-predicate prefix is admitted')
    F.require(generated['origin']['generated']['generator']==F.RULE,'Retained generator identity required')
    blob=A.checked(generated['class_file']).read_bytes();V.semantics(blob,plan,generated)
    raw=F.I.Source(blob)
    F.require(raw.fields==declarations,'Actual retained Class declarations required')
    expected=F.capture_layout(plan);fields=generated['layout']['fields']
    F.require(generated['layout']==dict(expected,fields=[dict(field,id=row['id'])for field,row in zip(expected['fields'],fields)])
        and len(fields)==len(expected['fields']),'Retained declared capture layout must be exact')
    return True

checked_layout,SOURCE_INVERSE=F.H.project(U.checked_layout,[
    ("contract['rule']=='normal-lambda-static-exact-primitive-v1'",
     "(contract['rule']=='normal-lambda-static-exact-primitive-v1' or retained_predicate(generated,declarations))")],
    dict(retained_predicate=retained_predicate))
