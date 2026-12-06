"""Require original predicate Code, eligible Class states and real clinit callers."""
from pathlib import Path
import argparse
import importlib.util
import json

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
BASE=load('reference_predicate_preserved_binding_tests',ROOT/'tests/normal_lambda_int_predicate_binding_source.py')
ASM=load('reference_predicate_binding_backend',ROOT/'scripts/normal-lambda-reference-predicate-assembly.py')
F=ASM.F
extra="""        g,=[g for g in records if g['contract']['host']['class_id']==22251 and g['contract']['constant']==179]
        plan=g['contract'];clinit=plan['source_instruction'];assert clinit['name']=='<clinit>'
        F.selected_callers(sources,plan,selection)
        for label,change in[
            ('changed clinit Code digest',lambda row:row['initializer'].update(code_sha256='0'*64)),
            ('wrong clinit UID',lambda row:row['initializer'].update(method=row['initializer']['method']+1)),
            ('clinit Code unavailable',lambda row:row['initializer'].update(assembly_emitted=False))]:
            classes=[__import__('copy').deepcopy(row)if row['class_id']==22251 else row for row in selection['selected_classes']]
            row,=[row for row in classes if row['class_id']==22251];change(row)
            changed=dict(selection,selected_classes=classes)
            reject(label,lambda:F.selected_callers(sources,plan,changed))
        functions=dict(selection['selected_function_sha256']);del functions['boom_batch_initialize_22251']
        changed=dict(selection,selected_function_sha256=functions)
        reject('clinit normal initialization wrapper unavailable',lambda:F.selected_callers(sources,plan,changed))
    inputs=[source_ref,source['namespace']"""
run,INVERSE=F.H.project(BASE.run,[
    ("    inputs=[source_ref,source['namespace']",extra),
    ("normal_entry_and_original_Code_required=True,","normal_entry_and_original_Code_required=True,complete_preserved_test_inverse=INVERSE,"),
    ("A.artifact(__file__)","A.artifact(__file__),A.artifact(CURRENT_FILE),A.artifact(F.H.__file__)")],
    dict(ASM=ASM,F=F,CURRENT_FILE=__file__))
run=F.clone(run,INVERSE=INVERSE)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('source','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
