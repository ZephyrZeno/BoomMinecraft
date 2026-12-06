"""Require selected original Code, normal entries, and static initialization."""
from pathlib import Path
import argparse
import importlib.util
import json

ROOT=Path(__file__).resolve().parents[1]

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value

ASM=load('predicate_binding_tests_backend',ROOT/'scripts/normal-lambda-int-predicate-cohort-assembly.py')
A=load('predicate_binding_tests_IO',ROOT/'scripts/original-source-delta.py')

def run(args):
    source_ref=A.artifact(args.source)
    source=json.loads(A.checked(source_ref).read_bytes())
    ns=json.loads(A.checked(source['namespace']).read_bytes())
    prefix=json.loads(A.checked(ns['base_prefix']).read_bytes())
    selection=json.loads(A.checked(source['new_original_Source']).read_bytes())
    available=set(selection['selected_function_sha256'])
    records=ns['new_normal_additions'];assert records
    routes=[];rejected=[]
    def reject(label,action):
        try:action()
        except(ValueError,AssertionError):rejected.append(label);return
        raise AssertionError('Accepted '+label)
    with ASM.F.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=ASM.F.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']))
        for g in records:
            route=ASM.binding(sources,g['contract'],selection,available)
            assert route['owner_initialization_required']and not route['declared_Java_body_bypass']
            routes.append(dict(type_id=g['type_id'],route=route))
        g=records[0];plan=g['contract'];member=plan['implementation_member']
        uid=str(member['method']);entry='boom_m'+uid
        changed=dict(selection,selected_methods=dict(selection['selected_methods']))
        del changed['selected_methods'][uid]
        reject('unselected original target',lambda:ASM.binding(sources,plan,changed,available))
        for key in('code_sha256','source_sha256'):
            methods=dict(selection['selected_methods'])
            methods[uid]=dict(methods[uid],**{key:'0'*64})
            changed=dict(selection,selected_methods=methods)
            reject('changed selected '+key,lambda:ASM.binding(sources,plan,changed,available))
        for label in(entry,entry+'_body'):
            reject('unavailable '+label,lambda label=label:ASM.binding(sources,plan,selection,available-{label}))
            functions=dict(selection['selected_function_sha256']);del functions[label]
            changed=dict(selection,selected_function_sha256=functions)
            reject('unselected function '+label,lambda:ASM.binding(sources,plan,changed,available))
        for key,value in(('diagnostic',45057),('source_sha256','0'*64)):
            classes=[dict(row,**{key:value})if row['class_id']==member['class_id']else row for row in selection['selected_classes']]
            changed=dict(selection,selected_classes=classes)
            reject('ineligible declaring Class '+key,lambda:ASM.binding(sources,plan,changed,available))
        changed=dict(selection,selected_classes=[row for row in selection['selected_classes']if row['class_id']!=member['class_id']])
        reject('missing original declaring Class state',lambda:ASM.binding(sources,plan,changed,available))
        object_entry='boom_m'+str(g['object_constructor']['method'])
        for label in(object_entry,object_entry+'_body'):
            reject('unavailable Object constructor '+label,lambda label=label:ASM.body(g,sources,selection=selection,available_symbols=available-{label}))
    inputs=[source_ref,source['namespace'],ns['base_prefix'],source['new_original_Source'],*source['inputs']]
    inputs +=[A.artifact(module.__file__)for module in(ASM,ASM.F,ASM.R,ASM.PENDING,ASM.BASE,A)]+[A.artifact(__file__)]
    for ref in inputs:A.checked(ref)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    receipt=dict(verified=True,source=source_ref,routes=routes,rejected=rejected,inputs=inputs,
        inputs_before_after_equal=True,normal_entry_and_original_Code_required=True,
        original_static_initialization_required=True,original_Java_executed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,routes=len(routes),refusals=len(rejected),receipt=A.artifact(path))),flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('source','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
