"""Verify maximal defaults, superclass precedence and unmodified complete row projection."""
from pathlib import Path
import argparse,copy,importlib.util,json

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
M=load('inherited_dispatch_test_Source',ROOT/'scripts/normal-lambda-inherited-dispatch-source.py')
artifact=M.I.B.V.C.S.artifact


def run(args):
    inputs=[]
    def pin(ref):
        path=M.A.checked(ref)
        if ref not in inputs:inputs.append(ref)
        return path
    source_ref=artifact(args.source);source=json.loads(pin(source_ref).read_bytes());ns=json.loads(pin(source['namespace']).read_bytes());proof=json.loads(pin(source['normal_proof']).read_bytes());original=json.loads(pin(source['new_original_Source']).read_bytes());type_index=proof['original_runtime_type_index'];resolver=M.Resolution(proof,type_index,original);passed=[];rejected=[]
    def reject(name,action):
        try:action()
        except(ValueError,AssertionError):rejected.append(name);return
        raise AssertionError('Unexpected inherited selection: '+name)
    # A closed graph models abstract shadowing and ambiguous defaults independently.
    graph={0:dict(kind=1,ancestors=[]),1:dict(kind=2,ancestors=[]),2:dict(kind=2,ancestors=[1]),3:dict(kind=2,ancestors=[1]),4:dict(kind=2,ancestors=[1,2,3])}
    def method(uid,holder,access=1):return dict(UID=uid,holder=holder,name='value',descriptor='()Ljava/lang/Object;',access=access)
    parent,child,right=method(10,1),method(11,2),method(12,3)
    for name,rows,ancestors,expected in[
        ('inherited_parent',[parent],[1,2],10),('child_overrides_parent',[parent,child],[1,2],11),
        ('diamond_single_shared_parent',[parent],[1,2,3,4],10),('Object_superclass_precedes_default',[method(9,0),parent,child],[0,1,2],9),
        ('private_static_not_inherited',[parent,method(11,2,2),method(12,3,8)],[1,2,3],10),
    ]:
        result,_=M.choose(0,ancestors,('value','()Ljava/lang/Object;'),{row['UID']:row for row in rows},graph);assert result['UID']==expected;passed.append(name)
    reject('abstract_child_shadows_parent_default',lambda:M.choose(0,[1,2],('value','()Ljava/lang/Object;'),{10:parent,11:method(11,2,0x401)},graph))
    reject('two_unrelated_concrete_maxima',lambda:M.choose(0,[1,2,3,4],('value','()Ljava/lang/Object;'),{10:parent,11:child,12:right},graph))
    reject('no_concrete_method',lambda:M.choose(0,[1],('value','()Ljava/lang/Object;'),{10:method(10,1,0x401)},graph))
    actual=[];overridden=[]
    for g in ns['new_normal_additions']:
        ancestors=set(g['type']['ancestors']);sam=g['methods'][2];declarations={uid:row for uid,row in resolver.methods.items()if row['holder']in ancestors}
        for uid,decl in declarations.items():
            if (decl['name'],decl['descriptor'])==(sam['name'],sam['descriptor'])or decl['name'].startswith('<')or decl['access']&(8|2|0x400):continue
            target=resolver.target(g,decl,declarations);fact=resolver.cases[-1];assert target==fact['selected_target']['UID']and fact['normal_entry_not_body']and not fact['owner_initialization_requested'];actual.append(fact)
            if decl['holder']not in(g['object_constructor']['class_id'],g['contract']['interface']['class_id']):overridden.append(fact)
    assert overridden;passed.append('every_actual_concrete_inherited_declaration_resolved_from_original_Class_and_type_index')
    case=overridden[0];g=next(row for row in ns['new_normal_additions']if row['type_id']==case['type_id']);decl=resolver.methods[case['resolved_UID']];declarations={uid:row for uid,row in resolver.methods.items()if row['holder']in set(g['type']['ancestors'])}
    changed=copy.deepcopy(g);changed['type']['ancestors']=changed['type']['ancestors']+[999999]
    reject('forged_extra_interface_ancestor',lambda:resolver.target(changed,decl,declarations))
    changed=copy.deepcopy(declarations);changed[decl['UID']]['access']^=16
    reject('projector_declaration_flags_changed',lambda:resolver.target(g,decl,changed))
    for value in resolver.inputs:pin(value)
    for path in(__file__,M.__file__,M.I.__file__,M.I.B.__file__,M.FRAMES.__file__):pin(artifact(path))
    for ref in inputs:M.A.checked(ref)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    receipt=dict(verified=True,passed=passed,rejected=rejected,actual_resolution_cases=actual,extended_inherited_cases=overridden,normal_record_count=len(ns['new_normal_additions']),complete_original_receiver_algorithm_inverse=M.RESOLUTION_INVERSE,indexed_complete_algorithm_inverse=M.INDEX_INVERSE,source=source_ref,inputs=inputs,inputs_before_after_equal=True,Source_only=True,Java_or_native_default_execution_proven=False,original_game_executed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,groups=len(passed),refusals=len(rejected),actual_cases=len(actual),extended_cases=len(overridden),receipt=artifact(path))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('source','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
