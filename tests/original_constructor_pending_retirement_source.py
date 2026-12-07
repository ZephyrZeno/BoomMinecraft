"""Verify retirement against real supplied Code and every retained stop's Source."""
from pathlib import Path
import argparse,copy,importlib.util,json,re
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
F=load('pending_retirement_test_API',ROOT/'scripts/original-constructor-pending-retirement-source.py')
A=load('pending_retirement_test_pins',ROOT/'scripts/original-source-delta.py')
def run(args):
    receipt_ref=A.artifact(args.retirement);receipt=json.loads(A.checked(receipt_ref).read_bytes());assert receipt['verified']and receipt['whole_Source_inverse']
    old_ref=receipt['previous']['assembly'];old=A.checked(old_ref).read_text(encoding='utf8');candidate=A.checked(receipt['assembly']).read_text(encoding='utf8')
    model=json.loads(A.checked(receipt['previous_model']).read_bytes());proof=json.loads(A.checked(receipt['model']).read_bytes())
    code=json.loads(A.checked(receipt['original_Code_machine']).read_bytes());unit,=code['units'];supplied=[name for name in unit['exports']if re.fullmatch(r'boom_m\d+',name)]
    actual,again=F.retire(old,model,supplied);assert actual==candidate and again==proof and F.restore(candidate,proof)==old
    source=json.loads(A.checked(receipt['original_Source']).read_bytes());assert source['verified']and code['Source']==receipt['original_Source']
    selected=source['source_delta']['source_map_additions']['selected_methods']
    supplied_UIDs={int(name[6:])for name in supplied};assert supplied_UIDs=={int(uid)for uid,member in selected.items()if member['name']!='<clinit>'}
    expected={row['UID']for row in model['rows']if row['UID']in supplied_UIDs}
    retired={row['UID']for row in proof['retired']};remaining=len(model['rows'])-len(expected)
    assert retired==expected and retired and proof['retained_constructor_stops']==remaining
    for row in proof['retired']:
        member=selected[str(row['UID'])]
        assert member['name']=='<init>'and member['class_id']==row['Class']and member['descriptor']==row['descriptor']
        assert member['source_sha256']==row['original_Class_SHA256']and member['code_sha256']==row['original_Code_SHA256']
    for row in model['rows']:
        body=F.stub(row);assert candidate.count(body)==(0 if row['UID']in retired else 1)
    assert F.HELPER.read_text(encoding='utf8')in candidate
    rejected=[]
    def refuse(label,src=old,data=model,names=supplied):
        try:F.retire(src,data,names)
        except ValueError:rejected.append(label)
        else:raise AssertionError('Accepted '+label)
    refuse('duplicate supplied method',names=supplied+[supplied[0]])
    first=min(retired)
    refuse('body label instead of method entry',names=['boom_m'+str(first)+'_body'])
    refuse('unfulfilled supplied cohort',names=['boom_m4294967295'])
    refuse('modified shared error guard',src=old.replace(' cmp QWORD PTR [rcx+16],0',' cmp QWORD PTR [rcx+16],1',1))
    refuse('modified pending method UID',src=old.replace(' mov edx,'+str(first)+'\n',' mov edx,'+str(first+1)+'\n',1))
    bad=copy.deepcopy(model);bad['rows'][0]['UID']+=1;refuse('changed original identity',data=bad)
    bad=copy.deepcopy(model);bad['rows'].pop();refuse('incomplete old cohort',data=bad)
    bad=copy.deepcopy(model);bad['provided_Java_methods']=1;refuse('Java implementation mislabelled as pending',data=bad)
    bad=copy.deepcopy(proof);bad['edits'][0]['offset']=len(candidate)+1
    try:F.restore(candidate,bad)
    except ValueError:rejected.append('invalid inverse offset')
    else:raise AssertionError('Accepted invalid inverse offset')
    inputs=[receipt_ref,old_ref,receipt['assembly'],receipt['previous_model'],receipt['model'],receipt['original_Source'],receipt['original_Code_machine'],unit['assembly'],unit['object'],A.artifact(__file__),A.artifact(F.__file__),A.artifact(F.HELPER)]
    for ref in inputs:A.checked(ref)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    path=out/'verification.json';path.write_text(json.dumps(dict(verified=True,retirement=receipt_ref,actual_retired_original_UIDs=sorted(retired),remaining_complete_PROC_Source_equal=remaining,
        whole_previous_Source_reconstructed=True,shared_helper_unchanged=True,rejected=rejected,qualified_original_Code_machine=receipt['original_Code_machine'],inputs=inputs,inputs_before_after_equal=True,
        Native_executed=False,prior_native_tests_not_relabelled_current=True,full_game_ready=False),indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,receipt=A.artifact(path),retired=len(retired),remaining=remaining,refusals=len(rejected))),flush=True)
if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    for name in('retirement','output'):cli.add_argument('--'+name,type=Path,required=True)
    run(cli.parse_args())
