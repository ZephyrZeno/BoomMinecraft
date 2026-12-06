"""Exercise current constructor readiness using original DRBG metadata and Code."""
from pathlib import Path
import argparse,copy,hashlib,importlib.util,json
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
F=load('constructor_selection_tests_projector',ROOT/'scripts/original-constructor-selection-source.py')
A=load('constructor_selection_tests_pins',ROOT/'scripts/original-source-delta.py')
I=load('constructor_selection_tests_Class',ROOT/'scripts/verify-translation-ir.py')

def run(args):
    receipt_ref=A.artifact(args.projection);receipt=json.loads(A.checked(receipt_ref).read_bytes());proof=json.loads(A.checked(receipt['model']).read_bytes())
    model=json.loads(A.checked(receipt['original_constructor_model']).read_bytes());selection=json.loads(A.checked(receipt['original_Source_selection']).read_bytes())
    unit,=receipt['units'];old=A.checked(unit['original_assembly']).read_text(encoding='utf8');text=A.checked(unit['assembly']).read_text(encoding='utf8')
    assert receipt['verified']and receipt['all_old_PROCs_exact']and F.restore(text,proof['edits'])==old
    assert proof['original_constructor_rows']==67407 and len(proof['changed_indices'])==43959 and len(proof['added_ready_indices'])==1484
    assert proof['retained_disabled_indices']==[29743,29745,65186,65190,65191]
    target_ref=A.artifact(args.target_proof);target=json.loads(A.checked(target_ref).read_bytes());assert target['verified']and target['target_UID']==141243
    raw_ref,=[ref for ref in target['inputs']if Path(ref['path']).name=='DRBG.class'];raw=I.Source(A.checked(raw_ref).read_bytes());method=raw.methods[0]
    row=next(r for r in model['records']if r['method']==141243);assert method['name']=='<init>'and method['descriptor']==row['descriptor']and len(raw.code(method)['bytes'])==849
    assert hashlib.sha256(raw.code(method)['bytes']).hexdigest()==row['code_sha256']and raw_ref['digest']['sha256']==row['source_sha256']
    original=dict(class_id=row['owner'],name='<init>',descriptor=row['descriptor'],code_sha256=row['code_sha256'],source_sha256=row['source_sha256'])
    tiny=dict(model,records=[copy.deepcopy(row)])
    source=F.C.selected_sites(tiny,[],{})[0]+' QWORD 0,0\n.code\nretained PROC\n xor eax,eax\n ret\nretained ENDP\nEND\n'
    def pick(classes=False,methods=False):
        return dict(selected_classes=[dict(class_id=row['owner'])]if classes else[],selected_methods={str(row['method']):copy.deepcopy(original)}if methods else{})
    cases=[]
    for classes,methods,expected in((False,False,' QWORD 0,OFFSET boom_batch_initialize_15387\n'),(True,False,' QWORD 0,OFFSET boom_m141243\n'),
            (False,True,' QWORD 0,OFFSET boom_batch_initialize_15387\n'),(True,True,' QWORD OFFSET provider_cinvoke_site0,0\n')):
        output,result=F.project(source,tiny,pick(classes,methods));assert F.directory(output,1)[1]==[expected]and F.restore(output,result['edits'])==source
        assert ' QWORD 0,0\n.code\nretained PROC\n xor eax,eax\n ret\nretained ENDP\n'in output
        cases.append(dict(Class_selected=classes,Code_selected=methods,directory=expected.strip()))
    enabled,enabled_proof=F.project(source,tiny,pick(True,True))
    disabled=source.replace(' QWORD 0,OFFSET boom_batch_initialize_15387\n',' QWORD 0,0\n',1)
    disabled_result,dp=F.project(disabled,tiny,pick(True,True));assert F.directory(disabled_result,1)[1]==[' QWORD 0,0\n']and dp['retained_disabled_indices']==[0]and not dp['added_ready_indices']
    unavailable=copy.deepcopy(tiny);unavailable['records'][0]['available']=False
    zero=F.C.selected_sites(unavailable,[],{})[0]+'END\n';assert F.directory(F.project(zero,unavailable,pick(True,True))[0],1)[1]==[' QWORD 0,0\n']
    failures=[]
    def refuse(label,src=source,mod=tiny,sel=None):
        try:F.project(src,mod,pick(True,True)if sel is None else sel)
        except ValueError:failures.append(label)
        else:raise AssertionError('Accepted '+label)
    for key in('code_sha256','source_sha256','descriptor','class_id'):
        bad=pick(True,True);bad['selected_methods']['141243'][key]='invalid'
        refuse('changed selected '+key,sel=bad)
    duplicate=copy.deepcopy(tiny);duplicate['records'].append(copy.deepcopy(row));refuse('duplicate original constructor',mod=duplicate)
    duplicate=pick(True,True);duplicate['selected_classes']*=2;refuse('duplicate Class state',sel=duplicate)
    refuse('foreign pending Class callback',src=source.replace('boom_batch_initialize_15387','boom_batch_initialize_15388'))
    refuse('foreign pending method callback',src=source.replace('boom_batch_initialize_15387','boom_m141244'))
    refuse('unselected retained ready Class',src=enabled,sel=pick(False,True))
    refuse('unselected retained ready Code',src=enabled,sel=pick(True,False))
    refuse('changed retained parameter type',src=enabled.replace(' DWORD 8,5872\n',' DWORD 8,5873\n'))
    refuse('enabled unavailable constructor',mod=unavailable)
    refuse('duplicate retained CINV label',src=enabled.replace('END\n','ALIGN 8\nprovider_cinvoke_site0 DWORD 0\nEND\n'))
    try:F.restore(enabled.replace(' QWORD OFFSET provider_cinvoke_site0,0\n',' QWORD 0,0\n',1),enabled_proof['edits'])
    except ValueError:failures.append('changed inverse anchor')
    else:raise AssertionError('Accepted changed inverse')
    inputs=[receipt_ref,target_ref,raw_ref,receipt['model'],receipt['original_constructor_model'],receipt['original_Source_selection'],unit['original_assembly'],unit['assembly'],A.artifact(__file__),A.artifact(F.__file__),A.artifact(F.C.__file__),A.artifact(I.__file__)]
    for ref in inputs:A.checked(ref)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    path=out/'verification.json';path.write_text(json.dumps(dict(verified=True,actual_projection=receipt_ref,complete_original_directory_rows=67407,
        actual_changes=43959,actual_added_ready_records=1484,actual_disabled_records_preserved=5,original_DRBG_Class_and_849_byte_Code_replayed=True,
        readiness_cases=cases,disabled_and_unavailable_cases=2,rejected=failures,whole_old_Source_inverse_checked=True,inputs=inputs,inputs_before_after_equal=True,Native_executed=False,full_game_ready=False),indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,receipt=A.artifact(path),readiness_cases=len(cases),refusals=len(failures))),flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('projection','target-proof','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
