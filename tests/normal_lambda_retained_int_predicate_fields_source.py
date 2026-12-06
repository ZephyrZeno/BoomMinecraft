"""Check retained scalar layouts independently and refuse declaration/Code changes."""
from pathlib import Path
import argparse
import copy
import importlib.util
import json

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('retained_int_predicate_field_tests',ROOT/'scripts/normal-lambda-retained-int-predicate-fields-source.py')
F=importlib.util.module_from_spec(spec);spec.loader.exec_module(F)
A=F.A

def run(args):
    ref=A.artifact(args.namespace);ns=json.loads(A.checked(ref).read_bytes())
    records=[g for g in ns['all_normal_additions']if g['contract']['rule']==F.F.RULE and any(not field['reference']for field in g['layout']['fields'])]
    assert records;facts=[];rejected=[];inputs=[ref,A.artifact(__file__),*[A.artifact(module.__file__)for module in(F,F.F,F.V,F.U,A)]]
    for g in records:
        blob=A.checked(g['class_file']).read_bytes();raw=F.F.I.Source(blob);shapes=F.checked_layout(g,raw.fields)
        assert shapes==[dict(kind=9 if field['reference']else 5,storage_bytes=8 if field['reference']else 4,reference=field['reference'])for field in g['layout']['fields']]
        facts.append(dict(type_id=g['type_id'],fields=g['layout']['fields'],shapes=shapes));inputs.append(g['class_file'])
    g=records[0];raw=F.F.I.Source(A.checked(g['class_file']).read_bytes())
    for label,change in[
        ('wrong scalar width',lambda row:next(field for field in row['layout']['fields']if not field['reference']).update(storage_bytes=8)),
        ('changed Class digest',lambda row:row['class_file']['digest'].update(sha256='0'*64)),
        ('changed SAM Code digest',lambda row:row['methods'][2].update(code_sha256='0'*64)),
        ('changed generator',lambda row:row['origin']['generated'].update(generator='unqualified-rule')),
        ('wrong field offset',lambda row:row['layout']['fields'][0].update(offset=row['layout']['fields'][0]['offset']+8))]:
        bad=copy.deepcopy(g);change(bad)
        try:F.checked_layout(bad,raw.fields)
        except(ValueError,AssertionError):rejected.append(label)
        else:raise AssertionError('Accepted '+label)
    for value in inputs:A.checked(value)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    result=dict(verified=True,namespace=ref,retained_records=facts,rejected=rejected,complete_checker_Source_inverse=F.SOURCE_INVERSE,inputs=inputs,inputs_before_after_equal=True,Class_bytes_ids_layout_and_Code_preserved=True,game_instructions_changed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(result,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,records=len(records),refusals=len(rejected),receipt=A.artifact(path))),flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('namespace','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
