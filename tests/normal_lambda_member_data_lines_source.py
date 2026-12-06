"""Check real large catalogue formatting and reject non-data substitutions."""
from pathlib import Path
import argparse,importlib.util,json,hashlib

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('member_line_test_API',ROOT/'scripts/normal-lambda-member-data-lines-source.py')
S=importlib.util.module_from_spec(spec);spec.loader.exec_module(S)

def artifact(path):
    path=Path(path).resolve()
    with path.open('rb')as stream:sha=hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))


def run(args):
    ref=artifact(args.source);before=Path(ref['path']).read_text(encoding='utf8');after,proof=S.wrap(before)
    assert proof['wrapped_lines']and proof['all_values_and_outside_bytes_exact']and not proof['game_instructions_changed']
    assert S.restore(after,proof)==before and S.wrap(after)[0]==after and S.wrap(after)[1]['edits']==[]
    body=after.split(S.BEGIN,1)[1].split(S.END,1)[0];assert max(map(len,body.splitlines()))<=512
    repeated=S.BEGIN+(' DWORD '+','.join(['4294967295']*80)+'\n')*2+S.END
    wrapped,repeat_proof=S.wrap(repeated);assert len(repeat_proof['edits'])==2 and S.restore(wrapped,repeat_proof)==repeated
    rejected=[]
    for label,text in [('duplicate label',S.BEGIN+before),('missing label',before.replace(S.BEGIN,'',1)),
        ('symbolic reference',S.BEGIN+' DWORD OFFSET boom_class1\n'+S.END),('negative value',S.BEGIN+' DWORD -1\n'+S.END),
        ('oversized value',S.BEGIN+' DWORD 4294967296\n'+S.END),('instruction in data list',S.BEGIN+' nop\n'+S.END)]:
        try:S.wrap(text)
        except ValueError:rejected.append(label)
        else:raise AssertionError('Accepted '+label)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    asm=out/'MHRM.asm';asm.write_text(after,encoding='utf8',newline='\n');inputs=[ref,artifact(S.__file__),artifact(__file__)]
    for value in inputs:assert artifact(value['path'])==value
    receipt=dict(verified=True,passed=['real whole catalogue inverse and exact DWORD sequence','idempotent bounded lines','repeated identical long lines'],rejected=rejected,
        projection=proof,assembly=artifact(asm),inputs=inputs,inputs_before_after_equal=True,Native_executed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,groups=3,refusals=len(rejected),wrapped_lines=proof['wrapped_lines'],receipt=artifact(path))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--source',type=Path,required=True);parser.add_argument('--output',type=Path,required=True);run(parser.parse_args())
