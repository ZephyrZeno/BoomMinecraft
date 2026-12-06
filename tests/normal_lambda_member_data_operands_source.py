"""Check bounded operand lists, complete data preservation and exact inverses."""
from pathlib import Path
import argparse
import copy
import importlib.util
import json
import re

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('member_operand_tests',ROOT/'scripts/normal-lambda-member-data-operands-source.py')
F=importlib.util.module_from_spec(spec);spec.loader.exec_module(F)
spec=importlib.util.spec_from_file_location('member_operand_test_IO',ROOT/'scripts/original-source-delta.py')
A=importlib.util.module_from_spec(spec);spec.loader.exec_module(A)

def run(args):
    def body(text):return text.split(F.BASE.BEGIN,1)[1].split(F.BASE.END,1)[0]
    def values(text):
        return [int(value)for line in body(text).splitlines()for value in line[7:].split(',')]
    def check(text):
        result,proof=F.wrap(text)
        assert values(result)==values(text)and F.restore(result,proof)==text
        assert result.split(F.BASE.BEGIN,1)[0]==text.split(F.BASE.BEGIN,1)[0]
        assert result.split(F.BASE.END,1)[1]==text.split(F.BASE.END,1)[1]
        assert all(len(line[7:].split(','))<=16 for line in body(result).splitlines())
        assert F.wrap(result)[0]==result
        return result,proof
    cases=[]
    for count in(1,16,17,32,50,128):
        line=' DWORD '+','.join(str(7093+i%7)for i in range(count))+'\n'
        text='prefix\n'+F.BASE.BEGIN+line+F.BASE.END+'suffix\n'
        result,proof=check(text)
        if count<=16:assert result==text
        else:assert proof['wrapped_lines']==1
        if count==50:assert len(line)<512 and F.BASE.wrap(text)[0]==text and result!=text
        cases.append(dict(values=count,input_line_bytes=len(line),wrapped=proof['wrapped_lines']))
    repeated=' DWORD '+','.join(['4294967295']*50)+'\n'
    check('before\n'+F.BASE.BEGIN+repeated*2+F.BASE.END+'after\n')
    original_ref=A.artifact(args.assembly);original=A.checked(original_ref).read_text(encoding='utf8')
    result,proof=check(original);assert proof['wrapped_lines']>=1
    assert re.findall(r'(?ms)^\w+ PROC.*?^\w+ ENDP[^\n]*$',result)==re.findall(r'(?ms)^\w+ PROC.*?^\w+ ENDP[^\n]*$',original)
    rejected=[]
    for label,text in[
        ('duplicate section',original+F.BASE.BEGIN),
        ('nondecimal value','p\n'+F.BASE.BEGIN+' DWORD OFFSET missing\n'+F.BASE.END+'s\n'),
        ('DWORD overflow','p\n'+F.BASE.BEGIN+' DWORD 4294967296\n'+F.BASE.END+'s\n')]:
        try:F.wrap(text)
        except ValueError:rejected.append(label)
        else:raise AssertionError('Accepted '+label)
    bad=copy.deepcopy(proof);bad['edits'][0]['offset']+=1
    try:F.restore(result,bad)
    except ValueError:rejected.append('changed inverse offset')
    else:raise AssertionError('Accepted changed inverse')
    inputs=[original_ref,*[A.artifact(module.__file__)for module in(F,F.BASE,F.H,A)],A.artifact(__file__)]
    for ref in inputs:A.checked(ref)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    receipt=dict(verified=True,cases=cases,repeated_lines_preserved=True,real_source=original_ref,
        real_values=proof['interface_holders'],real_wrapped_lines=proof['wrapped_lines'],
        maximum_operands=16,rejected=rejected,complete_formatter_Source_inverse=F.SOURCE_INVERSE,
        all_data_values_and_procedures_exact=True,inputs=inputs,inputs_before_after_equal=True,
        machine_execution_proven=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,real_values=proof['interface_holders'],wrapped_lines=proof['wrapped_lines'],refusals=len(rejected),receipt=A.artifact(path))),flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('assembly','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
