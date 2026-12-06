"""Check complete real retirement and byte equality with the frozen small path."""
from pathlib import Path
import argparse,copy,hashlib,importlib.util,json,re

ROOT=Path(__file__).resolve().parents[1]

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

S=load('retirement_test_API',ROOT/'scripts/original-diagnostic-retirement-source.py')
A=load('retirement_test_IO',ROOT/'scripts/original-source-delta.py')


def run(args):
    oref=A.artifact(args.original);original=json.loads(A.checked(oref).read_bytes());nref=A.artifact(args.namespace);ns=json.loads(A.checked(nref).read_bytes());previous=A.artifact(args.diagnostics);text=A.checked(previous).read_text(encoding='utf8')
    factories={g['contract']['binding_label']:g for g in ns['new_normal_additions']};symbols=original['source_delta']['removed_diagnostic_symbols']+sorted(factories);allowed=set(factories)&set(original['source_delta']['new_diagnostic_symbols'])
    after,proof=S.retire(text,symbols,factories=factories,allowed_missing=allowed);assert S.restore(after,proof)==text and proof['provided_methods_added']==0
    small=symbols[:4]+sorted(factories)[:4];expected=text;old_rows=[]
    for symbol in small:
        pattern=r'^PUBLIC '+re.escape(symbol)+r'\n'+re.escape(symbol)+r' PROC\n lea rdx,boom_diagnostic_row(\d+)\n lea r8,boom_diagnostic_pool\n jmp boom_diagnostic_stop_context\n'+re.escape(symbol)+r' ENDP\n'
        found=list(re.finditer(pattern,expected,re.M));assert len(found)==1;m=found[0];old_rows.append(dict(symbol=symbol,row=int(m[1]),old_Source=m[0],ordinary_factory=symbol in factories));expected=expected[:m.start()]+expected[m.end():]
    actual,subset=S.retire(text,small,factories=set(small)&set(factories),allowed_missing=set())
    assert actual==expected and subset['retired']==old_rows
    symbol='boom_m123';stub='PUBLIC '+symbol+'\n'+symbol+' PROC\n lea rdx,boom_diagnostic_row7\n lea r8,boom_diagnostic_pool\n jmp boom_diagnostic_stop_context\n'+symbol+' ENDP\n';other=stub.replace(symbol,'boom_m456')
    adjacent='prefix\n'+stub+other+'suffix\n';gone,p=S.retire(adjacent,[symbol,'boom_m456'],factories=set(),allowed_missing=set());assert gone=='prefix\nsuffix\n'and S.restore(gone,p)==adjacent
    missing='boom_batch_call_1_2_186';gone,p=S.retire(stub,[symbol,missing],factories={missing},allowed_missing={missing});assert p['not_in_parent']==[missing]and S.restore(gone,p)==stub
    rejected=[]
    cases=[('duplicate symbol',stub,[symbol,symbol],set(),set()),('duplicate PUBLIC',stub+'PUBLIC '+symbol+'\n',[symbol],set(),set()),
        ('noncanonical stub',stub.replace('jmp boom_diagnostic_stop_context','ret'),[symbol],set(),set()),
        ('missing original method','',[symbol],set(),set()),('absence outside factory domain','',[symbol],set(),{symbol}),
        ('present noncanonical factory','PUBLIC '+missing+'\n',[missing],{missing},{missing})]
    for label,source,names,factory,allow in cases:
        try:S.retire(source,names,factories=factory,allowed_missing=allow)
        except ValueError:rejected.append(label)
        else:raise AssertionError('Accepted '+label)
    bad=copy.deepcopy(subset);bad['edits'][0]['offset']=-1
    try:S.restore(actual,bad)
    except ValueError:rejected.append('invalid inverse offset')
    else:raise AssertionError('Accepted invalid inverse offset')
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True);inputs=[oref,nref,previous,A.artifact(S.__file__),A.artifact(__file__)]
    for value in inputs:A.checked(value)
    result=dict(verified=True,original_Source=oref,namespace=nref,previous=previous,projection=proof,after_SHA256=hashlib.sha256(after.encode()).hexdigest(),after_bytes=len(after.encode()),
        passed=['whole real Source inverse and requested-symbol accounting','eight real stops equal frozen per-symbol output','adjacent retirements and explicit absent factories'],rejected=rejected,
        inputs=inputs,inputs_before_after_equal=True,Native_executed=False,provided_methods_added=0,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(result,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,retired=len(proof['retired']),absent=len(proof['not_in_parent']),refusals=len(rejected),receipt=A.artifact(path))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('original','namespace','diagnostics','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
