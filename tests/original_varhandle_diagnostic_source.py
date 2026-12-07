"""Replay real unresolved get/set bindings and the complete diagnostic append."""
from pathlib import Path
import argparse,importlib.util,json,copy,hashlib
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
F=load('VH_diagnostic_tests_API',ROOT/'scripts/original-varhandle-diagnostic-source.py');A=F.A
def read(r):return json.loads(A.checked(r).read_bytes())
def run(args):
    sr=A.artifact(args.source);source=read(sr);current=read(source['new_source']);delta=source['source_delta'];frontiers=read(source['frontiers'])['rows'];rejected=[]
    with F.C.S.base_scope(Path(current['batch']),Path(current['plan'])):
        sources=F.C.Sources(Path(current['batch']),Path(current['plan']));proof=F.qualify(sources,current,delta,frontiers);assert len(proof['original_sites'])==len(frontiers)
        def refuse(label,selection=current,extension=delta,rows=frontiers):
            try:F.qualify(sources,selection,extension,rows)
            except(ValueError,KeyError):rejected.append(label)
            else:raise AssertionError('Accepted '+label)
        bad=copy.deepcopy(delta);bad['verified_unchanged_prefix_and_explicit_additions']=False;refuse('unverified Source',extension=bad)
        bad=copy.deepcopy(frontiers);bad.pop();refuse('incomplete cohort',rows=bad)
        bad=copy.deepcopy(frontiers);bad[0]['kind']='invokedynamic';refuse('wrong protocol domain',rows=bad)
        for field,value in(('opcode',184),('resolved_method',0),('implemented',True),('descriptor','()V')):
            bad=copy.deepcopy(frontiers);bad[0]['binding'][field]=value;refuse('changed '+field,rows=bad)
        bad=dict(current,selected_methods=dict(current['selected_methods']));bad['selected_methods'].pop(str(frontiers[0]['binding']['caller_method']));refuse('unselected caller',selection=bad)
        try:F.OLD.qualify(sources,current,delta,frontiers)
        except ValueError:rejected.append('preserved invokedynamic guard rejects native sites')
        else:raise AssertionError('Broadened the preserved invokedynamic qualifier')
    inputs=[sr,source['new_source'],source['frontiers'],A.artifact(__file__),A.artifact(F.__file__),A.artifact(F.OLD.__file__),A.artifact(F.R.__file__),*proof['inputs']]
    append=None
    if args.diagnostic is not None:
        dr=A.artifact(args.diagnostic);diagnostic=read(dr);old=A.checked(diagnostic['previous']['assembly']).read_text(encoding='utf8');retirement=diagnostic['retirement'];Z=load('VH_diagnostic_tests_retire',ROOT/'scripts/original-diagnostic-retirement-source.py');before,_=Z.retire(old,[r['symbol']for r in retirement['retired']],factories=set(),allowed_missing=set());actual=A.checked(diagnostic['assembly']).read_text(encoding='utf8')
        after=actual
        for edit in reversed(diagnostic['append']['inverse_edits']):assert after.count(edit['after'])==1;after=after.replace(edit['after'],edit['before'],1)
        assert after==before and diagnostic['protocol_qualification']==proof
        append=dict(whole_previous_Source_reconstructed=True,retained_PROCs_exact=diagnostic['append']['all_previous_procedures_exact'],native_rows=len(proof['rows']),new_row_count=diagnostic['append']['new_row_count'],preserved_append_Source=diagnostic['append']['preserved_append_Source'])
        assert append['retained_PROCs_exact']and append['preserved_append_Source']['whole_Source_and_AST_inverse']
        inputs +=[dr,diagnostic['previous']['assembly'],diagnostic['assembly'],A.artifact(Z.__file__)]
    for r in inputs:A.checked(r)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True);path=out/'verification.json';path.write_text(json.dumps(dict(verified=True,original_Source=sr,qualification=proof,append=append,rejected=rejected,inputs=inputs,inputs_before_after_equal=True,provided_Java_methods=0,Native_executed=False,full_game_ready=False),indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,receipt=A.artifact(path),native_boundary_sites=len(frontiers),refusals=len(rejected),complete_append_checked=append is not None)),flush=True)
if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    for name in('source','output'):cli.add_argument('--'+name,type=Path,required=True)
    cli.add_argument('--diagnostic',type=Path);run(cli.parse_args())
