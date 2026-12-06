"""Replay complete composition support/Context producers and invalid carriers."""
from pathlib import Path
import argparse,copy,importlib.util,json
ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
S=load('composition_support_test','derived-lambdaform-reference-composition-support-source.py')
X=load('composition_Context_test','derived-lambdaform-reference-composition-context-source.py')
F=S.F

def run(args):
    inputs=[]
    def read(ref):
        F.A.checked(ref)
        if ref not in inputs:inputs.append(ref)
        return json.loads(Path(ref['path']).read_bytes())
    nsref=F.A.artifact(args.namespace);ns=read(nsref);carrierref=F.A.artifact(args.compiler_slots);carrier=read(carrierref)
    supportref=F.A.artifact(args.support_source);support=read(supportref);coderef=F.A.artifact(args.code_source);code=read(coderef);prefix=read(ns['base_prefix'])
    assert carrier['namespace']==support['namespace']==code['namespace']==nsref
    with F.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=F.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']))
        result=S.assembly(sources,ns,carrier,ns['definition_source'],support['source_epoch'],support['namespace_token'],support['root_span']['symbol'])
        assert result.pop('assembly').encode()==F.A.checked(support['assembly']).read_bytes()and all(result[k]==support[k]for k in result)
        parts=[]
        for slot in carrier['slots']:
            text,inverse=X.project(F.A.checked(slot['assembly']).read_text(encoding='utf8'),slot)
            assert inverse['complete_original_Source_inverse']and inverse['new_external_helpers']==[]
            assert text.count('    call '+slot['call_sites'][0]['label']+'\n')==2
            parts.append(text);inputs.append(slot['assembly'])
        assert F.A.checked(code['assembly']).read_text(encoding='utf8').split('.code\n',1)[1]=='\n'.join(parts)+'\nEND\n'
        rejected=[]
        def reject(label,mutate):
            bad=copy.deepcopy(carrier);mutate(bad['slots'][0])
            try:S.validate(sources,ns,bad,ns['definition_source'])
            except ValueError:rejected.append(label);return
            raise AssertionError('Accepted '+label)
        def field(s):return next(b for b in s['bindings']if b['kind']=='InstanceField')
        for label,mutate in[
            ('field offset changed',lambda s:field(s).update(offset=0)),('field width changed',lambda s:field(s).update(storage_bytes=4)),
            ('field identity changed',lambda s:field(s).update(field_id=1)),('field declaration changed',lambda s:field(s).update(declared_slot=0)),
            ('field provenance row changed',lambda s:field(s).update(metadata_pointer='/rows/1')),
            ('second original call erased',lambda s:s['call_sites'][0]['occurrences'].pop()),
            ('original call PC changed',lambda s:s['call_sites'][0]['occurrences'][0].update(PC=14)),
            ('intermediate reference erased',lambda s:next(r for r in s['methods'][0]['reference_maps']if r['pc']==31).update(operand_values=[0])),
            ('bound carrier root erased',lambda s:next(r for r in s['methods'][0]['reference_maps']if r['pc']==15).update(local_slots=[])),
            ('returned reference erased',lambda s:next(r for r in s['methods'][0]['reference_maps']if r['pc']==34).update(operand_values=[])),
            ('invokeBasic mode changed',lambda s:s['call_sites'][0].update(mode=1)),
            ('implicit MethodHandle erased',lambda s:s['call_sites'][0].update(raw_argument_count=1)),
            ('native declaration changed',lambda s:s['call_sites'][0].update(original_declaration_uid=46744)),
            ('result type changed',lambda s:s['call_sites'][0].update(return_type_id=109940)),
            ('initializer Code changed',lambda s:s['methods'][1].update(code_sha256='0'*64)),
            ('original PC erased',lambda s:s['methods'][0]['original_PC_sequence'].pop())]:reject(label,mutate)
    inputs +=[ns['definition_source'],support['assembly'],code['assembly'],F.A.artifact(__file__),F.A.artifact(S.__file__),F.A.artifact(X.__file__)]
    for ref in inputs:F.A.checked(ref)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    path=out/'verification.json';path.write_text(json.dumps(dict(verified=True,namespace=nsref,compiler_slots=carrierref,support_source=supportref,code_source=coderef,
        whole_support_and_Context_producers_replayed=True,rejected=rejected,inputs=inputs,inputs_before_after_equal=True,Native_executed=False,full_game_ready=False),indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,refusals=len(rejected),receipt=F.A.artifact(path))),flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('namespace','compiler-slots','support-source','code-source','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
