"""Retain exact raw MHSI image checks while selecting the spread Source family."""
from pathlib import Path
import copy,importlib.util,json
ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('spread_image_tests_API',ROOT/'scripts/derived-lambdaform-spread-integration-source.py')
M=importlib.util.module_from_spec(s);s.loader.exec_module(M)

def run(args):
    ref=M.F.A.artifact(args.code_batch);code=M.F.N.read(ref);capref=M.F.A.artifact(args.capacity);cap=M.F.N.read(capref)
    bspc=M.F.N.read(cap['new_BSPC']);sorts=M.F.A.checked(bspc['type_sort_table']).read_bytes();cases=[];pins=[ref,capref,cap['new_BSPC'],bspc['type_sort_table']]
    assert M.original.__code__ is M.BASE.original.__code__ and M.review_sites.__code__ is M.BASE.review_sites.__code__
    cases.append('whole retained declaration and review function code unchanged')
    for group in code['groups']:
        source=group['group'];namespace=M.F.N.read(source['namespace']);proof=M.F.N.read(source['definition_source']);carrier=M.F.N.read(group['carrier']);support=M.F.N.read(group['support'])
        shape=proof['entry_shape'];assembly=M.F.A.checked(support['assembly']).read_text('utf8')
        rows=M.review_sites(shape,carrier,namespace,bspc,sorts,assembly)
        assert len(rows)==len(namespace['slots'])*len(shape['invoke_sites']) and all(row['request_ABI']=='MHSI64/1' for row in rows)
        cases.append('all exact original CP sites and PCs accepted')
        patches=[('mode',lambda s:s.update(mode=1)),('opcode',lambda s:s.update(source_opcode=184)),
            ('caller',lambda s:s.update(caller_type_id=4591)),('result',lambda s:s.update(return_type_id=109944)),
            ('argument vector',lambda s:s.update(raw_parameter_type_ids=[])),
            ('occurrences',lambda s:s.update(occurrences=[]))]
        for label,patch in patches:
            changed=copy.deepcopy(carrier);patch(changed['slots'][0]['call_sites'][0])
            try:M.review_sites(shape,changed,namespace,bspc,sorts,assembly)
            except ValueError:cases.append(label+' rejected')
            else:raise AssertionError('Accepted '+label)
        marker='DWORD 04953484Dh,1,64,2\n';assert marker in assembly
        try:M.review_sites(shape,carrier,namespace,bspc,sorts,assembly.replace(marker,'DWORD 04953484Dh,1,64,1\n',1))
        except ValueError:cases.append('wrong emitted raw request header rejected')
        else:raise AssertionError('Accepted altered raw header')
        try:M.review_sites(shape,carrier,namespace,bspc,sorts[:-1],assembly)
        except ValueError:cases.append('truncated current type domain rejected')
        else:raise AssertionError('Accepted truncated domain')
        pins += [source['namespace'],source['definition_source'],group['carrier'],group['support'],support['assembly']]
    pins += [M.F.A.artifact(__file__),M.F.A.artifact(M.__file__),*M.SOURCE_INPUTS]
    for r in pins:M.F.A.checked(r)
    out=Path(args.output);assert out.resolve().is_relative_to(ROOT/'.boom') and not out.exists();out.mkdir(parents=True)
    file=out/'verification.json';file.write_text(json.dumps(dict(verified=True,case_count=len(cases),cases=cases,inputs=pins,
        retained_declaration_and_raw_site_code_unchanged=True,full_game_ready=False),indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,cases=len(cases),proof=M.F.A.artifact(file))),flush=True)
