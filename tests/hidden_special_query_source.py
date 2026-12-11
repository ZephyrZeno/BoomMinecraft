"""Reject mixed, reordered, aliased or unproved DMH query cohorts."""
from pathlib import Path
import argparse,copy,importlib.util,json,re
ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('special_query_tests',ROOT/'scripts/hidden-special-query-source.py');M=importlib.util.module_from_spec(s);s.loader.exec_module(M)


def run(namespace,output,current_units):
    ref=M.F.A.artifact(namespace);ns=M.F.N.read(ref);rows,raw=M.cohort(ns);cases=[dict(case='complete_real_special_cohort',verified=True)]
    assert len(rows)==8 and raw.name=='java/lang/invoke/LambdaForm$DMH'
    for label,mutate in[
        ('wrong capacity',lambda n:n.update(type_capacity=n['type_capacity']+1)),
        ('empty cohort',lambda n:n['slots'].clear()),
        ('reordered cohort',lambda n:n['slots'].reverse()),
        ('duplicate identity',lambda n:n['slots'][1].update(type_id=n['slots'][0]['type_id'])),
        ('generic profile',lambda n:n['slots'][0].update(definition_profile='lambdaform-mh-static-entry')),
        ('named class flags',lambda n:n['slots'][0]['class_mirror'].update(flags=1)),
        ('wrong loader',lambda n:n['slots'][0]['class_mirror'].update(loader=1)),
        ('wrong module',lambda n:n['slots'][0]['class_mirror'].update(module=1)),
        ('host alias',lambda n:n['slots'][0].update(runtime_class_name='java.lang.invoke.LambdaForm')),
        ('unproved slot',lambda n:n['slots'][0].update(special_entry_source={})),
    ]:
        bad=copy.deepcopy(ns);mutate(bad)
        try:M.cohort(bad)
        except ValueError:cases.append(dict(case=label,rejected=True))
        else:raise AssertionError('Accepted '+label)
    plans,model=M.project_units(ns,current_units);assert len(plans)==5 and model['all_five_complete_physical_directories']
    for plan in plans:
        role=plan['role'];before=M.F.N.checked(current_units[role]['assembly']).read_text('utf8')
        pattern=r'(?ms)^(\w+) PROC[^\n]*\n.*?^\1 ENDP\n'
        assert re.findall(pattern,before)==re.findall(pattern,plan['text'])
        assert [m.group()for m in re.finditer(pattern,before)]==[m.group()for m in re.finditer(pattern,plan['text'])]
        assert M.Q.row_counts(plan['text'],role)==ns['type_capacity']
        cases.append(dict(case='complete_physical_rows_'+role,verified=True))
    output=output.resolve();assert output.is_relative_to(ROOT/'.boom')and not output.exists();output.mkdir(parents=True)
    file=output/'verification.json';file.write_text(json.dumps(dict(verified=True,case_count=len(cases),cases=cases,
        inputs=[M.F.A.artifact(__file__),M.F.A.artifact(M.__file__),ref,ns['definition_source'],ns['class_file'],
                *[current_units[plan['role']]['assembly']for plan in plans]],
        Source_cohort_validation_only=True,game_or_COFF_or_PE_executed=False,full_game_ready=False),indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,cases=len(cases),proof=M.F.A.artifact(file))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--namespace',type=Path,required=True)
    parser.add_argument('--owners',type=Path,required=True);parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();run(args.namespace,args.output,M.F.N.read(M.F.A.artifact(args.owners))['units'])
