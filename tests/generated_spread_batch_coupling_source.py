"""Check retained-array CP resolution against real original source metadata."""
from pathlib import Path
import importlib.util,copy,json
ROOT=Path(__file__).resolve().parents[1]

def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m

M=load('spread_CP_suite_API',ROOT/'scripts/generated-spread-batch-coupling-source.py')

def run(args):
    io=load('spread_CP_suite_IO',args.actual_context);c=io.context();ref=io.artifact(args.namespace);ns=io.read(ref);cases=[]
    with M.F.C.S.base_scope(Path(c['prefix']['base']['batch']),Path(c['prefix']['base']['plan'])):
        original=M.F.C.Sources(Path(c['prefix']['base']['batch']),Path(c['prefix']['base']['plan']))
        resolve,model=M.resolver(original,ns,read=io.read)
        assert resolve(M.F.ARRAY)==58257 and resolve('java/lang/Object')==4591 and not model['array_Object_alias']
        cases.append('distinct original array and Object identities')
        for name in ['[I','[[Ljava/lang/Object;','[Ljava/lang/String;','not/an/OriginalClass']:
            try:resolve(name)
            except ValueError:cases.append('unqualified CP Class rejected '+name)
            else:raise AssertionError(name)
        group=ns['batch_groups'][0];proof=io.read(group['definition_source'])
        mutations=[('schema',lambda p:p.update(schema='typed_only')),
            ('parent',lambda p:p.update(parent_build={})),('Classfile',lambda p:p.update(class_file={})),
            ('Object alias',lambda p:p['retained_array'].update(runtime_type_id=4591)),
            ('component',lambda p:p['retained_array'].update(component_type_id=1)),
            ('catalogue',lambda p:p.update(array_catalogue={})),
            ('catalogue rows',lambda p:p.update(original_array_catalogue_rows=[])),
            ('component Class',lambda p:p['original_component_Class'].update(id=1))]
        for label,patch in mutations:
            changed=copy.deepcopy(proof);patch(changed)
            def reader(r):return changed if r==group['definition_source'] else io.read(r)
            try:M.resolver(original,ns,read=reader)
            except ValueError:cases.append(label+' rejected')
            else:raise AssertionError('Accepted '+label)
    out=Path(args.output);assert out.resolve().is_relative_to(ROOT/'.boom') and not out.exists();out.mkdir(parents=True)
    inputs=[ref,io.artifact(__file__),io.artifact(M.__file__),io.artifact(args.actual_context),model['original_array_catalogue'],*model['definition_sources'],*model['Source_APIs']]
    for r in inputs:M.F.A.checked(r)
    file=out/'verification.json';file.write_text(json.dumps(dict(verified=True,case_count=len(cases),cases=cases,model=model,inputs=inputs,full_game_ready=False),indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,cases=len(cases),proof=io.artifact(file))),flush=True)
