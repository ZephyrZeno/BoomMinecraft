"""Replay original TimeZone/Trace/layout bindings and reject provenance drift."""
from pathlib import Path
import argparse,copy,importlib.util,json
ROOT=Path(__file__).resolve().parents[1]

def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m

F=load('timezone_source_tests_API',ROOT/'scripts/windows-timezone-source.py')
C=load('timezone_source_tests_original',ROOT/'scripts/normal-lambda-source.py')

def run(args):
    A=F.A;sr=A.artifact(args.source);source=json.loads(A.checked(sr).read_bytes());definition=json.loads(A.checked(source['definition']).read_bytes());inputs=[sr,source['definition']]
    prefix=json.loads(A.checked(A.artifact(args.prefix)).read_bytes());trace=A.checked(args.trace).read_text(encoding='utf8');diagnostic=A.checked(args.diagnostic).read_text(encoding='utf8');out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True);rejected=[]
    with C.S.base_scope(Path(prefix['batch']),Path(prefix['plan'])):
        original=C.Sources(Path(prefix['batch']),Path(prefix['plan']));assert F.qualify(original,trace,diagnostic)==definition
        class Proxy:
            def __init__(self,summary=None,raw=None,host=None):self.summary=original.summary if summary is None else summary;self.change_raw=raw;self.change_host=host
            def __getattr__(self,key):return getattr(original,key)
            def lookup(self,loader,name):
                value=original.lookup(loader,name)
                if name=='java/util/TimeZone'and self.change_host:value=copy.deepcopy(value);self.change_host(value)
                return value
            def raw(self,cls):
                value=original.raw(cls)
                if cls['name']=='java/util/TimeZone'and self.change_raw:value=copy.deepcopy(value);self.change_raw(value)
                return value
        def reject(label,source_=original,t=trace,d=diagnostic):
            try:F.qualify(source_,t,d)
            except(ValueError,KeyError):rejected.append(label);return
            raise AssertionError('Accepted '+label)
        reject('foreign native source module',Proxy(host=lambda r:r['origin'].update(source_id='application:foreign')))
        reject('generated native declaring Class',Proxy(host=lambda r:r['origin'].update(generated=True)))
        uid=definition['methods'][0]['method'];host=original.lookup('bootstrap','java/util/TimeZone');slot=host['method_ids'].index(uid)
        reject('native static declaration changed',Proxy(raw=lambda r:r.methods[slot].update(access=0x102)))
        reject('native descriptor changed',Proxy(raw=lambda r:r.methods[slot].update(descriptor='()Ljava/lang/Object;')))
        for row in definition['methods']:
            reject('native Trace removed '+str(row['method']),t=trace.replace(row['trace_row'],'',1))
            reject('native frame flags changed '+str(row['method']),t=trace.replace(row['trace_row'],row['trace_row'].replace(',32\n',',0\n'),1))
            reject('noncanonical fulfilled diagnostic '+str(row['method']),d=diagnostic.replace('PUBLIC boom_m'+str(row['method'])+'\n','PUBLIC foreign_entry\n',1))
        for name in('value_offset','coder_offset'):
            summary=dict(original.summary);literals=dict(summary['string_literals']);shape=dict(literals['source_layout']);shape[name]+=1;literals['source_layout']=shape;summary['string_literals']=literals;reject('wrong original String '+name,Proxy(summary=summary))
        summary=dict(original.summary,properties=dict(original.summary['properties'],pool_abi=1));reject('wrong String factory ABI',Proxy(summary=summary))
        for row in source['units']:
            if row['role']=='windows-timezone-native':assert A.checked(row['assembly']).read_text(encoding='utf8')==F.assembly(definition)
        inverse=json.loads(A.checked(source['diagnostic_inverse']).read_bytes());remaining=next(r for r in source['units']if r['role']=='remaining-original-diagnostics');assert F.Z.restore(A.checked(remaining['assembly']).read_text(encoding='utf8'),inverse)==diagnostic
    inputs += [A.artifact(__file__),A.artifact(F.__file__),A.artifact(C.__file__),A.artifact(args.prefix),args.trace,args.diagnostic,*definition['inputs']]
    for ref in inputs:A.checked(ref)
    path=out/'verification.json';path.write_text(json.dumps(dict(verified=True,source=sr,rejected=rejected,complete_original_binding_replayed=True,whole_diagnostic_retirement_inverse_equal=True,inputs=inputs,inputs_before_after_equal=True,Native_executed=False,full_game_ready=False),indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,rejections=len(rejected),receipt=A.artifact(path))),flush=True)
