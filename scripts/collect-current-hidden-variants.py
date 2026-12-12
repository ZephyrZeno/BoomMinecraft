"""Collect distinct-process original hidden-Class requests from one actual image.

Developer CLI only. This does not compile Code, admit a Class, or launch a
player UI. All child processes are hidden and every ownership record is kept.
"""
from pathlib import Path
import argparse,importlib.util,json,subprocess,sys,time

ROOT=Path(__file__).resolve().parents[1]

def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m

def project_driver(text,root):
    before='ROOT=H.parents[1]';after='ROOT=Path('+repr(str(root))+')'
    if text.count(before)!=1:raise ValueError('Exactly one original project-root declaration required')
    result=text.replace(before,after,1)
    if result.replace(after,before,1)!=text:raise ValueError('Whole capture/qualifier Source inverse required')
    return result,dict(before=before,after=after,whole_Source_inverse=True)

def run(args):
    paths=[args.context,args.writer,args.capture_driver,args.qualifier_driver]
    for path in paths:
        if not path.is_absolute() or not path.resolve(strict=True).is_relative_to(ROOT):raise ValueError('Existing project input path required: '+str(path))
    out=args.output.resolve()
    if not out.is_relative_to(ROOT/'.boom') or out.exists() or not 1<=args.samples<=32:raise ValueError('Fresh ignored output and 1..32 samples required')
    io=load('current_variant_collector_IO',args.context);c=io.context()
    writer=io.artifact(args.writer);w=io.read(writer)
    if not w['verified'] or w['actual_build']!=c['actual_parent_ref']:raise ValueError('Writer proof must belong to the exact actual current image')
    inputs=[io.artifact(__file__),writer,*[io.artifact(p) for p in (args.context,args.capture_driver,args.qualifier_driver)],c['state_ref'],c['actual_parent_ref'],c['current_PE'],c['namespace_ref']]
    capture,capture_inverse=project_driver(args.capture_driver.read_text('utf8'),ROOT)
    qualifier,qualifier_inverse=project_driver(args.qualifier_driver.read_text('utf8'),ROOT)
    wrapper="""from pathlib import Path
import importlib.util
ROOT=Path(ROOT_LITERAL)
s=importlib.util.spec_from_file_location('collected_actual_authority',Path(CONTEXT_LITERAL));P=importlib.util.module_from_spec(s);s.loader.exec_module(P)
load,read,save,checked,artifact,require,A=P.load,P.read,P.save,P.checked,P.artifact,P.require,P.A
def context():
    c=P.context()
    assert c['actual_parent_ref']==BUILD_LITERAL and c['current_PE']==PE_LITERAL and c['namespace_ref']==NAMESPACE_LITERAL
    return c
"""
    for name,value in [('ROOT_LITERAL',str(ROOT)),('CONTEXT_LITERAL',str(args.context)),('BUILD_LITERAL',c['actual_parent_ref']),('PE_LITERAL',c['current_PE']),('NAMESPACE_LITERAL',c['namespace_ref'])]:
        assert wrapper.count(name)==1;wrapper=wrapper.replace(name,repr(value),1)
    compile(wrapper,'collected-actual-context','exec');out.mkdir(parents=True);rows=[];native_pids=[]
    entry=ROOT/'.boom/windowless-tools-v769-a/entry.py';inputs.append(io.artifact(entry))
    with (out/'children.jsonl').open('x',encoding='utf8') as ledger:
        for ordinal in range(args.samples):
            folder=out/('sample-'+str(ordinal));folder.mkdir()
            io.save(folder/'consumer-context.py',wrapper);io.save(folder/'writer-source-a.json',io.checked(writer).read_bytes())
            workers=[('capture.py',capture),('qualify.py',qualifier)]
            for name,source in workers:
                script=io.save(folder/name,source);prefix=folder/name.removesuffix('.py')
                with Path(str(prefix)+'.stdout.log').open('xb') as stdout,Path(str(prefix)+'.stderr.log').open('xb') as stderr:
                    child=subprocess.Popen([sys.executable,'-B','-I',str(entry),script['path']],cwd=ROOT,stdin=subprocess.DEVNULL,
                        stdout=stdout,stderr=stderr,creationflags=subprocess.CREATE_NO_WINDOW)
                    record=dict(sample=ordinal,script=script,PID=child.pid,CreateNoWindow=True,status='running',started=time.time())
                    ledger.write(json.dumps(record)+'\n');ledger.flush();print(json.dumps(record),flush=True)
                    code=child.wait();record.update(status='completed',exit_code=code)
                    ledger.write(json.dumps(record)+'\n');ledger.flush();print(json.dumps(record),flush=True)
                    if code:raise RuntimeError('Inspect '+str(prefix)+'.stderr.log; retain the terminal child receipt')
            frontier=io.artifact(folder/'next-frontier-a.json');value=io.read(frontier)
            if not value['verified'] or value['actual_build']!=c['actual_parent_ref'] or value['actual_PE']!=c['current_PE']:raise ValueError('Actual capture authority changed')
            owned=io.artifact(folder/'hidden-request-a/observation/owned-process.json');owner=io.read(owned)
            if not owner['created_by_this_tool'] or not owner['debug_only_this_process']:raise ValueError('Sole owned original process required')
            native_pids.append(owner['pid']);assert len(set(native_pids))==len(native_pids),'Actual observation processes must be distinct'
            row=dict(index=ordinal,owned_process=owned,PID=owner['pid'],capture=io.artifact(folder/'hidden-request-a/verification.json'),frontier=frontier,
                normalized=io.artifact(folder/'next-capture-a.json'),Classfile=value['requested_Classfile'],kind=value['next_source_kind'],qualified=value['current_source_qualification']['qualified'])
            rows.append(row);inputs += [row[k] for k in ('owned_process','capture','frontier','normalized','Classfile')]
    for ref in inputs:io.checked(ref)
    result=dict(verified=True,actual_parent=c['actual_parent_ref'],actual_PE=c['current_PE'],namespace=c['namespace_ref'],samples=rows,
        all_distinct_processes=True,original_process_PIDs=native_pids,no_historical_capture_relabeling=True,all_input_and_writer_bindings_current=True,
        source_projections=dict(capture=capture_inverse,qualifier=qualifier_inverse),inputs=inputs,compiled=False,linked=False,full_game_ready=False)
    ref=io.save(out/'verification.json',result)
    print(json.dumps(dict(verified=True,observations=ref,samples=len(rows),unique_Classfiles=len({r['Classfile']['digest']['sha256'] for r in rows}))),flush=True)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('context','writer','capture-driver','qualifier-driver','output'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--samples',type=int,default=6);run(p.parse_args())
