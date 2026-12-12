"""Collect planned actual-image observations, including proven natural misses.

Each ordinal creates one owned process. A missing capture is never retried or
turned into a Classfile. Unexpected worker failures stop new scheduling while
already started observations drain and retain their original receipts.
"""
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor,wait,FIRST_COMPLETED
import argparse,importlib.util,json,subprocess,sys,threading,time
ROOT=Path(__file__).resolve().parents[1]

def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m

BASE=load('outcome_collector_original',ROOT/'scripts/collect-current-hidden-variants.py')
G=load('outcome_collector_gate',ROOT/'scripts/current-hidden-observation-outcome-source.py')
require=G.require

def observation_indices(count,indices=None):
    result=list(range(count))if indices is None else list(indices)
    require(1<=count<=32 and len(result)==count and len(set(result))==count and
            all(type(index)is int and 0<=index<32 for index in result),'Distinct explicit planned ordinals within 0..31 required')
    return result

def project_capture_driver(source):
    text,root=BASE.project_driver(source,ROOT);before_projection=text
    edits=[('from pathlib import Path\n','from pathlib import Path\nimport shutil\n'),
           ('(project/name).hardlink_to(P.checked(ref))','shutil.copyfile(P.checked(ref),project/name)')]
    for before,after in edits:
        require(text.count(before)==1,'Exactly one capture input materialization site required');text=text.replace(before,after,1)
    inverse=text
    for before,after in reversed(edits):inverse=inverse.replace(after,before,1)
    require(inverse==before_projection,'Complete capture Source inverse required')
    G.capture_guard_line(text)
    return text,dict(root=root,file_materialization_edits=[dict(before=before,after=after)for before,after in edits],
        whole_Source_inverse=True,only_root_and_isolated_input_copy_changed=True,original_capture_and_readonly_guards_unchanged=True)

def context_wrapper(context,c):
    text="""from pathlib import Path
import importlib.util
ROOT=Path(ROOT_LITERAL)
s=importlib.util.spec_from_file_location('collected_actual_outcome_authority',Path(CONTEXT_LITERAL));P=importlib.util.module_from_spec(s);s.loader.exec_module(P)
load,read,save,checked,artifact,require,A=P.load,P.read,P.save,P.checked,P.artifact,P.require,P.A
def context():
 c=P.context()
 assert c['actual_parent_ref']==BUILD_LITERAL and c['current_PE']==PE_LITERAL and c['namespace_ref']==NAMESPACE_LITERAL
 return c
"""
    for name,value in [('ROOT_LITERAL',str(ROOT)),('CONTEXT_LITERAL',str(context)),('BUILD_LITERAL',c['actual_parent_ref']),('PE_LITERAL',c['current_PE']),('NAMESPACE_LITERAL',c['namespace_ref'])]:
        require(text.count(name)==1,'One exact authority literal required');text=text.replace(name,repr(value),1)
    compile(text,'collected-actual-outcome-context','exec');return text

def parent_native_exit(io,c):
    """Bind either entry-report shape to its actual owned execution receipt."""
    entry=io.read(c['current_entry'])
    require(entry.get('verified')is True and entry.get('actual_PE')==c['current_PE'],
            'Verified entry report must bind the current actual PE')
    if 'actual_build'in entry:
        require(entry['actual_build']==c['actual_parent_ref'],'Entry report belongs to another build')
    execution_ref=entry.get('execution')
    require(isinstance(execution_ref,dict),'Entry report needs its pinned native execution receipt')
    execution=io.read(execution_ref)
    require(execution.get('verified')is True and execution.get('actual_build')==c['actual_parent_ref']and
            execution.get('actual_PE')==c['current_PE']and execution.get('EXE')==c['build']['EXE'],
            'Native execution must bind the exact current build, PE and executable')
    require(type(execution.get('owned_PID'))is int and execution['owned_PID']>0 and
            execution.get('Native_executed')is True and execution.get('natural_termination')is True and
            execution.get('timed_out')is False and execution.get('input_artifacts_verified_before_and_after')is True,
            'Owned natural native completion with rechecked inputs required')
    code=execution.get('process_exit')
    require(type(code)is int and code in(0,70),'Known actual parent native exit required')
    if 'process_exit'in entry:
        require(type(entry['process_exit'])is int and entry['process_exit']==code,
                'Entry summary and actual native exit disagree')
    return code,execution_ref


def run(args):
    for path in [args.context,args.writer,args.capture_driver,args.qualifier_driver]:
        require(path.is_absolute()and path.resolve(strict=True).is_relative_to(ROOT),'Existing project input required: '+str(path))
    output=args.output.resolve()
    require(output.is_relative_to(ROOT/'.boom')and not output.exists()and 1<=args.samples<=32 and 1<=args.workers<=4,
            'Fresh ignored output, 1..32 observations and 1..4 workers required')
    io=load('current_outcome_actual_IO',args.context);c=io.context();writer=io.artifact(args.writer);w=io.read(writer)
    require(w['verified']and w['actual_build']==c['actual_parent_ref'],'Writer proof must bind the exact actual image')
    expected_exit,parent_execution=parent_native_exit(io,c)
    indices=observation_indices(args.samples,getattr(args,'indices',None))
    capture,capture_inverse=project_capture_driver(args.capture_driver.read_text('utf8'))
    qualifier,qualifier_inverse=BASE.project_driver(args.qualifier_driver.read_text('utf8'),ROOT);G.capture_guard_line(capture)
    wrapper=context_wrapper(args.context,c);entry=ROOT/'.boom/windowless-tools-v769-a/entry.py'
    inputs=[io.artifact(__file__),io.artifact(BASE.__file__),io.artifact(G.__file__),writer,io.artifact(entry),
            *[io.artifact(path)for path in [args.context,args.capture_driver,args.qualifier_driver]],c['state_ref'],c['actual_parent_ref'],c['current_PE'],c['namespace_ref'],c['current_entry'],parent_execution]
    for ref in inputs:io.checked(ref)
    output.mkdir(parents=True);lock=threading.Lock();outcomes=[];failures=[];started=[]
    with (output/'children.jsonl').open('x',encoding='utf8')as children,(output/'outcomes.jsonl').open('x',encoding='utf8')as ledger:
        def record(stream,row):
            with lock:stream.write(json.dumps(row)+'\n');stream.flush();print(json.dumps(row),flush=True)
        def child(index,folder,name,text):
            script=io.save(folder/name,text);prefix=folder/name.removesuffix('.py')
            with Path(str(prefix)+'.stdout.log').open('xb')as stdout,Path(str(prefix)+'.stderr.log').open('xb')as stderr:
                process=subprocess.Popen([sys.executable,'-B','-I',str(entry),script['path']],cwd=ROOT,stdin=subprocess.DEVNULL,
                    stdout=stdout,stderr=stderr,creationflags=subprocess.CREATE_NO_WINDOW)
                row=dict(sample=index,script=script,PID=process.pid,CreateNoWindow=True,status='running',started=time.time());record(children,row)
                code=process.wait();row.update(status='completed',exit_code=code);record(children,row)
            return code,script,io.artifact(Path(str(prefix)+'.stdout.log')),io.artifact(Path(str(prefix)+'.stderr.log'))
        def observe(index):
            folder=output/('sample-'+str(index));folder.mkdir()
            context=io.save(folder/'consumer-context.py',wrapper);writer_copy=io.save(folder/'writer-source-a.json',io.checked(writer).read_bytes())
            code,script,stdout,stderr=child(index,folder,'capture.py',capture)
            base=folder/'hidden-request-a'
            require((base/'observation/owned-process.json').is_file(),'Capture worker exited before its ownership receipt; inspect '+stderr['path'])
            owned=io.artifact(base/'observation/owned-process.json');owner=io.read(owned)
            execution=io.artifact(base/'observation/execution.json');executed=io.read(execution);plan_ref=io.artifact(base/'plan.json');plan=io.read(plan_ref)
            require(owner['created_by_this_tool']and owner['debug_only_this_process']and executed['owned_pid']==owner['pid'],'Owned native process required')
            require(owner['executable']['digest']==c['build']['EXE']['digest'],'Exact actual native image required')
            require(c['actual_parent_ref']in plan['input_pins']and c['current_PE']in plan['input_pins'],'Observation must retain exact actual build and PE pins')
            pins=[context,writer_copy,script,stdout,stderr,owned,execution,plan_ref,owner['executable'],*plan['input_pins']]
            if code:
                missing=G.natural_miss(worker=Path(script['path']),source=capture,stderr=io.checked(stderr).read_text('utf8'),worker_exit=code,
                    execution=executed,owner=owner,expected_exit=expected_exit,expected_executable_digest=c['build']['EXE']['digest'],
                    capture_outputs_present=any(path.exists()for path in [base/'verification.json',base/'observation/result.json',base/'observation/definition.class',folder/'next-frontier-a.json']))
                samples=[io.artifact(path)for path in sorted((base/'observation').glob('first16-*.json'))];pins+=samples
                row=dict(missing,index=index,owned_process=owned,execution=execution,original_capture_stderr=stderr,original_capture_stdout=stdout,
                    first_kind16_samples=samples,capture_source=script,no_retry=True,inputs=pins)
            else:
                capture_ref=io.artifact(base/'verification.json');captured=io.read(capture_ref)
                require(captured['verified']and captured['actual_build']==c['actual_parent_ref']and captured['actual_PE']==c['current_PE']and captured['inputs_before_after_equal'],
                        'Complete unchanged positive capture required')
                qcode,qscript,qout,qerr=child(index,folder,'qualify.py',qualifier)
                require(qcode==0,'Qualifier failed; inspect '+str(folder/'qualify.stderr.log'))
                frontier=io.artifact(folder/'next-frontier-a.json');value=io.read(frontier)
                require(value['verified']and value['actual_build']==c['actual_parent_ref']and value['actual_PE']==c['current_PE'],'Exact actual frontier authority required')
                normalized=io.artifact(folder/'next-capture-a.json');raw=value['requested_Classfile'];pins += [capture_ref,qscript,qout,qerr,frontier,normalized,raw,*captured['inputs']]
                row=dict(verified=True,index=index,kind='captured_original_Classfile',PID=owner['pid'],owned_process=owned,execution=execution,capture=capture_ref,
                    frontier=frontier,normalized=normalized,Classfile=raw,qualified=value['current_source_qualification']['qualified'],no_retry=True,inputs=pins)
            for pin in pins:io.checked(pin)
            proof=io.save(folder/'outcome.json',row);row=dict(row,outcome_proof=proof);record(ledger,row)
            return row
        # Schedule only after prior completions are accounted for. A technical
        # failure drains already-started workers without starting further work.
        next_index=0;running={};stop=False
        with ThreadPoolExecutor(max_workers=args.workers)as pool:
            while running or (next_index<args.samples and not stop):
                while not stop and len(running)<args.workers and next_index<args.samples:
                    index=indices[next_index];next_index+=1;started.append(index);running[pool.submit(observe,index)]=index
                done,_=wait(running,return_when=FIRST_COMPLETED)
                for future in done:
                    index=running.pop(future)
                    try:outcomes.append(future.result())
                    except Exception as error:
                        stop=True;failure=dict(index=index,kind='unclassified_worker_failure',error=repr(error),original_folder=str(output/('sample-'+str(index))),
                            restarted=False,original_receipts_retained=True);failures.append(failure);record(ledger,failure)
    outcomes.sort(key=lambda row:row['index']);positive=[row for row in outcomes if row['kind']=='captured_original_Classfile'];negative=[row for row in outcomes if row['kind']=='natural_exit_without_requested_capture']
    pids=[row['PID']for row in outcomes];require(len(pids)==len(set(pids)),'Native process identifiers must be distinct in this bounded collection')
    for row in outcomes:inputs += row['inputs']+[row['outcome_proof']]
    inputs += [io.artifact(output/'children.jsonl'),io.artifact(output/'outcomes.jsonl')]
    for pin in inputs:io.checked(pin)
    complete=not failures and len(outcomes)==args.samples
    result=dict(verified=complete,scope='build_time_actual_observation_accounting',actual_parent=c['actual_parent_ref'],actual_PE=c['current_PE'],namespace=c['namespace_ref'],
        planned_samples=args.samples,scheduled_indices=indices,workers=args.workers,started_samples=started,observed_samples=len(outcomes),unstarted_samples=indices[next_index:],
        observations=outcomes,samples=positive,uncaptured_observations=negative,technical_failures=failures,complete_collection=complete,
        all_observed_outcomes_accounted_for=not failures,all_distinct_processes=True,original_process_PIDs=pids,no_observation_restarted=True,
        no_capture_miss_relabelled_as_Classfile=True,all_input_and_writer_bindings_current=True,source_projections=dict(capture=capture_inverse,qualifier=qualifier_inverse),
        inputs=inputs,compiled=False,linked=False,full_game_ready=False)
    ref=io.save(output/('verification.json'if complete else'partial-failure.json'),result)
    print(json.dumps(dict(verified=complete,outcomes=ref,captured=len(positive),uncaptured=len(negative),technical_failures=len(failures),
        unique_Classfiles=len({row['Classfile']['digest']['sha256']for row in positive}))),flush=True)
    require(complete,'Inspect partial-failure.json and original worker receipts; no automatic retry was performed')

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ['context','writer','capture-driver','qualifier-driver','output']:parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--samples',type=int,default=8);parser.add_argument('--workers',type=int,default=2)
    parser.add_argument('--indices',type=int,nargs='+');run(parser.parse_args())
