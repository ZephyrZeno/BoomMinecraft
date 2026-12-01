"""Prepare, or explicitly Root-build, one actual/canonical CPU snapshot pair."""
from pathlib import Path
import argparse,importlib.util,json,subprocess,sys,traceback
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
s=importlib.util.spec_from_file_location('uniform667_build_Source',HERE/'vulkan-ui-uniform-source.py');U=importlib.util.module_from_spec(s);s.loader.exec_module(U)

def execute(command,log,receipt):
    with Path(log).open('xb') as stream:
        proc=subprocess.run([str(x) for x in command],stdout=stream,stderr=subprocess.STDOUT,timeout=60,
            creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
    U.save(receipt,dict(exit_code=proc.returncode,natural_termination=True))
    U.check(proc.returncode==0,'Root tool failed; preserved '+str(log))

def build(output,source_verification,tools_dir,execute_root=False,native_tests=False):
    U.check(not native_tests or execute_root,'Native fixture requires explicit Root execution')
    proof,contract=U.load_prepared(source_verification);out=U.fresh_output(output);tools=Path(tools_dir).resolve()
    ml,link=tools/'ml64.exe',tools/'link.exe';U.check(ml.is_file() and link.is_file(),'Explicit installed Root tool paths')
    refs=proof['inputs']+[U.artifact(p) for p in (source_verification,ml,link,__file__,sys.executable)]+[proof['contract']]
    asm=U.checked(proof['assembly']).read_bytes();plans=[];units=[];dll=out/'uniform-snapshot.dll'
    try:
        for mode in ('actual','canonical'):
            d=out/mode;d.mkdir();a=d/'uniform.asm';o=d/'uniform.obj'
            U.save(a,asm.decode('utf-8'));command=[str(ml),'/nologo','/c','/Fo'+str(o),str(a)]
            plan=dict(mode=mode,source=U.artifact(a),object=str(o),command=command);U.save(d/'command.json',plan);plans.append(plan)
            if execute_root:
                execute(command,d/'assembler.log',d/'result.json');units.append(dict(mode=mode,assembly=U.artifact(a),object=U.artifact(o)))
        link_command=[str(link),'/NOLOGO','/DLL','/NOENTRY','/NODEFAULTLIB','/MACHINE:X64','/OUT:'+str(dll),str(out/'actual/uniform.obj')]+['/EXPORT:'+x for x in U.EXPORTS]
        native_command=[sys.executable,'-B','-I',str(U.ROOT/'tests/vulkan_ui_uniform_native.py'),'--execute-root-native',
            '--dll',str(dll),'--source-verification',str(Path(source_verification).resolve()),'--receipt',str(out/'native-tests.json')]
        U.save(out/'link-command.json',link_command);U.save(out/'native-command.json',native_command)
        plan=dict(verified=True,source_only=not execute_root,source_verification=U.artifact(source_verification),contract=proof['contract'],
            assembly_pairs=plans,ML64_invocations_planned=2,link_command=link_command,native_command=native_command,
            DLL_exports=list(U.EXPORTS),inputs=refs,CPU_writer_delivery_language='ASM',original_Java_adapter=False,GPU_executed=False,full_game_ready=False)
        if not execute_root:
            for ref in refs:U.checked(ref)
            plan.update(assembler_executed=False,LINK_executed=False,Native_executed=False,inputs_before_after_equal=True)
            return U.save(out/'build-plan.json',plan)
        C=U.module('uniform667_complete_COFF_reader',U.ROOT/'scripts/jimage-owner-candidate.py');refs.append(U.artifact(C.__file__))
        a,b=[C.normalized_coff(U.checked(row['object'])) for row in units]
        U.check(a==b and set(a['exports'])==set(U.EXPORTS) and not a['imports'],'Complete paired CPU COFF equality and closed exports/no imports')
        execute(link_command,out/'link.log',out/'link-result.json')
        native_ref=None
        if native_tests:
            execute(native_command,out/'native.log',out/'native-result.json');native_ref=U.artifact(out/'native-tests.json')
            U.check(U.read(native_ref['path'])['verified'],'Actual Root Native fixture proof')
        for ref in refs:U.checked(ref)
        return U.save(out/'verification.json',dict(verified=True,source_verification=U.artifact(source_verification),contract=proof['contract'],
            units=units,complete_nondebug_COFF_equal=True,ML64_invocations=2,LINK_invocations=1,DLL=U.artifact(dll),
            Native_fixture=native_ref,Native_CPU_executed=bool(native_ref),inputs=refs,inputs_before_after_equal=True,
            only_standalone_CPU_component=True,automatic_launcher_or_Java_adapter=False,Vulkan_GPU_or_Guest_executed=False,full_game_ready=False))
    except BaseException as error:
        U.save(out/'first-failure.json',dict(error=repr(error),traceback=traceback.format_exc(),execute_root=execute_root,
            original_Java_adapter=False,GPU_or_Guest_executed=False));raise

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('output','source-verification','tools-dir'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--execute-root',action='store_true');p.add_argument('--native-tests',action='store_true');a=p.parse_args();print(json.dumps(build(**vars(a))))
