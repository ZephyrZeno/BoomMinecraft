"""Compare actual legacy/current Perf admission with opaque Context metadata.

Invalid pool/argv prevents IO and all Java/heap peers from being reached. Real
file operations must be verified separately in the original-entry image.
"""
from pathlib import Path
import argparse,ctypes as C,importlib.util,json,subprocess,copy
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
A=load('perf_context_test_IO',ROOT/'scripts/original-source-delta.py')
F=load('perf_context_test_Source',ROOT/'scripts/perf-context-abi-source.py')
E=load('perf_context_test_COFF',ROOT/'.boom/post-hidden-normal-actual-graph-review-v663-a/pe-evidence-e.py')


def run(args):
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir()
    mr=A.artifact(args.machine);machine=json.loads(A.checked(mr).read_bytes());assert machine['verified']and machine['guards']==1
    unit,=machine['units'];projection_ref=machine['projection'];projection=json.loads(A.checked(projection_ref).read_bytes());old=A.checked(projection['previous']['assembly']).read_text(encoding='utf8');current=A.checked(unit['assembly']).read_text(encoding='utf8');assert F.restore(current,projection)==old
    refused=[]
    for name,mutate in(('guard-count',lambda p:p.update(guards=2)),('opaque-offset',lambda p:p.update(Context_opaque_offset=16)),('pending-offset',lambda p:p.update(Context_pending_offset=24)),('service-identity',lambda p:p.update(service='other')),('whole-kernel',lambda p:p.update(projected_kernel=p['projected_kernel']+'; changed\n'))):
        forged=copy.deepcopy(projection);mutate(forged)
        try:F.restore(current,forged)
        except ValueError:refused.append(name)
        else:raise AssertionError('Invalid Perf projection accepted: '+name)
    inputs=[A.artifact(__file__),A.artifact(F.__file__),A.artifact(F.KERNEL),mr,projection_ref];results=[]
    for version,objref in(('legacy',projection['previous']['object']),('current',unit['object'])):
        folder=out/version;folder.mkdir();obj=A.checked(objref);coff=E.COFF(obj)
        try:assert F.SERVICE in coff.public;undefined=sorted({r[0]for r in coff.symbols.values()if r[2]==0 and r[4]==2 and r[0].startswith('boom_')})
        finally:coff.close()
        asm=folder/'unreached-peers.asm';asm.write_text('option casemap:none\n.code\n'+''.join('PUBLIC '+n+'\n'+n+' LABEL BYTE\n BYTE 0C3h\n BYTE 127 DUP(0)\n'for n in undefined)+'END\n',encoding='utf8');peer=folder/'unreached-peers.obj';dll=folder/'guard.dll'
        synchronization=args.kernel32.with_name('synchronization.lib')
        commands=[[str(args.assembler),'/nologo','/c','/Fo'+str(peer),str(asm)],[str(args.linker),'/NOLOGO','/DLL','/NOENTRY','/MACHINE:X64','/NODEFAULTLIB','/OUT:'+str(dll),str(obj),str(peer),str(args.kernel32),str(synchronization),'/EXPORT:'+F.SERVICE]]
        for i,command in enumerate(commands):
            with(folder/('tool-'+str(i)+'.log')).open('xb')as log:result=subprocess.run(command,stdout=log,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW,timeout=60)
            assert result.returncode==0,(version,i)
        lib=C.WinDLL(str(dll));function=getattr(lib,F.SERVICE);function.restype=C.c_uint64;function.argtypes=[C.c_void_p,C.c_void_p,C.c_void_p,C.c_uint32];cases=[]
        for operation in range(7):
            for opaque in(0,0x123456789abcdef0):
                for kind,pending in((0,0),(0,0x1000),(11,0)):
                    ctx=(C.c_uint64*4)((777<<32)|kind,888+(5<<32),pending,opaque);before=list(ctx);result=function(ctx,None,None,operation);want=kind or(7 if pending==0 and(version=='current'or opaque==0)else 0)
                    assert result==0 and ctx[0]==(777<<32)|want and list(ctx)[1:]==before[1:],(version,operation,opaque,kind,pending,list(ctx),want)
                    cases.append(dict(operation=operation,opaque_nonzero=bool(opaque),existing_kind=kind,existing_pending=bool(pending),result=result,returned_kind=want,PC_UID_depth_pending_and_opaque_preserved=True))
        results.append(dict(version=version,object=objref,DLL=A.artifact(dll),unreached_peers=A.artifact(asm),cases=cases));inputs+=[objref,A.artifact(asm),A.artifact(dll)]
    inputs +=[projection['previous']['assembly'],unit['assembly'],unit['canonical_object'],A.artifact(args.assembler),A.artifact(args.linker),A.artifact(args.kernel32),A.artifact(synchronization)]
    for r in inputs:A.checked(r)
    value=dict(verified=True,machine=mr,assertions=sum(len(r['cases'])for r in results),cases=results,Source_refusals=refused,guard_admission_only=True,real_IO_Java_or_heap_execution_claimed=False,inputs=inputs,inputs_before_after_equal=True,full_game_ready=False);path=out/'verification.json';path.write_text(json.dumps(value,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,evidence=A.artifact(path),assertions=value['assertions'],refusals=len(refused))),flush=True)


if __name__=='__main__':
    cli=argparse.ArgumentParser()
    for name in('machine','assembler','linker','kernel32','output'):cli.add_argument('--'+name,type=Path,required=True)
    run(cli.parse_args())
