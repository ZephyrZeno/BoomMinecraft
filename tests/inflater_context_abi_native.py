"""Native admission for both Inflater Context32 projections.

NULL pool/argv stops before decoder, heap or Java callbacks. Actual registration
and decompression must be verified separately in the original-entry image.
"""
from pathlib import Path
import argparse,ctypes as C,importlib.util,json,subprocess,copy
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
A=load('inflater_context_test_IO',ROOT/'scripts/original-source-delta.py')
F=load('inflater_context_test_Source',ROOT/'scripts/inflater-context-abi-source.py')
E=load('inflater_context_test_COFF',ROOT/'.boom/post-hidden-normal-actual-graph-review-v663-a/pe-evidence-e.py')


def run(args):
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir()
    mr=A.artifact(args.machine);machine=json.loads(A.checked(mr).read_bytes());assert machine['verified']and machine['guards']==4 and len(machine['units'])==2
    inputs=[A.artifact(__file__),A.artifact(F.__file__),mr];results=[];refusals=[]
    for unit in machine['units']:
        projection_ref=unit['source_inverse'];projection=json.loads(A.checked(projection_ref).read_bytes());family=projection['family'];_,service,guards=F.SPECS[family];assert projection['guards']==guards
        old=A.checked(projection['previous']['assembly']).read_text(encoding='utf8');current=A.checked(unit['assembly']).read_text(encoding='utf8');assert F.restore(current,projection)==old
        refused=[]
        mutations=[('guard-count',dict(guards=guards+1)),('opaque-offset',dict(Context_opaque_offset=16)),('pending-offset',dict(Context_pending_offset=24)),('service-identity',dict(service='other')),('family-identity',dict(family='service'if family=='ids'else'ids')),('whole-kernel',dict(projected_kernel=projection['projected_kernel']+'; changed\n'))]
        for name,change in mutations:
            forged=copy.deepcopy(projection);forged.update(change)
            try:F.restore(current,forged)
            except ValueError:refused.append(name)
            else:raise AssertionError('Invalid Inflater projection accepted: '+family+'/'+name)
        refusals.append(dict(family=family,rejected=refused));folder=out/family;folder.mkdir()
        for version,objref in(('legacy',projection['previous']['object']),('current',unit['object'])):
            target=folder/version;target.mkdir();obj=A.checked(objref);coff=E.COFF(obj)
            try:assert service in coff.public;undefined=sorted({r[0]for r in coff.symbols.values()if r[2]==0 and r[4]==2 and r[0].startswith('boom_')})
            finally:coff.close()
            asm=target/'unreached-peers.asm';asm.write_text('option casemap:none\n.code\n'+''.join('PUBLIC '+n+'\n'+n+' LABEL BYTE\n BYTE 0C3h\n BYTE 127 DUP(0)\n'for n in undefined)+'END\n',encoding='utf8');peer=target/'unreached-peers.obj';dll=target/'guard.dll'
            commands=[[str(args.assembler),'/nologo','/c','/Fo'+str(peer),str(asm)],[str(args.linker),'/NOLOGO','/DLL','/NOENTRY','/MACHINE:X64','/NODEFAULTLIB','/OUT:'+str(dll),str(obj),str(peer),str(args.kernel32),'/EXPORT:'+service]]
            for i,command in enumerate(commands):
                with(target/('tool-'+str(i)+'.log')).open('xb')as log:result=subprocess.run(command,stdout=log,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW,timeout=60)
                assert result.returncode==0,(family,version,i)
            lib=C.WinDLL(str(dll));function=getattr(lib,service);function.restype=C.c_uint64;function.argtypes=[C.c_void_p,C.c_void_p,C.c_void_p,C.c_uint32];cases=[]
            for operation in((0,)if family=='ids'else range(1,11)):
                for opaque in(0,0x123456789abcdef0):
                    for kind,pending in((0,0),(0,0x1000),(11,0)):
                        ctx=(C.c_uint64*4)((777<<32)|kind,888+(5<<32),pending,opaque);before=list(ctx);result=function(ctx,None,None,operation);want=kind or(7 if pending==0 and(version=='current'or opaque==0)else 0)
                        assert result==0 and ctx[0]==(777<<32)|want and list(ctx)[1:]==before[1:],(family,version,operation,opaque,kind,pending,list(ctx),want)
                        cases.append(dict(operation=operation,opaque_nonzero=bool(opaque),existing_kind=kind,existing_pending=bool(pending),result=result,returned_kind=want,PC_UID_depth_pending_and_opaque_preserved=True))
            results.append(dict(family=family,version=version,object=objref,DLL=A.artifact(dll),unreached_peers=A.artifact(asm),cases=cases));inputs +=[objref,A.artifact(asm),A.artifact(dll)]
        inputs +=[projection_ref,projection['kernel'],projection['previous']['assembly'],unit['assembly'],unit['canonical_object']]
    inputs +=[A.artifact(args.assembler),A.artifact(args.linker),A.artifact(args.kernel32)]
    for r in inputs:A.checked(r)
    value=dict(verified=True,machine=mr,assertions=sum(len(r['cases'])for r in results),cases=results,Source_refusals=refusals,guard_admission_only=True,real_registration_decoder_Java_or_heap_execution_claimed=False,inputs=inputs,inputs_before_after_equal=True,full_game_ready=False);path=out/'verification.json';path.write_text(json.dumps(value,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,evidence=A.artifact(path),assertions=value['assertions'],refusals=sum(len(r['rejected'])for r in refusals))),flush=True)


if __name__=='__main__':
    cli=argparse.ArgumentParser()
    for name in('machine','assembler','linker','kernel32','output'):cli.add_argument('--'+name,type=Path,required=True)
    run(cli.parse_args())
