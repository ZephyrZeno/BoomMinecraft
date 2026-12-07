"""Exercise actual NIO COFF entry guards with opaque Context32 metadata.

Unreached class/field/Java peers are controlled assembly labels. These tests
cover admission/pending preservation; original initIDs execution is established
separately by the real startup image, never by these peers.
"""
from pathlib import Path
import argparse,ctypes as C,importlib.util,json,subprocess,copy
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
A=load('nio_ctx_test_io',ROOT/'scripts/original-source-delta.py')
F=load('nio_ctx_test_source',ROOT/'scripts/nio-context-abi-source.py')
E=load('nio_ctx_test_coff',ROOT/'.boom/post-hidden-normal-actual-graph-review-v663-a/pe-evidence-e.py')
def run(args):
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom');out.mkdir()
    mr=A.artifact(args.machine);machine=json.loads(A.checked(mr).read_bytes());assert machine['verified']and machine['guards']==10
    inputs=[mr,A.artifact(__file__),A.artifact(F.__file__)];rows=[];refusals=[]
    specs={'dispatcher':('boom_windows_nio_dispatcher_init_ids','boom_windows_nio_dispatcher_pool',20), 'attributes':('boom_provider_windows_nio_file_attributes_service',None,7),'error':('boom_windows_nio_throw_error',None,7)}
    for u,r in zip(machine['units'],machine['projections']):
        p=json.loads(A.checked(r).read_bytes());family=p['family'];old=A.checked(p['previous']['assembly']).read_text(encoding='utf8');current=A.checked(u['assembly']).read_text(encoding='utf8');assert F.restore(current,p)==old
        for name,mutate in [('guard-count',lambda d:d.update(guards=d['guards']+1)),('opaque-offset',lambda d:d.update(Context_opaque_offset=16)),('whole-kernel',lambda d:d.update(projected_kernel=d['projected_kernel']+'; changed\n'))]:
            q=copy.deepcopy(p);mutate(q)
            try:F.restore(current,q)
            except ValueError:refusals.append(dict(family=family,mutation=name,rejected=True))
            else:raise AssertionError('Invalid projection accepted')
        target,pool,expected=specs[family]
        for version,objref in [('legacy',p['previous']['object']),('current',u['object'])]:
            folder=out/(family+'-'+version);folder.mkdir();obj=A.checked(objref);coff=E.COFF(obj)
            try:
                assert target in coff.public
                if family=='attributes'and target not in coff.public:raise AssertionError('Wrong current query symbol')
                undefined=sorted({row[0]for row in coff.symbols.values()if row[2]==0 and row[4]==2 and row[0].startswith('boom_')})
            finally:coff.close()
            asm=folder/'peers.asm';asm.write_text('option casemap:none\n.code\n'+''.join('PUBLIC '+n+'\n'+n+' LABEL BYTE\n BYTE 0C3h\n BYTE 127 DUP(0)\n'for n in undefined)+'END\n',encoding='utf8')
            fixture=folder/'peers.obj';dll=folder/'guard.dll';exports=[target]+([pool+',DATA']if pool else[])
            commands=[[str(args.assembler),'/nologo','/c','/Fo'+str(fixture),str(asm)],[str(args.linker),'/NOLOGO','/DLL','/NOENTRY','/MACHINE:X64','/NODEFAULTLIB','/OUT:'+str(dll),str(obj),str(fixture),str(args.kernel32)]+['/EXPORT:'+n for n in exports]]
            for i,command in enumerate(commands):
                with(folder/('tool-'+str(i)+'.log')).open('xb')as log:result=subprocess.run(command,stdout=log,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW,timeout=60)
                assert result.returncode==0,(family,version,i)
            lib=C.WinDLL(str(dll));function=getattr(lib,target);function.restype=C.c_uint32
            function.argtypes=[C.c_void_p,C.c_void_p,C.c_void_p,C.c_uint32]if family!='error'else[C.c_void_p,C.c_uint32,C.c_void_p]
            pool_addr=C.addressof((C.c_byte*224).in_dll(lib,pool))if pool else None
            observations=[]
            for opaque in(0,0x123456789abcdef0):
                for kind,pending in((0,0),(0,0x1000),(11,0)):
                    context=(C.c_uint64*4)((777<<32)|kind,888+(5<<32),pending,opaque);before=list(context)
                    if family=='error':function(context,5,None)
                    else:function(context,None,pool_addr,1 if family=='dispatcher'else 0)
                    admitted=(pending==0 if version=='current'else opaque==0 and(pending==0 or family=='dispatcher'))
                    want=kind or(expected if admitted else 0)
                    assert context[0]==(777<<32)|want and list(context)[1:]==before[1:],(family,version,opaque,kind,pending,list(context),want)
                    observations.append(dict(opaque_nonzero=bool(opaque),preexisting_kind=kind,preexisting_pending=bool(pending),returned_kind=want,all_other_Context_bits_preserved=True))
            rows.append(dict(family=family,version=version,object=objref,DLL=A.artifact(dll),peers=A.artifact(asm),observations=observations,unreached_Java_and_metadata_peers_controlled=True))
        inputs.extend([r,u['assembly'],u['object'],p['previous']['assembly'],p['previous']['object'],p['kernel']])
    for r in inputs:A.checked(r)
    value=dict(verified=True,machine=mr,cases=rows,assertions=sum(len(r['observations'])for r in rows),Source_refusals=refusals,guard_only=True,original_initIDs_success_claimed=False,inputs=inputs,inputs_before_after_equal=True,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(value,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,assertions=value['assertions'],refusals=len(refusals),evidence=A.artifact(path))),flush=True)
if __name__=='__main__':
    p=argparse.ArgumentParser()
    for n in('machine','assembler','linker','kernel32','output'):p.add_argument('--'+n,type=Path,required=True)
    run(p.parse_args())
