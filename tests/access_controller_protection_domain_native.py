"""Actual static AccessController native pair; reuse unchanged551 service.

The small DLL executes the actual new native leaf with real normal Class/heap
queries. The outer traced facade is assembled, not executed by this fixture.
"""
import argparse
import ctypes as C
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
import traceback

sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent;ROOT=HERE.parent
TOOLS=Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')
SDK=Path('C:/Program Files (x86)/Windows Kits/10/Lib/10.0.26100.0/um/x64/kernel32.lib')

def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m

T=load('acpd556_formal_fixtures',ROOT/'tests/class_protection_domain_native.py')
S=load('access_controller_pd_source',ROOT/'scripts/access-controller-protection-domain-source.py')
check,artifact,fn=T.check,T.artifact,T.fn
U,Q,P=T.U,T.Q,T.P

def read(path):return json.loads(Path(path).read_text(encoding='utf-8-sig'))
def save(path,value):
    with Path(path).open('x',encoding='utf-8',newline='\n')as f:
        if isinstance(value,str):f.write(value)
        else:json.dump(value,f,indent=2);f.write('\n')
    return artifact(path)

def assemble(text,path):
    asm,obj=path.with_suffix('.asm'),path.with_suffix('.obj');save(asm,text)
    r=subprocess.run([str(TOOLS/'ml64.exe'),'/nologo','/c','/Fo'+str(obj),str(asm)],capture_output=True,timeout=60,creationflags=subprocess.CREATE_NO_WINDOW)
    path.with_suffix('.log').write_bytes(r.stdout+r.stderr);check(r.returncode==0,'ML64 failed '+str(path))
    return asm,obj


def main(args):
    out=args.output.resolve()
    check(os.name=='nt' and out.is_relative_to(ROOT/'.boom') and not out.exists(),'Fresh Windows ignored output required')
    out.mkdir(parents=True);start=time.monotonic();stage='source-and-frozen-service'
    refs=[]
    try:
        save(out/'owned-job.json',dict(pid=os.getpid(),scope='one small adapter pair/native DLL',timeout_seconds=60))
        provider_path=args.shared_service_candidate
        provider=read(provider_path)
        shared_proof=read(args.shared_service_verification)
        check(shared_proof['verified'] and shared_proof['candidate']==artifact(provider_path),'Shared provider proof must match the explicit candidate')
        shared=next(u for u in provider['units']if u['role']=='class-protection-domain-service')
        # These three fixture pieces were already actually assembled for551;
        # no old provider or fixture object is assembled again here.
        old_fixture=args.fixture_object
        rtlib=args.runtime_library
        rtdll=args.runtime_dll
        inputs=[Path(__file__),Path(S.__file__),Path(T.__file__),Path(T.F.__file__),Path(T.O.__file__),Path(T.B.__file__),
                args.class_row,args.class_file,provider_path,
                args.shared_service_verification,old_fixture,rtlib,rtdll,SDK,
                TOOLS/'ml64.exe',TOOLS/'link.exe']+[Path(shared[k]['path'])for k in ('assembly','object','canonical_assembly','canonical_object')]
        refs=[artifact(p)for p in inputs];save(out/'inputs-before.json',refs)
        for k in ('assembly','object','canonical_assembly','canonical_object'):
            check(artifact(shared[k]['path'])==shared[k],'frozen551 shared artifact changed')
        row=read(args.class_row);raw=args.class_file.read_bytes()
        native=S.project(row,raw,T.F.original_methods);text=S.render(native,T.F.native_adapter)
        save(out/'original-native.json',native)
        d=out/'access-controller-protection-domain-native';d.mkdir()
        a=assemble(text,d/'actual');b=assemble(text,d/'canonical')
        an,bn=T.O.normalized_coff(a[1]),T.O.normalized_coff(b[1]);check(an==bn,'complete actual/canonical COFF')
        adapter=dict(role='access-controller-protection-domain-native',assembly=artifact(a[0]),object=artifact(a[1]),
                     canonical_assembly=artifact(b[0]),canonical_object=artifact(b[1]),exports=an['exports'],imports=an['imports'])
        # Link-only data for the unexecuted normal facade; no fake Java frame is
        # entered. Tests export/call _native, whose real argv[0] is Class.
        link_data=f'''OPTION CASEMAP:NONE
.data?
ALIGN 8
PUBLIC boom_class{native['class_id']}
boom_class{native['class_id']} BYTE 64 DUP(?)
PUBLIC boom_trace_pool
boom_trace_pool BYTE 48 DUP(?)
PUBLIC boom_trace_method{native['method']}
boom_trace_method{native['method']} BYTE 32 DUP(?)
END
'''
        data=assemble(link_data,out/'unexecuted-facade-link-data')
        dll=out/'access-controller-protection-domain.dll'
        exports=[f"boom_m{native['method']}_native",'boom_class_protection_domain_service','boom_class_protection_domain_pool',
                 'boom_java_class_pool','boom_provider_access_pool','fixture_writer_enter','fixture_writer_exit']
        cmd=[str(TOOLS/'link.exe'),'/NOLOGO','/DLL','/NOENTRY','/MACHINE:X64','/NODEFAULTLIB','/DYNAMICBASE','/NXCOMPAT','/BREPRO',
             '/OUT:'+str(dll),str(a[1]),shared['object']['path'],str(old_fixture),str(data[1]),str(rtlib),str(SDK),
             *['/EXPORT:'+n for n in exports]]
        stage='small-DLL';r=subprocess.run(cmd,capture_output=True,timeout=60,creationflags=subprocess.CREATE_NO_WINDOW)
        (out/'link.log').write_bytes(r.stdout+r.stderr);check(r.returncode==0,'small static native DLL LINK')
        shutil.copyfile(rtdll,out/'boom-runtime.dll')
        original=T.Fixture
        class StaticFixture(original):
            def call(self,ident=None,*,receiver=None,pool=None,operation=0,ctx=None):
                if receiver is None:receiver=self.mirrors[ident]
                args=(Q*1)(receiver)
                if pool is not None or operation:
                    return fn(self.dll,'boom_class_protection_domain_service',P,P,P,P,U)(C.byref(ctx or self.ctx),C.addressof(args),pool or self.pool_addr,operation)
                return fn(self.dll,f"boom_m{native['method']}_native",P,P,P)(C.byref(ctx or self.ctx),C.addressof(args))
        T.Fixture=StaticFixture
        print(json.dumps(dict(stage='pair and LINK0; static native leaf cases',pid=os.getpid())),flush=True)
        stage='native-static-Class-parameter-cases'
        with os.add_dll_directory(str(out)):
            rt=C.WinDLL(str(out/'boom-runtime.dll'));nd=C.WinDLL(str(dll));cases=T.cases(rt,nd)
        cases_ref=save(out/'cases.json',cases)
        check(len(cases)==17 and refs==[artifact(r['path'])for r in refs],'case count/input identities')
        proof=dict(verified=True,scope='actual static56254 native leaf + frozen551 service; not original Java facade or wholeVM',
            units=[adapter,shared],complete_COFF_equal=True,actual_canonical_source_byte_equal=True,
            reused_service_candidate=artifact(provider_path),reused_service_verification=artifact(args.shared_service_verification),
            native_leaf_from_actual_adapter_object_executed=True,outer_traced_facade_executed=False,
            static_Class_parameter_argv_index=0,argument_count=1,case_count=17,cases=cases_ref,DLL=artifact(dll),
            defensive_null_Class_builtin4=True,null_Class_JVM_reference_executed=False,
            all_fixture_heaps_closed=True,four_real_OS_threads=True,Access_shared_lock_verified=True,
            original_Frame_unchanged=True,Class_mirror_PD_field_synchronization=False,
            original_Java_PD_constructor_or_public_wrapper_executed=False,whole_LINK_VM_SourceV=False,
            inputs_before_after_equal=True,inputs=refs,elapsed_seconds=time.monotonic()-start)
        p=save(out/'verification.json',proof);print(json.dumps(dict(verified=True,verification=p,case_count=17)),flush=True)
    except BaseException as exc:
        save(out/'first-failure.json',dict(stage=stage,error=repr(exc),traceback=traceback.format_exc(),inputs=refs));raise


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ('output','class-row','class-file','shared-service-candidate','shared-service-verification','fixture-object','runtime-library','runtime-dll'):
        parser.add_argument('--'+key,type=Path,required=True)
    main(parser.parse_args())
