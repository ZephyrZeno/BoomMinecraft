"""Root-only separate pending-end hook DLL for the stale-frame regression.

Production E object/DLL is unchanged. The hook returns1460 before lower end;
this is a controlled caller-visible pause,not a real GPU/driver timeout.
"""
from pathlib import Path
import argparse
import hashlib
import importlib.util
import json
import subprocess
import sys
import traceback

HERE=Path(__file__).resolve().parent
PACKAGE=HERE.parent
sp=importlib.util.spec_from_file_location('gui691_yield_Source',PACKAGE/'scripts/vulkan-gui-pipeline-runtime-source.py');S=importlib.util.module_from_spec(sp);sp.loader.exec_module(S)
HOOK='''option casemap:none
.code
PUBLIC fixture_gui_yield_end
fixture_gui_yield_end PROC
 mov eax,1460
 ret
fixture_gui_yield_end ENDP
END
'''


def variant(raw):
    changes=[(b'EXTERN GetCurrentThreadId:PROC\n',b'EXTERN GetCurrentThreadId:PROC\nEXTERN fixture_gui_yield_end:PROC\n'),
        (b' call boom_vulkan_frame_owner_end\n',b' call fixture_gui_yield_end\n')]
    new=raw;edits=[]
    for before,after in changes:
        S.need(new.count(before)==1,'Sole test-hook seam')
        at=new.index(before);new=new[:at]+after+new[at+len(before):]
        edits.append(dict(offset=at,before=before.decode(),after=after.decode()))
    inverse=new
    for e in reversed(edits):
        at=e['offset'];a=e['before'].encode();b=e['after'].encode()
        S.need(inverse[at:at+len(b)]==b,'Exact hook inverse bytes');inverse=inverse[:at]+a+inverse[at+len(b):]
    S.need(inverse==raw,'Complete unmodified production E Source restored')
    return new,dict(verified=True,edits=edits,complete_production_Source_inverse=True,
        controlled_pending_end_hook=True,actual_GPU_timeout=False,production_object_changed=False,
        production_Source_SHA256=hashlib.sha256(raw).hexdigest(),variant_Source_SHA256=hashlib.sha256(new).hexdigest())


def execute(cmd,log):
    with Path(log).open('xb')as f:
        p=subprocess.run(cmd,stdout=f,stderr=subprocess.STDOUT,timeout=90,
            creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
    S.save(Path(log).with_suffix('.result.json'),dict(exit_code=p.returncode,natural_termination=True))
    S.need(p.returncode==0,'Root hook build failure;preserve '+str(log))


def build(args):
    out=Path(args.output).resolve();S.need(not out.exists()and out.is_relative_to(S.ROOT/'.boom'),'Fresh ignored hook output');out.mkdir(parents=True)
    try:
        mref=S.artifact(args.production_machine);m=S.read(mref)
        S.need(m['verified']and m['complete_COFF_pair_equal'],'Actual E production pair for hook provenance')
        proof=S.read(m['source_verification'])
        raw=S.checked(proof['assembly']).read_bytes();data,inverse=variant(raw)
        a=S.save(out/'yield-variant.asm',data.decode());h=S.save(out/'yield-helper.asm',HOOK)
        inv=S.save(out/'Source-inverse.json',inverse)
        parent=Path(args.production_machine).resolve().parent
        oldcmd=S.read(S.artifact(parent/'link-command.json'))
        prodobj=m['units'][0]['object']['path']
        S.need(oldcmd.count(prodobj)==1,'Exact original production link object')
        obj=out/'yield-variant.obj';helper=out/'yield-helper.obj';dll=out/'yield-native.dll'
        cmd=[str(obj)if x==prodobj else('/OUT:'+str(dll)if x.startswith('/OUT:')else x)for x in oldcmd]
        cmd += [str(helper)]+['/EXPORT:boom_vulkan_frame_owner_'+n for n in('begin','end','abort')]
        ml=str(Path(oldcmd[0]).with_name('ml64.exe'))
        assembles=[[ml,'/nologo','/c','/Fo'+str(obj),a['path']],[ml,'/nologo','/c','/Fo'+str(helper),h['path']]]
        refs=[mref,m['DLL'],m['source_verification'],proof['assembly'],a,h,inv,S.artifact(__file__),
            S.artifact(parent/'link-command.json'),S.artifact(ml),S.artifact(oldcmd[0]),*m['reused_objects']]
        for x in cmd:
            if x.lower().endswith('.lib'):refs.append(S.artifact(x))
        for r in refs:S.checked(r)
        plan=dict(verified=True,Source_only=not args.execute_root,production_machine=mref,variant_assembly=a,
            helper_assembly=h,Source_inverse=inv,ML_commands=assembles,LINK_command=cmd,
            additional_ML=2,additional_LINK=1,production_DLL_modified=False,actual_GPU_timeout=False,
            inputs=refs,inputs_before_after_equal=True)
        S.save(out/'plan.json',plan)
        if not args.execute_root:return S.artifact(out/'plan.json')
        for i,command in enumerate(assembles):execute(command,out/('assembler-'+str(i)+'.log'))
        execute(cmd,out/'link.log')
        for r in refs:S.checked(r)
        return S.save(out/'verification.json',dict(verified=True,production_machine=mref,DLL=S.artifact(dll),
            variant_unit=dict(assembly=a,object=S.artifact(obj)),helper_unit=dict(assembly=h,object=S.artifact(helper)),
            Source_inverse=inv,additional_ML64=2,additional_LINK=1,actual_GPU_timeout=False,
            production_object_or_DLL_modified=False,inputs=refs,inputs_before_after_equal=True,Native_executed=False))
    except BaseException as error:
        S.save(out/'first-failure.json',dict(verified=False,error=repr(error),traceback=traceback.format_exc()));raise


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--production-machine',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True);p.add_argument('--execute-root',action='store_true')
    print(json.dumps(build(p.parse_args())),flush=True)
