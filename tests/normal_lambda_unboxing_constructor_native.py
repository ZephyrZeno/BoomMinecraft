"""Execute emitted constructor adapters with explicit controlled ASM services.

Original Java callees, heap/type/trace are test doubles. Checks cover operand
preservation, value64 float bits, allocated-object return and failure control;
they are not original game, real heap or GC acceptance.
"""
import argparse
import ctypes
import hashlib
import importlib.util
import inspect
import json
from pathlib import Path
import subprocess

ROOT=Path(__file__).resolve().parents[1]
TOOL=Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')
U64=ctypes.c_uint64


def artifact(path):
    path=Path(path).resolve()
    with path.open('rb')as stream:sha=hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))


def run(args):
    inputs=[]
    def pin(ref):
        assert artifact(ref['path'])==ref
        if ref not in inputs:inputs.append(ref)
        return Path(ref['path'])
    source=json.loads(pin(artifact(args.source)).read_bytes());ns=json.loads(pin(source['namespace']).read_bytes());records=ns['new_normal_additions']
    [g]=[g for g in records if g['contract']['constant']==1307];target=g['contract']['implementation_member']['method'];unbox=g['contract']['constructor_adapters'][0]['unbox']['method']
    machine=json.loads(pin(artifact(args.compiled)).read_bytes());assert machine['namespace']==source['namespace']and machine['complete_COFF_equal']
    code=next(u for u in machine['units']if u['role']=='record-builder-Lambda-Code');bank=next(u for u in machine['units']if u['role']=='record-builder-Lambda-failure-roots')
    for unit in(code,bank):
        for key in('assembly','object','canonical_assembly','canonical_object'):pin(unit[key])
    for record in records:pin(record['class_file'])
    old_path=ROOT/'tests/normal_lambda_initializer_native.py';pin(artifact(old_path));spec=importlib.util.spec_from_file_location('unboxing_native_old_fixture',old_path)
    old=importlib.util.module_from_spec(spec);spec.loader.exec_module(old)
    text=inspect.getsource(old.fixture);left=text.index('    scalar=');right=text.index('    constructors=',left)
    text=text[:left]+"    scalar={a['unbox']['method']:'unbox'for g in records for a in g['contract'].get('constructor_adapters',[])if a['unbox']is not None}\n    unsigned=-1\n"+text[right:]
    seam="code=' mov r10,rcx\\n mov r8,QWORD PTR [rdx]\\n mov r9,QWORD PTR [rdx+8]\\n'"
    assert text.count(seam)==1
    text=text.replace(seam,"code=' mov r10,rcx\\n mov r8,QWORD PTR [rdx]\\n mov r9,QWORD PTR [rdx+8]\\n mov rax,QWORD PTR [rdx+16]\\n mov QWORD PTR [test_third],rax\\n'",1)
    scope=dict(old.__dict__);exec(compile(text,str(Path(__file__).resolve()),'exec'),scope)
    fixture=scope['fixture'](code['imports'],records).replace('.code\n','.data\nPUBLIC test_third\ntest_third QWORD 0\n.code\n',1)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    asm=out/'controlled-fixture.asm';asm.write_text(fixture,encoding='ascii');obj=out/'controlled-fixture.obj';dllpath=out/'controlled-fixture.dll'
    for path in(__file__,TOOL/'ml64.exe',TOOL/'link.exe'):pin(artifact(path))
    def command(argv,name):
        with(out/(name+'.log')).open('xb')as stream:result=subprocess.run(argv,stdout=stream,stderr=subprocess.STDOUT,timeout=45)
        assert result.returncode==0,(name,(out/(name+'.log')).read_text(errors='replace'))
    command([str(TOOL/'ml64.exe'),'/nologo','/c','/Fo'+str(obj),str(asm)],'assemble')
    names=['count','fail_event','fail_kind','fail_pending','alloc_index','ctor_rax','box','events','allocations','third']
    exports=['test_'+name for name in names]+['boom_m'+str(m['id'])for record in records for m in record['methods']]
    command([str(TOOL/'link.exe'),'/nologo','/DLL','/NOENTRY','/NODEFAULTLIB','/MACHINE:X64','/OUT:'+str(dllpath),str(obj),str(pin(code['object'])),str(pin(bank['object']))]+['/EXPORT:'+name for name in exports],'link')
    dll=ctypes.WinDLL(str(dllpath));globals_={n:U64.in_dll(dll,'test_'+n)for n in names if n not in('events','allocations')}
    event_array=(U64*256).in_dll(dll,'test_events');cases=[]
    class Context(ctypes.Structure):_fields_=[('kind',ctypes.c_uint32),('pc',ctypes.c_uint32),('method',ctypes.c_uint32),('depth',ctypes.c_uint32),('pending',U64),('aux',U64)]
    def context():return Context(0,0x1122,0x3344,3,0,0x5566778899)
    def reset():
        for name in('count','fail_event','fail_kind','fail_pending','alloc_index','third'):globals_[name].value=0
    def invoke(uid,ctx,argv):
        function=getattr(dll,'boom_m'+str(uid));function.restype=U64;function.argtypes=[ctypes.POINTER(Context),ctypes.POINTER(U64)]
        return function(ctypes.byref(ctx)if ctx is not None else None,argv)
    def events():
        count=globals_['count'].value;assert count<64
        return[tuple(event_array[4*i+j]for j in range(4))for i in range(count)]
    def good(name,condition):assert condition,name;cases.append(name)
    closures={}
    for record in records:
        reset();ctx=context();factory=record['methods'][1]['id'];first=invoke(factory,ctx,None);second=invoke(factory,ctx,None)
        good('fresh_factory_'+str(record['contract']['constant']),first!=0 and second!=first and ctx.kind==ctx.pending==0 and ctx.depth==3);closures[record['contract']['constant']]=first
    reset();ctx=context();closure=invoke(g['methods'][1]['id'],ctx,None);value=U64(0);vector=(U64*2)(0x11223344,0x55667788);vector_ptr=ctypes.addressof(vector);sample=None
    bits=[0,0x80000000,0x3F800000,0xBF800000,0x7F800000,0xFF800000,1,0x7FC12345,0x7FA12345,0x7F7FFFFF]
    for bit in bits:
        for upper in(0,0xFEDCBA9800000000):
            reset();ctx=context();value.value=upper|bit
            result=invoke(g['methods'][2]['id'],ctx,(U64*3)(closure,ctypes.addressof(value),vector_ptr));ev=events();sample=ev
            calls=[row for row in ev if row[0]==target];unboxes=[row for row in ev if row[0]==unbox]
            good('float_bits_'+hex(value.value),len(calls)==len(unboxes)==1 and calls[0][2]==bit and globals_['third'].value==vector_ptr and result==calls[0][1]and result!=globals_['ctor_rax'].value and ctx.kind==ctx.pending==0 and ctx.depth==3)
    for record in records[:2]:
        reset();ctx=context();cl=invoke(record['methods'][1]['id'],ctx,None);result=invoke(record['methods'][2]['id'],ctx,(U64*2)(cl,vector_ptr))
        calls=[row for row in events()if row[0]==record['contract']['implementation_member']['method']]
        good('original_static_target_'+str(record['contract']['constant']),len(calls)==1 and calls[0][1]==vector_ptr and result==vector_ptr and ctx.kind==ctx.pending==0 and ctx.depth==3)
    reset();ctx=context();closure=invoke(g['methods'][1]['id'],ctx,None)
    reset();ctx=context();result=invoke(g['methods'][2]['id'],ctx,(U64*3)(closure,0,vector_ptr))
    good('null_unboxing_precedes_constructor',result==0 and ctx.kind==4 and ctx.depth==3 and not any(row[0]in(target,unbox)for row in events()))
    for member in g['methods']:
        argv=None if member['name']=='$capture'else(U64*3)(closure,ctypes.addressof(value),vector_ptr)
        for kind,pending in((7,0),(0,1<<40)):
            reset();ctx=context();ctx.kind=kind;ctx.pending=pending;before=bytes(ctx)
            good('incoming_Context_'+str((member['id'],kind,pending)),invoke(member['id'],ctx,argv)==0 and bytes(ctx)==before and not events())
        reset();good('null_Context_'+str(member['id']),invoke(member['id'],None,argv)==0 and not events())
    # Every Context-bearing SAM helper is checked, including a successful
    # nonzero helper result accompanied by pending or a Java failure kind.
    for index,event in enumerate(sample,1):
        if event[0]in(old.HELPERS['heap_contains'],old.HELPERS['trace_leave']):continue
        for kind,pending in((17,0),(0,1<<40),(17,1<<40)):
            reset();ctx=context();globals_['fail_event'].value=index;globals_['fail_kind'].value=kind;globals_['fail_pending'].value=pending
            result=invoke(g['methods'][2]['id'],ctx,(U64*3)(closure,ctypes.addressof(value),vector_ptr));tail=events()[index:]
            good('SAM_helper_failure_'+str((index,kind,pending)),result==0 and ctx.kind==kind and ctx.pending==pending and ctx.depth==3 and ctx.pc==0xABCDEF and ctx.method==0x12345678 and all(row[0]==old.HELPERS['trace_leave']for row in tail))
    for ref in inputs:pin(ref)
    receipt=dict(verified=True,cases=cases,float_patterns=bits,actual_compiler_object=code['object'],actual_root_object=bank['object'],fixture=artifact(asm),DLL=artifact(dllpath),
        inputs=inputs,inputs_before_after_equal=True,original_Java_callees_executed=False,real_heap_or_GC_executed=False,original_game_executed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,native_cases=len(cases),receipt=artifact(path))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('source','compiled','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
