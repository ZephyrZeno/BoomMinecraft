"""Actual native service/heap with controlled Class and Trace peers.

Tests use the complete current production data object, then independent mutable
source-shaped pools for corruption and UTF16 boundaries. They are not evidence
of production Class identity, collector integration or full game performance.
"""
from pathlib import Path
import argparse
import concurrent.futures
import ctypes as C
import importlib.util
import json
import struct
import subprocess

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('generic_signature_native', ROOT/'scripts/class-generic-signature-source.py')
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)
Q = C.c_uint64


class Context(C.Structure):
    _fields_ = [('kind', C.c_uint32), ('pc', C.c_uint32), ('uid', C.c_uint32),
                ('depth', C.c_uint32), ('pending', Q), ('opaque', Q)]


def run(args):
    A = F.A
    machine_ref = A.artifact(args.machine)
    machine = json.loads(A.checked(machine_ref).read_bytes())
    source = json.loads(A.checked(machine['source']).read_bytes())
    proof = json.loads(A.checked(source['definition']).read_bytes())
    model = json.loads(A.checked(source['model']).read_bytes())
    unit, = [u for u in machine['units'] if u['role'] == 'class-generic-signature-native']
    assert unit['complete_COFF_equal'] and A.checked(unit['assembly']).read_text('utf8') == F.assembly(proof, model)
    runtime = A.artifact(args.runtime)
    implib = A.artifact(args.runtime.with_suffix('.lib'))
    out = args.output.resolve()
    assert out.is_relative_to(ROOT/'.boom') and not out.exists()
    out.mkdir(parents=True)
    (out/'boom-runtime.dll').hardlink_to(A.checked(runtime))
    uid, cid, sid = proof['method'], proof['class_id'], proof['string_shape']['class_id']
    data = ('option casemap:none\n.data\nALIGN 8\nPUBLIC boom_java_class_pool\n'
            'boom_java_class_pool BYTE 144 DUP(0)\nPUBLIC boom_heap_ptr\nboom_heap_ptr QWORD 0\n'
            f'PUBLIC boom_layout{sid}\nboom_layout{sid} DWORD 04F424A43h,2\n QWORD 14\n DWORD 1,4\n'
            f'PUBLIC boom_class{cid}\nboom_class{cid} BYTE 64 DUP(0)\n'
            'PUBLIC boom_trace_pool\nboom_trace_pool BYTE 48 DUP(0)\n'
            f'PUBLIC boom_trace_method{uid}\nboom_trace_method{uid} DWORD {uid},32\n QWORD 0\n DWORD 0,{cid}\n QWORD 0\n')
    fixture = ROOT/'tests/fixtures/class_simple_binary_name_peers.asm'
    assembly = out/'peers.asm'
    assembly.write_text(data+fixture.read_text('utf8')+'\nEND\n', encoding='utf8')
    tool = Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')
    variables = ['typeid_kind','typeid_pending','ensure_kind','enter_kind','enter_pending',
                 'leave_kind','leave_pending','enters','leaves','trace_bad']
    exports = unit['exports']+['boom_java_class_pool','boom_heap_ptr','boom_layout'+str(sid)]+['test_'+n for n in variables]
    commands = []
    for label, argv in [
        ('assemble', [str(tool/'ml64.exe'), '/nologo', '/c', '/Fo'+str(out/'peers.obj'), str(assembly)]),
        ('link', [str(tool/'link.exe'), '/nologo', '/DLL', '/NOENTRY', '/NODEFAULTLIB', '/MACHINE:X64',
                  '/OUT:'+str(out/'generic-signature.dll'), str(out/'peers.obj'), str(A.checked(unit['object'])),
                  str(A.checked(implib))]+['/EXPORT:'+n for n in exports])]:
        with (out/(label+'.log')).open('xb') as log:
            r = subprocess.run(argv, stdout=log, stderr=subprocess.STDOUT, creationflags=subprocess.CREATE_NO_WINDOW, timeout=90)
        assert r.returncode == 0, label
        commands.append(dict(argv=argv, exit_code=0, CreateNoWindow=True))
    rt = C.WinDLL(str(out/'boom-runtime.dll'))
    for name, args_, result in [('boom_heap_create',[Q],C.c_void_p),('boom_heap_destroy',[C.c_void_p],C.c_uint32),
                                ('boom_heap_alloc',[C.c_void_p,Q,C.c_uint32,Q],C.c_void_p),
                                ('boom_heap_contains',[C.c_void_p,C.c_void_p],C.c_uint32)]:
        fn = getattr(rt, name)
        fn.argtypes, fn.restype = args_, result
    dll = C.WinDLL(str(out/'generic-signature.dll'))
    globals_ = {name: Q.in_dll(dll, 'test_'+name) for name in variables}
    heap_cell = Q.in_dll(dll, 'boom_heap_ptr')
    jcls = (C.c_ubyte*144).in_dll(dll, 'boom_java_class_pool')
    layout = (C.c_ubyte*24).in_dll(dll, 'boom_layout'+str(sid))
    pool = (C.c_ubyte*96).in_dll(dll, F.POOL)
    original_pool = bytes(pool)
    C.memmove(C.addressof(jcls), struct.pack('<4I',0x4a434c53,1,0,model['type_capacity']),16)
    Q.from_address(C.addressof(jcls)+48).value = C.addressof(heap_cell)
    service, wrapped = getattr(dll,F.SERVICE), getattr(dll,'boom_m'+str(uid))
    service.argtypes, service.restype = [C.c_void_p,C.c_void_p,C.c_void_p,C.c_uint32], C.c_void_p
    wrapped.argtypes, wrapped.restype = [C.c_void_p,C.c_void_p], C.c_void_p
    cases = []
    def check(name, value):
        assert value, name
        cases.append(name)
    def reset():
        for value in globals_.values():value.value=0
    def ctx():return Context(0,7001,7002,3,0,0x123456789)
    def invoke(i, context=None, binding=None, wrapper=False, op=0, null=False):
        context=context or ctx()
        receiver=C.c_uint32(i)
        argv=(Q*1)(0 if null else C.addressof(receiver))
        result=wrapped(C.byref(context),argv) if wrapper else service(C.byref(context),argv,binding or C.addressof(pool),op)
        return result,context
    def decoded(result):
        assert rt.boom_heap_contains(heap_cell.value,result)==1
        value=Q.from_address(result).value;coder=C.c_uint8.from_address(result+12).value
        assert rt.boom_heap_contains(heap_cell.value,value)==1
        length=Q.from_address(value-16).value
        assert Q.from_address(value-8).value==264 and coder in(0,1)
        raw=C.string_at(value,length)
        units=list(raw) if coder==0 else [x[0]for x in struct.iter_unpack('<H',raw)]
        return units,coder
    heap_cell.value=rt.boom_heap_create(32*1024*1024)
    assert heap_cell.value
    try:
        reset()
        names=[r for r in model['rows'] if r['state']==2]
        absent=[r for r in model['rows'] if r['state']==1]
        unknown=[r for r in model['rows'] if r['state']==0]
        assert names and absent and unknown
        for row in [names[0],names[-1],next(r for r in names if len(r['utf16'])>1)]:
            before=ctx();snapshot=bytes(before);a,context=invoke(row['type_id'],before,wrapper=True);b,_=invoke(row['type_id'],wrapper=True)
            check('production name '+str(row['type_id']),a and b and a!=b and decoded(a)[0]==row['utf16'] and bytes(context)==snapshot)
        for row in absent[:3]:
            context=ctx();before=bytes(context);result,_=invoke(row['type_id'],context,wrapper=True)
            check('qualified NULL '+str(row['type_id']),not result and bytes(context)==before)
        result,context=invoke(unknown[0]['type_id'],wrapper=True)
        check('unknown metadata is not NULL success',not result and context.kind==20 and context.depth==3)
        result,context=invoke(model['type_capacity'])
        check('type beyond namespace',not result and context.kind==7)
        result,context=invoke(0,null=True)
        check('null receiver',not result and context.kind==2)
        for field,value in [('kind',19),('pending',0xcafe)]:
            context=ctx();setattr(context,field,value);before=bytes(context);result,_=invoke(0,context,wrapper=True)
            check('incoming '+field,not result and bytes(context)==before)
        context=ctx();context.depth=128;result,_=invoke(0,context,wrapper=True)
        check('depth guard',not result and context.kind==10 and context.depth==128)
        for field,value in [('typeid_kind',23),('typeid_pending',0xcafe),('enter_kind',19),('enter_pending',0xbeef),('ensure_kind',21)]:
            reset();globals_[field].value=value;globals_['leave_kind'].value=29;globals_['leave_pending'].value=0xdead
            result,context=invoke(names[0]['type_id'],wrapper=True)
            expected=(0,value) if field.endswith('pending') else (value,0)
            check('first failure '+field,not result and (context.kind,context.pending)==expected and context.depth==3)
        reset()
        # Independent row/arena inputs retain the real production code and heap.
        fake_pool=C.create_string_buffer(original_pool,96)
        rowbuf=C.create_string_buffer(16*model['type_capacity'])
        arena=(C.c_uint16*65535)(*([65]*65535))
        def scenario(units,compact=True):
            C.memmove(C.addressof(arena),struct.pack('<'+'H'*len(units),*units),len(units)*2)
            C.memmove(C.addressof(rowbuf),struct.pack('<IIQ',2,len(units),0),16)
            C.memmove(C.addressof(fake_pool),original_pool,96)
            Q.from_address(C.addressof(fake_pool)+32).value=C.addressof(rowbuf)
            Q.from_address(C.addressof(fake_pool)+40).value=C.addressof(arena)
            Q.from_address(C.addressof(fake_pool)+48).value=len(units)
            C.c_uint32.from_address(C.addressof(fake_pool)+76).value=int(compact)
        for units in [[],[65],[0,65],[255],[256],[0x4e2d,0xd83d,0xde80],[0xd800],list(range(1,256)),[65]*65535]:
            for compact in [True,False]:
                scenario(units,compact);result,context=invoke(0,binding=C.addressof(fake_pool))
                check('lossless UTF16 '+str(len(units))+' '+str(compact),result and decoded(result)==(units,0 if compact and all(u<=255 for u in units) else 1) and context.kind==context.pending==0)
        scenario([65])
        for offset,width,value in [(0,4,0),(4,4,2),(8,4,95),(12,4,0),(16,8,0),(24,8,0),(32,8,0),(40,8,0),(48,8,0x80000000),(56,8,0),(64,4,8),(68,4,7),(68,4,14),(72,4,15),(76,4,2),(80,4,15),(84,4,1),(88,8,1)]:
            scenario([65]);field=(C.c_uint32 if width==4 else Q).from_address(C.addressof(fake_pool)+offset);field.value=value
            result,context=invoke(0,binding=C.addressof(fake_pool))
            check('pool field '+str(offset)+' '+str(value),not result and context.kind==7)
        for state,length,offset in [(3,0,0),(1,1,0),(1,0,1),(0,1,0),(2,65536,0),(2,1,2),(2,1,0xffffffffffffffff)]:
            scenario([65]);C.memmove(C.addressof(rowbuf),struct.pack('<IIQ',state,length,offset),16)
            result,context=invoke(0,binding=C.addressof(fake_pool))
            check('row '+str((state,length,offset)),not result and context.kind==7)
        scenario([65]);result,context=invoke(0,binding=C.addressof(fake_pool),op=1)
        check('unknown operation',not result and context.kind==7)
        # No shared scratch or cached Java result: parallel allocation uses the
        # actual assembly heap lock; this does not benchmark a game workload.
        reset()
        def worker(_):
            a,context=invoke(names[0]['type_id'])
            assert a and decoded(a)[0]==names[0]['utf16'] and context.kind==context.pending==0
            return a
        with concurrent.futures.ThreadPoolExecutor(max_workers=8)as workers:
            objects=list(workers.map(worker,range(1024)))
        check('8-thread fresh allocations',len(set(objects))==1024)
        check('trace fixture balanced',globals_['trace_bad'].value==0)
        old=heap_cell.value;heap_cell.value=rt.boom_heap_create(4096)
        assert heap_cell.value and rt.boom_heap_destroy(old)==1
        while rt.boom_heap_alloc(heap_cell.value,16,0,264):pass
        result,context=invoke(names[0]['type_id'],wrapper=True)
        check('real heap OOM',not result and context.kind==3 and context.depth==3)
    finally:
        assert rt.boom_heap_destroy(heap_cell.value)==1
        heap_cell.value=0
    inputs=[machine_ref,machine['source'],source['definition'],source['model'],runtime,implib,
            A.artifact(__file__),A.artifact(fixture),A.artifact(F.__file__),A.artifact(F.KERNEL),
            unit['assembly'],unit['object'],unit['canonical_assembly'],unit['canonical_object']]
    for ref in inputs:A.checked(ref)
    result=dict(verified=True,cases=len(cases),case_names=cases,commands=commands,DLL=A.artifact(out/'generic-signature.dll'),
                actual_assembly_heap_used=True,canonical_Class_and_trace_are_controlled=True,
                concurrent_queries=1024,workers=8,game_performance_validated=False,full_game_ready=False,inputs=inputs)
    with(out/'verification.json').open('x',encoding='utf8')as f:json.dump(result,f,indent=2);f.write('\n')
    print(json.dumps(dict(verified=True,cases=len(cases),receipt=A.artifact(out/'verification.json'))),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--machine',type=Path,required=True);p.add_argument('--runtime',type=Path,required=True);p.add_argument('--output',type=Path,required=True);run(p.parse_args())
