"""Check source refusals and actual x64 fail-stop ABI, without executing Java."""
from pathlib import Path
import argparse,copy,ctypes,importlib.util,json,subprocess
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
F=load('constructor_pending_tests_source',ROOT/'scripts/original-constructor-pending-source.py');A=F.A
LINK=Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64/link.exe')
class Context(ctypes.Structure):
    _fields_=[('kind',ctypes.c_uint32),('pc',ctypes.c_uint32),('uid',ctypes.c_uint32),('depth',ctypes.c_uint32),('pending',ctypes.c_uint64),('plan',ctypes.c_uint64)]

def run(args):
    source_ref=A.artifact(args.source);source=json.loads(A.checked(source_ref).read_bytes());mr=source['model'];model=json.loads(A.checked(mr).read_bytes())
    machine_ref=A.artifact(args.machine);machine=json.loads(A.checked(machine_ref).read_bytes());unit,=machine['units'];plan,=source['units']
    assert source['verified']and machine['verified']and machine['source']==source_ref and machine['diagnostic_only']and machine['provided_Java_methods']==0
    assert A.checked(plan['assembly']).read_bytes()==A.checked(unit['assembly']).read_bytes()and unit['complete_COFF_equal']and len(model['rows'])==42475
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    inventory_ref=source['inventory'];inventory=json.loads(A.checked(inventory_ref).read_bytes());rejected=[]
    def refuse(label,change):
        value=copy.deepcopy(inventory);change(value);path=out/('bad-'+str(len(rejected))+'.json');path.write_text(json.dumps(value),encoding='utf8')
        try:F.project(A.artifact(path))
        except ValueError:rejected.append(label)
        else:raise AssertionError('Accepted '+label)
    refuse('unqualified owner inventory',lambda v:v.update(verified=False))
    refuse('existing owner redefinition',lambda v:v.update(selected_Java_or_existing_owners_redefined=True))
    refuse('duplicate unbound symbol',lambda v:v['unbound_imports'].append(v['unbound_imports'][0]))
    refuse('nonmethod unbound symbol',lambda v:v.update(unbound_imports=['boom_class15387']))
    refuse('unknown original method',lambda v:v.update(unbound_imports=['boom_m4294967295']))
    selected=json.loads(A.checked(inventory['original_Source_selection']).read_bytes());original=json.loads(A.checked(inventory['original_constructor_model']).read_bytes())
    supplied=next(row['method']for row in original['records']if str(row['method'])in selected['selected_methods'])
    refuse('already selected original Java Code',lambda v:v.update(unbound_imports=['boom_m'+str(supplied)]))
    wrong=out/'foreign-metadata.json';wrong.write_text('{}',encoding='utf8');refuse('different original constructor catalog',lambda v:v.update(original_constructor_model=A.artifact(wrong)))
    dll=out/'controlled.dll';rsp=out/'link.rsp';symbols=[row['symbol']for row in model['rows']]
    lines=['/NOLOGO','/DLL','/NOENTRY','/NODEFAULTLIB','/MACHINE:X64','/DYNAMICBASE','/NXCOMPAT','/BREPRO','/OUT:"'+str(dll)+'"','"'+str(A.checked(unit['object']))+'"',*('/EXPORT:'+name for name in symbols)]
    rsp.write_text('\n'.join(lines)+'\n',encoding='utf8',newline='\n')
    with(out/'link.log').open('xb')as log:result=subprocess.run([str(LINK),'@'+str(rsp)],cwd=ROOT,stdout=log,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW,timeout=120)
    assert result.returncode==0
    native=ctypes.WinDLL(str(dll));count=0;representatives={symbols[0],symbols[-1],'boom_m141243'};guard_cases=0
    for row in model['rows']:
        fn=getattr(native,row['symbol']);fn.argtypes=[ctypes.POINTER(Context),ctypes.c_void_p];fn.restype=ctypes.c_uint64
        context=Context(0,123,456,789,0,0x1122334455667788)
        assert fn(ctypes.byref(context),None)==0 and(context.kind,context.pc,context.uid,context.depth,context.pending,context.plan)==(20,0,row['UID'],789,0,0x1122334455667788)
        count+=1
        if row['symbol']not in representatives:continue
        assert fn(None,None)==0;guard_cases+=1
        for kind,pending in((7,0),(20,0),(0,0x12340),(7,0x12340)):
            context=Context(kind,123,456,789,pending,0x1122334455667788);before=bytes(context)
            assert fn(ctypes.byref(context),None)==0 and bytes(context)==before;guard_cases+=1
    assert count==42475 and guard_cases==15 and ctypes.sizeof(Context)==32
    inputs=[source_ref,mr,machine_ref,inventory_ref,plan['assembly'],unit['assembly'],unit['object'],A.artifact(__file__),A.artifact(F.__file__),A.artifact(F.HELPER),A.artifact(LINK)]
    for ref in inputs:A.checked(ref)
    path=out/'verification.json';path.write_text(json.dumps(dict(verified=True,source=source_ref,machine=machine_ref,source_refusals=rejected,
        native_original_UID_stops=count,native_preservation_and_NULL_cases=guard_cases,Context32_ABI=True,earlier_error_Throwable_depth_and_VMplan_preserved=True,
        controlled_DLL=A.artifact(dll),Native_executed=True,original_Java_executed=False,provided_Java_methods=0,inputs=inputs,inputs_before_after_equal=True,full_game_ready=False),indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,receipt=A.artifact(path),native_stops=count,guard_cases=guard_cases,refusals=len(rejected))),flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('source','machine','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
