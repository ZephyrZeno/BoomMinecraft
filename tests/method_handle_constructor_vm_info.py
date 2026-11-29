"""Constructor VMInfo instruction tests with explicit normal-heap fixture inputs.

The supplied code-equivalence receipt binds production instructions/unwind.
Production readonly metadata is replaced by declared fixture metadata.
"""
import argparse
import ctypes as C
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import threading
import time
import traceback

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def read(path):
    return json.loads(Path(path).read_text(encoding='utf-8-sig'))


def write(path,value):
    with Path(path).open('x',encoding='utf-8',newline='\n') as stream:
        json.dump(value,stream,indent=2);stream.write('\n')
    return artifact(path)


def checked(ref):
    path=Path(ref['path']).resolve()
    check(artifact(path)==ref,'Explicit fixture input changed: '+str(path))
    return path


def input_bindings(args):
    global B,artifact,check
    project=args.project_root.resolve()
    B=load('vm_info_formal_class_tools',project/'tests/class_protection_domain_native.py')
    artifact,check=B.artifact,B.check
    production=read(args.production_candidate)
    verification=read(args.production_verification)
    built=read(args.native_code_receipt)
    equivalence=read(args.code_equivalence)
    helper_proof=read(args.helper_verification)
    production_ref=artifact(args.production_candidate)
    check(verification['verified'] is True and verification['candidate']==production_ref,
          'Production verification must bind the explicit complete candidate')
    check(verification['complete_COFF_equal'] is True and verification['exact_complete_source_inverse'] is True,
          'Complete production pair and source inverse required')
    units=[u for u in production['units'] if u['role']=='mhn-static-method-resolver']
    check(len(units)==1,'One actual method resolver required')
    unit=units[0]
    check(any(all(v.get(k)==value for k,value in unit.items()) for v in verification['units']),
          'Production unit must match its verification')
    check(built['assembled'] is True and built['production']==production_ref and
          equivalence['verified'] is True and equivalence['production']==production_ref and
          equivalence['production_object']==unit['object'] and equivalence['fixture_object']==built['object'],
          'Native code receipt/equivalence/production object identity mismatch')
    check(equivalence['complete_executable_bytes_and_unwind_equal'] is True and
          equivalence['all_executable_relocations_equal_after_exact_pool_binding'] is True and
          equivalence['actual_production_pool_in_fixture_executed'] is False and
          equivalence['production_readonly_metadata_replaced_by_explicit_fixture_metadata'] is True,
          'Exact executable equivalence with explicit fixture metadata required')
    check(built['object']==artifact(args.native_code_object) and
          built['assembly']==artifact(args.native_code_assembly),'Explicit native code paths differ from receipt')
    check(helper_proof['verified'] is True,'Verified helper provenance required')
    refs={}
    def collect(value):
        if isinstance(value,dict):
            if set(value)=={'path','digest'}:
                check(set(value['digest'])=={'size','sha256'},'Complete SHA256 artifact reference required')
                path=checked(value)
                previous=refs.setdefault(str(path),value)
                check(previous==value,'Conflicting declared artifact identities')
            else:
                for child in value.values():collect(child)
        elif isinstance(value,list):
            for child in value:collect(child)
    helper_refs=[]
    def helper_inputs(value):
        if isinstance(value,dict):
            if set(value)=={'path','digest'}:helper_refs.append(value)
            else:
                for child in value.values():helper_inputs(child)
        elif isinstance(value,list):
            for child in value:helper_inputs(child)
    helper_inputs(helper_proof)
    helper_object=artifact(args.helper_object)
    helper_source=artifact(args.helper_source)
    check(helper_object in helper_refs and any(r['digest']==helper_source['digest'] for r in helper_refs),
          'Helper provenance must bind its actual object and byte-exact assembly source')
    # Receipt inputs document their historical epoch. Fresh validation is
    # restricted to actual code, current imported tools and explicit inputs.
    collect(unit)
    for key in ('object','assembly'):collect(built[key])
    for key in ('production','production_object','fixture_object'):collect(equivalence[key])
    for key in ('source_model','actual_parent'):
        if production.get(key) is not None:collect(production[key])
    explicit=[Path(__file__),args.fixture_module,args.production_candidate,args.production_verification,
              args.native_code_receipt,args.code_equivalence,args.native_code_object,args.native_code_assembly,
              args.helper_object,args.helper_source,args.helper_verification,args.link_command,args.runtime_dll]
    for path in explicit:collect(artifact(path))
    # All project-owned Python modules actually imported through the formal
    # fixture are pinned; standard-library modules are not recursively visited.
    import types
    visited=set()
    def modules(module):
        if id(module) in visited:return
        visited.add(id(module))
        file=getattr(module,'__file__',None)
        if not file or not Path(file).resolve().is_relative_to(project):return
        collect(artifact(file))
        for value in vars(module).values():
            if isinstance(value,types.ModuleType):modules(value)
    fixture=load('vm_info_constructor_fixture',args.fixture_module)
    for name in ('P','Q','U','fn','check','Fixture','T'):
        check(hasattr(fixture,name),'Constructor fixture ABI missing '+name)
    modules(B);modules(fixture)
    command=read(args.link_command)
    check(isinstance(command,list) and command and all(isinstance(v,str) for v in command),
          'Explicit base link command must be a nonempty token array')
    for line in command:
        if not line.startswith('/') and Path(line).suffix.lower() in ('.obj','.lib','.exe'):
            collect(artifact(line))
    object_tokens=[Path(v).resolve() for v in command if not v.startswith('/') and Path(v).suffix.lower()=='.obj']
    check(args.helper_object.resolve() not in object_tokens and args.native_code_object.resolve() not in object_tokens,
          'Base link command must not already include the additional helper/native code objects')
    helper=B.O.normalized_coff(args.helper_object)
    check('fixture_vm_info_long_init' in helper['exports'] and 'boom_heap_ptr' in helper['exports'],
          'Actual helper exports differ')
    return built,list(refs.values()),fixture


def parser():
    result=argparse.ArgumentParser(description=__doc__)
    result.add_argument('--project-root',type=Path,default=ROOT)
    result.add_argument('--fixture-module',type=Path,default=ROOT/'tests/method_handle_constructor_native.py')
    result.add_argument('--helper-source',type=Path,default=HERE/'fixtures/mhn_constructor_vm_info.asm')
    for key in ('production-candidate','production-verification','native-code-receipt','code-equivalence',
                'native-code-object','native-code-assembly','helper-object','helper-verification',
                'link-command','runtime-dll','output'):
        result.add_argument('--'+key,type=Path,required=True)
    result.add_argument('--validate-inputs-only',action='store_true',
                        help='Validate explicit artifact identities only; no LINK, DLL load or native cases.')
    return result


def main(args):
    out=args.output.resolve()
    assert out.is_relative_to(args.project_root.resolve()) and not out.exists()
    code,declared_refs,F=input_bindings(args)
    if args.validate_inputs_only:
        assert declared_refs==[artifact(ref['path']) for ref in declared_refs], 'Consumed inputs changed during validation'
        out.mkdir(parents=True)
        proof=write(out/'input-validation.json',dict(verified_inputs_only=True,production=code['production'],
            inputs=declared_refs,inputs_before_after_equal=True,historical_receipt_inputs_revalidated=False,
            native_cases_executed=False,LINK_DLL_load_or_VM_executed=False,
            actual_production_ROM_executed=False,production_metadata_replaced_by_explicit_fixture_metadata=True))
        print(json.dumps(dict(verified_inputs_only=True,proof=proof)),flush=True)
        return
    P,Q,U,fn,check=F.P,F.Q,F.U,F.fn,F.check
    command=read(args.link_command)
    paths=[Path(line) for line in command if not line.startswith('/') and Path(line).suffix.lower() in ('.obj','.lib','.exe')]
    refs=[artifact(path) for path in paths]
    refs += declared_refs
    refs += [code['object'],code['assembly']]
    out.mkdir()
    write(out/'inputs-before.json',refs)
    start=time.monotonic();stage='helper-and-LINK';results=[]
    try:
        write(out/'owned-job.json',dict(pid=os.getpid(),scope='small constructor VMInfo native fixture',native_timeout_seconds=60))
        helper=args.helper_object
        B.O.normalized_coff(helper)
        refs.append(artifact(helper))
        dll=out/'ctor-vm-info.dll'
        command=[('/OUT:'+str(dll)) if line.upper().startswith('/OUT:') else line for line in command]
        command += [str(checked(code['object'])),str(helper)]
        extra_exports=['boom_mhn_mixed_vm_info_external','boom_mhn_mixed_resolve_external','fixture_member_flags',
            'fixture_vm_info_legacy_calls','fixture_vm_info_long_calls','fixture_vm_info_scratch_seen',
            'fixture_vm_info_long_failure','fixture_vm_info_long_init']
        command += ['/EXPORT:'+name for name in extra_exports]+['/EXPORT:boom_heap_ptr']
        write(out/'link-command.json',command)
        run=subprocess.run(command,capture_output=True,timeout=60,creationflags=subprocess.CREATE_NO_WINDOW)
        (out/'link.log').write_bytes(run.stdout+run.stderr)
        check(run.returncode==0,'VMInfo native LINK')
        shutil.copyfile(args.runtime_dll,out/'boom-runtime.dll')
        print(json.dumps(dict(stage='native VMInfo cases',pid=os.getpid())),flush=True)
        with os.add_dll_directory(str(out)):
            rt=C.WinDLL(str(out/'boom-runtime.dll'))
            def case(name,body):
                nonlocal stage
                stage=name
                path=out/('case-'+str(len(results))+'.dll')
                shutil.copyfile(dll,path)
                nd=C.WinDLL(str(path))
                f=F.Fixture(rt,nd)
                Q.in_dll(nd,'boom_heap_ptr').value=f.heap
                # A real cold native Class.ensure calls this explicit fixture
                # observer. No original Long Java initializer is claimed.
                f.put64(f.long_desc,16,C.cast(fn(nd,'fixture_vm_info_long_init',None,P),P).value)
                def invoke(member,ctx=None,operation=1):
                    argv=(Q*1)(member)
                    return fn(nd,'boom_mhn_mixed_vm_info_external' if operation else 'boom_mhn_mixed_resolve_external',P,P,P,P)(C.byref(ctx or f.ctx),argv,0)
                f.vm_info=invoke
                try:
                    extra=body(f)or{}
                    check(U.from_address(C.addressof(f.owner)+72).value==0 and U.from_address(C.addressof(f.owner)+80).value==0,'native admissions/scratch released')
                    results.append(dict(case=name,passed=True,**extra))
                    print(json.dumps(dict(case=name,passed=True)),flush=True)
                finally:
                    f.close()
            def member(f):
                mn=f.new_member();f.init(mn,f.new_ctor())
                check(f.ctx.kind==0 and f.fields(mn)['flags']==0x07020001,'real ctor native initialization')
                return mn
            def verify_value(f,value,mn):
                check(value and f.ctx.kind==0,'VMInfo result')
                check(Q.from_address(value-8).value==C.addressof(f.type_by_id[5206]) and U.from_address(value-20).value==2,'normal Object[2] type and length')
                box,view=Q.from_address(value).value,Q.from_address(value+8).value
                check(box and view==mn and Q.from_address(box-8).value==C.addressof(f.long_layout),'same MemberName and normal Long')
                check(C.c_int64.from_address(box).value==-2,'original nonvirtual VM index')
                return box
            def basic(f):
                mn=member(f);before_fields=f.fields(mn)
                f.ctx.pc,f.ctx.method,f.ctx.depth,f.ctx.opaque=123,456,9,0x1122334455667788
                before=bytes(f.ctx)
                first=f.vm_info(mn);a=verify_value(f,first,mn)
                second=f.vm_info(mn);b=verify_value(f,second,mn)
                check(first!=second and a!=b,'fresh array and fresh Long per query')
                check(bytes(f.ctx)==before and f.fields(mn)==before_fields,'Context32 and original Java fields unchanged')
                check(U.in_dll(f.dll,'fixture_vm_info_long_calls').value==1 and U.in_dll(f.dll,'fixture_vm_info_scratch_seen').value==1,'real cold Long ensure observed rooted array')
                check(U.in_dll(f.dll,'fixture_holder_initializations').value==0,'target holder initialized by query')
                return dict(fresh_arrays=2,fresh_Long_boxes=2,canonical_REF7=True,opaque_Context_preserved=True,cold_Long_callback_saw_PREPARING_array=True)
            case('REF7_fresh_VMInfo_and_opaque_Context_cold_Long_root',basic)
            def ref8(f):
                mn=member(f)
                fn(f.dll,'fixture_member_flags',None,P,U)(mn,0x08020001)
                value=f.vm_info(mn);verify_value(f,value,mn)
                record=f.read_record(f.fields(mn)['method'])
                check(U.from_address(record+28).value==0x07020001,'REF8 must not mutate canonical REF7 record')
            case('REF8_view_uses_same_canonical_REF7_RMN',ref8)
            def bad_record(f):
                mn=member(f);record=f.read_record(f.fields(mn)['method'])
                fn(f.dll,'fixture_member_flags',None,P,U)(mn,0x08020001)
                U.from_address(record+28).value=0x08020001
                before=C.string_at(f.heap,128)
                try:check(f.vm_info(mn)is None and f.ctx.kind==20 and C.string_at(f.heap,128)==before,'malformed REF8 canonical record accepted or allocated')
                finally:U.from_address(record+28).value=0x07020001
            case('malformed_canonical_REF8_record_rejected_before_allocation',bad_record)
            def flags(f):
                mn=member(f);record=f.read_record(f.fields(mn)['method'])
                for bit in (0,1,2,3,8,12,16,17,20,24,25,26,27):
                    U.from_address(record+28).value=0x07020001^(1<<bit)
                    f.ctx.kind=0;before=C.string_at(f.heap,128)
                    check(f.vm_info(mn)is None and f.ctx.kind==20 and C.string_at(f.heap,128)==before,'canonical full-flags mismatch accepted')
                U.from_address(record+28).value=0x07020001
                return dict(native_bit_mismatch_cases=13)
            case('canonical_full_flags_mismatch_rejected',flags)
            def pending(f):
                mn=member(f)
                f.ctx.kind,f.ctx.pc,f.ctx.method,f.ctx.depth,f.ctx.pending,f.ctx.opaque=16,8,9,10,f.other,0xfeedface
                before=bytes(f.ctx)
                check(f.vm_info(mn)is None and bytes(f.ctx)==before,'pending Context changed')
                check(Q.in_dll(f.dll,'fixture_vm_info_legacy_calls').value==1,'pending route delegation changed')
                return dict(legacy_delegate_is_explicit_fixture=True,field_fallback_semantics_not_claimed=True)
            case('pending_Context_exactly_preserved_with_existing_route',pending)
            def op0(f):
                mn=member(f);before=C.string_at(f.heap,128)
                check(f.vm_info(mn,operation=0)is None and f.ctx.kind==20 and C.string_at(f.heap,128)==before,'ctor symbolic resolve silently enabled')
                check(Q.in_dll(f.dll,'fixture_vm_info_legacy_calls').value==1,'operation0 route changed')
            case('constructor_symbolic_resolve_remains_explicitly_unsupported',op0)
            def failed_long(f):
                mn=member(f);U.in_dll(f.dll,'fixture_vm_info_long_failure').value=3
                check(f.vm_info(mn)is None and f.ctx.kind==3,'actual cold Long callback failure lost')
                check(U.in_dll(f.dll,'fixture_vm_info_scratch_seen').value==1,'array was not rooted before failing callback')
                live=U.from_address(C.addressof(f.owner)+76).value
                check(live==1 and sum(bool(value)for value in f.owner_roots)==2,'failed query leaked temporary roots')
            case('cold_Long_failure_preserves_error_and_releases_PREPARING_roots',failed_long)
            def parallel(f):
                mn=member(f);verify_value(f,f.vm_info(mn),mn)
                barrier=threading.Barrier(4);values=[];errors=[]
                def worker():
                    try:
                        ctx=F.T.B.Context();barrier.wait()
                        rows=[]
                        for _ in range(8):
                            value=f.vm_info(mn,ctx);check(value and ctx.kind==0,'OS worker VMInfo')
                            rows.append((value,Q.from_address(value).value,Q.from_address(value+8).value))
                        values.append(rows)
                    except BaseException as error:errors.append(repr(error))
                workers=[threading.Thread(target=worker)for _ in range(4)]
                for worker_thread in workers:worker_thread.start()
                for worker_thread in workers:worker_thread.join(5)
                check(not errors and len(values)==4 and all(not worker_thread.is_alive()for worker_thread in workers),'four OS workers '+repr(errors))
                rows=[row for group in values for row in group]
                check(len({row[0]for row in rows})==len({row[1]for row in rows})==32 and all(row[2]==mn and C.c_int64.from_address(row[1]).value==-2 for row in rows),'distinct parallel normal results')
                return dict(OS_threads=4,queries=32,fresh_arrays=32,fresh_Long_boxes=32)
            case('four_OS_threads_fresh_results_and_shared_canonical_RMN',parallel)
        check(refs==[artifact(ref['path'])for ref in refs],'native inputs changed')
        write(out/'cases.json',results)
        write(out/'verification.json',dict(verified=True,scope='actual production constructor VMInfo instructions with explicit normal-heap fixture metadata',
            production=code['production'],production_verification=artifact(args.production_verification),
            code_equivalence=artifact(args.code_equivalence),actual_production_ROM_executed=False,
            production_readonly_metadata_replaced_by_explicit_fixture_metadata=True,
            case_count=len(results),cases=artifact(out/'cases.json'),DLL=artifact(dll),inputs_before_after_equal=True,inputs=refs,
            actual_Class_load_typeid_and_owner_interner_used=True,additional_roots=False,all_heaps_and_native_owners_closed=True,
            original_Java_Long_initializer_executed=False,original_native_Frame_facade_executed=False,
            legacy_Field_provider_executed=False,whole_VM_or_game_started=False,elapsed_seconds=time.monotonic()-start))
        print(json.dumps(dict(verified=True,verification=artifact(out/'verification.json'),case_count=len(results))),flush=True)
    except BaseException as error:
        write(out/'first-failure.json',dict(stage=stage,error=repr(error),traceback=traceback.format_exc(),completed_cases=results))
        raise

if __name__=='__main__':
    main(parser().parse_args())
