"""Native startup PD gate/publication fixtures, not original-Java factories.

Uses the unchanged original PDOM protocol fixture's real assembly heap/TYPEs,
the explicitly supplied actual ABI3 Access kernel, and real frames.asm TLS
entry leases. It never executes Minecraft, whole Main or SourceV. Temporary
artifacts are confined to a fresh .boom directory. No inheritance-draft input.
"""
import argparse
import ctypes as C
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import threading
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
TOOLS = Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')
SDK = Path('C:/Program Files (x86)/Windows Kits/10/Lib/10.0.26100.0/um/x64/kernel32.lib')
U, Q, P = C.c_uint32, C.c_uint64, C.c_void_p


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


B = module('startup_PD_original_fixture', ROOT / 'tests/normal_protection_domains_native.py')
S = module('startup_PD_pure_source', ROOT / 'scripts/startup-protection-domains-source.py')
O = module('startup_PD_COFF', ROOT / 'scripts/jimage-owner-candidate.py')
check, artifact = B.check, B.artifact


def save(path, value):
    with Path(path).open('x', encoding='utf-8', newline='\n') as stream:
        if isinstance(value, str):
            stream.write(value)
        else:
            json.dump(value, stream, indent=2)
            stream.write('\n')


class Fixture(B.Fixture):
    def __init__(self, runtime, dll):
        super().__init__(runtime, dll)
        at = C.addressof(self.access)
        U.from_address(at + 4).value = 3
        self.aliases = (U * self.capacity)(*range(self.capacity))
        self.keep.append(self.aliases)
        Q.from_address(at + 168).value = C.addressof(self.aliases)
        # Real TLS initialization and release, not a fabricated lease counter.
        ctx, node = B.Context(0, 0, 0, 1, 0, 0), self.buffer(bytes(48))
        check(B.function(runtime, 'boom_trace_enter', U, P, P, P, P)(
            C.addressof(self.frames), C.addressof(node), C.addressof(self.frame_row), C.byref(ctx)) == 0,
            'Real trace initialization failed')
        check(B.function(runtime, 'boom_trace_leave', U, P, P, P)(
            C.addressof(self.frames), C.addressof(node), C.byref(ctx)) == 0, 'Real trace initialization leave failed')
        check(self.u32(self.frames, 8) == 2 and self.u64(self.frames, 32) == 0, 'Trace init state/leases differs')

    @staticmethod
    def u32(obj, offset):
        return U.from_address(C.addressof(obj) + offset).value

    @staticmethod
    def u64(obj, offset):
        return Q.from_address(C.addressof(obj) + offset).value

    def gate(self, plan, roots, status):
        gate = self.buffer(bytes(128))
        at = C.addressof(gate)
        for offset, value in ((0, 0x47534450), (4, 1), (8, 128),
                (72, plan.domains), (76, plan.bindings), (80, plan.domains)):
            U.from_address(at + offset).value = value
        for offset, value in ((24, C.addressof(self.access)), (32, C.addressof(plan)), (40, C.addressof(roots)),
                (48, C.addressof(self.heap_cell)), (56, C.addressof(self.ctx)), (64, C.addressof(status)),
                (96, C.addressof(self.frames))):
            Q.from_address(at + offset).value = value
        return gate

    def call(self, name, *values):
        signatures = {
            'boom_startup_pd_gate_open': [P, P, P, P],
            'boom_startup_protection_domains_initialize': [P, P, P, P],
            'boom_startup_pd_begin_publish': [P], 'boom_startup_pd_gate_finish': [P, U],
            'boom_startup_pd_publish': [P, U, P], 'boom_startup_pd_admit_main': [P],
            'boom_provider_access_bind_domain': [P, U, P], 'fixture_reader_enter': [P], 'fixture_reader_exit': [P],
        }
        return B.function(self.dll, name, U, *signatures[name])(*values)

    def engine(self, plan, status, gate, abi=False):
        if abi:
            value = B.function(self.dll, 'boom_pd_test_abi', Q, P, P, P, P)(
                C.byref(self.ctx), C.byref(plan), C.addressof(status), C.addressof(gate))
            check(value >> 32 == 0, 'Win64 nonvolatile corruption')
            return value & 0xffffffff
        return self.call('boom_startup_protection_domains_initialize', C.byref(self.ctx), C.byref(plan), C.addressof(status), C.addressof(gate))

    def stage_publish(self, values=None, bindings=None):
        plan, roots, status, args = self.plan(values=values, bindings=bindings)
        gate = self.gate(plan, roots, status)
        check(self.call('boom_startup_pd_gate_open', C.byref(self.ctx), C.byref(plan), C.addressof(status), C.addressof(gate)) == 0, 'Open factory stage failed')
        for i, arg in enumerate(args):
            roots[i] = arg.value
        status[0], status[1], status[3], status[6] = 0x54534450, 1, 4, plan.domains
        check(self.call('boom_startup_pd_begin_publish', C.addressof(gate)) == 0, 'Publish-stage gate rejected complete rooted fixtures')
        return plan, roots, status, args, gate

    def live_worker(self):
        entered, stop = threading.Event(), threading.Event()
        details = {}
        def worker():
            ctx = B.Context(0, 1, 0, 1, 0, 0)
            node = C.create_string_buffer(48)
            try:
                value = B.function(self.runtime, 'boom_trace_enter', U, P, P, P, P)(
                    C.addressof(self.frames), C.addressof(node), C.addressof(self.frame_row), C.byref(ctx))
                check(value == 0, 'Worker actual trace entry failed')
                details['entered'] = True
                entered.set()
                check(stop.wait(8), 'Worker test owner failed to release')
                check(B.function(self.runtime, 'boom_trace_leave', U, P, P, P)(
                    C.addressof(self.frames), C.addressof(node), C.byref(ctx)) == 0, 'Worker actual trace leave failed')
                details['left'] = True
            except BaseException as error:
                details['error'] = repr(error)
                entered.set()
        thread = threading.Thread(target=worker)
        thread.start()
        check(entered.wait(5) and details.get('entered'), 'Worker not entered: ' + repr(details))
        check(self.u64(self.frames, 32) >= 1, 'No real live outer Context lease')
        def close():
            stop.set()
            thread.join(5)
            check(not thread.is_alive() and details.get('left') and 'error' not in details,
                  'Worker cleanup failed: ' + repr(details))
        return close


def cases(runtime, native):
    result = []
    def case(name, verify):
        f = Fixture(runtime, native)
        try:
            details = verify(f) or {}
            result.append(dict(case=name, passed=True, **details))
        finally:
            f.close()

    def success(f):
        plan, roots, status, args = f.plan()
        gate = f.gate(plan, roots, status)
        f.ctx.pc, f.ctx.method, f.ctx.opaque = 37, 73, 0x123456789abcdef0
        before = bytes(f.ctx)
        check(f.call('boom_startup_pd_admit_main', C.addressof(gate)) != 0, 'NEW gate admitted Main')
        check(f.engine(plan, status, gate, abi=True) == 0, 'Clean engine failed')
        check(bytes(f.ctx) == before and list(roots) == f.pd[:2] and list(status)[2:8] == [0, 6, 0xffffffff, 0xffffffff, 2, 3], 'Original Context/root/status protocol differs')
        check(f.u32(gate, 12) == 3 and f.u32(gate, 108) == 3 and all(a.calls == 1 and not a.bad_stack and not a.early_publish for a in args), 'Factory order/Win64/READY differs')
        check(f.engine(plan, status, gate) != 0 and f.u32(gate, 12) == 3, 'Sealed engine reopened')
        check(f.call('boom_startup_pd_publish', C.addressof(gate), 0, f.pd[0]) != 0, 'READY publisher reopened')
        check(f.call('boom_startup_pd_admit_main', C.addressof(gate)) == 0 and f.u32(gate, 12) == 5, 'READY did not admit Main')
        check(f.call('boom_startup_pd_admit_main', C.addressof(gate)) != 0, 'Main admission repeated')
        return dict(domains=2, rows=3, Context32_and_opaque_preserved=True, nonvolatile_and_callback_volatile_ABI=True)
    case('whole_fixture_engine_READY_then_Main_gate_and_immutable_seal', success)

    def active(f):
        end_worker = f.live_worker()
        try:
            check(f.call('boom_provider_access_bind_domain', C.addressof(f.access), 1, f.pd[0]) == 170, 'Legacy quiescent binder changed')
            plan, roots, status, args = f.plan()
            gate = f.gate(plan, roots, status)
            leases = f.u64(f.frames, 32)
            check(f.engine(plan, status, gate) == 0 and f.u32(gate, 12) == 3, 'Startup engine rejected a live bootstrap lease')
            check(f.u64(f.frames, 32) == leases >= 1 and [f.class_roots[i] for i in (1, 3, 5)] == [f.pd[0], f.pd[1], f.pd[0]], 'Lease altered or PD omitted')
            return dict(actual_outer_Context_leases=leases, legacy_binder=170, new_engine=0)
        finally:
            end_worker()
    case('real_OS_worker_outer_lease_live_legacy_busy_new_engine_publishes', active)

    def readers(f):
        p, roots, status, args, gate = f.stage_publish()
        end_worker = f.live_worker()
        held, details = threading.Event(), {}
        def reader():
            f.call('fixture_reader_enter', C.addressof(f.access))
            held.set()
            try:
                limit = time.monotonic() + 5
                while f.u64(f.access, 160) != (1 << 63) | 1 and time.monotonic() < limit:
                    time.sleep(.001)
                check(f.u64(f.access, 160) == (1 << 63) | 1, 'Writer never reserved while real shared reader held')
                check(not f.bound[1] and not f.class_roots[1], 'Partial publication occurred through a held read lock')
                details['observed'] = True
            except BaseException as error:
                details['error'] = repr(error)
            finally:
                f.call('fixture_reader_exit', C.addressof(f.access))
        t = threading.Thread(target=reader)
        t.start()
        try:
            check(held.wait(3), 'Reader not holding actual shared lock')
            check(f.call('boom_startup_pd_publish', C.addressof(gate), 0, f.pd[0]) == 0, 'Owner publication failed after reader drained')
            t.join(5)
            check(not t.is_alive() and details.get('observed') and 'error' not in details and f.u64(f.access, 160) == 0, 'Reader/writer ordering failed: ' + repr(details))
            check(f.bound[1] == 1 and f.class_roots[1] == f.pd[0] and f.u64(f.frames, 32) >= 1, 'Complete publication or live lease missing')
            return dict(real_shared_reader_blocked_publication=True, real_outer_lease_live=True)
        finally:
            t.join(6)
            end_worker()
    case('existing_Access_shared_lock_drains_before_complete_publication_with_live_lease', readers)

    def foreign(f):
        p, roots, status, args, gate = f.stage_publish()
        before = bytes(gate), bytes(f.class_roots), bytes(f.bound), bytes(f.ctx)
        values = []
        t = threading.Thread(target=lambda: values.append(f.call('boom_startup_pd_publish', C.addressof(gate), 0, f.pd[0])))
        t.start(); t.join(5)
        check(not t.is_alive() and values == [87] and before == (bytes(gate), bytes(f.class_roots), bytes(f.bound), bytes(f.ctx)), 'Wrong OS owner wrote or published')
    case('actual_wrong_OS_owner_rejected_without_sealing_other_owner', foreign)

    def aliases(f):
        f.aliases[6] = 1
        p, roots, status, args = f.plan(values=[f.pd[0]], bindings=[(6, 0)])
        gate = f.gate(p, roots, status)
        check(f.engine(p, status, gate) == 0 and f.bound[1] == 1 and f.class_roots[1] == f.pd[0], 'Generated alias did not publish original host')
        check(f.bound[6] == 0 and f.class_roots[6] == 0, 'Redundant generated target cell was changed')
    case('source_alias_maps_generated_Class_to_host_only', aliases)

    def failed_callback(f):
        p, roots, status, args = f.plan(modes=[0, 1])
        gate = f.gate(p, roots, status)
        f.ctx.opaque = 0xabcdefedcba98765
        check(f.engine(p, status, gate) == 31 and f.u32(gate, 12) == 4 and f.u32(gate, 104) == 31, 'Callback failure not sealed')
        check(list(roots) == [f.pd[0], 0] and not any(f.bound) and (f.ctx.kind, f.ctx.pc, f.ctx.method, f.ctx.pending, f.ctx.opaque) == (16, 777, 888, f.pd[2], 0xabcdefedcba98765), 'Original callback Context/roots not preserved')
        check(f.call('boom_startup_pd_admit_main', C.addressof(gate)) != 0, 'FAILED gate admitted Main')
    case('original_callback_pending_preserved_prior_roots_retained_gate_FAILED', failed_callback)

    def pending(f):
        p, roots, status, args = f.plan()
        gate = f.gate(p, roots, status)
        f.ctx.kind, f.ctx.pc, f.ctx.method, f.ctx.depth, f.ctx.pending, f.ctx.opaque = 32, 3, 7, 2, f.pd[2], 0x1122334455667788
        before = bytes(f.ctx)
        check(f.engine(p, status, gate) == 31 and f.u32(gate, 12) == 4 and bytes(f.ctx) == before and not any(roots) and all(a.calls == 0 for a in args), 'Existing pending4Q modified')
    case('existing_pending32_all_four_QWORDs_preserved_and_sealed', pending)

    def depth(f):
        p, roots, status, args = f.plan(modes=[3, 0])
        gate = f.gate(p, roots, status)
        check(f.engine(p, status, gate) == 170 and f.u32(gate, 12) == 4 and f.ctx.depth == 1 and roots[0] == f.pd[0] and not any(f.bound), 'Factory depth leak not retained/rejected')
        f.ctx.depth = 0  # Observed fixture-only cleanup, never a runtime repair.
    case('factory_Context_depth_leak_prevents_publish_and_seals', depth)

    for name, change in (
        ('null_PD', lambda f,p,roots,s,g: ('value', 0)),
        ('wrong_PD_TYPE', lambda f,p,roots,s,g: ('value_root', f.wrong)),
        ('not_the_registered_root', lambda f,p,roots,s,g: ('value', f.pd[2])),
        ('binding_index_out_of_bounds', lambda f,p,roots,s,g: ('index', p.bindings)),
        ('publication_skips_source_row', lambda f,p,roots,s,g: ('index', 1)),
        ('wrong_exact_plan_AccessPool', lambda f,p,roots,s,g: ('plan_access', C.addressof(f.buffer(bytes(192))))),
        ('wrong_exact_plan_root_bank', lambda f,p,roots,s,g: ('plan_roots', C.addressof(f.buffer(bytes(16))))),
        ('changed_bound_heap', lambda f,p,roots,s,g: ('heap', 0)),
        ('Trace_closing', lambda f,p,roots,s,g: ('closing', 1)),
        ('Trace_closed', lambda f,p,roots,s,g: ('trace_state', 4)),
        ('wrong_gate_phase', lambda f,p,roots,s,g: ('phase', 1)),
        ('alias_out_of_bounds', lambda f,p,roots,s,g: ('alias', f.capacity)),
        ('alias_chain', lambda f,p,roots,s,g: ('chain', 3)),
        ('immutable_existing_conflict', lambda f,p,roots,s,g: ('conflict', f.pd[2])),
        ('unbound_nonzero_root', lambda f,p,roots,s,g: ('nonzero_root', f.pd[2])),
        ('invalid_bound_state', lambda f,p,roots,s,g: ('bound', 2)),
    ):
        def reject(f, change=change):
            p, roots, status, args, gate = f.stage_publish()
            kind, value = change(f,p,roots,status,gate)
            index, pd = 0, f.pd[0]
            restore = None
            if kind == 'value': pd = value
            elif kind == 'value_root': roots[0] = pd = value
            elif kind == 'index': index = value
            elif kind == 'plan_access': p.access = value
            elif kind == 'plan_roots': p.roots = value
            elif kind == 'heap': restore=f.heap_cell[0];f.heap_cell[0]=value
            elif kind == 'closing': U.from_address(C.addressof(f.frames)+40).value=value
            elif kind == 'trace_state': U.from_address(C.addressof(f.frames)+8).value=value
            elif kind == 'phase': U.from_address(C.addressof(gate)+12).value=value
            elif kind == 'alias': f.aliases[1]=value
            elif kind == 'chain': f.aliases[1]=3;f.aliases[3]=5
            elif kind == 'conflict': f.bound[1]=1;f.class_roots[1]=value
            elif kind == 'nonzero_root': f.class_roots[1]=value
            elif kind == 'bound': f.bound[1]=value
            before=bytes(f.ctx),bytes(f.bound),bytes(f.class_roots),bytes(gate)
            code=f.call('boom_startup_pd_publish',C.addressof(gate),index,pd)
            expected=170 if kind=='closing' else 87
            check(code==expected and before==(bytes(f.ctx),bytes(f.bound),bytes(f.class_roots),bytes(gate)), 'Rejected mutation was not preserved: '+kind+'/'+str(code))
            check(f.u64(f.access,160)==0,'Rejected publisher leaked Access lock')
            if restore is not None:f.heap_cell[0]=restore
            U.from_address(C.addressof(f.frames)+40).value=0
            U.from_address(C.addressof(f.frames)+8).value=2
        case(name+'_reject_without_domain_or_Context_write',reject)

    def idempotent(f):
        p,roots,status,args,gate=f.stage_publish(values=[f.pd[0]],bindings=[(1,0)])
        check(f.call('boom_startup_pd_publish',C.addressof(gate),0,f.pd[0])==0,'First publication failed')
        before=bytes(f.bound),bytes(f.class_roots),f.u32(gate,108)
        check(f.call('boom_startup_pd_publish',C.addressof(gate),0,f.pd[0])==0 and before==(bytes(f.bound),bytes(f.class_roots),f.u32(gate,108)),'Same identity was not idempotent')
        roots[0]=f.pd[1]
        check(f.call('boom_startup_pd_publish',C.addressof(gate),0,f.pd[1])==87 and f.class_roots[1]==f.pd[0],'Conflicting later identity accepted')
    case('same_rooted_identity_idempotent_cursor_once_conflict_rejected',idempotent)

    def early(f):
        p,roots,status,args=f.plan();gate=f.gate(p,roots,status)
        check(f.call('boom_startup_pd_gate_open',C.byref(f.ctx),C.byref(p),C.addressof(status),C.addressof(gate))==0,'Open failed')
        roots[0]=f.pd[0]
        before=bytes(f.bound),bytes(f.class_roots)
        check(f.call('boom_startup_pd_publish',C.addressof(gate),0,f.pd[0])==87 and before==(bytes(f.bound),bytes(f.class_roots)),'FACTORY phase published')
        check(f.call('boom_startup_pd_begin_publish',C.addressof(gate))==87 and f.u32(gate,12)==1,'Incomplete factories entered PUBLISH')
        check(f.call('boom_startup_pd_gate_finish',C.addressof(gate),31)==31 and f.u32(gate,12)==4,'Failed factory gate not sealed')
    case('factory_phase_and_incomplete_root_set_cannot_publish',early)
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('output','access-assembly','runtime-library','runtime-dll'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--access-assembly-sha256',required=True)
    args=p.parse_args();out=args.output.resolve()
    check(os.name=='nt' and out.is_relative_to(ROOT/'.boom') and not out.exists(),'Fresh Windows ignored output required')
    out.mkdir(parents=True)
    refs=[artifact(f)for f in (Path(__file__),Path(B.__file__),Path(S.__file__),Path(O.__file__),
        ROOT/'native/providers/startup_protection_domains.asm.inc',ROOT/'native/providers/normal_protection_domains.asm.inc',
        ROOT/'native/providers/normal_access.asm.inc',args.access_assembly,args.runtime_library,args.runtime_dll,TOOLS/'ml64.exe',TOOLS/'link.exe',SDK)]
    check(refs[7]['digest']['sha256']==args.access_assembly_sha256,'Actual ABI3 Access source pin differs')
    save(out/'inputs-before.json',refs);save(out/'owned-job.json',dict(pid=os.getpid(),scope='small native test only',started=time.time()))
    started=time.monotonic()
    try:
        access=args.access_assembly.read_text(encoding='utf-8')
        source,model=S.render(access)
        save(out/'source-model.json',model)
        def assemble(text,stem):
            asm,obj=out/(stem+'.asm'),out/(stem+'.obj');save(asm,text)
            cmd=[str(TOOLS/'ml64.exe'),'/nologo','/c','/Fo'+str(obj),str(asm)]
            r=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=60,creationflags=subprocess.CREATE_NO_WINDOW)
            (out/(stem+'.log')).write_bytes(r.stdout)
            check(r.returncode==0,'ML64 failed: '+stem)
            return asm,obj
        actual=assemble(source,'actual');canonical=assemble(source,'canonical')
        a,b=O.normalized_coff(actual[1]),O.normalized_coff(canonical[1]);check(a==b,'Complete actual/canonical COFF differs')
        check(set(a['exports'])==set(model['exports']) and set(a['imports'])==set(model['imports']),'Exact declarations differ from actual COFF')
        unit=dict(role='startup-protection-domains-service',assembly=artifact(actual[0]),object=artifact(actual[1]),canonical_assembly=artifact(canonical[0]),canonical_object=artifact(canonical[1]),exports=a['exports'],imports=a['imports'])
        save(out/'machine-verification.json',dict(verified=True,unit=unit,complete_COFF_equal=True,actual_canonical_source_byte_equal=True,normalized_COFF_sha256=hashlib.sha256(json.dumps(a,sort_keys=True,separators=(',',':')).encode()).hexdigest()))
        start=access.index('; Normal Class/ACC layouts');end=access.index('boom_provider_access_bind_domain ENDP',start)+len('boom_provider_access_bind_domain ENDP')
        legacy_kernel=access[start:end]
        externs=re.findall(r'(?m)^EXTERN \w+:PROC$',(ROOT/'native/providers/normal_access.asm.inc').read_text(encoding='utf-8'))
        legacy='OPTION CASEMAP:NONE\n'+'\n'.join(externs)+'\nPUBLIC boom_provider_access_service\nPUBLIC boom_provider_access_bind_domain\n.code\n'+legacy_kernel+'\n.code\n'
        legacy+='PUBLIC fixture_reader_enter\nfixture_reader_enter PROC FRAME\n sub rsp,40\n .allocstack 40\n .endprolog\n add rcx,160\n call nac_acquire_shared\n add rsp,40\n ret\nfixture_reader_enter ENDP\n'
        legacy+='PUBLIC fixture_reader_exit\nfixture_reader_exit PROC\n add rcx,160\n jmp nac_release_shared\nfixture_reader_exit ENDP\nEND\n'
        legacy_unit=assemble(legacy,'legacy-ABI3')
        factory=B.FACTORY.replace('boom_normal_protection_domains_initialize','boom_startup_protection_domains_initialize')
        factory=factory.replace(' mov QWORD PTR [rsp+48],r8\n',' mov QWORD PTR [rsp+48],r8\n mov QWORD PTR [rsp+64],r9\n',1)
        factory=factory.replace(' call boom_startup_protection_domains_initialize\n',' mov r9,QWORD PTR [rsp+64]\n call boom_startup_protection_domains_initialize\n',1)
        fixture=assemble(factory,'fixture')
        dll=out/'startup-protection-domains.dll'
        exports=model['exports']+['boom_pd_test_factory','boom_pd_test_abi','boom_provider_access_bind_domain','fixture_reader_enter','fixture_reader_exit']
        command=[str(TOOLS/'link.exe'),'/NOLOGO','/DLL','/NOENTRY','/MACHINE:X64','/NODEFAULTLIB','/DYNAMICBASE','/NXCOMPAT','/BREPRO',
            '/OUT:'+str(dll),str(actual[1]),str(legacy_unit[1]),str(fixture[1]),str(args.runtime_library),str(SDK),*['/EXPORT:'+n for n in exports]]
        save(out/'link-command.json',command)
        r=subprocess.run(command,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=60,creationflags=subprocess.CREATE_NO_WINDOW)
        (out/'link.log').write_bytes(r.stdout);check(r.returncode==0,'Native fixture LINK failed')
        runtime_copy=out/'boom-runtime.dll';shutil.copyfile(args.runtime_dll,runtime_copy)
        print(json.dumps(dict(stage='actual/canonical COFF0 and small DLL LINK0; executing native fixtures',pid=os.getpid())),flush=True)
        with os.add_dll_directory(str(out)):
            runtime,native=C.WinDLL(str(runtime_copy)),C.WinDLL(str(dll))
            results=cases(runtime,native)
        save(out/'cases.json',results)
        check(all(artifact(r['path'])==r for r in refs),'Input changed during native fixture')
        proof=dict(verified=True,scope='startup gate/publisher protocol fixtures with real heap/types/Trace leases; test-only factory callbacks, no original-Java constructors or whole VM',
            unit=unit,machine_verification=artifact(out/'machine-verification.json'),source_model=artifact(out/'source-model.json'),
            actual_ABI3_legacy_kernel_sha256=hashlib.sha256(legacy_kernel.encode()).hexdigest(),legacy_quiescent_binder_unchanged=True,
            cases=artifact(out/'cases.json'),case_count=len(results),actual_DLL=artifact(dll),all_heaps_and_real_Trace_TLS_leases_closed=True,
            real_OS_worker_outer_Context_lease_test=True,existing_shared_lock_contention_test=True,
            original_Java_PD_construction_executed=False,whole_Main_or_SourceV_executed=False,inputs_before_after_equal=True,inputs=refs,elapsed_seconds=time.monotonic()-started)
        save(out/'verification.json',proof)
        print(json.dumps(dict(verified=True,cases=len(results),verification=artifact(out/'verification.json'))))
    except BaseException as error:
        save(out/'first-failure.json',dict(error=repr(error),elapsed_seconds=time.monotonic()-started,SourceV_or_whole_VM_executed=False))
        raise


if __name__=='__main__':main()
