"""Controlled signature-key MHIO query and raw typed bridge regression.

Production owner/query and bridge objects, their candidate/proof, and a complete
actual/canonical fixture proof are explicit CLI inputs. The existing installed
typed fixture supplies its managed objects and ASM operations. This test does
not build or run the whole VM, or prove a Java LambdaForm compiler seam.
"""
import argparse
import ctypes as C
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import sys
import threading
import time
import traceback
sys.dont_write_bytecode = True


def installed_root():
    for directory in Path(__file__).resolve().parents:
        if (directory/'tests/method_handle_intrinsic_dispatch_native.py').is_file() and (directory/'native').is_dir():
            return directory
    raise RuntimeError('Installed typed intrinsic fixture/project root not found')


ROOT = installed_root()
spec = importlib.util.spec_from_file_location('signature_typed_fixture', ROOT/'tests/method_handle_intrinsic_dispatch_native.py')
D = importlib.util.module_from_spec(spec)
spec.loader.exec_module(D)
P, Q, U, fn, check = D.P, D.Q, D.U, D.fn, D.check


class Fixture(D.Fixture):
    def find_signature(self,signature):
        return fn(self.dll,'boom_mhn_intrinsic_owner_find_signature',P,P,P)(
            C.addressof(self.intrinsic_owner),C.addressof(signature))

    def invoke_signature(self,args,signature,ctx=None):
        argv=(Q*len(args))(*args)
        return fn(self.dll,'boom_mhn_intrinsic_signature_invoke',Q,P,P,P)(
            C.byref(ctx or self.ctx),argv,C.addressof(signature))

    def snapshot(self):
        return (bytes(self.intrinsic_owner),bytes(self.intrinsic_records),bytes(self.owner_roots),
                0 if self.root_array()is None else C.string_at(self.root_array(),self.capacity*16))

    @property
    def capacity(self):return U.from_address(C.addressof(self.intrinsic_owner)+24).value

    def published(self,kind,args,result):
        signature=self.signature(kind,args,result)
        self.publish(kind,args,result)
        return signature,self.intrinsic_record,self.intrinsic_rmn


def run_primary_cases(rt,make_fixture):
    results=[]
    def case(name,body):
        fixture=make_fixture(name)
        data=body(fixture)or{}
        check(U.from_address(C.addressof(fixture.intrinsic_owner)+64).value==0,'new owner users leaked')
        check(U.from_address(C.addressof(fixture.owner)+72).value==1,'only persistent old-owner lease remains')
        check(U.from_address(C.addressof(fixture.owner)+80).value in (0,1),'only persistent root token remains')
        fixture.ctx.kind=0;fixture.ctx.pending=0;fixture.close()
        results.append(dict(case=name,verified=True,**data))
    def empty(f):
        signature=f.signature();check(f.enter()==0,'empty cache query admission')
        try:
            before=f.snapshot();check(not f.find_signature(signature),'empty key missing')
            check(f.snapshot()==before,'query did not lazily allocate root array/cache/RMN')
        finally:check(f.leave()==0,'empty query release')
        return dict(queries=1,root_array_allocated=False)
    case('empty_signature_query_is_readonly',empty)

    def exact(f):
        c=f.canonical_ids
        signature,record,rmn=f.published(2,[c['Object'],c['Object'],c['MemberName']],c['Object'])
        alias=f.signature(2,[3,13,c['MemberName']],13)
        check(f.enter()==0,'exact canonical query admission')
        try:
            before=f.snapshot()
            for key in (signature,alias):check(f.find_signature(key)==record,'same full canonical cache key')
            check(f.snapshot()==before,'canonical query mutated owner/records/roots')
            check(f.find(rmn)==record,'same intrinsic RMN points to same record')
        finally:check(f.leave()==0,'exact canonical query release')
        return dict(queries=2,record_pointer=record,RMN=rmn,canonical_ref_erasure_same_key=True)
    case('published_exact_key_and_erased_reference_alias',exact)

    def negatives(f):
        c=f.canonical_ids;signature,record,_=f.published(2,[c['Object'],c['MemberName']],c['Object'])
        mutations=[('namespace',40,8,f.namespace_token+1),('epoch',32,8,f.epoch+1),('reserved',56,8,1),
                   ('noncanonical_ref',64,4,3),('wrong_slots',24,4,99),('bad_header',8,4,60)]
        check(f.enter()==0,'negative query admission')
        try:
            before=f.snapshot()
            for name,offset,width,value in mutations:
                clone=f.buffer(bytes(signature));C.memmove(C.addressof(clone)+offset,value.to_bytes(width,'little'),width)
                check(not f.find_signature(clone),'reject '+name)
                check(f.snapshot()==before,'query mutation on '+name)
            missing=f.signature(2,[c['I'],c['MemberName']],c['I'])
            check(not f.find_signature(missing)and f.snapshot()==before,'missing canonical shape is not published')
        finally:check(f.leave()==0,'negative query release')
        check(not f.find_signature(signature),'no admission means no record pointer')
        return dict(queries=len(mutations)+2,rejected=[x[0]for x in mutations],missing_key_not_interned=True)
    case('missing_noncanonical_and_namespace_guards',negatives)

    def static(f):
        c=f.canonical_ids;member=f.static_target([c['I'],c['J']],c['J'])
        signature,_,_=f.published(2,[c['I'],c['J'],c['MemberName']],c['J'])
        f.put64(f.state,16,0xfedcba9876543210);f.ctx.pc=133;f.ctx.method=144;f.ctx.opaque=0x1122334455667788
        before=bytes(f.ctx)
        check(f.invoke_signature([0x80000001,0xfedcba9876543210,member],signature)==0xfedcba9876543210,'static signature bridge raw target')
        check(bytes(f.ctx)==before,'static signature bridge exact Context32')
        check(list((Q*2).from_address(C.addressof(f.state)+64))==[0x80000001,0xfedcba9876543210],'static declaration argument order')
        return dict(invocations=1)
    case('signature_static_typed_raw_entry',static)

    def special(f):
        c=f.canonical_ids;member=f.special_target()
        signature,_,_=f.published(3,[c['Object'],c['MemberName']],c['V'])
        f.put64(f.state,16,0xf00d)
        check(f.invoke_signature([f.other,member],signature)==0 and not f.ctx.kind,'special existing receiver/void')
        check(Q.from_address(C.addressof(f.state)+64).value==f.other,'actual preallocated receiver argv0')
        check(f.invoke_signature([0,member],signature)==0 and f.ctx.kind==4,'null receiver keeps original typed guard')
        return dict(invocations=2,constructor_not_allocated_by_bridge=True)
    case('signature_special_LMV_existing_receiver_void',special)

    def pending(f):
        c=f.canonical_ids;member=f.static_target([c['Object']],c['Object'])
        signature,_,_=f.published(2,[c['Object'],c['MemberName']],c['Object'])
        f.ctx.kind=16;f.ctx.pc=33;f.ctx.method=44;f.ctx.pending=f.other;f.ctx.opaque=0x123456789abcdef0
        before=bytes(f.ctx);roots=bytes(f.owner_roots)
        check(f.invoke_signature([f.other,member],signature)==0 and bytes(f.ctx)==before and bytes(f.owner_roots)==roots,'incoming pending bridge exact32')
        f.ctx.kind=0;f.ctx.pending=0
        callback=struct.pack('<4I2Q',16,77,88,2,f.other,0xfedcba9876543210)
        C.memmove(C.addressof(f.state)+320,callback,32);f.put32(f.state,12,1)
        check(f.invoke_signature([f.other,member],signature)==0 and bytes(f.ctx)==callback,'target pending Context32 and finally')
        return dict(invocations=2)
    case('signature_bridge_pending_and_finally',pending)

    def close_busy(f):
        c=f.canonical_ids;signature,record,_=f.published(2,[c['MemberName']],c['I'])
        check(f.enter()==0,'close-busy lease')
        try:
            check(f.close_intrinsic()==2,'close remains busy while pointer consumed')
            check(f.find_signature(signature)==record,'closing state keeps admitted immutable record available')
        finally:check(f.leave()==0,'closing lease finally')
        return dict(queries=1,close_busy=True)
    case('signature_query_existing_lease_close_busy',close_busy)

    def threaded(f):
        c=f.canonical_ids;member=f.static_target([],c['I']);signature,record,_=f.published(2,[c['MemberName']],c['I']);f.put64(f.state,16,123)
        barrier=threading.Barrier(4);errors=[];threads_seen=[];lock=threading.Lock()
        def work(index):
            try:
                ctx=type(f.ctx)();ctx.pc=9+index;ctx.method=19+index;ctx.opaque=0x12340000+index;before=bytes(ctx);barrier.wait(timeout=10)
                check(f.enter()==0,'thread query admission')
                try:
                    for _ in range(8):check(f.find_signature(signature)==record,'same signature record across OS threads')
                finally:check(f.leave()==0,'thread query release')
                for _ in range(8):check(f.invoke_signature([member],signature,ctx)==123 and bytes(ctx)==before,'thread signature bridge result/Context')
                with lock:threads_seen.append(threading.get_native_id())
            except BaseException as error:
                with lock:errors.append(repr(error))
        workers=[threading.Thread(target=work,args=(i,))for i in range(4)]
        for thread in workers:thread.start()
        for thread in workers:thread.join(15)
        check(not any(t.is_alive()for t in workers)and not errors and len(set(threads_seen))==4,'four actual OS threads finished '+repr(errors))
        return dict(queries=32,invocations=32,OS_thread_ids=threads_seen)
    case('four_OS_threads_same_signature_record_and_bridge',threaded)
    return results


def run_boundary_cases(rt, make_fixture):
    results = []

    def case(name, body):
        f = make_fixture(name)
        data = body(f)
        state = U.from_address(C.addressof(f.intrinsic_owner)+12).value
        check(U.from_address(C.addressof(f.intrinsic_owner)+64).value == 0, 'no new owner lease')
        check(U.from_address(C.addressof(f.owner)+72).value == (0 if state == 3 else 1),
              'only open owner persistent old lease')
        check(U.from_address(C.addressof(f.owner)+80).value == (0 if state == 3 else 1),
              'only open owner persistent array root token')
        f.ctx.kind = 0
        f.ctx.pending = 0
        f.close()
        results.append(dict(case=name, verified=True, **data))

    def missing(f):
        c = f.canonical_ids
        member = f.static_target([], c['I'])
        signature, _, _ = f.published(2, [c['MemberName']], c['I'])
        absent = f.signature(2, [c['I'], c['MemberName']], c['I'])
        wrong_namespace = f.buffer(bytes(signature))
        f.put64(wrong_namespace, 40, f.namespace_token+1)
        f.ctx.pc, f.ctx.method, f.ctx.depth, f.ctx.opaque = 41, 42, 3, 0x1234567890abcdef
        expected_tail = bytes(f.ctx)[4:]
        stable = f.snapshot()
        for key in (absent, wrong_namespace):
            check(f.invoke_signature([123, member], key) == 0 and f.ctx.kind == 20,
                  'unavailable signature returns exact original unsupported contract')
            check(bytes(f.ctx)[4:] == expected_tail, 'failure preserves original context tail')
            check(f.snapshot() == stable, 'missing/rejected key does not publish or allocate')
            check(Q.from_address(C.addressof(f.state)).value == 0, 'missing key never calls raw target')
            f.ctx.kind = 0
        return dict(invocations=2, missing_key_not_interned=True, callbacks=0)
    case('bridge_missing_or_bad_namespace_does_not_publish', missing)

    def null_and_pending(f):
        c = f.canonical_ids
        member = f.static_target([], c['I'])
        signature, _, _ = f.published(2, [c['MemberName']], c['I'])
        bridge = fn(f.dll, 'boom_mhn_intrinsic_signature_invoke', Q, P, P, P)
        argv = (Q*1)(member)
        stable = f.snapshot()
        check(bridge(0, argv, C.addressof(signature)) == 0, 'null context refuses without touching owner')
        check(f.snapshot() == stable, 'null context does not enter or mutate owner')
        for kind, pending in ((0, f.other), (12, 0)):
            f.ctx.kind, f.ctx.pending = kind, pending
            f.ctx.pc, f.ctx.method, f.ctx.depth, f.ctx.opaque = 7, 8, 9, 0xfedcba1234567890
            expected = bytes(f.ctx)
            check(bridge(C.byref(f.ctx), argv, C.addressof(signature)) == 0 and bytes(f.ctx) == expected,
                  'kind/pending independent early exits preserve all Context32 bytes')
            check(f.snapshot() == stable, 'incoming failure never acquires lifetime/root tokens')
        f.ctx.kind = 0
        f.ctx.pending = 0
        tail = bytes(f.ctx)[4:]
        for args, key, expected in ((argv, 0, 20), (0, C.addressof(signature), 7)):
            check(bridge(C.byref(f.ctx), args, key) == 0 and f.ctx.kind == expected,
                  'null signature/argv refuses with no target callback')
            check(bytes(f.ctx)[4:] == tail and f.snapshot() == stable, 'failed bridge releases exact leases')
            f.ctx.kind = 0
        check(Q.from_address(C.addressof(f.state)).value == 0, 'no callback for all rejected requests')
        return dict(invocations=5, callbacks=0, incoming_Context32_preserved=True)
    case('bridge_null_and_incoming_failure_boundaries', null_and_pending)

    def closed(f):
        c = f.canonical_ids
        member = f.static_target([], c['I'])
        ordinary_roots = bytes(f.owner_roots)
        signature, _, _ = f.published(2, [c['MemberName']], c['I'])
        check(f.close_intrinsic() == 0, 'quiescent owner closes before terminal query')
        check(U.from_address(C.addressof(f.intrinsic_owner)+12).value == 3, 'terminal owner state')
        check(bytes(f.owner_roots) == ordinary_roots, 'close withdraws intrinsic array and preserves independent old RMN roots')
        stable = f.snapshot()
        check(not f.find_signature(signature), 'closed query has no valid pointer or implicit reopen')
        f.ctx.pc, f.ctx.method, f.ctx.depth, f.ctx.opaque = 71, 72, 2, 0x1234abcdef
        tail = bytes(f.ctx)[4:]
        check(f.invoke_signature([member], signature) == 0 and f.ctx.kind == 20,
              'closed owner refuses signature bridge')
        check(bytes(f.ctx)[4:] == tail and f.snapshot() == stable, 'closed bridge preserves final owner and context tail')
        check(f.open() == 4 and f.snapshot() == stable, 'terminal owner never reopens')
        return dict(queries=1, invocations=1, closed_owner_not_reopened=True, all_root_tokens_released=True)
    case('closed_owner_query_and_bridge_refuse_without_reopen', closed)
    return results

def run_cases(rt, make_fixture):
    return run_primary_cases(rt, make_fixture)+run_boundary_cases(rt, make_fixture)


def artifact(path):
    path = Path(path).resolve(strict=True)
    with path.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    return dict(path=str(path), digest=dict(size=path.stat().st_size, sha256=digest))


def save(path, value):
    with Path(path).open('x', encoding='utf8', newline='\n') as stream:
        json.dump(value, stream, indent=2)
        stream.write('\n')
    return artifact(path)


def validate_inputs(args):
    """Validate direct current artifacts; historical JSON is sealed provenance.

    No recursive replay of a historical source epoch, verifier, old source file,
    or parent image is performed. Current executable DLL and all directly used
    assembly/object/library inputs are freshly checked against their receipts.
    """
    candidate = json.loads(args.production_candidate.read_bytes())
    proof = json.loads(args.production_verification.read_bytes())
    fixture = json.loads(args.fixture_verification.read_bytes())
    candidate_ref, proof_ref = artifact(args.production_candidate), artifact(args.production_verification)
    check(proof['verified'] and proof['complete_COFF_equal'] and proof['candidate'] == candidate_ref,
          'production complete COFF candidate/proof binding')
    check(fixture['verified'] and fixture['complete_PE_byte_equal'] and
          fixture['actual_canonical_component_COFF_equal'], 'complete small fixture object/PE proof')
    check(fixture['production_candidate'] == candidate_ref and fixture['production_verification'] == proof_ref,
          'fixture uses exactly these production objects')
    roles = {unit['role']: unit for unit in candidate['units']}
    check(len(roles) == 2 and len(candidate['units']) == 2, 'two exact production units')
    owner = roles['mhn-intrinsic-owner-signature-query']
    bridge = roles['mhn-intrinsic-signature-call-bridge']
    check(owner == fixture['new_owner_unit'] and bridge == fixture['bridge_unit'], 'fixture unit identities')
    replacements = candidate['actual_replacements']
    check(len(replacements) == 1 and replacements[0]['previous'] == fixture['original_owner_object'] and
          replacements[0]['current'] == owner['object'], 'exact single old-owner replacement')
    check(candidate['additional_objects'] == [bridge['object']], 'exact single bridge append')
    refs = [artifact(p) for p in [__file__, D.__file__, D.F.__file__, args.production_candidate,
             args.production_verification, args.fixture_verification]]
    for unit in (owner, bridge):
        for key in ('assembly', 'object', 'canonical_assembly', 'canonical_object'):
            ref = unit[key]
            check(artifact(ref['path']) == ref, 'current direct production '+key)
            refs.append(ref)
    original_prefix = candidate['original_owner_complete_prefix']
    check(artifact(original_prefix['path']) == original_prefix, 'sealed original-owner prefix receipt')
    refs.append(original_prefix)
    for key in ('actual_image', 'canonical_image', 'runtime'):
        ref = fixture[key]
        check(artifact(ref['path']) == ref, 'current fixture '+key)
        refs.append(ref)
    check(fixture['actual_image']['digest'] == fixture['canonical_image']['digest'], 'actual/canonical DLL bytes')
    fixture_inputs = {str(Path(ref['path']).resolve()).casefold(): ref for ref in fixture['inputs']}
    for label in ('actual', 'canonical'):
        command_path = args.fixture_verification.parent/label/'link-command.json'
        command_ref = artifact(command_path)
        # New commands are part of this fixture output, not historical source.
        refs.append(command_ref)
        command = json.loads(command_path.read_bytes())
        key = 'object' if label == 'actual' else 'canonical_object'
        check(command.count(owner[key]['path']) == 1 and command.count(bridge[key]['path']) == 1,
              'each production object appears once in this actual link command')
        for value in command:
            if value.lower().endswith(('.obj', '.lib', '.exe')) and Path(value).is_file():
                normalized = str(Path(value).resolve()).casefold()
                check(normalized in fixture_inputs, 'direct link input recorded')
                ref = fixture_inputs[normalized]
                check(artifact(value) == ref, 'direct fixture link input unchanged')
                refs.append(ref)
    prior = []
    for path in args.prior_native_verification:
        historical = json.loads(path.read_bytes())
        check(historical['verified'] and historical['all_owners_heaps_closed'] and historical['inputs_before_after_equal'],
              'prior native execution has cleanup/input-after proof')
        check(any(ref == fixture['actual_image'] for ref in historical['inputs']),
              'prior native execution used this exact fixture DLL')
        prior.append(artifact(path))
    refs.extend(prior)
    refs = list({str(Path(ref['path']).resolve()).casefold(): ref for ref in refs}.values())
    return fixture, refs, prior


def main(args):
    out = args.output.resolve()
    out.mkdir()
    refs, last = [], []
    started = time.monotonic()
    try:
        fixture, refs, prior = validate_inputs(args)
        if args.validate_inputs_only:
            check(all(artifact(ref['path']) == ref for ref in refs), 'direct input after validation')
            receipt = dict(verified=True, scope='Direct input validation only', native_tests_executed=False,
                prior_native_execution_receipts=prior, inputs=refs, inputs_before_after_equal=True,
                historical_source_epochs_not_recursively_replayed=True)
            print(json.dumps(save(out/'input-validation.json', receipt)), flush=True)
            return
        save(out/'owned-job.json', dict(pid=os.getpid(), recommended_external_timeout_seconds=90))
        with os.add_dll_directory(str(Path(fixture['runtime']['path']).parent)):
            rt = C.WinDLL(fixture['runtime']['path'])
            def make_fixture(name):
                directory = out/name
                directory.mkdir()
                image = directory/'signature-query.dll'
                shutil.copyfile(fixture['actual_image']['path'], image)
                f = Fixture(rt, C.WinDLL(str(image)))
                last[:] = [f, name]
                return f
            cases = run_cases(rt, make_fixture)
        check(all(artifact(ref['path']) == ref for ref in refs), 'direct inputs before/after equal')
        receipt = dict(verified=True, cases=cases, case_count=len(cases),
            queries=sum(case.get('queries', 0) for case in cases),
            signature_invocations=sum(case.get('invocations', 0) for case in cases),
            all_owners_heaps_closed=True, inputs=refs, inputs_before_after_equal=True,
            whole_VM_or_Java_LambdaForm_frontend_acceptance=False,
            elapsed_seconds=time.monotonic()-started)
        print(json.dumps(save(out/'verification.json', receipt)), flush=True)
    except BaseException as error:
        observation = {}
        if last:
            f, name = last
            observation = dict(case=name, Context=bytes(f.ctx).hex(), owner=bytes(f.intrinsic_owner).hex())
        save(out/'first-failure.json', dict(error=repr(error), traceback=traceback.format_exc(),
            observation=observation, inputs=refs))
        raise


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--production-candidate', type=Path, required=True)
    parser.add_argument('--production-verification', type=Path, required=True)
    parser.add_argument('--fixture-verification', type=Path, required=True)
    parser.add_argument('--prior-native-verification', type=Path, action='append', default=[],
                        help='Seal prior execution receipt only, without recursively replaying historical sources.')
    parser.add_argument('--validate-inputs-only', action='store_true')
    parser.add_argument('--output', type=Path, required=True)
    main(parser.parse_args())
