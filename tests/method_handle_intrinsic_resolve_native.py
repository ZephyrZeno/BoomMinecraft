"""Native intrinsic linkage fixtures; no original Java/game invocation claim.

The explicit owner fixture supplies normal ASM heap/Class/RMN primitives.
Python writes VM metadata and reads managed results; managed object fields
are initialized exclusively by fixture ASM constructors and the real resolver.
Each case owns a fresh terminal-close DLL instance.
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


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def fixture_class(module):
    P, Q, U, fn, check = module.P, module.Q, module.U, module.fn, module.check

    class Fixture(module.Fixture):
        def __init__(self, rt, dll):
            entries = {k:C.cast(fn(dll, 'fixture_dispatch_'+name+'_marker', Q, P, P, P), P).value
                       for k,name in ((2,'static'),(3,'special'))}
            super().__init__(rt, dll, handler_entries=entries)
            mt = self.buffer(struct.pack('<4I2Q2I', 0x54595045, 1, 1, 0,
                                        C.addressof(self.type_by_id[2]), 0, 0, 0))
            self.type_by_id[15] = mt
            self.sorts[15] = 1
            self.put64_at(C.addressof(self.records)+15*48, 0, C.addressof(mt))
            layout = (C.c_ubyte*24).in_dll(dll, 'fixture_method_type_layout')
            self.put64(self.pool,104,C.addressof(layout))
            self.put64(self.pool,112,C.addressof(mt))
            self.put32(self.pool,248,0)
            self.put32(self.pool,252,8)
            old_count = U.from_address(C.addressof(self.rmap)+8).value
            old_rows = Q.from_address(C.addressof(self.rmap)+16).value
            rows = C.string_at(old_rows,old_count*40)+struct.pack('<QQIIQII',
                C.addressof(layout),C.addressof(mt),15,0,16,2,0)
            self.resolver_rows = self.buffer(rows)
            self.resolver_index = (Q*128)()
            self.keep.append(self.resolver_index)
            self.put32(self.rmap,8,old_count+1)
            self.put64(self.rmap,16,C.addressof(self.resolver_rows))
            self.put64(self.rmap,32,C.addressof(self.resolver_index))
            self.put32(self.rmap,40,127)
            self.put32(self.rmap,44,0)
            check(fn(rt,'boom_runtime_index_prepare',U,P,P)(C.addressof(self.rmap),C.byref(self.ctx))==0,
                  'extended normal MethodType runtime index')
            self.namespace_map = (U*(3*self.cap))(*list(range(self.cap))*3)
            self.keep.append(self.namespace_map)
            self.put64(self.pool,216,C.addressof(self.namespace_map))
            self.resolver_pool = (C.c_ubyte*128).in_dll(dll,'boom_mhn_intrinsic_resolver_pool')
            self.declarations = self.buffer(bytes(160))
            names=('linkToVirtual','linkToStatic','linkToSpecial','linkToInterface','linkToNative')
            for kind,name in enumerate(names,1):
                text = self.buffer(name.encode('utf-16-le'))
                C.memmove(C.addressof(self.declarations)+(kind-1)*32,
                    struct.pack('<4I2Q',kind,self.provenance[kind],len(name),0,C.addressof(text),entries.get(kind,0)),32)
            C.memset(C.addressof(self.resolver_pool),0,128)
            for off,value in ((0,0x5349484d),(4,1),(8,128),(12,2),(48,5),(52,0x06011118),(72,4985),(76,255)):
                self.put32(self.resolver_pool,off,value)
            for off,value in ((16,C.addressof(self.pool)),(24,C.addressof(self.bspc)),(32,C.addressof(self.intrinsic_owner)),
                              (40,C.addressof(self.declarations)),(56,self.epoch),(64,self.namespace_token)):
                self.put64(self.resolver_pool,off,value)

        def mirror(self, ident):
            value=fn(self.rt,'boom_java_class_load',P,P,P,U)(C.byref(self.ctx),C.addressof(self.jcls),ident)
            check(value and not self.ctx.kind,'actual canonical parameter Class')
            return value

        def method_type(self, ids, result):
            params=(Q*len(ids))(*(self.mirror(i) for i in ids))
            argv=(Q*5)(self.heap,self.mirror(result),C.addressof(params),len(ids),C.addressof(self.type_by_id[5206]))
            value=fn(self.dll,'fixture_new_method_type',P,P,P)(C.byref(self.ctx),argv)
            check(value and not self.ctx.kind,'ASM-created normal MethodType/Class[]')
            return value

        def member(self, name='linkToStatic', ids=(2,2,4939), result=2, holder=None, flags=0x06010000):
            typ=self.method_type(ids,result)
            name_oop=self.string(name) if isinstance(name,str) else name
            argv=(Q*6)(self.heap,self.holder if holder is None else holder,name_oop,typ,self.other,flags)
            value=fn(self.dll,'fixture_new_symbolic_member',P,P,P)(C.byref(self.ctx),argv)
            check(value and not self.ctx.kind,'ASM-created symbolic normal MemberName')
            return value

        def literal(self, text, compact):
            source=self.buffer(text.encode('utf-16-le'))
            row=self.buffer(struct.pack('<QII',C.addressof(source),len(text),0))
            roots=self.buffer(bytes(16));state=self.buffer(bytes(4))
            pool=self.buffer(C.string_at(C.addressof(self.string_pool),80))
            self.put32(pool,8,1);self.put32(pool,12,int(compact))
            for off,value in ((16,C.addressof(row)),(24,C.addressof(roots)),(32,C.addressof(state)),(64,self.heap)):
                self.put64(pool,off,value)
            value=fn(self.dll,'boom_java_string_literal',P,P,P,U)(C.byref(self.ctx),C.addressof(pool),0)
            check(value and not self.ctx.kind,'real normal String factory with explicit storage coder')
            return value

        def resolve(self, member, caller=0, modes=0, speculative=0):
            argv=(Q*4)(member,caller,modes,speculative)
            return fn(self.dll,'boom_mhn_intrinsic_resolve_external',P,P,P)(C.byref(self.ctx),argv)

        def info(self, member):
            argv=(Q*1)(member)
            return fn(self.dll,'boom_mhn_intrinsic_vm_info_external',P,P,P)(C.byref(self.ctx),argv)

        def no_leaks(self):
            check(U.from_address(C.addressof(self.intrinsic_owner)+64).value==0,'intrinsic users leaked')
            check(U.from_address(C.addressof(self.owner)+72).value==1,'temporary old owner lease leaked')
            check(U.from_address(C.addressof(self.owner)+80).value in (0,1),'temporary scratch token leaked')

    return Fixture


def run_cases(module, make_fixture):
    Q,U,check=module.Q,module.U,module.check
    results=[]
    def case(name, body):
        f=make_fixture()
        try:
            details=body(f) or {}
            f.no_leaks()
            results.append(dict(case=name,passed=True,**details))
        finally:
            f.close()

    def static(f):
        m=f.member();before=f.fields(m)
        f.ctx.pc,f.ctx.method,f.ctx.depth,f.ctx.opaque=123,456,3,0x123456789abcdef0
        context=bytes(f.ctx)
        check(f.resolve(m)==m and not f.ctx.kind,'Static LLM -> L resolved')
        after=f.fields(m)
        check(bytes(f.ctx)==context and after['flags']==0x06011118,'Context/canonical flags')
        check(all(after[k]==before[k] for k in ('name','type','resolution')),'Java-owned fields changed')
        check(f.enter()==0,'find admission')
        try:
            r=f.find(after['method'])
            check(r and U.from_address(r+4).value==2 and U.from_address(r+48).value==46748 and
                  Q.from_address(r+24).value==f.epoch and Q.from_address(r+32).value==f.namespace_token,
                  'separate signature-specific canonical record')
        finally:check(f.leave()==0,'find finally')
        check(U.in_dll(f.dll,'fixture_holder_initializations').value==0,'symbolic linkage initialized target holder')
    case('observed_static_LLM_L_preserves_original_Java_fields',static)

    def special(f):
        m=f.member('linkToSpecial',(2,4939),28)
        check(f.resolve(m)==m and f.fields(m)['flags']==0x06011118,'Special LM -> V linked')
    case('observed_special_LM_V_signature_specific_linkage',special)

    def refs(f):
        a=f.member();b=f.member(ids=(3,2,4939),result=3)
        check(f.resolve(a)==a and f.resolve(b)==b,'reference signature resolution')
        check(f.fields(a)['method']==f.fields(b)['method'],'reference erasure did not converge')
    case('reference_erasure_shares_canonical_RMN',refs)

    def subwords(f):
        a=f.member(ids=(21,24,4939),result=20);b=f.member(ids=(24,24,4939),result=24)
        check(f.resolve(a)==a and f.resolve(b)==b,'subword signature resolution')
        check(f.fields(a)['method']==f.fields(b)['method'],'ZB -> I canonicalization')
    case('subword_erasure_shares_canonical_RMN',subwords)

    def separation(f):
        a=f.member(ids=(2,4939),result=28);b=f.member('linkToSpecial',(2,4939),28)
        c=f.member(ids=(2,4939),result=25)
        check(all(f.resolve(m)==m for m in (a,b,c)),'distinct valid native signature keys')
        check(len({f.fields(m)['method']for m in (a,b,c)})==3,'kind/return key collision')
    case('kind_and_return_type_remain_distinct',separation)

    def vm_info(f):
        m=f.member();check(f.resolve(m)==m,'resolve before VMInfo')
        method=f.fields(m)['method'];check(f.resolve(m)==m,'idempotent resolve')
        a,b=f.info(m),f.info(m)
        check(a and b and a!=b and not f.ctx.kind,'fresh Object[2] results')
        x,y=Q.from_address(a).value,Q.from_address(b).value
        check(x!=y and C.c_int64.from_address(x).value==C.c_int64.from_address(y).value==-2,
              'fresh Long(-2) identity/value')
        check(Q.from_address(a+8).value==Q.from_address(b+8).value==m and f.fields(m)['method']==method,
              'VMInfo must return its exact input MemberName')
    case('existing_record_and_fresh_VMInfo_order',vm_info)

    def legacy(f):
        cases=[f.member('ordinary'),f.member(holder=f.mirror(3)),f.member(flags=0x02010000)]
        before=U.in_dll(f.dll,'fixture_legacy_resolve_count').value
        for m in cases:
            context=bytes(f.ctx);fields=f.fields(m)
            check(f.resolve(m)==0x5670 and bytes(f.ctx)==context and f.fields(m)==fields,
                  'read-only legacy route modified request')
        check(U.in_dll(f.dll,'fixture_legacy_resolve_count').value==before+len(cases),'legacy handler selection')
    case('unknown_name_holder_and_flags_delegate_exactly',legacy)

    def pending(f):
        m=f.member();f.ctx.kind=16;f.ctx.pc=19;f.ctx.pending=f.other
        context=bytes(f.ctx);check(f.resolve(m)==0x5670 and bytes(f.ctx)==context,'incoming error/pending preserved')
        f.ctx.kind=0;f.ctx.pending=0
    case('incoming_pending_Context_is_unchanged',pending)

    def reject(f,name,ids,result=2):
        m=f.member(name,ids,result);before=f.fields(m)
        check(not f.resolve(m) and f.ctx.kind==20 and f.fields(m)==before,'unsupported request published a result')
        f.ctx.kind=0
    case('wrong_trailing_type_never_publishes',lambda f:reject(f,'linkToStatic',(2,2,2)))
    case('unprovided_virtual_provider_never_publishes',lambda f:reject(f,'linkToVirtual',(2,4939)))
    case('unprovided_interface_provider_never_publishes',lambda f:reject(f,'linkToInterface',(2,4939)))
    case('dispatch_arity_limit_is_explicit',lambda f:reject(f,'linkToStatic',tuple([2]*32+[4939])))

    def init_fail(f):
        m=f.member();before=f.fields(m)
        U.in_dll(f.dll,'fixture_callback_failure').value=19
        check(not f.resolve(m) and f.ctx.kind==19 and f.fields(m)==before,'real RMN Class callback failure lost')
        f.ctx.kind=0
    case('RMN_Class_callback_error_preserves_unpublished_member',init_fail)

    def bad_info(f):
        m=f.member();before=f.fields(m)
        check(f.info(m)==0x5671 and f.fields(m)==before,'unresolved input must remain legacy VMInfo')
    case('unresolved_VMInfo_keeps_preceding_route',bad_info)

    def constraints(f):
        m=f.member(ids=(3,4939));before=f.fields(m)
        f.namespace_map[3]=2
        check(not f.resolve(m,caller=f.holder) and f.ctx.kind==20 and f.fields(m)==before,
              'caller loader constraint mismatch published a target')
        f.ctx.kind=0
    case('caller_loader_identity_constraints_are_preserved',constraints)

    def trusted_caller(f):
        m=f.member()
        check(f.resolve(m,caller=f.holder)==m,'same canonical source caller was rejected')
    case('canonical_same_holder_caller_access',trusted_caller)

    def name_coders(f):
        a=f.member()
        b=f.member(name=f.literal('linkToStatic',False))
        check(C.c_ubyte.from_address(f.fields(a)['name']+12).value==0 and
              C.c_ubyte.from_address(f.fields(b)['name']+12).value==1,'fixture String coder branches')
        check(f.resolve(a)==a and f.resolve(b)==b and f.fields(a)['method']==f.fields(b)['method'],
              'Latin1/UTF16 symbolic names resolved to different intrinsic keys')
    case('Latin1_and_UTF16_names_share_canonical_resolution',name_coders)
    return results


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fixture-module',type=Path,required=True)
    parser.add_argument('--dll',type=Path,required=True)
    parser.add_argument('--runtime',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();out=args.output.resolve();out.mkdir()
    module=load('intrinsic_resolver_explicit_owner_fixture',args.fixture_module)
    F=fixture_class(module);os.add_dll_directory(str(args.runtime.resolve().parent))
    rt=C.WinDLL(str(args.runtime.resolve()));owned=[]
    def create():
        path=out/('fixture-'+str(len(owned))+'.dll');shutil.copyfile(args.dll,path)
        dll=C.WinDLL(str(path));owned.append(dll);return F(rt,dll)
    results=run_cases(module,create)
    artifact=lambda p:dict(path=str(p.resolve()),sha256=hashlib.sha256(p.read_bytes()).hexdigest())
    proof=dict(verified=True,case_count=len(results),cases=results,
               scope='real ASM intrinsic resolution/VMInfo with controlled normal-heap constructors; no typed Java target execution',
               whole_game_acceptance=False,inputs=[artifact(p)for p in (Path(__file__),args.fixture_module,args.dll,args.runtime)])
    (out/'verification.json').write_text(json.dumps(proof,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,case_count=len(results),verification=str(out/'verification.json'))))


if __name__=='__main__':main()
