"""Explicit-input Source/Class validation for shared package constructor Lambdas.

The default checks the reviewed tools,Class bytes and inherited case receipts.
--replay-original-source additionally replays both real original sites.
--run-source-regression additionally runs the preserved39-case Source suite.
No namespace,IDs,runtime19,ASM,native/JVM or game process is created.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent;PACKAGE=HERE.parent
ROOT=next(p for p in Path(__file__).resolve().parents if(p/'Cargo.toml').is_file())


def need(ok,message):
    if not ok:raise ValueError(message)


def artifact(path):
    path=Path(path).resolve(strict=True)
    with path.open('rb')as f:digest=hashlib.file_digest(f,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=digest))


def checked(row):
    need(artifact(row['path'])==row,'Changed direct Source input '+row['path']);return Path(row['path'])


def read(row):return json.loads(checked(row).read_bytes())


def pinned(path,sha):
    row=artifact(path);need(row['digest']['sha256']==sha,'Explicit Source SHA differs');return row


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec)
    sys.modules[name]=value;spec.loader.exec_module(value);return value


API=load('shared_constructor_tests_Source',PACKAGE/'scripts/normal-lambda-shared-constructor-source.py')
V=load('shared_constructor_tests_Class',PACKAGE/'scripts/verify-normal-lambda-shared-constructor-source.py')
B=load('shared_constructor_tests_batch',PACKAGE/'scripts/post-hidden-normal-batch-runtime-source.py')


def source_tests(sources,host,contracts,blobs):
    cases=[]
    def good(name,condition):need(condition,name);cases.append(dict(case=name,passed=True))
    def reject(name,fn):
        try:fn()
        except(ValueError,KeyError,AssertionError):cases.append(dict(case=name,rejected=True));return
        raise ValueError('Accepted invalid Source '+name)
    public=contracts[38];ctor=contracts[42]
    good('CP38 formal contract and complete generated Class bytes unchanged',public==API.X.site(sources,host,38)and blobs[38]==API.X.generated_class(public))
    good('CP38 two real PCs retained',[(r['method'],r['pc'])for r in public['source_instructions']]==[(73135,11),(73135,38)])
    good('CP42 two real PCs retained',[(r['method'],r['pc'])for r in ctor['source_instructions']]==[(73135,16),(73135,43)])
    good('new constructor actual member package access0 Class access48',ctor['implementation_member']['access']==0 and ctor['constructor_access']['original_class_access']==48)
    good('batch finite REF8 selection and original Source replay',B.semantics_verifier(ctor).semantics(blobs[42],ctor)['verified']and B.verify_contract(sources,ctor)==ctor['source_instructions'])
    for cp in(38,42):
        actual=contracts[cp]
        for name,mutate in(
            ('missing_second_PC',lambda p:p['source_instructions'].pop()),
            ('secondary_PC_changed',lambda p:p['source_instructions'][1].update(pc=99)),
            ('secondary_Code_changed',lambda p:p['source_instructions'][1].update(code_sha256='0'*64)),
            ('target_Code_changed',lambda p:p['implementation_member'].update(code_sha256='0'*64)),
            ('foreign_loader',lambda p:p['host']['origin'].update(loader='unregistered-loader'))):
            bad=copy.deepcopy(actual);mutate(bad);reject('CP'+str(cp)+'_'+name,lambda bad=bad:API.verify_contract(sources,bad))
    for name,mutate in(
        ('REF5_cannot_replace_REF8',lambda p:p['implementation'].update(reference_kind=5)),
        ('REF7_cannot_replace_REF8',lambda p:p['implementation'].update(reference_kind=7)),
        ('private_ctor_is_not_this_package_rule',lambda p:p['implementation_member'].update(access=2)),
        ('public_ctor_is_not_this_package_rule',lambda p:p['implementation_member'].update(access=1)),
        ('foreign_owner',lambda p:p['implementation'].update(owner='java/lang/Object')),
        ('void_ctor_return_is_not_new_object_return',lambda p:p.update(implementation_result='V')),
        ('early_target_init_at_factory',lambda p:p['invocation'].update(target_initialization_in_factory=True)),
        ('lost_SAM_allocation_init',lambda p:p['invocation'].update(declaring_owner_initialization_requested=False))):
        bad=copy.deepcopy(ctor);mutate(bad);reject(name,lambda bad=bad:API.verify_contract(sources,bad))
    # Exercise original eligibility,not just final contract equality.
    class RawProxy:
        def __init__(self,raw,access=None,kind=None):
            self.__dict__.update(raw.__dict__);self.methods=copy.deepcopy(raw.methods);self.cp=copy.deepcopy(raw.cp)
            if access is not None:self.methods[0]['access']=access
            if kind is not None:
                at=raw.bootstraps[raw.cp[42][1][0]][1][1];tag,(_,member)=self.cp[at];self.cp[at]=(tag,(kind,member))
        def __getattr__(self,name):return getattr(type(sources.raw(host)),name).__get__(self,type(self))
    class SourcesProxy:
        def __init__(self,raw):self.raw_override=raw
        def raw(self,cls):return self.raw_override if cls['id']==7335 else sources.raw(cls)
        def __getattr__(self,name):return getattr(sources,name)
    for access in(1,2,4,8,0x100,0x400):
        reject('original_ctor_eligibility_access_'+str(access),lambda access=access:API.site(SourcesProxy(RawProxy(sources.raw(host),access=access)),host,42))
    for kind in(5,7,9):
        reject('original_constructor_handle_kind_'+str(kind),lambda kind=kind:API.site(SourcesProxy(RawProxy(sources.raw(host),kind=kind)),host,42))
    raw=API.I.Source(blobs[42]);sam=raw.methods[2];code=raw.code(sam)['bytes'];at=blobs[42].index(code)
    good('actual noarg generated SAM bytecode8 has real new/dup/ctor/areturn',[(o['pc'],o['opcode'])for o in API.I.stream(code)]==[(0,187),(3,89),(4,183),(7,176)])
    for name,pc,opcode in(('new_omitted',0,0),('dup_replaced',3,87),('ctor_made_virtual',4,182),('void_return_substituted',7,177)):
        bad=bytearray(blobs[42]);bad[at+pc]=opcode;reject(name,lambda bad=bad:V.semantics(bytes(bad),ctor))
    # Reuse a second real original REF9 case for regression of the delegated rule.
    provider=sources.classes[52048];prior=API.X.site(sources,provider,43)
    good('existing real shared REF9 contract and Class bytes unchanged',API.site(sources,provider,43)==prior and API.generated_class(prior)==API.X.generated_class(prior))
    good('existing real REF9 independent semantics unchanged',V.semantics(API.generated_class(prior),prior)==V.V.semantics(API.X.generated_class(prior),prior))
    return dict(verified=True,Source_only=True,cases=cases,negative_cases=sum('rejected'in c for c in cases),
        actual_new_IDs_allocated=False,actual_namespace_changed=False,ML_LINK_Native_Guest=False)


def main(args):
    handref=pinned(args.source_handoff,args.source_handoff_sha256);hand=read(handref)
    reviewref=pinned(args.source_review,args.source_review_sha256);review=read(reviewref)
    need(hand['verified']and hand['Source_only']and review['verified']and
        review['Source_candidates_admissible']and review['findings']==[]and review['handoff']==handref,
        'Exact independently reviewed original Source receipt')
    refs=[handref,reviewref,hand['facts'],hand['source_tests'],hand['batch_regression'],artifact(__file__),
        artifact(PACKAGE/'docs/NORMAL_LAMBDA_SHARED_CONSTRUCTOR_SOURCE.md')]
    for module,key in((API,'Source_API'),(V,'Class_verifier'),(B,'batch_API')):
        current=artifact(module.__file__)
        need(current['digest']==hand[key]['digest'],'Whole reviewed tool byte identity '+key)
        refs.extend((current,hand[key]))
    facts=read(hand['facts']);prior_tests=read(hand['source_tests']);regression=read(hand['batch_regression'])
    need(prior_tests['verified']and len(prior_tests['cases'])==39 and prior_tests['negative_cases']==31 and
        regression['verified']and regression['exact_outcomes_equal']and
        regression['old14_outcomes']==regression['candidate14_outcomes']and len(regression['old14_outcomes'])==14,
        'Reuse exact39/31 and old14 outcomes;do not claim they ran again')
    contracts={};blobs={};outputs=[]
    for row in hand['candidates']:
        cp=row['CP'];plan=read(row['contract']);blob=checked(row['generated_Class']).read_bytes()
        need(API.generated_class(plan)==blob,'Whole generated Class equals actual699 candidate')
        need(V.semantics(blob,plan)==row['independent_Class_semantics'],'Independent parsed Class semantics unchanged')
        contracts[cp]=plan;blobs[cp]=blob;refs.extend((row['contract'],row['generated_Class']))
        outputs.append(dict(CP=cp,Class=row['generated_Class'],complete_Class_byte_equal=True,
            Class_semantics=V.semantics(blob,plan),source_instructions=API.instructions(plan)))
    need(set(contracts)=={38,42},'Exact finite pair required')
    replayed=False;new_tests=None
    if args.replay_original_source or args.run_source_regression:
        base=facts['original_Source_base']
        with API.S.base_scope(Path(base['batch']),Path(base['plan'])):
            sources=API.C.Sources(Path(base['batch']),Path(base['plan']))
            for cp,plan in contracts.items():
                need(API.verify_contract(sources,plan)==plan['source_instructions'],'Full original site replay')
                need(B.verify_contract(sources,plan)==plan['source_instructions'],'Batch finite rule dispatch')
            if args.run_source_regression:new_tests=source_tests(sources,sources.classes[7335],contracts,blobs)
            refs.extend(base[key]for key in('batch_summary','base_verification','source_plan','source_classes','source_methods'))
            replayed=True
    # The original eligibility/regression receipt was closed at its own epoch.
    # Its old formal batch path is being replaced by the exact reviewed update;
    # do not relabel that historical input list as a fresh current whole graph.
    for row in refs:checked(row)
    out=args.output.resolve();need(out.is_relative_to(ROOT/'.boom')and not out.exists(),'Fresh ignored Source receipt')
    value=dict(verified=True,Source_only=True,original_reviewed_handoff=handref,independent_Source_review=reviewref,
        generated_Class_checks=outputs,reused_39_case_31_refusal_receipt=hand['source_tests'],
        reused_old14_outcome_receipt=hand['batch_regression'],old39_or14_rerun=False,
        original_site_eligibility_replayed=replayed,new_39_case_regression=new_tests,
        actual_IDs_assigned=False,namespace_or_actual_runtime19_projected=False,ASM_emitted=False,
        ML_LINK_Native_Guest_JVM=False,current_parent_graph_not_reaudited=True,
        historical_whole_input_list_not_relabelled_current=True,inputs=refs,inputs_before_after_equal=True)
    with out.open('x',encoding='utf-8',newline='\n')as stream:json.dump(value,stream,indent=2);stream.write('\n')
    print(json.dumps(artifact(out)),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source-handoff',type=Path,required=True);p.add_argument('--source-handoff-sha256',required=True)
    p.add_argument('--source-review',type=Path,required=True);p.add_argument('--source-review-sha256',required=True)
    p.add_argument('--output',type=Path,required=True)
    p.add_argument('--replay-original-source',action='store_true')
    p.add_argument('--run-source-regression',action='store_true')
    main(p.parse_args())
