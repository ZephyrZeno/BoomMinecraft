"""Finite pure Source/CFG tests; no machine,Java or runtime execution."""
import copy
import hashlib
import re


def core_model(text,mid,target_mid,*,ensure_error=False,allocation_null=False,allocation_kind=False,ctor_error=False,ctor_rax=0,ensure_pending=0,allocation_pending=0,ctor_pending=0):
    """Execute just emitted scalar core operations with explicit helper stubs.

    The helpers are controlled Source-test states,not native/GPU evidence.
    """
    regs=dict(rbx=0x1000,rsp=0x2000,rax=0,r14=0,rcx=0,rdx=0,r8=0,boom_heap_ptr=0x3000)
    mem={0x1000:0,0x1004:0,0x1008:0,0x1010:0,0x2000+336:0,0x2000+320:0,0x3000:0x4000,0x100c:6,0x1018:0x1122334455667788}
    calls=[];zero=False;new=0x9000;after_call=None
    def value(op):
        width=32 if op.startswith('DWORD PTR ')else 64
        op=re.sub(r'^(?:QWORD|DWORD) PTR ','',op)
        if op.startswith('['):
            body=op[1:-1];parts=body.split('+');return mem.get(regs[parts[0]]+(int(parts[1])if len(parts)>1 else 0),0)&((1<<width)-1)
        if op in regs:return regs[op]
        if op.startswith('boom_'):return 0x7000
        return int(op)
    def store(op,val):
        op=re.sub(r'^(?:QWORD|DWORD) PTR ','',op)
        if op.startswith('['):
            parts=op[1:-1].split('+');mem[regs[parts[0]]+(int(parts[1])if len(parts)>1 else 0)]=val
        else:regs[op]=val
    outcome='fallthrough'
    for line in text.splitlines():
        op=line.strip()
        if not op:continue
        if op.startswith('mov '):
            dst,src=op[4:].split(',',1);store(dst,value(src))
        elif op.startswith('lea '):
            dst,src=op[4:].split(',',1)
            if src.startswith('['):
                parts=src[1:-1].split('+');regs[dst]=regs[parts[0]]+(int(parts[1])if len(parts)>1 else 0)
            else:regs[dst]=0x7000
        elif op.startswith(('cmp ','test ')):
            a,b=op.split(' ',1)[1].split(',',1);zero=(value(a)==value(b))if op.startswith('cmp ')else((value(a)&value(b))==0)
        elif op.startswith(('jne ','jz ')):
            taken=(not zero)if op.startswith('jne ')else zero
            if taken:
                assert op.split()[1]=='lambda_m'+str(mid)+'_throw'
                mem[0x2000+320]=0;outcome='throw';break
        elif op.startswith('call '):
            name=op[5:];calls.append(name)
            if name=='boom_class_ensure32':
                if ensure_error:mem[0x1000]=9;mem[0x1010]=0xe001;mem[0x1004]=123;mem[0x1008]=456
                if ensure_pending:mem[0x1010]=ensure_pending;mem[0x1004]=123;mem[0x1008]=456
                regs['rax']=0x1111
            elif name=='boom_object_new':
                regs['rax']=0 if allocation_null else new
                if allocation_null or allocation_kind:mem[0x1000]=3
                if allocation_pending:mem[0x1010]=allocation_pending;mem[0x1004]=234;mem[0x1008]=567
            elif name=='boom_m'+str(target_mid):
                assert regs['rdx']==0x2000+64 and mem[regs['rdx']]==new
                regs['rax']=ctor_rax
                if ctor_error:mem[0x1000]=9;mem[0x1010]=0xe002;mem[0x1004]=321;mem[0x1008]=target_mid
                if ctor_pending:mem[0x1010]=ctor_pending;mem[0x1004]=321;mem[0x1008]=target_mid
            else:raise ValueError('Unexpected core helper '+name)
            after_call=[mem[0x1000+at]for at in(0,4,8,12,16,24)]
        else:raise ValueError('Unexpected core instruction '+op)
    return dict(result=mem[0x2000+320],kind=mem[0x1000],pending=mem[0x1010],PC=mem[0x1004],
        method=mem[0x1008],live_OOP_cell=mem[0x2000+336],calls=calls,outcome=outcome,
        Context32=[mem[0x1000+at]for at in(0,4,8,12,16,24)],after_last_call_Context32=after_call)


def base_run(A,g,sources,body,proof,temporary):
    cases=[]
    def good(name,answer):
        if not answer:raise ValueError(name)
        cases.append(dict(case=name,passed=True))
    def reject(name,fn):
        try:fn()
        except(ValueError,KeyError,AssertionError):cases.append(dict(case=name,rejected=True));return
        raise ValueError('Accepted invalid lowering '+name)
    mid=next(m['id']for m in g['methods']if m['name']==g['contract']['sam_name']);target=g['contract']['implementation_member']['method']
    good('exact whole normal template inverse',body.replace(proof['SAM_replacement']['after'],proof['SAM_replacement']['before'],1)==A.TEMPLATE.body(g,sources))
    for value in(0,0xdeadbeef1234,0xffffffffffffffff):
        out=core_model(proof['lowered_core'],mid,target,ctor_rax=value)
        good('new_reference_survives_void_ctor_RAX_'+str(value),out['result']==0x9000 and out['live_OOP_cell']==0x9000 and out['kind']==out['pending']==0 and
            out['PC']==7 and out['method']==mid and len(out['calls'])==3)
    scenarios=[('Class_init_error',dict(ensure_error=True),9,0xe001,1,123,456),
        ('allocation_null',dict(allocation_null=True),3,0,2,0,mid),
        ('allocation_error_nonzero_result',dict(allocation_kind=True),3,0,2,0,mid),
        ('original_constructor_exception',dict(ctor_error=True),9,0xe002,3,321,target)]
    for name,kwargs,kind,pending,calls,pc,method in scenarios:
        out=core_model(proof['lowered_core'],mid,target,**kwargs)
        good(name,out['outcome']=='throw'and out['result']==0 and(out['kind'],out['pending'],len(out['calls']),out['PC'],out['method'])==(kind,pending,calls,pc,method))
    # A real counterexample distinguishes preserving the new OOP from returning
    # the void constructor's arbitrary RAX value.
    needle=' mov rax,QWORD PTR [rsp+336]\n mov QWORD PTR [rsp+320],rax\n'
    bad=proof['lowered_core'].replace(needle,' mov rax,rax\n mov QWORD PTR [rsp+320],rax\n')
    good('missing_live_cell_reload_counterexample',core_model(bad,mid,target,ctor_rax=0xbeef)['result']!=0x9000)
    symbolic=A.invocation_source(900001,800002,700003)
    good('symbolic_target_not_hardcoded',all(x in symbolic for x in('boom_m700003','boom_class800002','boom_layout800002','lambda_m900001_throw'))and str(target)not in symbolic)
    for name,mutate in(
        ('REF5_substitution',lambda x:x['contract']['implementation'].update(reference_kind=5)),
        ('private_access2',lambda x:x['contract']['implementation_member'].update(access=2)),
        ('public_access1',lambda x:x['contract']['implementation_member'].update(access=1)),
        ('wrong_original_target_UID',lambda x:x['contract']['implementation_member'].update(method=1)),
        ('wrong_original_Code_SHA',lambda x:x['contract']['implementation_member'].update(code_sha256='0'*64)),
        ('capture_layout_used_as_target',lambda x:x['layout'].update(payload_bytes=8)),
        ('wrong_generated_Code_map',lambda x:x['methods'][2].update(code_sha256='0'*64)),
        ('foreign_host_loader',lambda x:x['contract']['host']['origin'].update(loader='foreign'))):
        changed=copy.deepcopy(g);mutate(changed);reject(name,lambda changed=changed:A.body(changed,sources))
    reject('virtual_binding_for_constructor',lambda:A.body(g,sources,dict(label='fake_dispatch')))
    original=__import__('pathlib').Path(g['class_file']['path']).read_bytes();raw=A.SOURCE.I.Source(original)
    code=raw.code(raw.methods[2])['bytes'];at=original.index(code)
    for name,pc,opcode in(('new_omitted',0,0),('constructor_made_virtual',4,182),('wrong_void_return',7,177)):
        blob=bytearray(original);blob[at+pc]=opcode;path=temporary/(name+'.class');path.write_bytes(blob)
        changed=copy.deepcopy(g);digest=dict(size=len(blob),sha256=hashlib.sha256(blob).hexdigest())
        changed['class_file']=dict(path=str(path.resolve()),digest=digest)
        changed['origin']['sha256']=changed['type']['source_sha256']=digest['sha256']
        parsed=A.SOURCE.I.Source(bytes(blob));changed['methods'][2]['code_sha256']=hashlib.sha256(parsed.code(parsed.methods[2])['bytes']).hexdigest()
        reject(name,lambda changed=changed:A.body(changed,sources))
    return dict(verified=True,Source_only=True,cases=cases,negative_cases=sum('rejected'in x for x in cases),
        helper_stubs_are_controlled_Source_analysis_not_Native=True,ML_LINK_Native_Guest_JVM=False)


def entry_model(sam,pending):
    # Interpret the actual unentered prologue after its ordinary stack setup.
    # Stop at exit or trace_enter,so a pending-only invocation must not enter.
    mem={0x1000+at:value for at,value in zip((0,4,8,12,16,24),(0,0x1234,0x5678,5,pending,0x1122334455667788))}
    before=[mem[0x1000+at]for at in(0,4,8,12,16,24)]
    regs=dict(rcx=0x1000,rdx=0x5000,rsp=0x2000,rax=0);zero=False;above=False;calls=[]
    def address(op):
        parts=op[1:-1].split('+');return regs[parts[0]]+(int(parts[1])if len(parts)>1 else 0)
    def value(op):
        width=32 if op.startswith('DWORD PTR ')else 64;op=re.sub(r'^(?:QWORD|DWORD) PTR ','',op)
        if op.startswith('['):return mem.get(address(op),0)&((1<<width)-1)
        return regs[op]if op in regs else int(op)
    state='unreached'
    for line in sam.split(' .endprolog\n',1)[1].splitlines():
        op=line.strip()
        if op.startswith('mov '):
            dst,src=op[4:].split(',',1);val=value(src);dst=re.sub(r'^(?:QWORD|DWORD) PTR ','',dst)
            if dst.startswith('['):mem[address(dst)]=val
            else:regs[dst]=val
        elif op.startswith(('cmp ','test ')):
            a,b=op.split(' ',1)[1].split(',',1);a,b=value(a),value(b)
            zero=(a==b)if op.startswith('cmp ')else((a&b)==0);above=a>=b
        elif op.startswith(('jne ','jz ','jae ')):
            taken=(not zero)if op.startswith('jne ')else(zero if op.startswith('jz ')else above)
            if taken:state=op.split()[1].rsplit('_',1)[1];break
        elif op.startswith('inc '):
            dst=re.sub(r'^(?:QWORD|DWORD) PTR ','',op[4:]);mem[address(dst)]+=1
        elif op.startswith('lea '):
            dst,src=op[4:].split(',',1);regs[dst]=address(src)if src.startswith('[')else 0x7000
        elif op=='call boom_trace_enter':calls.append('boom_trace_enter');state='entered';break
        else:raise ValueError('Unexpected actual entry instruction '+op)
    return dict(state=state,calls=calls,result=mem.get(0x2000+320),
        Context32=[mem[0x1000+at]for at in(0,4,8,12,16,24)],before_Context32=before,leave_calls=0)


def leave_model(sam,mid,core):
    # Follow actual throw/done instructions to the existing exit. The trace
    # leave stub preserves caller Context and is counted exactly once.
    context=list(core['Context32']);result=core['result'];leave=0
    text=sam.split('lambda_m'+str(mid)+'_throw:\n',1)[1]
    for line in text.splitlines():
        op=line.strip()
        if op=='mov QWORD PTR [rsp+320],0':result=0
        elif op=='call boom_trace_leave':leave+=1
        elif op=='dec DWORD PTR [rbx+12]':context[3]-=1
        elif op=='jmp lambda_m'+str(mid)+'_exit':break
        elif op.endswith(':')or op.startswith(('lea ','mov r8,')):pass
        else:raise ValueError('Unexpected existing leave instruction '+op)
    return dict(result=result,Context32=context,leave_calls=leave)


def run(A,g,sources,body,proof,temporary):
    original=base_run(A,g,sources,body,proof,temporary)
    cases=list(original['cases']);mid=next(m['id']for m in g['methods']if m['name']==g['contract']['sam_name'])
    target=g['contract']['implementation_member']['method'];sam=proof['SAM_replacement']['after']
    def good(name,condition):
        if not condition:raise ValueError(name)
        cases.append(dict(case=name,passed=True))
    for pending in(0xe123,0x100000000):
        entry=entry_model(sam,pending)
        good('entry_pending_only_'+str(pending),entry['state']=='exit'and entry['result']==0 and
            entry['Context32']==entry['before_Context32']and entry['calls']==[]and entry['leave_calls']==0)
        without=sam.replace(' cmp QWORD PTR [rbx+16],0\n jne lambda_m'+str(mid)+'_exit\n','',1)
        counter=entry_model(without,pending)
        good('missing_entry_guard_executes_trace_counterexample_'+str(pending),counter['state']=='entered'and counter['calls']and counter['Context32']!=entry['before_Context32'])
    # This is the unchanged successful entry shape:one trace enter,depth+1.
    entry=entry_model(sam,0)
    good('healthy_entry_still_enters_once',entry['state']=='entered'and len(entry['calls'])==1 and entry['Context32'][3]==6)
    pending_cases=[('ensure',dict(ensure_pending=0x100000000),1,0),
        ('allocation',dict(allocation_pending=0x100000000),2,0),
        ('constructor',dict(ctor_pending=0x100000000),3,0x9000)]
    for name,kwargs,count,live in pending_cases:
        out=core_model(proof['lowered_core'],mid,target,**kwargs)
        good(name+'_pending_only_preserves_complete_helper_Context32',out['outcome']=='throw'and out['result']==0 and out['kind']==0 and
            out['pending']==0x100000000 and out['Context32']==out['after_last_call_Context32']and len(out['calls'])==count and out['live_OOP_cell']==live)
        finish=leave_model(sam,mid,out);expected=list(out['after_last_call_Context32']);expected[3]-=1
        good(name+'_pending_only_one_leave_and_depth_return',finish==dict(result=0,Context32=expected,leave_calls=1))
        # Remove all three call guards to reproduce B's actual bad behavior.
        bad=proof['lowered_core'].replace(' cmp QWORD PTR [rbx+16],0\n jne lambda_m'+str(mid)+'_throw\n','')
        counter=core_model(bad,mid,target,**kwargs)
        good(name+'_missing_guard_observable_counterexample',counter['result']==0x9000 and
            (len(counter['calls'])>count or counter['Context32']!=counter['after_last_call_Context32']))
        # Also reject an accidental DWORD-only implementation using a pending
        # value whose low32 bits are zero.
        wrong_width=proof['lowered_core'].replace('cmp QWORD PTR [rbx+16],0','cmp DWORD PTR [rbx+16],0')
        good(name+'_QWORD_width_counterexample',core_model(wrong_width,mid,target,**kwargs)['result']==0x9000)
    original.update(cases=cases,pending_only_entry_and_three_call_boundaries_proven=True,
        actual_entry_and_throw_CFG_interpreted=True,whole_Context32_preserved_except_one_entered_depth_return=True,
        no_trace_leave_for_unentered_pending_entry=True)
    return original
