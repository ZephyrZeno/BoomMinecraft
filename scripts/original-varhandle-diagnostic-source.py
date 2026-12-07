"""Source-qualify unresolved original VarHandle get/set sites as fail stops only.

The retained invokedynamic-only qualifier stays unchanged. This independent
profile checks the real signature-polymorphic native declaration and cached
caller binding; it never implements an access mode or fabricates a Java error.
"""
from pathlib import Path
import importlib.util,hashlib,json,zipfile,inspect,ast
ROOT=Path(__file__).resolve().parents[1]
def load(name,filename):
    s=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
OLD=load('VH_diagnostic_preserved_dynamic','original-protocol-diagnostic-source.py')
R=load('VH_diagnostic_original_annotations','verify-batch-frames.py')
A,B,C,D=OLD.A,OLD.B,OLD.C,OLD.D
require=A.require

def qualify(sources,current,delta,frontiers):
    require(delta['verified_unchanged_prefix_and_explicit_additions'],'Verified original Source delta required')
    require(frontiers and len({r['symbol']for r in frontiers})==len(frontiers)and {r['symbol']for r in frontiers}==set(delta['new_diagnostic_symbols']),'Complete newly unresolved VarHandle cohort required')
    require(all(r['kind']=='signature_polymorphic_native'and r.get('method')is None and r.get('initialization')is None for r in frontiers),'Only original signature-polymorphic native boundaries required')
    wanted={r['class_id']for r in frontiers};inputs=[];cached={}
    for shard in sources.summary['shards']:
        if not wanted:break
        with zipfile.ZipFile(A.checked(shard['zip']))as z:
            chosen={f'classes/{cid:06}.json':cid for cid in wanted};chosen={name:cid for name,cid in chosen.items()if name in z.namelist()}
            if not chosen:continue
            inputs.append(shard['zip'])
            for name,cid in chosen.items():
                row=json.loads(z.read(name));host=sources.classes[cid]
                require(row['class_id']==cid and row['source_sha256']==host['origin']['sha256']and not host['origin'].get('generated'),'Original cached caller Class required')
                cached[cid]=row;wanted.remove(cid)
    require(not wanted,'All original cached VarHandle callers required')
    target=sources.lookup('bootstrap','java/lang/invoke/VarHandle');require(target['origin']['source_id']=='jdk:java.base'and not target['origin'].get('generated'),'Original bootstrap VarHandle declaration required')
    blob,more=A.original_class(sources.summary,target);inputs+=more;owner_name,natives=R.original_methods(blob);require(owner_name==target['name'],'Original native owner differs');byuid=dict(zip(target['method_ids'],natives));facts=[]
    for row in frontiers:
        host=sources.classes[row['class_id']];raw=sources.raw(host);binding=row['binding'];uid,cp=binding['caller_method'],binding['constant'];label=f"boom_batch_call_{host['id']}_{cp}_182"
        require(row['source_sha256']==host['origin']['sha256']and binding['caller_class']==host['id']and binding['opcode']==182 and binding['kind']=='signature_polymorphic_native'and binding['implemented']is False and row['symbol']==binding['label']==label,'Exact original VarHandle call identity required')
        require(type(cp)is int and 0<cp<len(raw.cp)and raw.cp[cp]is not None and raw.cp[cp][0]==10,'Original invokevirtual Methodref required')
        member=raw.member(cp);name=member['name'];require(member['owner']==target['name']and name in('get','set')and member['descriptor']==binding['descriptor'],'Original plain get/set call descriptor required')
        native=byuid.get(binding['resolved_method']);descriptor='([Ljava/lang/Object;)'+('Ljava/lang/Object;'if name=='get'else'V')
        require(native is not None and(native['name'],native['descriptor'],native['access'])==(name,descriptor,0x191)and native['code']is None and 'Ljava/lang/invoke/MethodHandle$PolymorphicSignature;'in native['annotations'],'Real public final varargs native with signature-polymorphic annotation required')
        C.P.signature(member['descriptor'])
        method=dict(zip(host['method_ids'],raw.methods)).get(uid);require(method is not None,'Original selected caller required');code=raw.code(method);require(code is not None,'Original caller Code required');sha=hashlib.sha256(code['bytes']).hexdigest()
        require(current['selected_methods'].get(str(uid))==dict(class_id=host['id'],name=method['name'],descriptor=method['descriptor'],code_sha256=sha,source_sha256=host['origin']['sha256']),'Selected original caller Code differs')
        compiled=next((m for m in cached[host['id']]['methods']if m['id']==uid),None);require(compiled is not None and compiled['code_sha256']==sha and binding in compiled['bindings'],'Complete original cached call binding required')
        pcs=[op['pc']for op in C.I.stream(code['bytes'])if op['opcode']==182 and op['operand']['Constant']==cp];require(pcs,'Original invokevirtual instructions required')
        _,more=A.original_class(sources.summary,host);inputs+=more;facts.append(dict(symbol=label,caller_UID=uid,PCs=pcs,Code_SHA256=sha,original_Methodref=member,native_UID=binding['resolved_method'],native_Class=target['origin'],native_declaration={k:native[k]for k in('name','descriptor','access','annotations')}))
    for r in inputs:A.checked(r)
    return dict(rows=D.rows(frontiers),original_sites=facts,inputs=inputs,diagnostic_only=True,provided_methods_added=0,catchable_Java_exception_added=False,full_game_ready=False)

def _append_engine():
    before=inspect.getsource(OLD.append)
    a="r['kind']in ('invokedynamic','unselected_method')";b="r['kind']in ('signature_polymorphic_native','unselected_method')"
    require(before.count(a)==1,'Frozen append guard changed');after=before.replace(a,b,1)
    require(after.replace(b,a,1)==before and ast.dump(ast.parse(after.replace(b,a,1)))==ast.dump(ast.parse(before)),'Exact append Source inverse required')
    scope=dict(OLD.__dict__);exec(compile(after,str(Path(__file__))+'::native-boundary-append','exec'),scope)
    return scope['append'],dict(previous_append_SHA256=hashlib.sha256(before.encode()).hexdigest(),current_append_SHA256=hashlib.sha256(after.encode()).hexdigest(),before=a,after=b,whole_Source_and_AST_inverse=True,previous_source=A.artifact(OLD.__file__))

def append(previous,records):
    require(records and all(r['kind']in('signature_polymorphic_native','unselected_method')and r['category']==D.CATEGORIES[r['kind']]for r in records),'Only canonical qualified native-boundary/ordinary pending diagnostics required')
    engine,inverse=_append_engine();result=engine(previous,records)
    return dict(result,preserved_append_Source=inverse)
