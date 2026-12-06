"""Source-qualified stops for unsupported original signature-polymorphic sites.

These are explicit development stops. No MethodHandle/VarHandle implementation
or selected Java body is supplied by this module.
"""
from pathlib import Path
import hashlib,importlib.util,json,zipfile

ROOT=Path(__file__).resolve().parents[1]
def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
F=load('polymorphic_stop_preserved_appender','original-protocol-diagnostic-source.py')
H=load('polymorphic_stop_inverse','normal-lambda-initializer-source.py')
A,C,D=F.A,F.C,F.D;require=F.require


def qualify(sources,current,delta,frontiers):
    require(delta['verified_unchanged_prefix_and_explicit_additions']and frontiers,'Checked nonempty original polymorphic frontier required')
    require(len({r['symbol']for r in frontiers})==len(frontiers),'Unique polymorphic call-site symbols required')
    facts=[];wanted={};inputs=[]
    for row in frontiers:
        binding=row['binding'];cid=row['class_id'];host=sources.classes[cid];raw=sources.raw(host)
        require(row['kind']==binding['kind']=='signature_polymorphic_native'and row['symbol']in delta['new_diagnostic_symbols']and
            row['symbol']==binding['label']==f"boom_batch_call_{cid}_{binding['constant']}_182"and binding['opcode']==182 and
            binding['caller_class']==cid and binding['implemented']is False and row['source_sha256']==host['origin']['sha256']and
            not host['origin'].get('generated')and row.get('method')is None and row.get('initialization')is None,
            'Exact original unresolved polymorphic call identity required')
        require(row['symbol']not in current['selected_function_sha256'],'A selected executable call cannot become a stop')
        uid=binding['caller_method'];require(uid in host['method_ids'],'Original polymorphic caller UID differs')
        method=raw.methods[host['method_ids'].index(uid)];code=raw.code(method);require(code is not None,'Original caller Code required')
        sha=hashlib.sha256(code['bytes']).hexdigest();selected=current['selected_methods'].get(str(uid))
        expected=dict(class_id=cid,name=method['name'],descriptor=method['descriptor'],code_sha256=sha,source_sha256=host['origin']['sha256'])
        require(selected is None or selected==expected,'Any selected caller must keep its exact original Code')
        cp=binding['constant'];operand=raw.member(cp);require(operand['descriptor']==binding['descriptor']and not operand['interface'],'Original polymorphic CP descriptor differs')
        require(operand['owner']in ('java/lang/invoke/MethodHandle','java/lang/invoke/VarHandle'),'Original JVM polymorphic owner required')
        C.P.signature(operand['descriptor'])
        target=sources.lookup(host['origin']['loader'],operand['owner']);require(target is not None and target['origin']['source_id']=='jdk:java.base'and target['origin']['loader']=='bootstrap','Original java.base declaration required')
        native_uid=binding['resolved_method'];require(native_uid in target['method_ids'],'Original polymorphic native UID differs')
        native_raw=sources.raw(target);native=native_raw.methods[target['method_ids'].index(native_uid)]
        require(native['name']==operand['name']and native['access']&0x180==0x180 and not native['access']&(8|0x400)and native_raw.code(native)is None and
            C.P.signature(native['descriptor'])[0]==['[Ljava/lang/Object;'],'Actual native varargs polymorphic declaration with no Java Code required')
        sites=[op['pc']for op in C.I.stream(code['bytes'])if op['opcode']==182 and op['operand']['Constant']==cp]
        require(sites,'Actual original invokevirtual instruction required')
        wanted[cid]=host;wanted[target['id']]=target
        facts.append(dict(symbol=row['symbol'],host=cid,caller_UID=uid,caller_Class_SHA256=host['origin']['sha256'],caller_Code_SHA256=sha,caller_Code_selected=selected is not None,
            PCs=sites,constant=cp,operand=operand,original_native_owner=target['id'],original_native_Class_SHA256=target['origin']['sha256'],original_native_UID=native_uid,
            native_descriptor=native['descriptor'],native_access=native['access'],binding=binding,implementation_supplied=False))
    cached={};remaining=set(wanted)
    for shard in sources.summary['shards']:
        if not remaining:break
        with zipfile.ZipFile(shard['zip']['path'])as archive:
            names={f'classes/{cid:06}.json':cid for cid in remaining};chosen=sorted(set(names)&set(archive.namelist()))
            if not chosen:continue
            A.checked(shard['zip']);inputs.append(shard['zip'])
            for name in chosen:
                value=json.loads(archive.read(name));cid=names[name]
                require(value['class_id']==cid and value['source_sha256']==wanted[cid]['origin']['sha256'],'Complete cached original Class identity differs')
                cached[cid]=value;remaining.remove(cid)
    require(not remaining,'Complete original caller/native compiler provenance required')
    for fact in facts:
        caller=next((m for m in cached[fact['host']]['methods']if m['id']==fact['caller_UID']),None)
        native=next((m for m in cached[fact['original_native_owner']]['methods']if m['id']==fact['original_native_UID']),None)
        require(caller is not None and caller['code_sha256']==fact['caller_Code_SHA256']and fact['binding']in caller['bindings'],'Original cached polymorphic binding differs')
        require(native is not None and native['name']==fact['operand']['name']and native['descriptor']==fact['native_descriptor']and native['code_sha256']is None and not native['assembly_emitted'],'Original native declaration was replaced by executable Code')
    for host in wanted.values():
        _,backing=A.original_class(sources.summary,host);inputs+=backing
    for path in (__file__,F.__file__,H.__file__):inputs.append(A.artifact(path))
    for ref in inputs:A.checked(ref)
    return dict(verified=True,rows=D.rows(frontiers),original_sites=facts,inputs=inputs,diagnostic_only=True,provided_methods_added=0,native_implementations_added=0,caller_selection_changed=False,catchable_Java_exception_added=False,original_game_executed=False,full_game_ready=False)


_append,APPEND_INVERSE=H.project(F.append,[
    ("r['kind']in ('invokedynamic','unselected_method')","r['kind']in ('invokedynamic','unselected_method','signature_polymorphic_native')")],{})


def append(previous,records,qualification):
    require(qualification['verified']and qualification['diagnostic_only']and qualification['provided_methods_added']==qualification['native_implementations_added']==0 and not qualification['caller_selection_changed'],'Qualified stop-only original provenance required')
    strip=lambda r:{k:v for k,v in r.items()if k!='id'}
    require(records and all(r['kind']=='signature_polymorphic_native'for r in records)and {r['symbol']:strip(r)for r in records}=={r['symbol']:strip(r)for r in qualification['rows']},'Exactly the qualified polymorphic stops are required')
    return _append(previous,records)
