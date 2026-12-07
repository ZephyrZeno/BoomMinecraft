"""Admit new original Class-literal sites already owned by the retained Class unit.

No literal function or Class metadata is synthesized. Current whole-owner PE
verification and the original Class/type prefix remain separate obligations.
"""
from pathlib import Path
import importlib.util,json,hashlib,zipfile
ROOT=Path(__file__).resolve().parents[1]
def load(name,filename):
    s=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
A=load('literal_admission_original_delta','original-source-delta.py')
C=load('literal_admission_original_types','normal-lambda-source.py')
V=load('literal_admission_canonical_wrappers','verify-batch-classes.py')
require=A.require

def qualify(sources,current,delta,retained_source,namespace):
    require(delta['verified_unchanged_prefix_and_explicit_additions'],'Verified original Source extension required')
    wanted=delta['source_map_additions']['selected_Class_literals'];require(wanted,'Nonempty original Class-literal cohort required')
    contract=sources.summary['class_literals'];index=contract['index'];A.checked(index);inputs=[index,sources.summary['runtime_metadata']['index']]
    require(type(namespace['type_capacity'])is int and namespace['type_capacity']>=contract['type_capacity'],'Preserved original Class/type prefix required')
    for r in inputs:A.checked(r)
    with zipfile.ZipFile(A.checked(index))as z:
        canonical={r['label']:r for line in z.open('sites.jsonl')if(r:=json.loads(line))['label']in wanted}
        target_ids={r['type_id']for r in wanted.values()};types={r['type_id']:r for line in z.open('types.jsonl')if(r:=json.loads(line))['type_id']in target_ids}
    require(set(canonical)==set(wanted)and set(types)==target_ids,'Complete original literal sites and represented Class rows required')
    rows=[];cache={}
    for label,row in sorted(wanted.items()):
        require(row==canonical[label]and row==current['selected_Class_literals'].get(label)and row['label']==label
            and row['assembly_unit']==0 and row['diagnostic']is None,'Exact original available literal declaration required')
        cid=row['caller_class'];host=sources.classes[cid]
        require(not host['origin'].get('generated')and host['origin']['sha256']==row['class_sha256'],'Original caller Class provenance required')
        if cid not in cache:
            blob,more=A.original_class(sources.summary,host);inputs+=more;cache[cid]=C.I.Source(blob)
        raw=cache[cid];cp=row['constant'];require(type(cp)is int and 0<cp<len(raw.cp)and raw.cp[cp]is not None and raw.cp[cp][0]==7,'Original CONSTANT_Class required')
        name=raw.class_name(cp);descriptor=name if name.startswith('[')else'L'+name+';';target=sources.ty(host['origin']['loader'],descriptor)
        require(target['id']==row['type_id']and 0<=target['id']<contract['type_capacity']<=namespace['type_capacity'],'Original represented type ID and preserved prefix required')
        callers=[];selected=[];instructions=[]
        for uid,method in zip(host['method_ids'],raw.methods):
            code=raw.code(method)
            if code is None:continue
            pcs=[op['pc']for op in C.I.stream(code['bytes'])if op['opcode']in(18,19)and op['operand'].get('Constant')==cp]
            if not pcs:continue
            callers.append(uid);sha=hashlib.sha256(code['bytes']).hexdigest()
            if str(uid)in current['selected_methods']:
                require(current['selected_methods'][str(uid)]==dict(class_id=cid,name=method['name'],descriptor=method['descriptor'],code_sha256=sha,source_sha256=host['origin']['sha256']),'Selected literal caller must retain exact original Code')
                selected.append(uid)
            instructions.append(dict(UID=uid,PCs=pcs,Code_SHA256=sha))
        require(callers==row['caller_methods']and selected,'Complete original instruction inventory and a selected caller required')
        body=V.literal_body(label,target['id']).removeprefix('.code\n')
        require(retained_source.count(body)==1 and retained_source.count('PUBLIC '+label+'\n')==1,'One retained canonical Class-literal procedure required')
        rows.append(dict(site=row,original_Class=host['origin'],literal_name=name,represented_type=target,original_Class_row=types[target['id']],selected_callers=selected,original_instructions=instructions,retained_complete_PROC_SHA256=hashlib.sha256(body.encode()).hexdigest()))
    for r in inputs:A.checked(r)
    return dict(verified=True,sites=rows,selected_original_sites=len(rows),new_functions=0,new_Class_rows=0,new_namespace_IDs=0,retained_Class_metadata_claims_not_relabelled_fresh=True,requires_actual_retained_Class_owner_PE=True,inputs=inputs,Source_only=True,Native_executed=False,full_game_ready=False)
