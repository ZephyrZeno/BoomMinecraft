"""Original client RenderSystem clinit: three ordinary Lambda Classes and ASM.

Source only. Existing client COFF proves original methods/dispatch recipes exist;
it does not admit a linked client VM, generated metadata, factories or execution.
"""
import argparse
from collections import Counter
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
import types
import zipfile

sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec)
    sys.modules[name]=value;spec.loader.exec_module(value);return value


M=load('render_lambda_client_inputs',ROOT/'scripts/vulkan_java_matrix_source.py')
SOURCE=load('render_lambda_RI_void_Source',ROOT/'scripts/normal-lambda-ref-int-void-source.py')
ASM=load('render_lambda_RI_void_ASM',ROOT/'scripts/normal-lambda-ref-int-void-assembly.py')
COFF=load('render_lambda_actual_COFF',ROOT/'scripts/verify-batch-assembly.py')
need,artifact,checked,save=M.need,M.artifact,M.checked,M.save
HOST='com/mojang/blaze3d/systems/RenderSystem'
SITES=(976,983,987)


def module_sources(roots):
    seen,files=set(),set()
    def visit(value):
        if not isinstance(value,types.ModuleType) or id(value) in seen:return
        seen.add(id(value));file=getattr(value,'__file__',None)
        if not file:return
        path=Path(file).resolve()
        if not path.is_relative_to(ROOT/'scripts'):return
        files.add(path)
        for child in vars(value).values():
            if isinstance(child,types.ModuleType):visit(child)
    for root in roots:visit(root)
    return [artifact(path) for path in sorted(files)]


def source_envelope(text,manifest):
    """Whole-TU definition/import/PROC checks; never claims actual assembly."""
    publics=re.findall(r'^PUBLIC (boom_\w+)$',text,re.M)
    procs=re.findall(r'^(boom_\w+) PROC(?:\s[^\n]*)?$',text,re.M)
    ends=re.findall(r'^(boom_\w+) ENDP$',text,re.M)
    definitions=re.findall(r'^(boom_\w+)(?::|\s+(?:PROC|LABEL|QWORD|DWORD|BYTE|WORD)\b)',text,re.M)
    expected={'boom_lambda_failure_roots','boom_lambda_failure_root_count'}
    for g in manifest['generated']:
        expected.update('boom_'+prefix+str(g['type_id']) for prefix in ('layout','t','class','lambda_failure_root'))
        expected.add(g['contract']['binding_label'])
        expected.update('boom_m'+str(m['id'])+suffix for m in g['methods'] for suffix in ('','_body'))
    need(len(publics)==len(set(publics)) and set(publics)==expected,'Unique exact whole-TU public envelope')
    need(len(procs)==len(set(procs)) and Counter(procs)==Counter(ends),'Unique balanced whole-TU PROC/ENDP envelope')
    need(len(definitions)==len(set(definitions)),'Unique whole-TU labels/data/procedure symbols')
    externs=re.findall(r'^EXTERN (boom_\w+):(PROC|BYTE)$',text,re.M)
    need(len(externs)==len({name for name,_ in externs}) and not (set(procs)&{name for name,_ in externs}), 'Unique disjoint imports')
    references=set(re.findall(r'\bboom_\w+\b',text))-set(definitions)
    need(references=={name for name,_ in externs},'Every external whole-TU symbol explicitly classified')
    frames=re.findall(r'^(boom_\w+) PROC(?: PRIVATE)? FRAME$',text,re.M)
    need(len(frames)==12 and len(publics)==35 and len(procs)==24 and text.startswith('option casemap:none\n')
         and re.findall(r'^END$',text,re.M)==['END'],'Exact three-Class twelve-FRAME complete TU')
    need(not re.search(r'^\s*(?:INCLUDE|INCLUDELIB)\b',text,re.M),'No hidden assembly dependency')
    return dict(verified=True,public_count=len(publics),publics=sorted(publics),procedure_count=len(procs),FRAME_count=len(frames),
        imports=sorted(references),duplicate_definitions=False,balanced_PROC_ENDP=True,actual_assembler_executed=False)


def prepare_model(batch,plan,lock,output,*,allow_generated_write=True):
    sources=SOURCE.C.Sources(batch,plan,lock)
    need(sources.summary['input_fingerprint']==M.NAMESPACE and sources.summary['runtime_metadata']['type_capacity']==123645
         and sources.summary['runtime_metadata']['field_capacity']==236692 and len(sources.classes)==60279,'Exact original client namespace')
    host=sources.lookup('vanilla-application',HOST);need(host and host['id']==27944,'Original client RenderSystem host')
    contracts=[SOURCE.site(sources,host,cp) for cp in SITES]
    need([c['source_instruction']['method'] for c in contracts]==[232460]*3 and
         [c['source_instruction']['pc'] for c in contracts]==[41,59,77],'Three actual unchanged original clinit sites')
    inputs=[artifact(__file__),artifact(lock),*sources.base.values()]
    inputs=[ref for ref in inputs if isinstance(ref,dict) and 'path' in ref and 'digest' in ref]
    inputs += [sources.summary['runtime_metadata']['index'],sources.summary['class_literals']['index'],
               sources.summary['dispatch']['index'],sources.summary['frames']['original_system_catalog'],sources.catalog['module_snapshot']]
    Code_unit=next(u for u in sources.summary['shards'][109]['units'] if u['id']==0)
    for key in ('assembly','object'):checked(Code_unit[key]);inputs.append(Code_unit[key])
    defs,_=COFF.coff_symbols(Code_unit['object']['path'])
    for uid in (232460,232459,232458):need({'boom_m'+str(uid),'boom_m'+str(uid)+'_body'}<=defs,'Real original clinit/private implementation entry and body')
    inputs.append(artifact(COFF.__file__))
    ref9=contracts[0];member=ref9['implementation_member'];candidates=[]
    with zipfile.ZipFile(checked(sources.summary['dispatch']['index'])) as z:
        for line in z.open('sites.jsonl'):
            if ('\"resolved_method\":'+str(member['method'])).encode() not in line:continue
            row=json.loads(line);d=row.get('dispatch') or {}
            if (row['opcode']==185 and row['descriptor']=='(I)V' and row['diagnostic'] is None and
               (d.get('symbolic_owner'),d.get('receiver_constraint'),d.get('resolved_owner'),d.get('interface'))==(member['class_id'],member['class_id'],member['class_id'],True)):
                candidates.append(row)
        need(candidates,'Original exact public IntConsumer dispatch recipe')
        chosen=min(candidates,key=lambda row:(row['caller_class'],row['constant'],row['label']))
        table=next(json.loads(line) for line in z.open('tables.jsonl') if json.loads(line)['id']==chosen['table'])
    site_unit=next(u for u in sources.summary['dispatch']['units'] if u['id']==chosen['assembly_unit'])
    table_unit=next(u for u in sources.summary['dispatch']['units'] if u['id']==table['assembly_unit'])
    for unit in (site_unit,table_unit):
        for key in ('assembly','object'):checked(unit[key]);inputs.append(unit[key])
    available,_=COFF.coff_symbols(site_unit['object']['path'])
    binding=ASM.INSTANCE.original_dispatch(ref9,dict(selected_dispatch_sites={chosen['label']:chosen},selected_dispatch_tables={str(table['id']):table}),available)
    binding.update(Source_only=True,actual_recipe_object=site_unit['object'],actual_table_object=table_unit['object'],
                   original_client_COFF_exists=True,actual_client_PE_linked=False)
    bindings={ref9['binding_label']:binding}
    with zipfile.ZipFile(checked(sources.summary['class_literals']['index'])) as z:
        mirror=next(json.loads(line) for line in z.open('types.jsonl') if json.loads(line)['type_id']==host['id'])
    parent=sources.lookup('bootstrap','java/lang/Object');object_ctor=SOURCE.C.source_member(sources,parent,'<init>','()V')
    type_base=sources.summary['runtime_metadata']['type_capacity'];method_base=sum(len(c['method_ids']) for c in sources.classes)
    need(method_base==601772,'Original client method capacity')
    generated=[];blobs={}
    for ordinal,contract in enumerate(contracts):
        tid=type_base+ordinal;first=method_base+ordinal*3;blob=SOURCE.generated_class(contract);raw=SOURCE.I.Source(blob)
        path=output/'generated'/(contract['generated_name']+'.class')
        cref=dict(path=str(path),digest=dict(size=len(blob),sha256=hashlib.sha256(blob).hexdigest()))
        origin=dict(loader=host['origin']['loader'],binary_name=contract['generated_name'].replace('/','.'),
            source_id='boom:'+SOURCE.RULE,jar_entry='<generated>/'+contract['generated_name']+'.class',java_class_major=65,
            sha256=cref['digest']['sha256'],generated=dict(generator=SOURCE.RULE,abi=1,host_loader=host['origin']['loader'],
                host_class=host['name'],host_source_id=host['origin']['source_id'],host_sha256=host['origin']['sha256'],
                host_method=232460,host_Code_sha256=contract['source_instruction']['code_sha256'],site=contract['constant'],pc=contract['source_instruction']['pc']))
        methods=[]
        for index,decl in enumerate(raw.methods):
            code=raw.code(decl)['bytes']
            methods.append(dict(id=first+index,class_id=tid,name=decl['name'],descriptor=decl['descriptor'],access=decl['access'],
                code_length=len(code),code_sha256=hashlib.sha256(code).hexdigest(),frame_flags=4|16|int(decl['name']=='<init>'),original=False))
        iface=sources.types[contract['interface']['class_id']]
        item=dict(contract=contract,class_file=cref,origin=origin,type_id=tid,class_id=tid,
            runtime_class_name=SOURCE.C.runtime_class_name(contract,tid),layout=dict(abi=2,payload_bytes=0,reference_prefix=0,fields=[]),
            type=dict(id=tid,kind=1,marker_flags=0,parent_component=parent['id'],ancestors=sorted({parent['id'],iface['id']}|set(iface['ancestors'])),
                defining_loader=host['origin']['loader'],name=contract['generated_name'],source_sha256=origin['sha256']),
            class_mirror=dict(mirror,type_id=tid,superclass=parent['id'],component=None,flags=(mirror['flags']&1)|2,raw_access=raw.access,major=65),
            methods=methods,new_arrays=[],array_of_generated_class_supported=False,class_initialization_state_initial=0,
            class_failure_root_initial=0,additional_instance_roots=False,object_constructor=object_ctor)
        generated.append(item);blobs[path]=blob
    manifest=dict(schema=1,scope='original_client_three_clinit_Lambda_Class_Code_ASM_Source_only',rule=SOURCE.RULE,
        base=sources.base,generated=generated,rejected=[],original_ranges=dict(classes=60279,types=123645,methods=601772,fields=236692),
        appended_ranges=dict(types=[123645,123648],methods=[601772,601781],fields=[236692,236692]),
        old_original_IDs_Class_Code_COFF_unchanged=True,original_module_identity_from_host=True,sparse_catalog_required=True,
        actual_runtime_metadata_dispatch_Class_names_frames_extension_complete=False,assembled=False,linked=False,executed=False,game_started=False)
    # The renderer reopens actual generated Class files. No API fabricates a
    # future Class reference: write only the bytes already derived above.
    for path,blob in blobs.items():
        if allow_generated_write:
            path.parent.mkdir(parents=True,exist_ok=True)
            with path.open('xb') as stream:stream.write(blob)
        else:
            need(path.is_file() and path.read_bytes()==blob,'Read-only entire generated Class replay')
    text,proofs=ASM.module(manifest,sources,bindings)
    definitions={m[1] for m in re.finditer(r'(?m)^(boom_\w+)(?::|\s+(?:PROC|LABEL|QWORD|DWORD|BYTE|WORD)\b)',text)}
    references=set(re.findall(r'\bboom_\w+\b',text))-definitions
    calls=set(re.findall(r'(?m)^\s*(?:call|jmp)\s+(boom_\w+)\b',text))
    assembly='option casemap:none\n'+''.join('EXTERN '+name+(':'+('PROC' if name in calls else 'BYTE'))+'\n' for name in sorted(references))+text+'\nEND\n'
    source_envelope(assembly,manifest)
    need('call boom_m71115\n' not in assembly and binding['label'] in calls,'Actual REF9 dispatch, never abstract declaration body')
    need(all('call boom_m'+str(uid)+'\n' in assembly for uid in (232458,232459)),'Original private static normal entry calls')
    metadata=dict(schema='client_three_Lambda_metadata_extension_plan_v1',Source_only=True,
        base_namespace_source_epoch_sha256=M.NAMESPACE,original_IDs_unchanged=True,types=[g['type'] for g in generated],
        runtime_rows=[dict(type_id=g['type_id'],tag_symbol='boom_layout'+str(g['type_id']),kind=0,payload_bytes=0,reference_prefix=0,shift=0) for g in generated],
        class_mirrors=[g['class_mirror'] for g in generated],method_rows=[m for g in generated for m in g['methods']],fields=[],
        class_initialization=[dict(class_id=g['class_id'],state_initial=0,failure_root_initial=0,
            initializer='boom_lambda_initialize'+str(g['type_id']),dependencies=[parent['id']]) for g in generated],
        interfaces=[dict(class_id=g['class_id'],direct=[g['contract']['interface']['class_id']]) for g in generated],
        original_nest_and_access=[dict(class_id=g['class_id'],lookup_host=27944,nest_host=27944,access_alias_host=27944,
            loader=host['origin']['loader'],module_inherited_from_original_host=True,hidden=True,named_loaded_ledger_entry=False) for g in generated],
        failure_root_span=dict(symbol='boom_lambda_failure_roots',cells=3,initial_zero=True,production_registered=False),
        required_unmaterialized_roles=['sparse namespace/JCLS/ClassState directory123648','RTYP/type maps and Class mirrors',
            '9 full original-generated-Code frame/GC-map records','SAM dispatch and MHCT/NMTH/nest/access/CP/literals/ROM owner joins',
            'actual root spans, constructor sites and class-init owner joins'],
        metadata_ASM_generated=False,actual_client_COFF_PE_or_runtime_admitted=False)
    # Close original raw Classes and all repo modules executed by the rules.
    for cid in sources.parsed:
        cls=sources.classes[cid]
        if cls['origin']['source_id'].startswith('jdk:'):
            catalog=Path(sources.summary['frames']['original_system_catalog']['path'])
            inputs.append(artifact(catalog.parent/'image'/cls['origin']['jar_entry']))
        else:inputs.append(artifact(sources.archive_paths[cls['origin']['source_id']]))
    inputs+=module_sources([M,SOURCE,ASM,COFF])
    unique={}
    for ref in inputs:
        current=artifact(checked(ref));old=unique.setdefault(current['path'].casefold(),current);need(old==current,'One exact original Source/tool input')
    return manifest,metadata,assembly,proofs,bindings,list(unique.values())


def prepare(a):
    out=a.output.resolve();need(out.is_relative_to(ROOT/'.boom') and not out.exists(),'Fresh ignored three-site Source output')
    out.mkdir(parents=True)
    manifest,metadata,text,proofs,bindings,inputs=prepare_model(a.batch.resolve(),a.plan.resolve(),a.lock.resolve(),out)
    for ref in inputs:checked(ref)
    outputs=dict(expansion=save(out/'expansion.json',manifest),metadata_plan=save(out/'metadata-plan.json',metadata),
        assembly=save(out/'adapters.asm',text),canonical_assembly=save(out/'canonical.asm',text),
        ASM_proofs=save(out/'ASM-proofs.json',proofs),dispatch_bindings=save(out/'dispatch-bindings.json',bindings),
        backend_Source_adapter=save(out/'Source-adapter.json',SOURCE.adapter_proof()))
    for ref in inputs:checked(ref)
    return save(out/'verification.json',dict(schema='original_client_RenderSystem_three_Lambda_Source_v1',verified=True,Source_only=True,
        batch=str(a.batch.resolve()),plan=str(a.plan.resolve()),lock=artifact(a.lock),outputs=outputs,inputs=inputs,inputs_before_after_equal=True,
        sites=[dict(CID=27944,UID=232460,CP=cp,PC=pc) for cp,pc in zip(SITES,(41,59,77))],
        generated_ordinary_Classes=3,generated_methods=9,generated_capture_fields=0,metadata_plan_complete_runtime_extension=False,
        original_Class_Code_COFF_changed=False,actual_recipe_COFF_not_linked_client_image=True,
        ML_LINK_Native_JVM_GUI_GPU_Git_executed=False,production_client_bootstrap_roots_thread_or_getter_executed=False,full_game_ready=False))


def validate(value):
    proof=json.loads(checked(value).read_bytes())
    need(proof['schema']=='original_client_RenderSystem_three_Lambda_Source_v1' and proof['verified'] and proof['Source_only']
         and proof['inputs_before_after_equal'] and proof['ML_LINK_Native_JVM_GUI_GPU_Git_executed'] is False,'Frozen Source-only three-site receipt')
    for ref in proof['inputs']:checked(ref)
    output=Path(value['path']).resolve().parent
    manifest,metadata,text,proofs,bindings,inputs=prepare_model(Path(proof['batch']),Path(proof['plan']),checked(proof['lock']),output,allow_generated_write=False)
    expected=dict(expansion=manifest,metadata_plan=metadata,ASM_proofs=proofs,dispatch_bindings=bindings,backend_Source_adapter=SOURCE.adapter_proof())
    for name,value_ in expected.items():need(json.loads(json.dumps(value_))==json.loads(checked(proof['outputs'][name]).read_bytes()),'Complete Source replay '+name)
    need(checked(proof['outputs']['assembly']).read_bytes()==checked(proof['outputs']['canonical_assembly']).read_bytes()==text.encode()
         and inputs==proof['inputs'],'Whole actual/canonical TU and input closure replay')
    for ref in inputs:checked(ref)
    return proof,manifest,metadata,text,proofs,bindings


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('batch','plan','lock','output'):p.add_argument('--'+key,type=Path,required=True)
    print(json.dumps(prepare(p.parse_args())),flush=True)
