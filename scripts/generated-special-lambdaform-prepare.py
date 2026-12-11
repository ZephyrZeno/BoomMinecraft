"""Prepare source-bound DMH/special Code from current image authority.

Reserve only from the actual mixed ledger, keep every existing identity, check
current compiler sources and selected original helpers, and run the analyzer
without windows. Nothing is installed into the running game image here.
"""
from pathlib import Path
import argparse,importlib.util,json,subprocess
ROOT=Path(__file__).resolve().parents[1]


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


F=load('special_prepare_contract',ROOT/'scripts/derived-lambdaform-special-source.py')
Q=load('special_prepare_common',ROOT/'scripts/generated-reference-int-prepare.py')
B=load('special_prepare_BSPC',ROOT/'scripts/method-handle-basic-signature-source.py')
require=F.require


def prepare(io,context,output,parent_prototype,provenance_prototype,capacity=8):
    output=Path(output).resolve();require(output.is_relative_to(ROOT/'.boom')and not output.exists(),'Fresh ignored project output required')
    expected=Q.planned_dimensions(context['namespace'],capacity);owners=Q.owner_inventory(context);parent=context['actual_parent_ref']
    frontier=io.read(context['state']['next_source']);request=Q.captured_request(io,context,frontier)
    pe=Q.pe_admission(context,io.read(context['current_PE']))
    compiler=io.read(context['current_compiler']);files=[ROOT/'Cargo.toml',ROOT/'Cargo.lock']+sorted((ROOT/'src').rglob('*.rs'))+sorted((ROOT/'native').rglob('*.inc'))+sorted((ROOT/'native').rglob('*.asm'))
    gate=Q.BASE.G.require_current_compiler(compiler,[io.artifact(path)for path in files],io.artifact)
    for row in owners:
        io.checked(row['object'])
        for key in('assembly','source_recipe'):
            if key in row:io.checked(row[key])
    io.checked(request['classfile']);io.checked(context['build']['EXE']);output.mkdir()
    capture=io.save(output/'capture-view-a.json',request)
    metadata=io.save(output/'metadata-owned-view.json',dict(verified=True,derived_namespace=context['namespace_ref'],units=owners,all_effective_objects_in_actual_image=True,compact_ownership_inventory_not_export_symbol_duplication=True))
    peview=io.save(output/'actual-PE-admission-view.json',pe)
    view=io.save(output/'metadata-view-a.json',dict(verified=True,view_only=True,Source_only=True,actual_parent=parent,actual_PE=peview,metadata_candidate=metadata,namespace=context['namespace_ref']))
    originals={};normal={}
    with F.C.S.base_scope(Path(context['prefix']['base']['batch']),Path(context['prefix']['base']['plan'])):
        sources=F.C.Sources(Path(context['prefix']['base']['batch']),Path(context['prefix']['base']['plan']));proof=F.qualify(sources,parent,capture);definition=io.save(output/'definition-source-a.json',proof)
        ns=F.reserve(sources,parent,context['namespace_ref'],capture,definition,view,capacity=capacity)
        require(Q.dimensions(ns)==expected and ns['all_named_additions']==context['namespace']['all_named_additions'],'Declaration dimensions and retained named identities must remain exact')
        namespace=io.save(output/'candidate-namespace-a.json',ns)
        pending=[4591,4484,4680,4925,4941,4939,proof['internal_member']['class_id'],proof['classdata_member']['class_id']];folder=output/'originals';folder.mkdir()
        while pending:
            ident=pending.pop()
            if ident in originals:continue
            cls=sources.classes[ident];blob,refs=F.A.original_class(context['summary'],cls)
            originals[ident]=dict(name=cls['name'],class_file=io.save(folder/(str(ident)+'.class'),blob),source_origin=cls['origin'],source_inputs=refs,original_class=cls)
            if cls['superclass']:pending.append(sources.lookup(cls['origin']['loader'],cls['superclass'])['id'])
        selected=io.read(context['state']['source_closure']);bindings=output/'original-bindings-a';bindings.mkdir()
        for key in('internal_member','classdata_member'):
            member=proof[key];uid=member['method'];names=['boom_m'+str(uid),'boom_m'+str(uid)+'_body']
            require(str(uid)in selected['selected_methods']and all(name in selected['selected_function_sha256']for name in names),'Actual original normal entry and body must already be selected: '+str(uid))
            normal[key]=io.save(bindings/(key+'-source.json'),dict(method_uid=uid,code_sha256=member['code_sha256'],normal_entry_provided=True,normal_body_provided=True,original_member=member,actual_parent=parent,source_closure=context['state']['source_closure'],compiled_original_functions={name:selected['selected_function_sha256'][name]for name in names}))
        originals_ref=io.save(bindings/'original-types.json',dict(verified=True,types=originals,definition_source=definition,normal_sources=normal))
    old_capacity=io.read(context['components']['Source_components']['capacity']);old_bspc_ref=old_capacity['models']['BSPC'];old_bspc=io.read(old_bspc_ref);sorts=io.checked(old_bspc['type_sort_table']).read_bytes()
    require(old_bspc['type_capacity']==context['namespace']['type_capacity']and B.pool_assembly(old_bspc,sorts)==io.checked(context['units']['mhn-intrinsic-basic-signature-pool']['assembly']).read_text('utf8'),'Complete original canonical type source must match actual owner')
    sort_ref=io.save(output/'candidate-type-sorts.bin',sorts+b'\1'*capacity);new_bspc=dict(old_bspc,type_capacity=ns['type_capacity'],type_sort_table=sort_ref)
    bspc=io.save(output/'candidate-BSPC-model.json',new_bspc);bspc_assembly=io.save(output/'candidate-BSPC.asm',B.pool_assembly(new_bspc,io.checked(sort_ref).read_bytes()))
    intake=output/'intake-a';intake.mkdir();prototypes=[io.artifact(path)for path in(parent_prototype,provenance_prototype)];parent_model=io.read(prototypes[0]);parent_model.update(namespace='actual:'+parent['digest']['sha256'],source_seal=parent);parentref=io.save(intake/'parent.json',parent_model)
    provenance=io.read(prototypes[1]);provenance.update(parent_epoch=parent_model['source_epoch'],namespace=parent_model['namespace'],parent_seal_sha256=parent['digest']['sha256'],class_file_sha256=request['classfile']['digest']['sha256'],capture_sha256=capture['digest']['sha256'])
    for key in('lookup_host','generator'):io.checked(provenance[key])
    provref=io.save(intake/'provenance.json',provenance);inputref=io.save(intake/'input.json',dict(class_file=request['classfile'],capture=capture,provenance=provref));tool=io.checked(compiler['tool']);argv=[str(tool),'analyze',inputref['path'],parentref['path'],str(intake/'template.json')]
    with(intake/'analyze.log').open('xb')as log:run=subprocess.run(argv,cwd=ROOT,stdout=log,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW,timeout=45)
    require(run.returncode==0,'Self-authored analyzer failed; inspect intake-a/analyze.log');template=io.artifact(intake/'template.json');parsed=io.read(template)
    require(parsed['name']==proof['raw_class_name']and parsed['input']['class_file']==request['classfile']and parsed['methods'][0]['descriptor']==ns['slots'][0]['methods'][0]['descriptor'],'Analyzer must preserve original class and method inputs')
    inputs=[io.artifact(path)for path in(__file__,F.__file__,Q.__file__,Q.BASE.__file__,B.__file__)]+[context['state_ref'],parent,context['current_PE'],context['namespace_ref'],context['state']['next_source'],context['state']['source_closure'],request['actual_observation'],request['actual_observation_proof'],request['classfile'],context['current_compiler'],old_bspc_ref,*prototypes,metadata,view,peview,*proof['inputs']]
    for ref in inputs:io.checked(ref)
    return io.save(output/'source-preparation-a.json',dict(verified=True,kind='current_authority_DMH_special_typed_intake',actual_parent=parent,namespace=namespace,definition_source=definition,capture=capture,metadata_view=view,original_bindings=originals_ref,template=template,compiler=compiler['tool'],compiler_receipt=context['current_compiler'],compiler_gate=gate,old_BSPC=old_bspc_ref,new_BSPC=bspc,new_BSPC_assembly=bspc_assembly,analyze_command=argv,analyze_CreateNoWindow=True,analyze_exit_code=0,previous_dimensions=Q.dimensions(context['namespace']),candidate_dimensions=expected,template_index=len(context['namespace']['templates']),reservation_capacity=capacity,all_counters_derived_from_current_namespace=True,inputs=inputs,source_only=True,actual_authority_unchanged=True,game_Native_or_JVM_executed=False,full_game_ready=False))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('context-module','output','parent-prototype','provenance-prototype'):parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--capacity',type=int,default=8);args=parser.parse_args();io=load('special_prepare_current_context',args.context_module)
    print(json.dumps(dict(verified=True,preparation=prepare(io,io.context(),args.output,args.parent_prototype,args.provenance_prototype,args.capacity))),flush=True)
