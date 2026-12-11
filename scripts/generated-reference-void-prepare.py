"""Prepare a captured void-reference LF from current authority, without version rewriting.

This build-time intake reserves identities and runs the self-authored analyzer.
It does not emit/install game Code, admit metadata, or execute the game.
"""
from pathlib import Path
import argparse,importlib.util,json,subprocess

ROOT=Path(__file__).resolve().parents[1]

def load(name,path):
 spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

F=load('reference_void_prepare_contract',ROOT/'scripts/derived-reference-lambdaform-void-source.py')
G=load('reference_void_prepare_compiler',ROOT/'scripts/generated-code-revalidation-source.py')
require=F.require

def dimensions(namespace):
 keys=('type_capacity','method_capacity','field_capacity','runtime_rows')
 require(all(type(namespace[k])is int and 0<namespace[k]<2**32 for k in keys),'Positive native capacity dimensions required')
 result={k:namespace[k]for k in keys};result.update(templates=len(namespace['templates']),slots=len(namespace['all_slots']))
 if 'name_capacity'in namespace:result['name_capacity']=namespace['name_capacity']
 return result

def planned_dimensions(namespace,capacity):
 before=dimensions(namespace)
 require(type(capacity)is int and 1<=capacity<=4096,'Bounded positive reservation required')
 require(before['templates']<64 and before['slots']+capacity<=4096,'Declared native definition-bank limits exceeded')
 result=dict(before)
 for key,multiplier in [('type_capacity',1),('method_capacity',2),('field_capacity',1),('runtime_rows',1)]:
  result[key]+=multiplier*capacity;require(result[key]<2**32,'Native identity overflow')
 result['templates']+=1;result['slots']+=capacity
 return result

def owner_inventory(context):
 objects=context['build']['objects'];rows=[]
 require(len(objects)==len({r['path'].casefold()for r in objects}),'Actual object inventory must be unique')
 for role,unit in context['units'].items():
  require(unit['role']==role and objects.count(unit['object'])==1,'Current owner not present exactly once: '+role)
  row={k:unit[k]for k in ('role','object')}
  for key in ('assembly','source_recipe'):
   if key in unit:row[key]=unit[key]
  rows.append(row)
 require({'runtime-globals','Unsafe-field-pool'}<={r['role']for r in rows},'Source dimension owners required')
 return rows

def pe_admission(context,pe):
 build=context['build'];count=len(build['objects'])
 require(pe['verified']and pe['actual_build']==context['actual_parent_ref']and pe['EXE']==build['EXE']and pe['complete_named_relocation_closure'],'Actual PE/build bindings required')
 require(pe.get('linked_object_count',count)==count,'PE object count differs from actual build')
 return dict(verified=True,EXE=build['EXE'],actual_build=context['actual_parent_ref'],linked_object_count=count,complete_named_relocation_closure=True,inherited_PE=context['current_PE'],count_derived_from_exact_actual_object_inventory=True,not_a_fresh_materialization_claim=True)

def prepare(io,context,output,parent_prototype,provenance_prototype,capacity=8):
 output=Path(output).resolve();require(output.is_relative_to(ROOT/'.boom')and not output.exists(),'Fresh ignored project output required')
 planned=planned_dimensions(context['namespace'],capacity);owners=owner_inventory(context)
 parent=context['actual_parent_ref'];previous=io.read(context['state']['next_definition_source']);request=io.read(previous['capture'])
 require(request['parent_build']==parent and previous['class_file']==request['classfile'],'Captured source must bind the current actual build')
 pe=pe_admission(context,io.read(context['current_PE']))
 files=[ROOT/'Cargo.toml',ROOT/'Cargo.lock']+sorted((ROOT/'src').rglob('*.rs'))+sorted((ROOT/'native').rglob('*.inc'))+sorted((ROOT/'native').rglob('*.asm'))
 compiler_ref=context['current_compiler'];compiler=io.read(compiler_ref);gate=G.require_current_compiler(compiler,[io.artifact(p)for p in files],io.artifact)
 for row in owners:
  io.checked(row['object'])
  for key in ('assembly','source_recipe'):
   if key in row:io.checked(row[key])
 io.checked(request['classfile']);io.checked(context['build']['EXE']);output.mkdir()
 capture=io.save(output/'capture-view-a.json',request)
 metadata=io.save(output/'metadata-owned-view.json',dict(verified=True,derived_namespace=context['namespace_ref'],units=owners,all_effective_objects_in_actual_image=True,compact_ownership_inventory_not_export_symbol_duplication=True))
 peview=io.save(output/'actual-PE-admission-view.json',pe)
 view=io.save(output/'metadata-view-a.json',dict(verified=True,view_only=True,Source_only=True,actual_parent=parent,actual_PE=peview,metadata_candidate=metadata,namespace=context['namespace_ref']))
 with F.C.S.base_scope(Path(context['prefix']['base']['batch']),Path(context['prefix']['base']['plan'])):
  sources=F.C.Sources(Path(context['prefix']['base']['batch']),Path(context['prefix']['base']['plan']));proof=F.qualify(sources,parent,capture);definition=io.save(output/'definition-source-a.json',proof)
  ns=F.reserve(sources,parent,context['namespace_ref'],capture,definition,view,capacity=capacity);require(dimensions(ns)==planned,'Actual reservation differs from derived dimensions')
  require(ns['all_named_additions']==context['namespace']['all_named_additions']and not ns['named_additions'],'Named identities must remain exact')
  namespace=io.save(output/'candidate-namespace-a.json',ns)
  originals={};pending=[4591,4484,4680,4925,4941,4972,proof['original_field_holder']['id']];folder=output/'originals';folder.mkdir()
  while pending:
   ident=pending.pop()
   if ident in originals:continue
   cls=sources.classes[ident];blob,refs=F.A.original_class(context['summary'],cls);classref=io.save(folder/(str(ident)+'.class'),blob);originals[ident]=dict(name=cls['name'],class_file=classref,source_origin=cls['origin'],source_inputs=refs)
   if cls['superclass']:pending.append(sources.lookup(cls['origin']['loader'],cls['superclass'])['id'])
  out=output/'original-bindings-a';out.mkdir();selection=io.read(context['state']['source_closure']);member=proof['classdata_member'];uid=member['method'];names=['boom_m'+str(uid),'boom_m'+str(uid)+'_body']
  require(str(uid)in selection['selected_methods']and all(n in selection['selected_function_sha256']for n in names),'Original ClassData entries must already be selected')
  methodproof=io.save(out/'classdata-source.json',dict(method_uid=uid,code_sha256=member['code_sha256'],normal_entry_provided=True,normal_body_provided=True,original_member=member,actual_parent=parent,source_closure=context['state']['source_closure'],compiled_original_functions={n:selection['selected_function_sha256'][n]for n in names}))
  fields=io.save(out/'field-bindings.json',dict(verified=True,rows=proof['field_bindings'],definition_source=definition,runtime_index=context['summary']['runtime_metadata']['index'],original_source_inputs=originals[proof['original_field_holder']['id']]['source_inputs']))
  bindings=io.save(out/'original-types.json',dict(verified=True,types=originals,definition_source=definition,field_bindings=fields,classdata_source=methodproof))
 intake=output/'intake-a';intake.mkdir();prototype_refs=[io.artifact(p)for p in [parent_prototype,provenance_prototype]];parent_model=json.loads(io.checked(prototype_refs[0]).read_bytes());parent_model.update(namespace='actual:'+parent['digest']['sha256'],source_seal=parent);parentref=io.save(intake/'parent.json',parent_model)
 provenance=json.loads(io.checked(prototype_refs[1]).read_bytes());provenance.update(parent_epoch=parent_model['source_epoch'],namespace=parent_model['namespace'],parent_seal_sha256=parent['digest']['sha256'],class_file_sha256=request['classfile']['digest']['sha256'],capture_sha256=capture['digest']['sha256'])
 for key in ('lookup_host','generator'):io.checked(provenance[key])
 provref=io.save(intake/'provenance.json',provenance);inputref=io.save(intake/'input.json',dict(class_file=request['classfile'],capture=capture,provenance=provref));tool=io.checked(compiler['tool']);argv=[str(tool),'analyze',inputref['path'],parentref['path'],str(intake/'template.json')]
 with(intake/'analyze.log').open('xb')as log:run=subprocess.run(argv,cwd=ROOT,stdout=log,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW,timeout=45)
 require(run.returncode==0,'Self-authored analyzer failed; inspect intake-a/analyze.log');template=io.artifact(intake/'template.json');parsed=io.read(template);raw=F.C.I.Source(io.checked(request['classfile']).read_bytes())
 require(parsed['input']['class_file']==request['classfile']and parsed['methods'][0]['descriptor']==raw.methods[0]['descriptor'],'Analyzer original input differs')
 inputs=[io.artifact(__file__),io.artifact(F.__file__),io.artifact(G.__file__),context['state_ref'],parent,context['current_PE'],context['namespace_ref'],context['state']['source_closure'],request['actual_observation'],request['actual_observation_proof'],request['classfile'],compiler_ref,*prototype_refs,metadata,view,peview]
 for ref in inputs:io.checked(ref)
 result=dict(verified=True,schema=1,kind='current_authority_reference_void_intake',actual_parent=parent,namespace=namespace,definition_source=definition,capture=capture,raw_observation=request['actual_observation'],metadata_view=view,original_bindings=bindings,template=template,compiler=compiler['tool'],compiler_receipt=compiler_ref,compiler_gate=gate,analyze_command=argv,analyze_CreateNoWindow=True,analyze_exit_code=0,previous_dimensions=dimensions(context['namespace']),candidate_dimensions=planned,template_index=len(context['namespace']['templates']),reservation_capacity=capacity,all_counters_derived_from_current_namespace=True,no_PC_or_argument_order_profile_in_preparation=True,compact_owner_inventory=True,inputs=inputs,source_only=True,actual_authority_unchanged=True,game_Native_or_JVM_executed=False,full_game_ready=False)
 return io.save(output/'source-preparation-a.json',result)

def main():
 parser=argparse.ArgumentParser(description=__doc__)
 for name in ('context-module','output','parent-prototype','provenance-prototype'):parser.add_argument('--'+name,type=Path,required=True)
 parser.add_argument('--capacity',type=int,default=8);args=parser.parse_args();io=load('reference_void_prepare_current_context',args.context_module);ref=prepare(io,io.context(),args.output,args.parent_prototype,args.provenance_prototype,args.capacity);print(json.dumps(dict(verified=True,preparation=ref)),flush=True)

if __name__=='__main__':main()
