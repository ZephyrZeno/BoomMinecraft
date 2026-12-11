"""Prepare a source-qualified ordinary Proxy from the current actual graph.

Build-time only: analyze the untouched captured Classfile, derive the identity
tail and bind the real loader/Module. Does not reserve, link or define a Class.
"""
from pathlib import Path
import argparse,importlib.util,json,hashlib,subprocess

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
 spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
S=load('named_proxy_prepare_contract',ROOT/'scripts/named-proxy-request-source.py')
G=load('named_proxy_prepare_compiler',ROOT/'scripts/generated-code-revalidation-source.py')
I=S.N.I
need=S.need

def dimensions(namespace,methods,fields):
 need(type(methods)is int and methods>0 and type(fields)is int and fields>=0,'Complete positive method and nonnegative field counts required')
 result={}
 for key,amount in [('type_capacity',1),('method_capacity',methods),('field_capacity',fields),('runtime_rows',1)]:
  value=namespace[key];need(type(value)is int and 0<value<2**32 and value+amount<2**32,'Native identity capacity overflow: '+key);result[key]=value+amount
 return result

def prepare(io,c,output,prototype):
 output=Path(output).resolve();need(output.is_relative_to(ROOT/'.boom')and not output.exists(),'Fresh ignored output required')
 sr=c['state'].get('next_named_request_source',c['state'].get('next_generated_source'));need(sr is not None,'Current complete named request Source required')
 source=io.read(sr);boundary_ref=c['state']['next_source'];boundary=io.read(boundary_ref);capture_ref=source['raw_request'];capture=io.read(capture_ref);cf=source['Classfile'];blob=io.checked(cf).read_bytes();raw=I.Source(blob)
 need(source.get('actual_parent',source.get('actual_build'))==c['actual_parent_ref']and source['actual_PE']==c['current_PE'],'Current request/build binding required')
 qualified,module,domain=S.qualify(boundary,capture,source['actual_Module'],actual_build=c['actual_parent_ref'],actual_PE=c['current_PE'],Classfile=cf,current_named_classes=len(c['namespace']['all_named_additions']))
 need(raw.parent=='java/lang/reflect/Proxy'and len(raw.interfaces)==1 and raw.name==boundary['requested_class'],'Original ordinary Proxy declaration required')
 codes=[raw.code(m)for m in raw.methods];need(all(code is not None for code in codes),'All generated method Code required');planned=dimensions(c['namespace'],len(raw.methods),len(raw.fields))
 files=[ROOT/'Cargo.toml',ROOT/'Cargo.lock']+sorted((ROOT/'src').rglob('*.rs'))+sorted((ROOT/'native').rglob('*.inc'))+sorted((ROOT/'native').rglob('*.asm'));cr=c['current_compiler'];compiler=io.read(cr);gate=G.require_current_compiler(compiler,[io.artifact(p)for p in files],io.artifact)
 prototype_ref=io.artifact(prototype);old=io.read(prototype_ref);generator=I.Source(io.checked(old['generator']).read_bytes());method,=[m for m in generator.methods if(m['name'],m['descriptor'])==(old['generator_method'],old['generator_descriptor'])]
 need(hashlib.sha256(generator.code(method)['bytes']).hexdigest()==old['generator_code_sha256'],'Original Proxy generator Code differs');io.checked(old['lookup_host'])
 classes=[json.loads(line)for line in io.checked(c['prefix']['base']['source_classes']).open(encoding='utf8')];resolve=S.N.original_resolver(classes);lid=domain['loader'];iface=classes[resolve(raw.interfaces[0],lid)];loader={0:'bootstrap',2:'application'}[lid]
 native_class=classes[resolve('java/lang/ClassLoader',0)];native_blob,native_refs=io.A.original_class(c['summary'],native_class);native_raw=I.Source(native_blob);native_descriptor='(Ljava/lang/ClassLoader;Ljava/lang/String;[BIILjava/security/ProtectionDomain;Ljava/lang/String;)Ljava/lang/Class;'
 ordinal,= [i for i,m in enumerate(native_raw.methods)if(m['name'],m['descriptor'])==('defineClass1',native_descriptor)and m['access']&0x100];native_uid=native_class['method_ids'][ordinal]
 output.mkdir();qr=io.save(output/'qualified-capture.json',qualified);parent=dict(source_epoch=str(c['state']['Source_epoch']),namespace='actual:'+c['actual_parent_ref']['digest']['sha256'],source_seal=c['state_ref']);pr=io.save(output/'parent.json',parent)
 provenance=dict(old,parent_epoch=parent['source_epoch'],namespace=parent['namespace'],parent_seal_sha256=c['state_ref']['digest']['sha256'],class_file_sha256=cf['digest']['sha256'],capture_sha256=qr['digest']['sha256'],loader=loader,loader_generation=0,module=str(module['module_id'])+':'+module['name']);prov=io.save(output/'provenance.json',provenance);request=io.save(output/'request.json',dict(class_file=cf,capture=qr,provenance=prov))
 definition=io.save(output/'named-definition-source.json',dict(verified=True,schema='captured_named_generated_class_source_v1',source_epoch=parent['source_epoch'],namespace=parent['namespace'],parent_seal_sha256=c['state_ref']['digest']['sha256'],class_file_sha256=cf['digest']['sha256'],capture_sha256=qr['digest']['sha256'],lookup_host_sha256=old['lookup_host']['digest']['sha256'],loader=loader,module=provenance['module'],raw_class_name=raw.name,requested_binary_name=capture['class_name']['text'],hidden=False,definition_flags=0,native_source_UID=native_uid,actual_native_request=source['actual_observation_proof'],actual_Module=source['actual_Module'],generator_source=old['generator'],generator_method=method['name'],generator_descriptor=method['descriptor'],generator_Code_SHA256=old['generator_code_sha256'],generator_frame_observed=False,scope='Actual clean native request and original generator provenance; not a VM definition',full_game_ready=False));arg=io.save(output/'named-definition-ref.json',definition)
 argv=[str(io.checked(compiler['tool'])),'analyze-generated',request['path'],pr['path'],arg['path'],str(output/'template.json')]
 with(output/'analyze.log').open('xb')as stdout,(output/'analyze.stderr.log').open('xb')as stderr:run=subprocess.run(argv,cwd=ROOT,stdout=stdout,stderr=stderr,creationflags=subprocess.CREATE_NO_WINDOW,timeout=60)
 need(run.returncode==0,'Inspect analyze.stderr.log');tr=io.artifact(output/'template.json');template=io.read(tr);need(template['symbolic_decode_complete']and not template['provenance']['hidden']and len(template['methods'])==len(raw.methods),'Original complete named template required')
 mr=io.save(output/'observed-module.json',dict(module,observation=source['actual_observation_proof']))
 parameters=dict(parent_version=c['state']['version'],parent_commit=c['state']['commit'],old_type=c['namespace']['type_capacity'],new_type=planned['type_capacity'],old_methods=c['namespace']['method_capacity'],new_methods=planned['method_capacity'],old_fields=c['namespace']['field_capacity'],new_fields=planned['field_capacity'],old_runtime=c['namespace']['runtime_rows'],new_runtime=planned['runtime_rows'],named_total=len(c['namespace']['all_named_additions'])+1,raw_name=raw.name,interface=raw.interfaces[0],interface_id=iface['id'],methods=len(raw.methods),fields=len(raw.fields),Code_bytes=sum(len(code['bytes'])for code in codes),handlers=sum(len(code['handlers'])for code in codes))
 inputs=[io.artifact(__file__),io.artifact(S.__file__),io.artifact(S.N.__file__),io.artifact(I.__file__),io.artifact(G.__file__),c['state_ref'],c['namespace_ref'],c['actual_parent_ref'],c['current_PE'],sr,boundary_ref,capture_ref,cf,qr,prototype_ref,old['lookup_host'],old['generator'],pr,prov,request,definition,arg,tr,mr,cr,compiler['tool'],*native_refs]
 for ref in inputs:io.checked(ref)
 return io.save(output/'verification.json',dict(verified=True,parent=pr,request=request,definition_source=definition,definition_source_arg=arg,template=tr,compiler=cr,current_compiler_gate=gate,original_Classfile=cf,capture=qr,module=mr,methods=len(raw.methods),fields=len(raw.fields),parameters=parameters,qualified_domain=domain,dimensions_derived_from_current_actual_namespace=True,no_phase_or_PC_profile_required=True,analyze_CreateNoWindow=True,analyze_exit_code=0,namespace_unchanged=True,Class_defined=False,full_game_ready=False,inputs=inputs))

if __name__=='__main__':
 p=argparse.ArgumentParser(description=__doc__)
 for name in ('context-module','output','provenance-prototype'):p.add_argument('--'+name,type=Path,required=True)
 args=p.parse_args();io=load('named_proxy_prepare_current',args.context_module);ref=prepare(io,io.context(),args.output,args.provenance_prototype);print(json.dumps(dict(verified=True,preparation=ref)),flush=True)
