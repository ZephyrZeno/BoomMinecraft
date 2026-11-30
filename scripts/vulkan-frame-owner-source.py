"""Versioned ASM Vulkan frame lower, with an explicit635 source inverse.

Only this new build selects Base4096 ABI2 and a color-attachment swapchain.
The frozen635/638 files are inputs, never modified. The optional legacy-signature
bridge is an explicit link choice and cannot be combined with635's Vulkan obj.
"""
from pathlib import Path
import argparse,hashlib,importlib.util,json,re,subprocess,time,traceback
ROOT=Path(__file__).resolve().parents[1]
KERNEL=ROOT/'native/providers/vulkan_frame_owner_v2.asm.inc'
BASE_KERNEL=ROOT/'native/providers/vulkan_render_owner.asm.inc'
BASE_PREFIX='boom_vulkan_frame_base_'
CONTROL_PREFIX='boom_vulkan_frame_owner_'
BASE_OPERATIONS=('init','open','clear_read','present','pump','close')
CONTROL_OPERATIONS=('init','attach','child_acquire','child_release','begin','end','abort','close','status','pump')
EXPORTS={BASE_PREFIX+n for n in BASE_OPERATIONS}|{CONTROL_PREFIX+n for n in CONTROL_OPERATIONS}
LEGACY_EXPORTS={'boom_vulkan_render_owner_'+n for n in BASE_OPERATIONS}
ABI=dict(version=2,base_bytes=4096,base_version=2,sidecar_bytes=2048,child_capacity=16,device_snapshot_bytes=768,frame_lease_bytes=128,status_bytes=128,
 base_sidecar_link=2432,base_session_link=2440,base_usage=2448,base_format_features=2452,
 image_usage=0x12,required_color_attachment_feature=0x80,present_completion='maintenance1 present resource fences',
 managed_oops=False,Java_callbacks=False,original_blit_pipeline=False,full_game_ready=False)
def module(name,p):
 s=importlib.util.spec_from_file_location(name,p);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
def check(v,message):
 if not v:raise ValueError(message)
def artifact(p):
 p=Path(p).resolve();b=p.read_bytes();return dict(path=str(p),digest=dict(size=len(b),sha256=hashlib.sha256(b).hexdigest()))
def checked(r):check(artifact(r['path'])==r,'Input changed: '+r['path']);return Path(r['path'])
def save(p,x):
 with Path(p).open('x',encoding='utf-8',newline='\n')as f:f.write(x if isinstance(x,str)else json.dumps(x,indent=2)+'\n')
 return artifact(p)
def _once(text,before,after):
 check(text.count(before)==1,'Unique versioned source seam required');return text.replace(before,after,1)
def _swapchain_body(text):
 start=text.index('VKR_FRAME vkr_create_swapchain,512\n');stop=text.index(' VKR_RETURN vkr_create_swapchain,512',start)
 stop=text.index('\n',stop)+1;return start,stop,text[start:stop]
SEAMS=[
 ('owner_version_guard',' cmp DWORD PTR [rbx+4],1\n',' cmp DWORD PTR [rbx+4],2\n'),
 ('owner_version_store',' mov DWORD PTR [rbx+4],1\n',' mov DWORD PTR [rbx+4],2\n'),
 ('surface_usage_all_bits',' test DWORD PTR [r15+149552],2\n jz vkr_swapchain_unsupported\n',
  ' mov eax,[r15+149552]\n and eax,012h\n cmp eax,012h\n jne vkr_swapchain_unsupported\n'),
 ('chosen_color_format',' mov [rbx+240],eax\n',
  ' mov [rbx+240],eax\n mov edx,eax\n mov rcx,[rbx+88]\n lea r8,[rsp+104]\n call QWORD PTR [rbx+VKR_DISPATCH+64]\n mov eax,[rsp+108]\n mov [rbx+2452],eax\n test eax,080h\n jz vkr_swapchain_unsupported\n'),
 ('swapchain_color_usage',' mov DWORD PTR [rsp+184],2\n',' mov DWORD PTR [rsp+184],012h\n'),
 ('source_usage_publication',' VKR_RESULT vkr_swapchain_vk_error\n mov DWORD PTR [rbx+248],16\n',
  ' VKR_RESULT vkr_swapchain_vk_error\n mov DWORD PTR [rbx+2448],012h\n mov DWORD PTR [rbx+248],16\n')]
def project_base(original):
 """Namespace/visibility are mechanical; all executable deltas are named."""
 check(type(original)is str and original.endswith('\n')and'\r'not in original,'Normalized original source text required')
 text=original
 for _,before,after in SEAMS[:2]:text=_once(text,before,after)
 a,b,body=_swapchain_body(text)
 for _,before,after in SEAMS[2:]:body=_once(body,before,after)
 text=text[:a]+body+text[b:]
 frames=re.findall(r'^VKR_FRAME (boom_vulkan_render_owner_\w+),(\d+),PUBLIC$',text,re.M)
 check({n for n,_ in frames}==LEGACY_EXPORTS,'Exact six original public base functions required')
 for name,size in frames:
  text=_once(text,'PUBLIC '+name+'\n','')
  text=_once(text,'VKR_FRAME '+name+','+size+',PUBLIC','VKR_FRAME '+name+','+size+',PRIVATE')
 text=text.replace('boom_vulkan_render_owner_','vkf_legacy_').replace('VKR_','VKF_BASE_').replace('vkr_','vkf_base_')
 inverse=text.replace('vkf_base_','vkr_').replace('VKF_BASE_','VKR_').replace('vkf_legacy_','boom_vulkan_render_owner_')
 for name,size in frames:inverse=_once(inverse,'VKR_FRAME '+name+','+size+',PRIVATE','PUBLIC '+name+'\nVKR_FRAME '+name+','+size+',PUBLIC')
 a,b,body=_swapchain_body(inverse)
 for _,before,after in reversed(SEAMS[2:]):body=_once(body,after,before)
 inverse=inverse[:a]+body+inverse[b:]
 for _,before,after in reversed(SEAMS[:2]):inverse=_once(inverse,after,before)
 check(inverse==original,'Complete original source inverse differs')
 return text,dict(whole_original_source_inverse=True,original_text_SHA256=hashlib.sha256(original.encode()).hexdigest(),
  projected_text_SHA256=hashlib.sha256(text.encode()).hexdigest(),namespace_mapping={'vkr_':'vkf_base_','VKR_':'VKF_BASE_','boom_vulkan_render_owner_':'vkf_legacy_'},
  original_public_functions_demoted_private=True,logical_seams=['Owner version(two sites)','surface usage all bits','selected color format feature','create usage + successful publication'],
  exact_seams=[dict(name=n,before=before,after=after)for n,before,after in SEAMS])
def legacy_bridge():
 out='\n.code\n'
 for name in BASE_OPERATIONS:
  export='boom_vulkan_render_owner_'+name
  out+='PUBLIC '+export+'\n'+export+' PROC\n jmp '+BASE_PREFIX+name+'\n'+export+' ENDP\n'
 return out
def assembly(original,new_kernel,*,legacy_signatures=False):
 check(type(new_kernel)is str and new_kernel.endswith('\n')and'\r'not in new_kernel,'Normalized new frame source required')
 check(not any(l.strip().upper()=='END'for l in new_kernel.splitlines()),'Fragment must not close wrapper')
 base,proof=project_base(original)
 return 'option casemap:none\n'+base+'\n'+new_kernel+(legacy_bridge()if legacy_signatures else'')+'\nEND\n',proof
def build(output,*,base_candidate,base_verification,legacy_signatures=False,ml64=None,link=None,sdk=None):
 V=module('frame_lower_original_source_API',ROOT/'scripts/vulkan-render-owner-source.py')
 reader=module('frame_lower_complete_COFF',ROOT/'scripts/jimage-owner-candidate.py')
 output=Path(output).resolve();check(any(output.is_relative_to(ROOT/n)for n in('.boom','dist'))and not output.exists(),'Fresh ignored project output required')
 ml64=Path(ml64 or V.TOOLS/'ml64.exe');link=Path(link or V.TOOLS/'link.exe');sdk=Path(sdk or V.SDK)
 c=json.loads(Path(base_candidate).read_text());v=json.loads(Path(base_verification).read_text())
 check(v['verified']and v['complete_COFF_equal']and v['candidate']==artifact(base_candidate),'Exact original635 source/machine authority required')
 check(c['abi']['version']==1 and c['abi']['owner_bytes']==4096 and c['unchanged_Win32_owner_source'],'Original635 ABI/source required')
 window=next(u for u in c['units']if u['role']=='win32-hidden-window-owner')
 for key in('assembly','object','canonical_assembly','canonical_object'):checked(window[key])
 check(reader.normalized_coff(window['object']['path'])==reader.normalized_coff(window['canonical_object']['path']),'Original Win32 pair changed')
 original_ref=next(r for r in c['inputs']if Path(r['path']).resolve()==BASE_KERNEL.resolve());checked(original_ref)
 imports=set(V.IMPORTS);exports=EXPORTS|(LEGACY_EXPORTS if legacy_signatures else set())
 libs=[sdk/(name+'.lib')for name in('kernel32','user32')]
 inputs=[artifact(p)for p in(__file__,KERNEL,BASE_KERNEL,V.__file__,reader.__file__,base_candidate,base_verification,ml64,link,*libs)]
 output.mkdir(parents=True);start=time.monotonic()
 try:
  text,source_proof=assembly(BASE_KERNEL.read_text(),KERNEL.read_text(),legacy_signatures=legacy_signatures)
  save(output/'source-inverse.json',dict(source_proof,original_source=original_ref,new_source=artifact(KERNEL)))
  rows=[];facts=[];images=[]
  for mode in('actual','canonical'):
   p=output/mode;p.mkdir();a=p/'vulkan-frame-owner-v2.asm';o=p/'vulkan-frame-owner-v2.obj';save(a,text)
   V.execute([ml64,'/nologo','/c','/Fo'+str(o),a],p/'assembler.log')
   cf=reader.normalized_coff(o);check(set(cf['exports'])==exports and set(cf['imports'])==imports,'Exact versioned exports/imports differ')
   check(all(not r['size']for n,r in cf['sections'].items()if n in('.data','.bss')),'V2 owner must not add mutable module globals')
   objref=artifact(o);rows.append(dict(role='vulkan-graphics-frame-owner-v2',assembly=artifact(a),object=objref,exports=sorted(exports),imports=sorted(imports)));facts.append(cf)
   image=p/'vulkan-frame-owner-v2.dll';wkey='object'if mode=='actual'else'canonical_object'
   V.execute([link,'/NOLOGO','/DLL','/NOENTRY','/MACHINE:X64','/NODEFAULTLIB','/INCREMENTAL:NO','/DYNAMICBASE','/NXCOMPAT','/BREPRO','/OUT:'+str(image),o,window[wkey]['path'],*libs,
              *['/EXPORT:'+n for n in sorted(exports)]],p/'linker.log');images.append(artifact(image))
  check(facts[0]==facts[1],'Whole V2 actual/canonical COFF differs')
  check(checked(images[0]).read_bytes()==checked(images[1]).read_bytes(),'Whole V2 actual/canonical PE differs')
  for r in inputs:checked(r)
  unit=dict(rows[0],canonical_assembly=rows[1]['assembly'],canonical_object=rows[1]['object'])
  candidate=save(output/'candidate.json',dict(schema='ASM_vulkan_frame_owner_v2_candidate',abi=ABI,units=[unit,window],inputs=inputs,
   actual_image=images[0],canonical_image=images[1],source_inverse=artifact(output/'source-inverse.json'),legacy_signature_bridge=legacy_signatures,
   old635_Vulkan_object_linked=False,old_Win32_object_reused=True,frozen635_638_sources_unchanged=True,native_executed=False,
   original_blit_pipeline_executed=False,original_Java_render_executed=False,full_game_ready=False))
  verification=save(output/'verification.json',dict(verified=True,candidate=candidate,complete_COFF_equal=True,complete_PE_byte_equal=True,
   complete_original_source_inverse=True,explicit_V2_seams=True,inputs_before_after_equal=True,native_scope_separate=True,elapsed_seconds=time.monotonic()-start))
  return dict(candidate=candidate,verification=verification)
 except BaseException as e:save(output/'first-failure.json',dict(error=repr(e),traceback=traceback.format_exc(),inputs=inputs));raise
if __name__=='__main__':
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True)
 p.add_argument('--base-candidate',type=Path,required=True);p.add_argument('--base-verification',type=Path,required=True)
 p.add_argument('--legacy-signatures',action='store_true');p.add_argument('--ml64',type=Path);p.add_argument('--link',type=Path);p.add_argument('--sdk',type=Path)
 print(json.dumps(build(**vars(p.parse_args()))))
