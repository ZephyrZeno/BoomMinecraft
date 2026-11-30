"""Own hidden HWND; real635/runtime objects; controlled typed callbacks, not game Java."""
import argparse,ctypes as C,hashlib,importlib.util,json,os,shutil,struct,subprocess,sys,threading,traceback
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];P,U,Q=C.c_void_p,C.c_uint32,C.c_uint64
sys.dont_write_bytecode=True
def module(name,p):
 s=importlib.util.spec_from_file_location(name,p);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
S=module('client_gateway_source',ROOT/'scripts/client-window-gateway-source.py')
V=module('client_gateway_frozen_Vulkan_source',ROOT/'scripts/vulkan-render-owner-source.py')
W=module('client_gateway_frozen_Win32_types',ROOT/'tests/win32_window_owner_native.py')
def check(v,m):
 if not v:raise AssertionError(m)
def fn(dll,name,result,*args):
 f=getattr(dll,name);f.restype=result;f.argtypes=args;return f
class Context(C.Structure):_fields_=[('kind',U),('pc',U),('method',U),('depth',U),('pending',Q),('opaque',Q)]
def readonly_coff(path):
 """Complete nondebug data-only COFF, with named relocation/symbol/aux proof.
 Unlike a code unit it must have NO executable/unwind bytes. Filename/debug
 records and COFF timestamps do not participate in runtime object identity.
 """
 raw=Path(path).read_bytes();machine,count,_,symbols,nsyms,opt,flags=struct.unpack_from('<HHIIIHH',raw)
 check(machine==0x8664 and 0<count<=8 and opt==0,'readonly AMD64 COFF header')
 strings=symbols+18*nsyms;check(strings+4<=len(raw)and strings+struct.unpack_from('<I',raw,strings)[0]==len(raw),'complete readonly COFF symbol/string table')
 primary=set();i=0
 while i<nsyms:
  primary.add(i);aux=raw[symbols+18*i+17];check(i+aux<nsyms,'all readonly symbol aux bytes in range');i+=aux+1
 sections={}
 for i in range(count):
  at=20+40*i;name=raw[at:at+8].rstrip(b'\0').decode();size,data,reloc=struct.unpack_from('<III',raw,at+16);nr=struct.unpack_from('<H',raw,at+32)[0];characteristics=struct.unpack_from('<I',raw,at+36)[0]
  sections[i+1]=dict(name=name,size=size,data=data,reloc=reloc,count=nr,flags=characteristics)
  if name=='.debug$S':continue
  check(not size or name=='.rdata'and characteristics&0xa0000000==0,'no executable/mutable readonly metadata section')
  check(not size or 20+40*count<=data and data+size<=symbols,'complete readonly data range')
  check(not nr or 20+40*count<=reloc and reloc+10*nr<=symbols,'complete readonly relocation range')
  for n in range(nr):
   offset,index,kind=struct.unpack_from('<IIH',raw,reloc+10*n);check(kind==1 and index in primary and offset+8<=size,'exact readonly ADDR64 relocations')
 def sym(i):
  check(i in primary,'primary symbol required');at=symbols+18*i;name=raw[at:at+8]
  if name[:4]==bytes(4):
   n=struct.unpack_from('<I',name,4)[0];check(4<=n<len(raw)-strings,'COFF long name range');stop=raw.index(b'\0',strings+n);name=raw[strings+n:stop]
  else:name=name.rstrip(b'\0')
  value,section,kind,storage,aux=struct.unpack_from('<IhHBB',raw,at+8);check(section<=count,'symbol section range')
  return(name.decode(),value,sections[section]['name']if section>0 else section,kind,storage),aux
 symbol_rows=[]
 for i in sorted(primary):
  s,aux=sym(i)
  if s[4]!=103 and s[2]!='.debug$S':symbol_rows.append((s,raw[symbols+18*(i+1):symbols+18*(i+aux+1)].hex()))
 result={}
 for row in sections.values():
  if row['name']=='.debug$S':continue
  body=raw[row['data']:row['data']+row['size']];relocs=[];previous=-1
  for i in range(row['count']):
   at,index,kind=struct.unpack_from('<IIH',raw,row['reloc']+10*i);check(at>=previous,'ordered nonoverlapping readonly relocs');previous=at+8
   relocs.append((at,kind,body[at:at+8].hex(),sym(index)[0]))
  result[row['name']]=dict(size=row['size'],flags=row['flags'],raw_SHA256=hashlib.sha256(body).hexdigest(),relocations=relocs)
 return dict(sections=result,nondebug_symbols_and_aux=symbol_rows,debug_and_timestamp_only_ignored=True)
def inputs(candidate,verification,vulkan,runtime,importlib):
 c=json.loads(Path(candidate).read_text());v=json.loads(Path(verification).read_text());g=json.loads(Path(vulkan).read_text())
 check(v['verified']and v['complete_COFF_equal']and V.artifact(candidate)==v['candidate'],'exact component pair')
 for r in c['inputs']:V.checked(r)
 for unit in c['units']:
  for key in('assembly','object','canonical_assembly','canonical_object'):V.checked(unit[key])
 for unit in g['units']:
  for key in('assembly','object'):V.checked(unit[key])
 return c,g,[V.artifact(runtime),V.artifact(importlib)]
def build_fixture(out,c,g,inventory,runtime,importlib):
 out.mkdir();d=json.loads(Path(inventory).read_text());facts=[]
 for name in S.KINDS:
  row=d['classes']['org/lwjgl/glfw/GLFW'+name+'CallbackI'];raw=V.checked(row['Classfile']).read_bytes();facts.append(S.callback_kind(row['original'],raw))
 bindings={k:dict(Class_SHA256=facts[k-1]['Class_SHA256'],descriptor=facts[k-1]['descriptor'],scope='controlled_native_fixture',
  type_symbol='fixture_callback_iface'+str(k),dispatcher='fixture_typed_window_callback')for k in(4,5)}
 model=S.project(facts,type_capacity=60000,source_epoch_sha256=d['client_jar']['digest']['sha256'],namespace_sha256=hashlib.sha256(b'controlled callback namespace; no game admission').hexdigest(),
  heap_cell='fixture_heap_cell',rtyp='fixture_rtyp',jcls='fixture_jcls',bindings=bindings,profile='controlled_native_fixture')
 production=S.project(facts,type_capacity=60000,source_epoch_sha256=model['source_epoch_sha256'],namespace_sha256=model['namespace_sha256'],
  heap_cell='fixture_heap_cell',rtyp='fixture_rtyp',jcls='fixture_jcls')
 check(production['enabled_kind_mask']==0 and all(not r['ready']for r in production['rows']),'no invented production AOT callbacks')
 V.save(out/'controlled-model.json',model);V.save(out/'production-unprovided-model.json',production)
 reader=V.module('gateway_fixture_COFF',ROOT/'scripts/jimage-owner-candidate.py');pairs=[];images=[]
 source=ROOT/'tests/fixtures/client_window_gateway.asm'
 for mode in('actual','canonical'):
  p=out/mode;p.mkdir();objs=[];cf=[]
  for name,text in[('metadata',S.data_assembly(model)),('helpers',source.read_text())]:
   a=p/(name+'.asm');o=p/(name+'.obj');V.save(a,text);V.execute([V.TOOLS/'ml64.exe','/nologo','/c','/Fo'+str(o),a],p/(name+'-assembler.log'))
   objs.append(o);cf.append(readonly_coff(o)if name=='metadata'else reader.normalized_coff(o))
  image=p/'client-gateway-fixture.dll'
  exports=S.EXPORTS|{'boom_client_window_source_sites','boom_client_window_gateway_pool','fixture_heap_cell','fixture_rtyp','fixture_jcls','fixture_class_rows',
    'fixture_new_callback','fixture_typed_window_callback','fixture_callback_iface4','fixture_callback_iface5','fixture_gc_enabled','fixture_throw_enabled','fixture_gc_calls','fixture_gc_alive',
    'fixture_roots_recursive','fixture_last_window','fixture_last_x','fixture_last_y'}
  exports|={'fixture_configure_remove','fixture_remove_calls'}
  exports|={'fixture_configure_finish','fixture_finish_attempts','fixture_finish_pending_seen','fixture_finish_clean_seen','fixture_finish_error'}
  libs=[V.SDK/(n+'.lib')for n in('kernel32','user32','comctl32')]
  V.execute([V.TOOLS/'link.exe','/NOLOGO','/DLL','/NOENTRY','/MACHINE:X64','/NODEFAULTLIB','/INCREMENTAL:NO','/DYNAMICBASE','/NXCOMPAT','/BREPRO','/OUT:'+str(image),
    c['units'][0]['object']['path'],*[u['object']['path']for u in g['units']],*objs,importlib,*libs,*['/EXPORT:'+n for n in sorted(exports)]],p/'linker.log')
  shutil.copyfile(runtime,p/'boom-runtime.dll');check(V.artifact(p/'boom-runtime.dll')['digest']==V.artifact(runtime)['digest'],'exact runtime copied')
  pairs.append(cf);images.append(V.artifact(image))
 check(pairs[0]==pairs[1]and Path(images[0]['path']).read_bytes()==Path(images[1]['path']).read_bytes(),'whole controlled metadata/helper COFF/PE pair')
 return V.save(out/'verification.json',dict(verified=True,complete_COFF_equal=True,complete_PE_equal=True,kernel_object=c['units'][0]['object'],
  unchanged635_objects=[u['object']for u in g['units']],controlled_model=V.artifact(out/'controlled-model.json'),production_unprovided_model=V.artifact(out/'production-unprovided-model.json'),
  helper_source=V.artifact(source),actual_image=images[0],canonical_image=images[1],runtime=V.artifact(runtime),kind_mask=model['enabled_kind_mask'],
  controlled_callbacks_are_not_game_AOT=True,new_root_span_registered_only_in_fixture=True))

def worker(candidate,proof,output):
 c=json.loads(Path(candidate).read_text());f=json.loads(Path(proof).read_text());V.checked(f['actual_image'])
 dll=C.WinDLL(f['actual_image']['path']);rt=C.WinDLL(str(Path(f['actual_image']['path']).parent/'boom-runtime.dll'))
 owner=(Q*8192).in_dll(dll,S.OWNER);base=C.addressof(owner);pool=(C.c_ubyte*192).in_dll(dll,S.POOL);poolp=C.addressof(pool)
 sites=(C.c_ubyte*(len(S.ARGCOUNTS)*64)).in_dll(dll,'boom_client_window_source_sites');sitep=C.addressof(sites)
 roots=(Q*130).in_dll(dll,S.ROOTS);records=(C.c_ubyte*2880000).in_dll(dll,'fixture_class_rows')
 model=json.loads(Path(f['controlled_model']['path']).read_text())
 for k in(4,5):Q.from_address(C.addressof(records)+model['rows'][k-1]['type_id']*48).value=C.addressof((C.c_ubyte*40).in_dll(dll,'fixture_callback_iface'+str(k)))
 heap=fn(rt,'boom_heap_create',P,Q)(1048576);check(heap,'real heap create');Q.in_dll(dll,'fixture_heap_cell').value=heap
 init=fn(dll,'boom_client_window_gateway_init',U,P,P);call=fn(dll,'boom_client_window_gateway_call',Q,P,P,P,P)
 begin=fn(dll,'boom_client_window_gateway_roots_begin',U,P,P);end=fn(dll,'boom_client_window_gateway_roots_end',U,P)
 make=fn(dll,'fixture_new_callback',P,P);contains=fn(rt,'boom_heap_contains',U,P,P);collect=fn(rt,'boom_heap_collect_spans',Q,P,P,Q)
 destroy=fn(rt,'boom_heap_destroy',U,P);user=C.WinDLL('user32.dll');send=fn(user,'SendMessageW',Q,P,U,Q,Q)
 userdata=fn(user,'GetWindowLongPtrW',Q,P,C.c_int);visible=fn(user,'IsWindowVisible',C.c_int,P)
 controls=C.WinDLL('comctl32.dll');configure_remove=fn(dll,'fixture_configure_remove',None,P,U)
 real_remove=C.cast(controls.RemoveWindowSubclass,P).value;configure_remove(real_remove,0)
 system=C.WinDLL('kernel32.dll');configure_finish=fn(dll,'fixture_configure_finish',None,P,P,P)
 real_tid=C.cast(system.GetCurrentThreadId,P).value;real_exclusive=C.cast(system.AcquireSRWLockExclusive,P).value
 configure_finish(real_tid,real_exclusive,None)
 event_create=fn(system,'CreateEventW',P,P,C.c_int,C.c_int,P);event_set=fn(system,'SetEvent',C.c_int,P)
 event_wait=fn(system,'WaitForSingleObject',U,P,U);handle_close=fn(system,'CloseHandle',C.c_int,P)
 ctx=Context(0,7,9,3,0,0x1122334455667788);requests=0;cases=[]
 check(fn(rt,'boom_runtime_index_prepare',U,P,P)(C.addressof((C.c_ubyte*48).in_dll(dll,'fixture_rtyp')),C.byref(ctx))==0,'source-bound RTYP2 index prepared for real original interface IDs')
 def d(at):return U.from_address(base+at).value
 def q(at):return Q.from_address(base+at).value
 def op(code,*args,context=None):
  nonlocal requests
  a=(Q*max(1,len(args)))(*args);requests+=1
  return call(C.byref(ctx if context is None else context),a,sitep+list(sorted(S.ARGCOUNTS)).index(code)*64,poolp)
 def record(name,**details):
  cases.append(dict(name=name,verified=True,details=details));Path(output).with_name('progress.json').write_text(json.dumps(cases,indent=2)+'\n')
 callback=token4=token5=window=0
 try:
  check(init(base,poolp)==0,'same-domain owner init')
  callback=make(C.byref(ctx));check(callback and contains(heap,callback),'ASM-created ordinary callback object')
  token4=op(4,callback,4);token5=op(4,callback,5)
  check(token4 and token5 and token4!=token5 and sum(bool(x)for x in roots)==2,'two genuine closure roots before any window/OS callback')
  check(op(4,callback,1)==0 and d(128)==50 and sum(bool(x)for x in roots)==2,'unprovided or OS-unimplemented callback kind remains unbound')
  child=Q.from_address(callback).value;check(op(4,child,4)==0 and d(128)==87,'wrong receiver type rejected without new root')
  record('source_mask_real_heap_interface_and_roots',production_mask=0,controlled_mask=f['kind_mask'])
  name=C.create_unicode_buffer('BoomGateway638_'+str(os.getpid()));title=C.create_unicode_buffer('Own hidden client gateway')
  wc=W.Config(0x46435757,1,64,0,C.addressof(name),len(name.value),96,C.addressof(title),len(title.value),96,0,0)
  config=(Q*8)();C.memmove(C.addressof(config),struct.pack('<4IQ10I',0x46434b56,1,64,0,C.addressof(wc),0x402000,2,2,1,6,0,0,0,0,0),64)
  window=op(2,C.addressof(config));check(window and d(128)==0 and d(12)==3,'real Vulkan/Win32 gateway open')
  hwnd=q(88);check(hwnd==q(6048)and userdata(hwnd,-21)==base+6016 and not visible(hwnd),'SAME635 HWND, original USERDATA, hidden')
  check(op(5,window,4,token4)==0 and op(5,window,5,token5)==0,'actual typed callback slots registered')
  check(op(6,token4)==0 and d(128)==170,'registered closure cannot free its root')
  record('same_actual_HWND_subclass_and_registered_lifetime',HWND_same=True,USERDATA_unchanged=True)
  U.in_dll(dll,'fixture_gc_enabled').value=1
  before=bytes(ctx);send(hwnd,5,0,(180<<16)|320)
  check(d(120)==2,'WM_SIZE atomically enqueued both source events')
  check(op(8,256)==2 and d(128)==0 and d(120)==0,'actual typed Context/rawargv dispatch')
  check(bytes(ctx)==before and Q.from_address(callback+8).value==2,'opaque complete Context preserved and callback managed counter updated in ASM')
  check(Q.in_dll(dll,'fixture_last_window').value==window and Q.in_dll(dll,'fixture_last_x').value==320 and Q.in_dll(dll,'fixture_last_y').value==180,'source J/I/I scalar order')
  check(U.in_dll(dll,'fixture_gc_calls').value==2 and U.in_dll(dll,'fixture_gc_alive').value==4 and U.in_dll(dll,'fixture_roots_recursive').value==170,'real collector inside callback keeps receiver+child; recursive lease busy')
  check(d(104)==d(108)==0 and roots[128]==roots[129]==0,'callback and root leases finally released')
  record('real_GC_inside_typed_callbacks',callbacks=2,alive_checks=4,recursive_roots_status=170)
  span=(Q*2)();check(begin(poolp,span)==0 and begin(poolp,span)==170,'explicit root snapshot recursion rejected')
  rootbefore=bytes(roots);check(op(5,window,4,0)==0 and d(128)==170 and bytes(roots)==rootbefore,'same-thread setter under shared lease returns busy, no deadlock')
  check(end(poolp)==0 and end(poolp)==1444,'matching lease end and duplicate refusal')
  result=[];t=threading.Thread(target=lambda:result.append(op(3,window)));t.start();t.join(5);check(not t.is_alive()and result==[0]and d(128)==1444,'foreign thread denied')
  record('root_lease_and_OS_thread_guards')
  # Both production callers reach the SAME real SRW exclusive acquire while
  # pending1 is live. No sleeps, patched instruction, fabricated root or direct
  # private helper call: the foreign actor only calls public roots_begin/end.
  check(op(5,window,5,0)==token5,'temporarily remove second event callback for isolated finish contention')
  U.in_dll(dll,'fixture_gc_enabled').value=0
  events=[event_create(None,1,0,None)for _ in range(5)];check(all(events),'five real manual-reset barrier events')
  event_array=(Q*5)(*events);race_errors=[];race_results=[]
  def foreign_snapshot_end():
   leased=False
   try:
    check(event_wait(events[0],5000)==0,'callback entered barrier')
    foreign_span=(Q*2)();check(begin(poolp,foreign_span)==0,'real foreign root snapshot admitted during callback');leased=True
    check(tuple(foreign_span)==(C.addressof(roots),130)and roots[128]==callback,'foreign snapshot sees actual in-flight callback root')
    check(event_set(events[1]),'publish foreign shared lease')
    check(event_wait(events[2],5000)==0,'callback return published cleanup pending')
    status=end(poolp);leased=False;check(status==0,'foreign roots_end completes through real once-claimed finish');race_results.append(status)
   except BaseException as error:
    race_errors.append(repr(error))
   finally:
    for h in events:event_set(h)
    if leased:end(poolp)
  configure_finish(real_tid,real_exclusive,C.addressof(event_array))
  race_thread=threading.Thread(target=foreign_snapshot_end)
  try:
   before_ctx=bytes(ctx);before_counter=Q.from_address(callback+8).value
   send(hwnd,5,0,(185<<16)|360);check(d(120)==1,'only the subscribed size callback is queued')
   race_thread.start();delivered=op(8,256);race_thread.join(10)
   check(not race_thread.is_alive()and not race_errors and race_results==[0],'both barrier-controlled finish actors returned: '+repr(race_errors))
   check(delivered==1 and d(128)==0 and d(120)==0 and bytes(ctx)==before_ctx,'queue and complete Context survive concurrent finish')
   check([U.in_dll(dll,n).value for n in('fixture_finish_attempts','fixture_finish_pending_seen','fixture_finish_clean_seen','fixture_finish_error')]==[2,1,1,0],
    'both real exclusive lock attempts observe exactly one pending-to-clean transition')
   record_base=base+8192+((token4&0xffff)-1)*64
   check(d(104)==d(108)==d(208)==0 and q(216)==0 and U.from_address(record_base+44).value==0 and roots[128]==roots[129]==0,
    'both owner/closure counters decremented exactly once; temporary roots cleared')
   check(Q.from_address(callback+8).value==before_counter+1 and sum(bool(x)for x in roots)==2,'one real callback execution and both closure lifetime roots preserved')
  finally:
   for h in events:event_set(h)
   if race_thread.is_alive():race_thread.join(10)
   check(not race_thread.is_alive(),'owned foreign snapshot thread joined before handle/fixture close')
   configure_finish(real_tid,real_exclusive,None)
   for h in events:check(handle_close(h),'barrier event closed')
  U.in_dll(dll,'fixture_gc_enabled').value=1
  check(op(5,window,5,token5)==0,'restore genuine framebuffer callback after contention')
  record('barrier_foreign_roots_end_and_callback_return_finish_once',real_exclusive_contenders=2,pending_observations=1,clean_observations=1,sleeps=0)
  send(hwnd,5,0,(190<<16)|380);queued=d(120);rootbefore=bytes(roots);ctxbefore=bytes(ctx)
  badsite=(C.c_ubyte*64).from_buffer_copy(C.string_at(sitep,64));args=(Q*1)(window)
  check(call(C.byref(ctx),args,C.addressof(badsite),poolp)==0 and d(128)==87 and d(120)==queued,'copied source site refused without event consumption')
  check(op(4,callback,(1<<32)|4)==0 and d(128)==87 and bytes(roots)==rootbefore and bytes(ctx)==ctxbefore,'noncanonical source kind/scalar type rejected without root/Context changes')
  check(op(9,window,base+256)==0 and d(128)==87 and d(120)==queued,'output cannot alias opaque callback slots')
  rmap=C.addressof((C.c_ubyte*48).in_dll(dll,'fixture_rtyp'));oldcap=U.from_address(rmap+12).value
  U.from_address(rmap+12).value=oldcap+1
  check(op(3,window)==0 and d(128)==13 and bytes(roots)==rootbefore,'wrong runtime source capacity rejected')
  U.from_address(rmap+12).value=oldcap
  oldabi=U.from_address(rmap+4).value
  for badabi in(0,1,3):
   U.from_address(rmap+4).value=badabi
   check(op(3,window)==0 and d(128)==13 and bytes(roots)==rootbefore and bytes(ctx)==ctxbefore and d(120)==queued,
    'unknown RTYP ABI or oversized ABI1 refused before work')
  U.from_address(rmap+4).value=oldabi
  for offset,bad in((0,0),(4,2)):
   old_header=U.from_address(heap+offset).value;U.from_address(heap+offset).value=bad
   check(op(3,window)==0 and d(128)==13 and bytes(roots)==rootbefore and bytes(ctx)==ctxbefore and d(120)==queued,
    'invalid real heap magic/ABI refused before event/root/Context work')
   U.from_address(heap+offset).value=old_header
  check(op(8,256)==2 and d(128)==0,'valid queue survives invalid source requests')
  record('source_site_argument_alias_and_domain_guards')
  send(hwnd,5,0,(200<<16)|400);snap=bytes(owner);pending=Context(32,99,101,7,0x1111222233334444,0x5555666677778888);old=bytes(pending)
  check(op(8,256,context=pending)==0 and bytes(pending)==old and bytes(owner)==snap,'incoming pending32 causes no native work/event consumption')
  check(op(8,256)==2 and d(128)==0,'pending queue resumes explicitly')
  record('full_pending_Context_and_unconsumed_events')
  U.in_dll(dll,'fixture_throw_enabled').value=1;send(hwnd,5,0,(220<<16)|440)
  check(op(8,256)==1 and ctx.kind==0x5555 and d(120)==1 and d(104)==0 and roots[128]==0,'callback failure consumes executed event once, preserves rest and releases roots')
  check(ctx.pc==7 and ctx.method==9 and ctx.depth==3 and ctx.opaque==0x1122334455667788,'callback failure retains source location/depth/opaque')
  ctx.kind=0;U.in_dll(dll,'fixture_throw_enabled').value=0;check(op(8,256)==1,'remaining event delivered once after caller clears controlled failure')
  record('controlled_callback_failure_finally_and_FIFO_not_Java_Throwable')
  check(op(11,window,1)==1 and op(10,window)==1 and op(11,window,0)==1 and op(10,window)==0,'gateway-owned close request can clear while lower flag0')
  send(hwnd,0x10,0,0);check(op(10,window)==1 and op(11,window,0)==0 and d(128)==50,'lower original close request cannot be cleared by violating opaque ABI')
  record('opaque_close_request_semantics')
  for _ in range(130):send(hwnd,5,0,(240<<16)|480)
  check(d(120)==256 and d(140)==122 and op(8,256)==0 and d(128)==122 and d(120)==256,'explicit sticky overflow; no half pair or false dispatch')
  check(op(5,window,4,0)==token4 and op(5,window,5,0)==token5,'unregister returns exact live previous closures')
  check(op(6,token4)==1 and op(6,token5)==1 and sum(bool(x)for x in roots)==0,'explicit closure free drops both strong roots')
  check(op(22,window,122)==256 and d(128)==122 and d(120)==0,'explicit error-abort acknowledgement reports discarded count/error, never events-processed success')
  check(begin(poolp,span)==0,'freeze empty root bank');freed=collect(heap,span,1);check(end(poolp)==0,'end empty snapshot')
  check(freed==2 and contains(heap,callback)==0 and contains(heap,child)==0,'counterexample: free then real GC reclaims receiver+child')
  record('overflow_explicit_abort_and_GC_unroot_counterexample',discarded=256,error=122,freed_objects=freed)
  configure_remove(real_remove,1)
  check(op(14,window)==0 and d(128)==31 and d(12)==5 and d(96)==1 and q(88)==hwnd and q(6048)==hwnd,'failed hook removal retains same actual HWND/Vulkan owner for retry')
  check(userdata(hwnd,-21)==base+6016 and sum(bool(x)for x in roots)==0,'failed close does not alter opaque lower identity or root state')
  record('controlled_remove_failure_keeps_ownership_for_retry')
  check(op(14,window)==1 and d(128)==0 and q(88)==q(6048)==0 and d(96)==0,'retry really removes subclass then closes635 resources')
  check(op(14,window)==1 and op(15)==1 and d(12)==6,'idempotent close and terminated empty bank')
  record('original635_resources_and_root_bank_closed')
  check(destroy(heap)==1,'real heap BOOL closed after root/window shutdown');heap=0
  V.save(output,dict(verified=True,production_candidate=V.artifact(candidate),production_object=c['units'][0]['object'],fixture_verification=V.artifact(proof),
   cases=cases,case_count=len(cases),requests=requests,actual_same635_HWND=True,real_GC=True,controlled_callbacks_not_game_AOT=True,
   production_game_callback_mask=0,actual_VM_graph_rootspan_registered=False,all_native_owners_and_heap_closed=True,
   no_Guest_CU_desktop_input_ShowWindow_accounts=True,original_client_completed=False,full_game_ready=False))
 finally:
  # Preserve failure artifacts. Best-effort cleanup only our own process/owner.
  if heap:
   try:
    if d(108):end(poolp)
    if window and d(120)==0:op(14,window)
   except BaseException:pass

def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in('candidate','verification','vulkan-candidate','runtime','runtime-import-lib','source-inventory','output'):p.add_argument('--'+n,type=Path,required=True)
 p.add_argument('--worker',action='store_true');p.add_argument('--fixture',type=Path);p.add_argument('--validate-inputs-only',action='store_true')
 a=p.parse_args();c,g,rr=inputs(a.candidate,a.verification,a.vulkan_candidate,a.runtime,a.runtime_import_lib)
 if a.validate_inputs_only:print(json.dumps(dict(verified=True,candidate=V.artifact(a.candidate),runtime=rr)));return
 if a.worker:worker(a.candidate,a.fixture,a.output);return
 out=a.output.resolve();check(any(out.is_relative_to(ROOT/n)for n in('.boom','dist'))and not out.exists(),'fresh project output');out.mkdir(parents=True)
 before=[V.artifact(x)for x in[__file__,ROOT/'tests/fixtures/client_window_gateway.asm',a.candidate,a.verification,a.vulkan_candidate,a.source_inventory,*[r['path']for r in rr]]]+c['inputs']
 try:
  fixture=build_fixture(out/'fixture',c,g,a.source_inventory,a.runtime,a.runtime_import_lib)
  cmd=[sys.executable,str(Path(__file__).resolve())]
  for key in('candidate','verification','vulkan_candidate','runtime','runtime_import_lib','source_inventory'):cmd+=['--'+key.replace('_','-'),str(getattr(a,key).resolve())]
  cmd+=['--output',str(out/'verification.json'),'--worker','--fixture',fixture['path']]
  V.save(out/'native-command.json',cmd)
  with(out/'native.log').open('xb')as log:r=subprocess.run(cmd,stdout=log,stderr=subprocess.STDOUT,timeout=90,creationflags=subprocess.CREATE_NO_WINDOW)
  check(r.returncode==0,'owned worker failed: '+str(out/'native.log'));check(before==[V.artifact(r['path'])for r in before],'inputs unchanged')
  V.save(out/'inputs-before-after.json',dict(verified=True,inputs=before,all_equal=True,native=V.artifact(out/'verification.json')))
  result=json.loads((out/'verification.json').read_text());print(json.dumps(dict(verification=V.artifact(out/'verification.json'),case_count=result['case_count'],requests=result['requests'])))
 except BaseException as e:V.save(out/'first-failure.json',dict(error=repr(e),traceback=traceback.format_exc()));raise
if __name__=='__main__':main()
