"""Root-only finite original-shader fetch/blend/depth native image fixture."""
from pathlib import Path
import argparse
import ctypes as C
import importlib.util
import json
import struct
import sys
import traceback

sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
ROOT=next(p for p in(HERE,*HERE.parents)if(p/'native/providers/vulkan_ui_uniform_upload_v1.asm.inc').exists())
spec=importlib.util.spec_from_file_location('gui691_native_data',ROOT/'tests/vulkan_ui_uniform_upload_native.py')
N=importlib.util.module_from_spec(spec);spec.loader.exec_module(N)
P,U,Q=C.c_void_p,C.c_uint32,C.c_uint64
G='boom_vulkan_gui_pipeline_'
UB='boom_ui_uniform_upload_'


class Api:
    def __init__(self,path):
        self.dll=C.WinDLL(str(path));self.fn={}
        entries={'boom_vulkan_frame_base_init':[P],'boom_vulkan_frame_base_open':[P,P],
            'boom_vulkan_frame_base_close':[P],'boom_vulkan_frame_owner_init':[P,P],
            'boom_vulkan_frame_owner_attach':[P],'boom_vulkan_frame_owner_close':[P],
            'boom_vulkan_frame_owner_status':[P,P,U],'boom_ui_uniform_snapshot_write_v1':[P,Q,P,Q],
            **{UB+n+'_v1':a for n,a in dict(init=[P,P,P],open=[P,P,Q],close=[P],status=[P,P,U],
                view_acquire=[P,P,U],view_release=[P,P]).items()},
            **{G+n+'_v1':a for n,a in dict(init=[P,P,P,P],open=[P,P],draw=[P],resume=[P],abort=[P],
                read=[P,P,Q],close=[P],status=[P,P,U]).items()}}
        for name,types in entries.items():
            f=getattr(self.dll,name);f.argtypes=types;f.restype=U;self.fn[name]=f
        self.pool=C.cast(getattr(self.dll,G+'pool_v1'),P).value
    def call(self,name,*args):return int(self.fn[name](*args))
    def base(self,name,*args):return self.call('boom_vulkan_frame_base_'+name,*args)
    def low(self,name,*args):return self.call('boom_vulkan_frame_owner_'+name,*args)
    def own(self,name,*args):return self.call(UB+name+'_v1',*args)
    def gui(self,name,*args):return self.call(G+name+'_v1',*args)


def f32(x):return struct.unpack('<f',struct.pack('<f',x))[0]


def scene_packet(api,index):
    model=[0.0]*16
    for at in(0,5,10,15):model[at]=1.0
    model[14]=(0.6,0.8,0.4)[index]
    if index==2:
        model[0]=model[5]=0.5;model[12]=model[13]=0.5
    projection=[0.0]*16
    for at in(0,5,10,15):projection[at]=1.0
    color=((1.0,0.5,0.75,0.75),(0.2,1.0,0.2,1.0),(0.25,1.0,0.5,0.5))[index]
    raw=struct.pack('<4I36f',0x31554942,1,1,7,*model,*projection,*color)
    source,ready=N.Block(160),N.Block(176);source.put(raw)
    N.need(api.call('boom_ui_uniform_snapshot_write_v1',source.p,160,ready.p,176)==0,'actual667 Scene Ready packet')
    N.need(ready.bytes()[32:]==raw[16:],'actual667 payload exact explicit36 lanes')
    return ready,dict(ModelView=list(struct.unpack('<16f',raw[16:80])),Proj=list(struct.unpack('<16f',raw[80:144])),
        ColorModulator=list(struct.unpack('<4f',raw[144:160])),payload_hex=raw[16:].hex())


def blend(source,dest):
    alpha=source[3]
    out=[source[i]*alpha+(dest[i]/255)*(1-alpha)for i in range(3)]
    out.append(alpha+(dest[3]/255)*(1-alpha))
    return [max(0,min(255,int(x*255+0.5)))for x in out]


def reference(scene,width,height,clear):
    vertex=[f32(x/255)for x in(128,192,64,128)]
    colors=[[f32(vertex[i]*item['ColorModulator'][i])for i in range(4)]for item in scene]
    # Native input domain:identity P;M0/1 full quad at z .6/.8;M2 right-bottom
    # quarter at z .4,positive viewport height. This is not GL coordinate proof.
    first=blend(colors[0],clear)
    front=blend(colors[2],first)
    wrong_without_depth=blend(colors[1],first)
    N.need(max(abs(a-b)for a,b in zip(first,wrong_without_depth))>8,'Depth-rejection witness is distinguishable')
    pixels=[]
    for y in range(height):
        for x in range(width):pixels += front if x>=width//2 and y>=height//2 else first
    return bytes(pixels),dict(left_and_top_RGBA=first,right_bottom_RGBA=front,
        rejected_behind_if_depth_disabled=wrong_without_depth,draw_depths=[x['ModelView'][14]for x in scene],
        original_fragment_reference='normalized vertexColor * ColorModulator;zero-alpha discard;Source684 SRC_ALPHA blend RGB and ONE blend alpha;RGBA8 store after each pass',
        finite_native_coordinate_reference=True,original_Java_GL_coordinate_equivalence=False)


def run(api):
    session=N.Session(api);renderer=N.Block(8192);owners=[];ready=[];scene=[];initialized=False;opened=False
    try:
        for i in range(3):
            packet,facts=scene_packet(api,i);ready.append(packet);scene.append(facts)
            o=N.Block(2048);owners.append(o)
            N.need(api.own('init',o.p,session.side.p,session.base.p)==0 and api.own('open',o.p,packet.p,176)==0,
                   'actual690 immutable UBO created from actual667 snapshot')
        originals=[x.bytes()for x in ready]
        N.need(api.gui('init',renderer.p,session.side.p,session.base.p,api.pool)==0,'standalone GUI native owner,actual readonly shader pool')
        initialized=True
        width=height=4;clear=[20,40,80,96]
        packed=sum(v<<(8*i)for i,v in enumerate(clear))
        cfg=bytearray(128)
        struct.pack_into('<16I',cfg,0,0x31435047,1,128,1,width,height,0xff,15,1,0,0,0,0,packed,0x3f800000,1)
        struct.pack_into('<3Q',cfg,64,*[o.p for o in owners])
        struct.pack_into('<8I',cfg,88,0,0,width,height,0,0,width,height)
        config=N.Block(128);config.put(bytes(cfg))
        # Malformed native state refuses before any renderer resources/views.
        bad=N.Block(128);changed=bytearray(cfg);struct.pack_into('<I',changed,28,7);bad.put(bytes(changed))
        N.need(api.gui('open',renderer.p,bad.p)==13,'Blit RGB7 cannot masquerade as the explicit Native GUI RGBA profile')
        open_rc=api.gui('open',renderer.p,config.p)
        if open_rc!=0:
            # Only public ABI outputs are observed,immediately before finally.
            renderer_public=N.Block(128);lower_public=N.Block(128)
            renderer_status_rc=api.gui('status',renderer.p,renderer_public.p,128)
            lower_status_rc=api.low('status',session.side.p,lower_public.p,128)
            renderer_bytes=renderer_public.bytes();lower_bytes=lower_public.bytes()
            renderer_fields=None;lower_fields=None
            if renderer_status_rc==0:
                renderer_fields={name:struct.unpack_from(fmt,renderer_bytes,offset)[0]
                    for name,fmt,offset in(('state','<I',12),('status','<I',16),('stage','<I',20),
                        ('last_VkResult','<i',24),('first_status','<I',28),('cleanup_status','<I',32),
                        ('current_lost','<I',36),('child','<Q',40),('session','<Q',48),
                        ('base_generation','<Q',56),('width','<I',64),('height','<I',68),
                        ('phase','<I',72),('guard_live','<I',76),('view_mask','<I',80),
                        ('read_ready','<I',84),('pixel_bytes','<I',88),('pass_active','<I',92),
                        ('frame_token','<Q',96),('active_call','<I',104))}
            if lower_status_rc==0:
                lower_fields={name:struct.unpack_from(fmt,lower_bytes,offset)[0]
                    for name,fmt,offset in(('state','<I',12),('lost','<I',36),('children_count','<I',40),
                        ('phase','<I',44),('session','<Q',64),('current_child','<Q',72),
                        ('current_frame','<Q',80),('base_generation','<Q',112),('flags','<I',124))}
            N.S.save(api.open_diagnostic_output/'open-failure-observation.json',dict(
                observed_before_original_finally=True,open_return=open_rc,
                renderer_public_Status_return=renderer_status_rc,renderer_public_Status128_hex=renderer_bytes.hex(),
                renderer_public_fields=renderer_fields,lower_public_Status_return=lower_status_rc,
                lower_public_Status128_hex=lower_bytes.hex(),lower_public_fields=lower_fields,
                renderer_or_lower_private_owner_bytes_read=False,renderer_modified=False))
        N.need(open_rc==0,'real D32/color resources,original module/pipeline and three immutable uniform sets')
        opened=True
        for o in owners:N.need(api.own('close',o.p)==170,'real690 lease held before begin')
        output=N.Block(64,False);old=output.bytes()
        N.need(api.gui('read',renderer.p,output.p,64)==5023 and output.bytes()==old,'no fabricated pixels before actual draw')
        result=api.gui('draw',renderer.p)
        for _ in range(3):
            if result!=1460:break
            result=api.gui('resume',renderer.p)
        N.need(result==0,'actual shader draw/render-pass/depth/blend and exact lower completion')
        N.need(api.gui('read',renderer.p,output.p,64)==0,'actual coherent own-image readback after completed frame')
        output.guards();expected,ref=reference(scene,width,height,clear);actual=output.bytes()
        N.need(all(abs(a-b)<=1 for a,b in zip(actual,expected)),'all64 actual GUI RGBA pixels match original fragment/blend/depth reference')
        N.need(all(x.bytes()==before for x,before in zip(ready,originals)),'all original Ready snapshots remain immutable')
        N.need(api.gui('draw',renderer.p)==5023,'one finite three-draw frame per open;no implicit replay')
        N.need(api.gui('close',renderer.p)==0,'settled pipeline/images/descriptors destroyed,three genuine690 views returned,child last')
        opened=False
        for o in owners:N.need(api.own('close',o.p)==0,'690 owners can close after renderer returns exact leases')
        return dict(verified=True,width=width,height=height,format=37,depth_format=126,actual_pixels_hex=actual.hex(),
            expected_pixels_hex=expected.hex(),tolerance=1,reference=ref,scene=scene,actual_indexed_draws=3,
            actual_distinct_UBO_buffers_and_sets=3,actual_original664_shader_fetch=True,
            real_offscreen_pixels_only=True,presented_GUI_image_readback=False,
            Source684_forced_state=True,all_native_inherited_state_explicit=True,
            original_Java_GUI_or_GL_coordinates=False,full_game_ready=False)
    finally:
        if initialized:
            status=N.Block(128);N.need(api.gui('status',renderer.p,status.p,128)==0,'cleanup renderer observation')
            if struct.unpack_from('<I',status.bytes(),12)[0]==3:
                N.need(api.gui('abort',renderer.p)==0,'settle exact pending frame/guard before cleanup')
            N.need(api.gui('close',renderer.p)==0,'explicit retry-safe GUI close')
        for o in owners:N.need(api.own('close',o.p)==0,'retain and close all original immutable UBO owners')
        session.close()


def stale_same_child_case(api):
    # This DLL replaces only the renderer's lower-end call with an explicit
    # test hook. Driver calls and external public lower end/begin are real.
    for name,types in dict(begin=[P,Q,P,U],end=[P,Q],abort=[P,Q]).items():
        key='boom_vulkan_frame_owner_'+name
        call=getattr(api.dll,key);call.argtypes=types;call.restype=U;api.fn[key]=call
    session=N.Session(api);renderer=N.Block(8192);owners=[];initialized=False;external_frame=False
    child=0
    try:
        for i in range(3):
            packet,_=scene_packet(api,i)
            # Keep CPU Ready RAM alive even after the immutable UBO copy.
            if i==0:packets=[]
            packets.append(packet)
            owner=N.Block(2048);owners.append(owner)
            N.need(api.own('init',owner.p,session.side.p,session.base.p)==0 and
                api.own('open',owner.p,packet.p,176)==0,'real stale-regression UBO resources')
        N.need(api.gui('init',renderer.p,session.side.p,session.base.p,api.pool)==0,'real test-variant renderer initialized')
        initialized=True
        cfg=bytearray(128)
        struct.pack_into('<16I',cfg,0,0x31435047,1,128,1,4,4,0xff,15,1,0,0,0,0,0x60502814,0x3f800000,1)
        struct.pack_into('<3Q',cfg,64,*[o.p for o in owners])
        struct.pack_into('<8I',cfg,88,0,0,4,4,0,0,4,4)
        config=N.Block(128);config.put(bytes(cfg))
        N.need(api.gui('open',renderer.p,config.p)==0,'real test-variant pipeline and full immutable views')
        N.need(api.gui('draw',renderer.p)==1460,'explicit controlled yield before real lower end;not a GPU timeout')
        rs=N.Block(128);N.need(api.gui('status',renderer.p,rs.p,128)==0,'pending renderer observation')
        rbytes=rs.bytes();child=struct.unpack_from('<Q',rbytes,40)[0];oldtoken=struct.unpack_from('<Q',rbytes,96)[0]
        N.need(struct.unpack_from('<I',rbytes,12)[0]==3 and struct.unpack_from('<I',rbytes,72)[0]==5 and
            struct.unpack_from('<I',rbytes,76)[0]==0 and child and oldtoken,'guard returned,pending-end stage and exact real token retained')
        lower=session.status()
        N.need(struct.unpack_from('<Q',lower,72)[0]==child and struct.unpack_from('<Q',lower,80)[0]==oldtoken,
            'exact old frame belongs to this renderer child')
        rc=api.low('end',session.side.p,oldtoken)
        for _ in range(3):
            if rc!=1460:break
            rc=api.low('end',session.side.p,oldtoken)
        N.need(rc==0,'external public lower completes the exact genuinely recorded old frame')
        newframe=N.Block(128)
        N.need(api.low('begin',session.side.p,child,newframe.p,128)==0,'external genuine newer frame for same child')
        external_frame=True
        newtoken=struct.unpack_from('<Q',newframe.bytes(),24)[0]
        N.need(newtoken!=oldtoken and newtoken!=0,'actual monotonic nonzero new frame token')
        before=session.status()
        N.need(api.gui('resume',renderer.p)==13 and session.status()==before,'stale resume cannot consume the newer same-child frame')
        N.need(api.gui('abort',renderer.p)==13 and session.status()==before,'stale abort rejects and preserves the full newer lower status')
        N.need(api.gui('status',renderer.p,rs.p,128)==0,'refused abort retains owner capability')
        N.need(struct.unpack_from('<Q',rs.bytes(),96)[0]==oldtoken and struct.unpack_from('<I',rs.bytes(),80)[0]==7,
            'old token and all three real UBO leases remain held')
        for owner in owners:N.need(api.own('close',owner.p)==170,'refusal retains immutable buffer leases')
        N.need(api.low('abort',session.side.p,child)==0,'external caller settles only its actual new frame')
        external_frame=False
        idle_before=session.status()
        N.need(api.gui('abort',renderer.p)==0,'same-epoch idle0/0 retires local old pixels without lower abort')
        N.need(session.status()==idle_before,'terminal retirement made no lower mutation')
        output=N.Block(64,False);unchanged=output.bytes()
        N.need(api.gui('read',renderer.p,output.p,64)==5023 and output.bytes()==unchanged,
            'externally completed/retired old frame never becomes accepted pixels')
        N.need(api.gui('close',renderer.p)==0,'retired renderer closes after externally settled new frame')
        for owner in owners:N.need(api.own('close',owner.p)==0,'all exact views returned after safe retirement')
        return dict(verified=True,case='real-same-child-newer-frame-stale-resume-abort-refusal',
            old_token=oldtoken,new_token=newtoken,actual_new_frame_preserved=True,
            complete_public_status_unchanged_on_refusal=True,three_real_UBO_leases_retained_on_refusal=True,
            actual_old_frame_completed_by_external_public_end=True,actual_new_frame_settled_by_external_public_abort=True,
            idle_retirement_did_not_call_lower_abort=True,pixels_from_retired_sequence_rejected=True,
            end_pause_was_Source_test_hook=True,actual_GPU_timeout=False,
            pixel_or_original_Java_GUI_proof=False)
    finally:
        if external_frame:N.need(api.low('abort',session.side.p,child)==0,'settle test-owned newer frame on failure')
        if initialized:
            status=N.Block(128);N.need(api.gui('status',renderer.p,status.p,128)==0,'test cleanup renderer status')
            if struct.unpack_from('<I',status.bytes(),12)[0]==3:
                N.need(api.gui('abort',renderer.p)==0,'test old-sequence exact or idle-only retirement')
            N.need(api.gui('close',renderer.p)==0,'test renderer cleanup')
        for owner in owners:N.need(api.own('close',owner.p)==0,'test borrowed-buffer cleanup')
        session.close()


def main(args):
    N.need(args.execute_root_native,'Root-only explicit Native execution')
    mref=N.S.artifact(args.machine_verification);m=N.S.read(mref)
    N.need(m['verified']and m['complete_COFF_pair_equal'],'Actual new renderer COFF pair')
    N.need(args.stale_machine_verification is not None,'E Native requires the separate same-child/token hook fixture')
    stale_ref=N.S.artifact(args.stale_machine_verification);stale=N.S.read(stale_ref)
    N.need(stale['verified']and stale['production_machine']==mref and stale['production_object_or_DLL_modified']is False,
           'Exact separate hook DLL bound to unchanged production E')
    out=N.S.fresh(args.output)
    refs=[mref,N.S.artifact(__file__),N.S.artifact(N.__file__),m['DLL'],m['source_verification'],
          stale_ref,stale['DLL'],stale['Source_inverse']]
    for row in refs:N.S.checked(row)
    try:
        api=Api(N.S.checked(m['DLL']))
        api.open_diagnostic_output=out
        result=run(api)
        result['stale_same_child_regression']=stale_same_child_case(Api(N.S.checked(stale['DLL'])))
        result['stale_regression_actual_GPU_timeout']=False
        for row in refs:N.S.checked(row)
        result.update(machine_verification=mref,inputs=refs,inputs_before_after_equal=True)
        print(json.dumps(N.S.save(out/'verification.json',result)),flush=True)
    except BaseException as error:
        N.S.save(out/'first-failure.json',dict(verified=False,error=repr(error),traceback=traceback.format_exc()));raise


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--execute-root-native',action='store_true')
    p.add_argument('--machine-verification',type=Path,required=True)
    p.add_argument('--stale-machine-verification',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True);main(p.parse_args())
