"""Decode a real ASM fixture report, without changing VM state or observations."""
import struct


def require(value,message):
    if not value:raise ValueError(message)


def verify(raw,expected,*,require_fresh=()):
    require(len(raw)==512 and struct.unpack_from('<4I',raw)==(0x42434446,1,512,6),
        'Complete original VM definition fixture report')
    require(len(expected)==6 and raw[16:48]==raw[48:80],'All original Main Context bytes must remain unchanged')
    require(struct.unpack_from('<III',raw,16)==(20,122,50646)and struct.unpack_from('<Q',raw,32)[0]==0,
        'Original class-definition request failure retained, without clearing either error channel')
    require(raw[464:]==bytes(48),'Reserved report bytes remain zero')
    rows=[];by_cid={};fresh=[]
    for index,target in enumerate(expected):
        at=80+index*64
        cid,nid,before,after,old_entry,new_entry=struct.unpack_from('<6I',raw,at)
        mirror,canonical=struct.unpack_from('<2Q',raw,at+24)
        kind,pc,uid,depth,pending=struct.unpack_from('<4IQ',raw,at+40)
        require((cid,nid)==(target['class_id'],target['name_id']),'Every report row joins the exact Source CID/NameID')
        require((kind,pc,uid,depth,pending)==(0,0x12345678,0x33334444,0,0),
            'Healthy independent Context and complete metadata preserved')
        require(before in(0,2)and after==2 and new_entry==cid+1 and mirror!=0 and mirror==canonical,
            'Actual strict committed state, E1 directory cell and canonical Class identity')
        require(old_entry==(0 if before==0 else cid+1),'Source entries never substitute for actual prior VM publication')
        if before==0:fresh.append(cid)
        if cid in by_cid:
            require(before==2 and by_cid[cid]==mirror,'Repeat acquisition returns the exact same committed Class')
        by_cid[cid]=mirror
        rows.append(dict(class_id=cid,name_id=nid,phase_before=before,phase_after=after,
            entry_before=old_entry,entry_after=new_entry,canonical_Class=mirror,Context_healthy=True))
    require(set(require_fresh)<=set(fresh),'Required fresh definitions must actually transition from empty to committed')
    return dict(verified=True,rows=rows,freshly_defined=fresh,original_Main_Context_unchanged=True,
        real_VM_definition_observed=True,target_Java_initialization_admitted=False,
        generated_proxy_Class_defined=False,full_game_ready=False)
