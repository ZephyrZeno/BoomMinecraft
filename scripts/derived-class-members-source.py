"""Append Classfile-derived static members to explicit immutable VM catalogues.

This is source projection only. It performs no selection, assembly, publication,
lookup authorization, class definition or execution. New raw-entry symbols must
be provided by independently verified Java-to-assembly compiler output.
"""
import copy
import hashlib
import importlib.util
from pathlib import Path
import re


def require(value,message):
    if not value:raise ValueError(message)


def _module(name,file):
    s=importlib.util.spec_from_file_location(name,Path(__file__).with_name(file))
    m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m


def _sha(text):return hashlib.sha256(text.encode()).hexdigest()


def _section(text,label,next_label):
    require(text.count(label)==text.count(next_label)==1,'Unique explicit catalogue section required')
    a=text.index(label)+len(label);b=text.index(next_label,a)
    return a,b,text[a:b]


def _match(text,pattern):
    found=list(re.finditer(pattern,text,re.MULTILINE));require(len(found)==1,'Unique exact catalogue header required')
    return found[0]


def inspect_sources(sources,host_class_id):
    """Read source counts and the real host ClassRows64 record; no prefix rerender."""
    require(set(sources)=={'NMTH','MHRM','MHCT'}and all(isinstance(t,str)and t.isascii()for t in sources.values()),'Three explicit ASCII catalogue sources required')
    n,h,c=(sources[k]for k in('NMTH','MHRM','MHCT'))
    nm=_match(n,r'^boom_normal_method_pool DWORD 04E4D5448h,1,([0-9]+),([0-9]+)$')
    owner=_match(h,r'^ DWORD ([0-9]+),([0-9]+),([0-9]+),0\n QWORD OFFSET boom_normal_method_pool$')
    mh=_match(h,r'^boom_mhn_method_pool DWORD 04D48524Dh,1,512,([0-9]+)$')
    caps=_match(h,r'^ DWORD ([0-9]+),([0-9]+)\n QWORD OFFSET mhmm_namespace_types$')
    ct=_match(c,r'^boom_mhn_call_target_pool DWORD 05443484Dh,1,128,([0-9]+)$')
    counts=_match(c,r'^ DWORD ([0-9]+),([0-9]+),32,144,([0-9]+),([0-9]+),([0-9]+),0$')
    typecap,nrows=map(int,nm.groups());methodcap,rmn,classcap=map(int,owner.groups())
    require(tuple(map(int,caps.groups()))==(classcap,methodcap),'MHRM/MHRP class and method capacities differ')
    cm,cc,ready,pending,gap=map(int,counts.groups());require((cm,cc)==(methodcap,classcap),'MHCT owner capacities differ')
    require(ready+pending+gap==int(ct[1]),'MHCT state counts differ')
    require(type(host_class_id)is int and 0<=host_class_id<classcap<=typecap,'Original host Class required')
    ra,rb,ranges=_section(n,'normal_method_ranges LABEL BYTE\n','ALIGN 8\nnormal_method_rows LABEL BYTE\n')
    require(ranges.count('\n')==typecap,'NMTH range count differs')
    row_start=rb+len('ALIGN 8\nnormal_method_rows LABEL BYTE\n')
    payload=n.find('\nnormal_method_0_',row_start);require(payload>=row_start,'Original NMTH payload boundary required');payload+=1
    require(n[row_start:payload].count('\n')==16*nrows,'Original Row144 source count differs')
    ca,cb,classes=_section(h,'mhmm_classes LABEL BYTE\n','ALIGN 4\nmhmm_interface_holders LABEL DWORD\n')
    require(classes.count('\n')==4*classcap,'ClassRows64 count differs')
    host_lines=classes.splitlines()[4*host_class_id:4*host_class_id+4]
    require(len(host_lines)==4 and host_lines[1]==host_lines[3]==' QWORD 0','Supported host ClassRows64 pointer shape required')
    first=re.fullmatch(r' DWORD ([0-9]+(?:,[0-9]+){7})',host_lines[0]);second=re.fullmatch(r' DWORD ([0-9]+(?:,[0-9]+){3})',host_lines[2])
    require(first is not None and second is not None,'Original host row syntax differs')
    host=list(map(int,first[1].split(',')))+list(map(int,second[1].split(',')))
    require(host[9]==1,'Selected normal source host required')
    ma,mb,methodranges=_section(h,'mhmm_class_method_ranges LABEL DWORD\n','ALIGN 4\nmhmm_method_facts LABEL BYTE\n')
    require(methodranges.count('\n')==classcap,'Original ClassMethodRange8 count differs')
    fa,fb,facts=_section(h,'mhmm_method_facts LABEL BYTE\n','ALIGN 4\nmhmm_namespace_types LABEL DWORD\n')
    require(facts.count(',')+facts.count('\n')==methodcap,'Original method-facts byte count differs')
    return dict(type_capacity=typecap,normal_method_rows=nrows,class_capacity=classcap,method_capacity=methodcap,
        type_descriptor_prefix_capacity=int(mh[1]),RMN_type=rmn,MHCT_rows=int(ct[1]),MHCT_ready=ready,MHCT_pending=pending,MHCT_gap=gap,
        host_class_id=host_class_id,host_ClassRows64=host,source_SHA256={k:_sha(v)for k,v in sources.items()},
        spans=dict(NMTH_ranges=[ra,rb],NMTH_rows=[row_start,payload],MHRM_classes=[ca,cb],MHRM_ranges=[ma,mb],MHRM_facts=[fa,fb]))


def project(class_file,host_class_file,*,host_class_id,host_Class_SHA256,slots,type_ids,definition_flags,sources,
            ir_api=None,reflection_api=None,frame_api=None,definition_source=None):
    """Derive real method slots/attributes; accept the explicit weak hidden domain."""
    ir_api=ir_api or _module('derived_members_IR','verify-translation-ir.py')
    reflection_api=reflection_api or _module('derived_members_reflection','normal-methods-source.py')
    frame_api=frame_api or _module('derived_members_annotations','verify-batch-frames.py')
    require(isinstance(class_file,bytes)and isinstance(host_class_file,bytes),'Actual Classfile bytes required')
    require(hashlib.sha256(host_class_file).hexdigest()==host_Class_SHA256,'Original host Class SHA differs')
    derived=ir_api.Source(class_file);host=ir_api.Source(host_class_file)
    named=definition_source is not None
    if named:
        N=_module('derived_members_named_definition','derived-class-namespace-source.py')
        proof=N.read(definition_source)
        proof,capture,checked_class,_,_=N.injected_definition(proof['parent_build'],proof['capture'],definition_source,ir_api,frame_api)
        require(definition_flags==3 and host_class_id==proof['host']['type_id'] and host_Class_SHA256==proof['host']['source_sha256'] and
                host_class_file==N.checked(proof['host']['class_file']).read_bytes() and
                hashlib.sha256(class_file).hexdigest()==proof['class_file']['digest']['sha256'] and
                checked_class.name==derived.name=='InjectedInvoker','Exact original injected-invoker/lookup source identity required')
    else:
        require(definition_flags==10,'Initial domain is weak hidden VM-annotation Class without NESTMATE')
        require(derived.name.rpartition('/')[0]==host.name.rpartition('/')[0],'Derived Class must share the locked host package')
    require(not derived.access&0x600 and not derived.interfaces,'Concrete ordinary Class without interfaces required')
    require(all(f['access']&8 for f in derived.fields),'Instance-layout expansion is outside this metadata domain')
    base=inspect_sources(sources,host_class_id);require(slots,'Nonempty explicit definition slots required')
    if named:
        require(base['host_ClassRows64'][2]==proof['host']['loader'] and
                base['host_ClassRows64'][4]==proof['host']['nest_host_type_id'] and
                base['host_ClassRows64'][5]in(0,1),'Actual lookup loader/effective nest row differs from original source')
    require(all(set(s)=={'type_id','first_method_uid'}and all(type(v)is int and 0<=v<2**32 for v in s.values())for s in slots),'Exact numeric slot allocation required')
    require([s['type_id']for s in slots]==list(range(base['type_capacity'],base['type_capacity']+len(slots))),'Fresh runtime TypeIDs must append without rewriting old array IDs')
    method_count=len(derived.methods);require(method_count>0,'At least one actual method required')
    first=slots[0]['first_method_uid'];require(first>=base['method_capacity'],'New MethodUIDs must not overwrite original namespace')
    require([s['first_method_uid']for s in slots]==[first+i*method_count for i in range(len(slots))],'Explicit method ranges must be disjoint and contiguous')
    owner,access,rows=reflection_api.original_methods(class_file);_,annotations=frame_api.original_methods(class_file)
    require((owner,access,len(rows))==(derived.name,derived.access,len(derived.methods)),'Independent Classfile readers disagree')
    require(isinstance(type_ids,dict)and all(type(v)is int and 0<=v<base['type_descriptor_prefix_capacity']for v in type_ids.values()),'Existing signature type namespace only; no hidden type erasure')
    def typ(desc):
        require(desc in type_ids,'Unprovided descriptor type: '+desc);return type_ids[desc]
    parent=typ('L'+derived.parent+';');members=[];class_rows=[];normal_rows=[];target_rows=[]
    for slot,method in enumerate(derived.methods):
        require(method['name']!='<init>','Constructor admission is outside this static-member domain')
        require(method['access']&8 and not method['access']&0x500 and derived.code(method)is not None,'Every emitted member must have real static nonnative Code')
        require('Ljdk/internal/reflect/CallerSensitive;'not in annotations[slot]['annotations'],'Derived CallerSensitive admission is unsupported')
        if method['name']=='<clinit>':require(method['descriptor']=='()V','Original class initializer descriptor differs')
        require(method['access']&~0x1dff==0,'Unsupported original method modifiers')
        args,result=reflection_api.descriptor_types(method['descriptor']);params=[typ(d)for d in args];ret=typ(result)
        code=derived.code(method)['bytes'];rawrow=rows[slot]
        member=dict(declared_slot=slot,name=method['name'],descriptor=method['descriptor'],access=method['access'],parameters=params,return_type=ret,
            Code_SHA256=hashlib.sha256(code).hexdigest(),annotations=annotations[slot]['annotations'],
            raw_reflection_attributes={k:rawrow[k]for k in('signature','annotations','parameter_annotations','annotation_default','type_annotations','method_parameters')})
        members.append(member)
    ordinary=[m for m in members if m['name']!='<clinit>'];require(ordinary,'At least one real normal static method required')
    for definition in slots:
        cid=definition['type_id'];record=list(base['host_ClassRows64']);record[0]=parent;record[1]=derived.access
        record[4]=proof['host']['nest_host_type_id']if named else cid;record[5]=1;record[6]=record[7]=0
        class_rows.append(dict(type_id=cid,ClassRows64=record,first_method_uid=definition['first_method_uid'],declared_method_count=method_count))
        for member in ordinary:
            rawrow=rows[member['declared_slot']];ordinal=base['normal_method_rows']+len(normal_rows);uid=definition['first_method_uid']+member['declared_slot']
            normal_rows.append(dict(ordinal=ordinal,owner=cid,slot=member['declared_slot'],modifiers=member['access'],name=member['name'],
                parameters=member['parameters'],return_type=member['return_type'],exceptions=[typ('L'+n+';')for n in rawrow['exceptions']],unavailable=False,
                **{k:rawrow[k]for k in('signature','annotations','parameter_annotations','annotation_default','type_annotations')}))
            target_rows.append(dict(UID=uid,holder=cid,modifiers=member['access'],state=1,entry='boom_m'+str(uid),pending=None))
    result=dict(schema='derived_static_member_catalogue_append_v1',Class_SHA256=hashlib.sha256(class_file).hexdigest(),class_name=derived.name,
        host_Class_SHA256=host_Class_SHA256,host_name=host.name,definition_flags=definition_flags,baseline=base,slots=copy.deepcopy(slots),members=members,
        ClassRows64=class_rows,NMTH_rows=normal_rows,MHCT_rows=target_rows,new_type_capacity=base['type_capacity']+len(slots),
        new_class_capacity=base['type_capacity']+len(slots),new_method_capacity=slots[-1]['first_method_uid']+method_count,
        original_type_descriptor_prefix_capacity_unchanged=base['type_descriptor_prefix_capacity'],caller_sensitive=0,
        class_holes_unsupported=True,method_fact_holes_zero=True,clinit_excluded_from_NMTH_and_MHCT=True,
        required_new_compiled_raw_entries=[r['entry']for r in target_rows],new_ordinary_UIDs_are_real_Classfile_members=True,
        raw_CP_annotation_bytes_preserved=True,new_Code_compilation_or_runtime_admission=False,new_root_or_Java_Code_emitted=False)
    if named:
        result.update(definition_source=copy.deepcopy(definition_source),raw_class_name=derived.name,defined_name=proof['requested_binary_name'],
            effective_nest_host=proof['host']['nest_host_type_id'],lookup_loader=proof['host']['loader'],lookup_module=proof['host']['module'],
            module_authority='canonical JCLS lookup/capture; ClassRows64 carries loader/package, not module',
            zero_fields_NoWork=True,original_namespace_arrays_and_flags10_domain_unchanged=True)
    return result


def project_named(class_file,host_class_file,*,definition_source,**arguments):
    """Project the exact named BindCaller template into its real host domain.

    Raw Classfile naming stays independent from the runtime defined name.
    NESTMATE uses the original host's effective nest; package/loader metadata is
    copied from its actual ClassRows64 row. Exact array types are never erased.
    """
    require(definition_source is not None,'Explicit source-bound named definition required')
    return project(class_file,host_class_file,definition_source=definition_source,**arguments)


def project_captured(class_file,host_class_file,*,definition_source,host_class_id,host_Class_SHA256,
                     slots,type_ids,definition_flags,sources):
    """Append real captured constructor/SAM identities; keep ctor outside NMTH.

    The constructor's RTCN/CINV rows are projected by the runtime metadata API.
    This operation publishes source tables only, never symbolic REF8 success.
    """
    C=_module('derived_members_captured_source','derived-captured-lambda-source.py')
    N=_module('derived_members_captured_namespace','derived-class-namespace-source.py')
    proof=N.read(definition_source)
    proof,request,derived,frames,_=C.definition(proof['parent_build'],proof['capture'],definition_source)
    require(isinstance(class_file,bytes)and isinstance(host_class_file,bytes)and
            class_file==N.checked(proof['class_file']).read_bytes()and
            host_class_file==N.checked(proof['host']['class_file']).read_bytes()and
            hashlib.sha256(host_class_file).hexdigest()==host_Class_SHA256==proof['host']['source_sha256']and
            host_class_id==proof['host']['type_id']and definition_flags==7,'Exact captured members/host authority required')
    require(type_ids==proof['type_ids'],'Complete original captured signature type bindings required')
    b=inspect_sources(sources,host_class_id);host=proof['host'];r=b['host_ClassRows64']
    require(r[2]==host['loader']and r[4]==host['nest_host_type_id']and r[5]in(0,1),'Actual host loader/nest metadata differs')
    require(slots and all(set(s)=={'type_id','first_method_uid'}and all(type(v)is int and 0<=v<2**32 for v in s.values())for s in slots),
            'Exact numeric captured definition slots required')
    require([s['type_id']for s in slots]==list(range(b['type_capacity'],b['type_capacity']+len(slots)))and
            slots[0]['first_method_uid']>=b['method_capacity']and
            [s['first_method_uid']for s in slots]==[slots[0]['first_method_uid']+2*i for i in range(len(slots))],
            'Disjoint append-only captured Class/method IDs required')
    R=_module('derived_members_captured_reflection','normal-methods-source.py')
    owner,access,rawrows=R.original_methods(class_file);require((owner,access)==(derived.name,derived.access),'Independent captured member declarations differ')
    ia,ib,iface_text=_section(sources['MHRM'],'mhmm_interface_holders LABEL DWORD\n','ALIGN 8\nmhmm_class_method_ranges LABEL DWORD\n')
    require(all(re.fullmatch(r' DWORD \d+(?:,\d+)*',line)for line in iface_text.splitlines()),'Original interface-holder directory shape differs')
    ifaces=[int(v)for line in iface_text.splitlines()for v in line[7:].split(',')]
    header=_match(sources['MHRM'],r'^ DWORD ([0-9]+(?:,[0-9]+){15})\n QWORD OFFSET boom_class[0-9]+,OFFSET boom_t[0-9]+$')
    offsets=list(map(int,header[1].split(',')));require(offsets[12]==len(ifaces),'MHRM interface directory/count mismatch')
    members=[]
    for j,(m,frame,row)in enumerate(zip(derived.methods,frames,rawrows)):
        args,result=R.descriptor_types(m['descriptor']);require(set(args+[result])<=set(type_ids),'Unprovided captured signature')
        members.append(dict(declared_slot=j,name=m['name'],descriptor=m['descriptor'],access=m['access'],parameters=[type_ids[x]for x in args],
            return_type=type_ids[result],Code_SHA256=hashlib.sha256(derived.code(m)['bytes']).hexdigest(),annotations=frame['annotations'],
            raw_reflection_attributes={k:row[k]for k in('signature','annotations','parameter_annotations','annotation_default','type_annotations','method_parameters')}))
    classes=[];normal=[];targets=[]
    for s in slots:
        cid=s['type_id'];record=list(r);record[0]=type_ids['Ljava/lang/Object;'];record[1]=derived.access
        record[4]=host['nest_host_type_id'];record[5]=1;record[6]=len(ifaces);record[7]=1
        classes.append(dict(type_id=cid,ClassRows64=record,first_method_uid=s['first_method_uid'],declared_method_count=2))
        member=members[1];raw=rawrows[1];uid=s['first_method_uid']+1
        normal.append(dict(ordinal=b['normal_method_rows']+len(normal),owner=cid,slot=1,modifiers=member['access'],name=member['name'],
            parameters=member['parameters'],return_type=member['return_type'],exceptions=[type_ids['L'+x+';']for x in raw['exceptions']],unavailable=False,
            **{k:raw[k]for k in('signature','annotations','parameter_annotations','annotation_default','type_annotations')}))
        targets.append(dict(UID=uid,holder=cid,modifiers=member['access'],state=1,entry='boom_m'+str(uid),pending=None))
    return dict(schema='derived_captured_reference_member_append_v1',Class_SHA256=hashlib.sha256(class_file).hexdigest(),class_name=derived.name,
        host_Class_SHA256=host_Class_SHA256,host_name=host['name'],definition_flags=7,baseline=b,slots=copy.deepcopy(slots),members=members,
        ClassRows64=classes,NMTH_rows=normal,MHCT_rows=targets,new_type_capacity=b['type_capacity']+len(slots),
        new_class_capacity=b['type_capacity']+len(slots),new_method_capacity=slots[-1]['first_method_uid']+2,
        original_type_descriptor_prefix_capacity_unchanged=b['type_descriptor_prefix_capacity'],caller_sensitive=0,
        class_holes_unsupported=True,method_fact_holes_zero=True,clinit_excluded_from_NMTH_and_MHCT=True,
        constructors_excluded_from_NMTH_and_MHCT=True,symbolic_REF8_resolution_provided=False,
        required_new_compiled_raw_entries=[x['entry']for x in targets],new_ordinary_UIDs_are_real_Classfile_members=True,
        raw_CP_annotation_bytes_preserved=True,new_Code_compilation_or_runtime_admission=False,new_root_or_Java_Code_emitted=False,
        captured_interface_holders=[proof['interfaces'][0]['type_id']],original_interface_holder_count=len(ifaces),
        interface_header_span=[header.start(1),header.end(1)],interface_header_values=offsets,interface_directory_end=ib,
        definition_source=copy.deepcopy(definition_source),effective_nest_host=host['nest_host_type_id'],lookup_loader=host['loader'],lookup_module=host['module'])


def _normal_row(row):
    prefix='normal_method_'+str(row['ordinal'])+'_';ptr=lambda label,present:'OFFSET '+prefix+label if present else'0'
    name=row['name'].encode('utf-16-le','surrogatepass');sig=row['signature'].encode('utf-16-le','surrogatepass')if row['signature']is not None else None
    text=f" DWORD {row['owner']},{row['slot']},{row['modifiers']},{len(row['parameters'])}\n"
    text+=' QWORD '+ptr('params',row['parameters'])+','+ptr('exceptions',row['exceptions'])+'\n'
    text+=f" DWORD {len(row['exceptions'])},{int(row['unavailable'])}\n QWORD OFFSET {prefix}name\n DWORD {len(name)//2},{row['return_type']}\n"
    text+=' QWORD '+ptr('signature',sig is not None)+f"\n DWORD {len(sig or b'')//2},{int(sig is not None)}\n"
    payloads=dict(name=name,signature=sig)
    for key in('annotations','parameter_annotations','annotation_default','type_annotations'):
        value=bytes.fromhex(row[key])if row[key]is not None else None;payloads[key]=value
        text+=' QWORD '+ptr(key,value is not None)+f"\n DWORD {len(value or b'')},{int(value is not None)}\n"
    text+=' QWORD 0\n';payload=''
    for key,label in(('parameters','params'),('exceptions','exceptions')):
        if row[key]:payload+=prefix+label+' DWORD '+','.join(map(str,row[key]))+'\n'
    for key,value in payloads.items():
        if value is None:continue
        payload+=prefix+key+' LABEL BYTE\n'
        payload+=''.join(' BYTE '+','.join(map(str,value[i:i+32]))+'\n'for i in range(0,len(value),32))if value else' BYTE 0\n'
    return text,payload


def _apply(text,edits):
    edits=sorted(edits,key=lambda r:r['at']);pieces=[];offset=0;delta=0;inverse=[];facts=[]
    for e in edits:
        at=e['at'];old=e['old'];new=e['new'];require(at>=offset and text[at:at+len(old)]==old,'Exact nonoverlapping source edit required')
        pieces.extend([text[offset:at],new]);offset=at+len(old)
        inverse.append((at+delta,old,new));delta+=len(new)-len(old)
        facts.append(dict(label=e['label'],old_offset=at,old_bytes=len(old),new_bytes=len(new),old_SHA256=_sha(old),new_SHA256=_sha(new)))
    pieces.append(text[offset:]);result=''.join(pieces);restored=result
    for at,old,new in reversed(inverse):require(restored[at:at+len(new)]==new,'Source inverse span differs');restored=restored[:at]+old+restored[at+len(new):]
    require(restored==text,'Complete original source inverse failed')
    return result,dict(verified=True,original_SHA256=_sha(text),new_SHA256=_sha(result),edits=facts,complete_source_inverse_equal=True)


def append_assemblies(model,sources):
    """Append tables, padding and exact raw attributes; never touch old Code."""
    b=inspect_sources(sources,model['baseline']['host_class_id']);require(b==model['baseline'],'Original catalogue identity/counts changed')
    out={};proof={};newtypes=model['new_type_capacity'];newmethods=model['new_method_capacity'];classes=model['ClassRows64']
    require(newtypes==b['type_capacity']+len(classes)==model['new_class_capacity'],'Exact appended Class capacity required')
    require([r['type_id']for r in classes]==list(range(b['type_capacity'],newtypes)),'Definition Class rows must be contiguous')
    require(newmethods>b['method_capacity']and all(r['UID']<newmethods and r['holder']in range(b['type_capacity'],newtypes)and
        r['state']==1 and r['entry']=='boom_m'+str(r['UID'])and r['pending']is None for r in model['MHCT_rows']),'Only declared real raw-entry dependencies allowed')
    require([r['UID']for r in model['MHCT_rows']]==sorted({r['UID']for r in model['MHCT_rows']}),'New raw targets must have unique sorted UIDs')
    def change(edits,text,old,new,label):
        require(text.count(old)==1,'Unique exact header span required: '+label);edits.append(dict(at=text.index(old),old=old,new=new,label=label))
    n=sources['NMTH'];edits=[];newrowtext=[];newpayload=[]
    for row in model['NMTH_rows']:
        r,p=_normal_row(row);newrowtext.append(r);newpayload.append(p)
    change(edits,n,f"boom_normal_method_pool DWORD 04E4D5448h,1,{b['type_capacity']},{b['normal_method_rows']}\n",
        f"boom_normal_method_pool DWORD 04E4D5448h,1,{newtypes},{b['normal_method_rows']+len(model['NMTH_rows'])}\n",'NMTH type/row counts')
    counts=len(model['NMTH_rows'])//len(classes);ranges=''.join(f" DWORD {b['normal_method_rows']+i*counts},{counts},1,0\n"for i in range(len(classes)))
    edits.append(dict(at=b['spans']['NMTH_ranges'][1],old='',new=ranges,label='append Range16'))
    edits.append(dict(at=b['spans']['NMTH_rows'][1],old='',new=''.join(newrowtext),label='append Row144'))
    payload_end=n.find('\n.code\n',b['spans']['NMTH_rows'][1]);require(payload_end>=0,'Original NMTH code boundary required')
    edits.append(dict(at=payload_end+1,old='',new=''.join(newpayload),label='append reflection names/types/raw attributes'))
    out['NMTH'],proof['NMTH']=_apply(n,edits)
    h=sources['MHRM'];edits=[]
    change(edits,h,f" DWORD {b['method_capacity']},{b['RMN_type']},{b['class_capacity']},0\n QWORD OFFSET boom_normal_method_pool\n",
        f" DWORD {newmethods},{b['RMN_type']},{newtypes},0\n QWORD OFFSET boom_normal_method_pool\n",'MHRP method/Class caps')
    change(edits,h,f" DWORD {b['class_capacity']},{b['method_capacity']}\n QWORD OFFSET mhmm_namespace_types\n",
        f" DWORD {newtypes},{newmethods}\n QWORD OFFSET mhmm_namespace_types\n",'MHRM Class/method caps; type prefix unchanged')
    padding=newtypes-b['class_capacity']-len(classes);require(padding>=0,'Class namespace cannot shrink')
    records=[' DWORD 0,0,0,0,0,0,0,0\n QWORD 0\n DWORD 0,0,0,0\n QWORD 0\n'*padding]
    for row in classes:
        r=row['ClassRows64'];records.append(' DWORD '+','.join(map(str,r[:8]))+'\n QWORD 0\n DWORD '+','.join(map(str,r[8:]))+'\n QWORD 0\n')
    edits.append(dict(at=b['spans']['MHRM_classes'][1],old='',new=''.join(records),label='unsupported Class holes then new host-package ClassRows64'))
    if 'captured_interface_holders'in model:
        first,last=model['interface_header_span'];before=','.join(map(str,model['interface_header_values']))
        require(h[first:last]==before,'Original interface count header differs')
        offsets=list(model['interface_header_values']);require(offsets[12]==model['original_interface_holder_count'],'Original interface capacity differs')
        offsets[12]+=len(model['captured_interface_holders'])
        edits.append(dict(at=first,old=before,new=','.join(map(str,offsets)),label='Real captured interface-holder count'))
        edits.append(dict(at=model['interface_directory_end'],old='',new=' DWORD '+','.join(map(str,model['captured_interface_holders']))+'\n',
                          label='Append original captured functional-interface identity'))
    ranges=' DWORD 0,0\n'*padding+''.join(f" DWORD {r['first_method_uid']},{r['declared_method_count']}\n"for r in classes)
    edits.append(dict(at=b['spans']['MHRM_ranges'][1],old='',new=ranges,label='ClassMethodRange8 holes then declared slots'))
    gap=newmethods-b['method_capacity'];facts=''.join(' BYTE '+','.join('0'for _ in range(min(32,gap-i)))+'\n'for i in range(0,gap,32))
    edits.append(dict(at=b['spans']['MHRM_facts'][1],old='',new=facts,label='zero holes and non-CallerSensitive member facts'))
    out['MHRM'],proof['MHRM']=_apply(h,edits)
    c=sources['MHCT'];edits=[];count=len(model['MHCT_rows'])
    change(edits,c,f"boom_mhn_call_target_pool DWORD 05443484Dh,1,128,{b['MHCT_rows']}\n",f"boom_mhn_call_target_pool DWORD 05443484Dh,1,128,{b['MHCT_rows']+count}\n",'MHCT sorted row count')
    change(edits,c,f" DWORD {b['method_capacity']},{b['class_capacity']},32,144,{b['MHCT_ready']},{b['MHCT_pending']},{b['MHCT_gap']},0\n",
        f" DWORD {newmethods},{newtypes},32,144,{b['MHCT_ready']+count},{b['MHCT_pending']},{b['MHCT_gap']},0\n",'MHCT caps and real-entry count')
    imports=''.join('EXTERN '+r['entry']+':PROC\n'for r in model['MHCT_rows']);at=len('option casemap:none\n');require(c.startswith('option casemap:none\n'),'Known MASM header required')
    require(all('EXTERN '+r['entry']+':'not in c for r in model['MHCT_rows']),'New raw entry already declared')
    edits.append(dict(at=at,old='',new=imports,label='explicit new compiler-provided raw entry dependencies'))
    require(c.endswith('END\n'),'Complete original MHCT source required')
    rows=''.join(f" DWORD {r['UID']},{r['holder']},{r['modifiers']},1\n QWORD OFFSET {r['entry']},0\n"for r in model['MHCT_rows'])
    edits.append(dict(at=len(c)-4,old='',new=rows,label='append sorted real static raw-entry Row32; no clinit'))
    out['MHCT'],proof['MHCT']=_apply(c,edits)
    for key in('NMTH','MHRM'):
        old=sources[key];a=old.find('\n.code\n');require(a>=0 and out[key].endswith(old[a:]),'All original executable source must remain exact')
        proof[key]['entire_original_code_suffix_byte_equal']=True
    proof.update(verified=True,old_arrays_are_exact_prefixes=True,old_numeric_IDs_unchanged=True,source_only=True,
        MHRM_type_descriptor_prefix_unchanged=b['type_descriptor_prefix_capacity'],no_New_Code_or_root_bank_emitted=True)
    return out,proof
