"""Project complete ordinary generated-Class reflection/member declarations.

Consumes one immutable reserved namespace and the current complete catalogue
sources. Runtime name/package inputs must be qualified against the same JCLS
and original Class directory by the caller. This emits source metadata, not
definition authorization or evidence that any Java target has executed.
"""
import copy
import importlib.util
from pathlib import Path
import re


def load(name):
    spec=importlib.util.spec_from_file_location('named_members_'+name,Path(__file__).with_name(name+'.py'))
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value

M=load('derived-class-members-source')
N=load('named-generated-class-namespace-source')
R=load('normal-methods-source')
need=N.need


def class_rows(source,capacity):
    _,_,body=M._section(source,'mhmm_classes LABEL BYTE\n','ALIGN 4\nmhmm_interface_holders LABEL DWORD\n')
    lines=body.splitlines();need(len(lines)==capacity*4,'Complete current ClassRows64 required')
    result=[]
    for at in range(0,len(lines),4):
        first=re.fullmatch(r' DWORD (-?\d+(?:,-?\d+){7})',lines[at])
        second=re.fullmatch(r' DWORD (-?\d+(?:,-?\d+){3})',lines[at+2])
        need(first is not None and second is not None and lines[at+1]==lines[at+3]==' QWORD 0',
             'Exact ordinary ClassRows64 shape required')
        result.append(list(map(int,first[1].split(',')))+list(map(int,second[1].split(','))))
    return result


def package_identity(record,rows,current_names):
    need(isinstance(current_names,list)and len(current_names)==len(rows),'Complete current JCLS name/loader domain required')
    target=(record['class_mirror']['loader'],record['raw_class_name'].rpartition('/')[0]);known={};unavailable=set()
    for cid,entry in enumerate(current_names):
        if entry is None:continue
        need(set(entry)=={'loader','name'}and type(entry['loader'])is int and isinstance(entry['name'],str),
             'Explicit original/runtime loader and binary name required')
        package=entry['name'].rpartition('/')[0];key=(entry['loader'],package);row=rows[cid]
        if row[2]!=entry['loader']or row[8]!=len(package.encode('utf-16-le','surrogatepass'))//2:
            need(row[9]==0,'Available Class package metadata differs from current name')
            unavailable.add(key);continue
        need(key not in known or known[key]==row[3],'One current package identity per loader/name required')
        known[key]=row[3]
    need(target in known or target not in unavailable,'Existing unavailable package needs independent package admission')
    package=known.get(target,max((r[3]for r in rows),default=-1)+1)
    need(0<=package<2**32,'Package identity exceeds native namespace')
    return dict(loader=target[0],name=target[1],id=package,new_package=target not in known)


def project(namespace,type_ids,current_names,sources):
    N.occupancy(namespace);record,=namespace['named_additions'];typ=record['type_id']
    need(record['definition_profile']==N.PROFILE and not record['hidden']and record['access_domain_alias']==typ,
         'Complete ordinary named-Class reservation required')
    blob=N.A.checked(record['class_file']).read_bytes();raw=N.I.Source(blob)
    owner,access,reflection=R.original_methods(blob);frame_owner,frames=N.F.original_methods(blob)
    need(owner==frame_owner==raw.name==record['raw_class_name']and access==raw.access and
         len(raw.methods)==len(record['methods'])==len(reflection)==len(frames)and
         not any(name in {'NestHost','NestMembers','EnclosingMethod','InnerClasses'}for name,_ in raw.attrs),
         'Complete independently decoded ordinary declaration without invented lexical/nest attributes required')
    baseline=M.inspect_sources(sources,record['class_mirror']['superclass'])
    need((baseline['type_capacity'],baseline['class_capacity'],baseline['method_capacity'])==
         (namespace['old_type_capacity'],namespace['old_type_capacity'],namespace['old_method_capacity'])and
         typ==baseline['type_capacity']and [m['id']for m in record['methods']]==list(range(baseline['method_capacity'],namespace['method_capacity'])),
         'Exact complete current member namespace tail required')
    need(isinstance(type_ids,dict)and all(type(v)is int and 0<=v<baseline['type_descriptor_prefix_capacity']for v in type_ids.values()),
         'Every signature type needs an exact retained type identity')
    def type_id(desc):
        need(desc in type_ids,'Unprovided exact member signature type: '+desc);return type_ids[desc]
    a,b,iface_text=M._section(sources['MHRM'],'mhmm_interface_holders LABEL DWORD\n','ALIGN 8\nmhmm_class_method_ranges LABEL DWORD\n')
    holders=[int(value)for line in iface_text.splitlines()for value in line[7:].split(',')]
    header=M._match(sources['MHRM'],r'^ DWORD ([0-9]+(?:,[0-9]+){15})\n QWORD OFFSET boom_class[0-9]+,OFFSET boom_t[0-9]+$')
    offsets=list(map(int,header[1].split(',')));need(offsets[12]==len(holders),'Current interface-holder count differs')
    # The reserved ancestry includes every inherited interface. MHRM stores
    # transitive interfaces; ordinary superclass IDs are excluded by raw source.
    parent_rows=class_rows(sources['MHRM'],baseline['class_capacity'])
    expected_interfaces=set()
    for cid in record['type']['ancestors']:
        need(cid<len(parent_rows),'New hierarchy must use retained original classes')
        if parent_rows[cid][1]&0x200:expected_interfaces.add(cid)
    interfaces=[]
    def append_interface(cid):
        if cid not in interfaces:interfaces.append(cid)
    def inherited_interfaces(cid):
        row=parent_rows[cid];first,count=row[6:8]
        need(row[9]==1 and 0<=first<=first+count<=len(holders),'Available original interface closure required')
        for inherited in holders[first:first+count]:append_interface(inherited)
    for name in raw.interfaces:
        cid=type_id('L'+name+';');need(cid in expected_interfaces,'Exact original direct interface required')
        append_interface(cid);inherited_interfaces(cid)
    inherited_interfaces(record['class_mirror']['superclass'])
    need(set(interfaces)==expected_interfaces,'Declaration-ordered interface closure must equal original ancestry')
    package=package_identity(record,parent_rows,current_names)
    row=[record['class_mirror']['superclass'],raw.access,record['class_mirror']['loader'],package['id'],typ,1,
         len(holders),len(interfaces),len(package['name'].encode('utf-16-le','surrogatepass'))//2,1,0,0]
    members=[];normal=[];targets=[];constructors=[]
    for ordinal,(method,declared,attrs,frame)in enumerate(zip(raw.methods,record['methods'],reflection,frames)):
        code=raw.code(method);uid=declared['id']
        need(all(method[key]==declared[key]==attrs[key]==frame[key]for key in('name','descriptor','access'))and
             declared['ordinal']==ordinal and code is not None and declared['code_sha256']==N.hashlib.sha256(code['bytes']).hexdigest()and
             declared['frame_flags']==N.F.flags(raw.name,frame,True,False,False),
             'Every original member, Code and visible Frame binding required')
        need(not declared['frame_flags']&8,'CallerSensitive append needs nonzero MHRM fact projection')
        params,result=R.descriptor_types(method['descriptor']);parameters=[type_id(d)for d in params]
        returns=type_id(result);exceptions=[type_id('L'+name+';')for name in attrs['exceptions']]
        member=dict(declared_slot=ordinal,method_uid=uid,name=method['name'],descriptor=method['descriptor'],
            access=method['access'],parameters=parameters,return_type=returns,exceptions=exceptions,
            Code_SHA256=declared['code_sha256'],annotations=frame['annotations'],
            raw_reflection_attributes={k:attrs[k]for k in('signature','annotations','parameter_annotations','annotation_default','type_annotations','method_parameters')})
        members.append(member)
        if method['name']=='<clinit>':continue
        if method['name']=='<init>':constructors.append(member);continue
        normal.append(dict(ordinal=baseline['normal_method_rows']+len(normal),owner=typ,slot=ordinal,modifiers=method['access']&0x1dff,
            name=method['name'],parameters=parameters,return_type=returns,exceptions=exceptions,unavailable=False,
            **{k:attrs[k]for k in('signature','annotations','parameter_annotations','annotation_default','type_annotations')}))
        targets.append(dict(UID=uid,holder=typ,modifiers=method['access']&0x1dff,state=1,entry=f'boom_m{uid}',pending=None))
    need(normal,'Ordinary member declaration required')
    return dict(schema='ordinary_named_member_catalogue_append_v1',Class_SHA256=record['source_sha256'],class_name=raw.name,
        baseline=baseline,slots=[dict(type_id=typ,first_method_uid=record['methods'][0]['id'])],members=members,
        ClassRows64=[dict(type_id=typ,ClassRows64=row,first_method_uid=record['methods'][0]['id'],declared_method_count=len(members))],
        NMTH_rows=normal,MHCT_rows=targets,constructors=constructors,new_type_capacity=namespace['type_capacity'],
        new_class_capacity=namespace['type_capacity'],new_method_capacity=namespace['method_capacity'],
        captured_interface_holders=interfaces,original_interface_holder_count=len(holders),
        interface_header_span=[header.start(1),header.end(1)],interface_header_values=offsets,interface_directory_end=b,
        package_identity=package,lookup_loader=record['class_mirror']['loader'],lookup_module=record['class_mirror']['module'],
        effective_nest_host=typ,caller_sensitive=0,constructors_excluded_from_NMTH_and_MHCT=True,
        clinit_excluded_from_NMTH_and_MHCT=True,required_new_compiled_raw_entries=[t['entry']for t in targets],
        original_type_descriptor_prefix_capacity_unchanged=baseline['type_descriptor_prefix_capacity'],
        namespace_installed=False,Class_defined=False,new_Code_compilation_or_runtime_admission=False)


def append_assemblies(model,sources):
    need(model['schema']=='ordinary_named_member_catalogue_append_v1'and model['caller_sensitive']==0,
         'Qualified ordinary member model required')
    return M.append_assemblies(model,sources)
