"""Independently replay public handle tables from original Classes and a full ledger.

The Rust producer uses the compiler hierarchy selector. This reader checks the
same emitted decisions from raw Class declarations, original layout eligibility,
and every retained/generated receiver. It supplies no Java implementation.
"""
from pathlib import Path
import hashlib,importlib.util,json

ROOT=Path(__file__).resolve().parents[1]
def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
A=load('handle_dispatch_original_pins','original-source-delta.py')
C=load('handle_dispatch_original_Class','normal-lambda-source.py')
require=C.require


def render(tables):
    imports={'boom_batch_virtual_invoke'}
    for t in tables:
        imports.add('boom_t'+str(t['member']['class_id']))
        imports.update('boom_m'+str(r['target'])for r in t['rows']if r['target']is not None)
        if t['array_target']is not None:imports.add('boom_m'+str(t['array_target']))
    text='option casemap:none\n'+''.join('EXTERN '+name+(':PROC\n'if name=='boom_batch_virtual_invoke'else':BYTE\n')for name in sorted(imports))
    for t in tables:
        label=t['label'];rows=label+'_rows';constraints=label+'_constraints';ptr='0'if t['array_target']is None else'OFFSET boom_m'+str(t['array_target'])
        text+=f'.const\nALIGN 8\nPUBLIC {label}\n{label} DWORD 056445350h,1,{len(t["rows"])},0\n QWORD OFFSET {rows},{ptr}\n DWORD {t["array_error"]},0\n{rows} LABEL BYTE\n'
        for row in t['rows']:
            ptr='0'if row['target']is None else'OFFSET boom_m'+str(row['target']);text+=f' DWORD {row["receiver"]},{row["error"]}\n QWORD {ptr}\n'
        cid=t['member']['class_id'];call=t['invocation'];text+=f'{constraints} QWORD OFFSET boom_t{cid},OFFSET boom_t{cid}\n.code\nPUBLIC {call}\n{call} PROC\n lea r8,{label}\n lea r9,{constraints}\n jmp boom_batch_virtual_invoke\n{call} ENDP\n'
    return text+'END\n'


class Image:
    def __init__(self,sources,namespace_ref):
        self.sources=sources;self.namespace_ref=namespace_ref;self.namespace=json.loads(A.checked(namespace_ref).read_bytes());self.prefix=json.loads(A.checked(self.namespace['base_prefix']).read_bytes());self.inputs=[namespace_ref,self.namespace['base_prefix'],sources.summary['layouts']];self.classes={};self.methods={};self.extra={}
        records=self.prefix['generated']+self.namespace['all_slots']+self.namespace['all_normal_additions']
        loaders=sources.summary['class_literals']['loader_keys']
        seen_methods=set()
        for g in records:
            cid=g['type_id'];require(type(cid)is int and self.prefix['original_ranges']['types']<=cid<self.namespace['type_capacity']and cid not in self.extra,'Exact complete derived type range and uniqueness required')
            blob=A.checked(g['class_file']).read_bytes();self.inputs.append(g['class_file']);raw=C.I.Source(blob)
            loader=g['origin']['loader']if'origin'in g else loaders[g['class_mirror']['loader']]
            parent=sources.lookup(loader,raw.parent);require(parent is not None,'Original derived superclass must resolve')
            require(parent['id']==g.get('type',{}).get('parent_component',g['class_mirror']['superclass']),'Derived superclass authority differs')
            interfaces=[]
            for name in raw.interfaces:
                interface=sources.lookup(loader,name);require(interface is not None and interface['access']&0x200,'Original derived interface must resolve');interfaces.append(interface['id'])
            require(len(g['methods'])==len(raw.methods),'Derived declaration/UID inventory differs')
            ids=[m['id']for m in g['methods']];require(all(type(uid)is int and self.prefix['original_ranges']['methods']<=uid<self.namespace['method_capacity']and uid not in seen_methods for uid in ids)and len(ids)==len(set(ids)),'Exact unique derived method identities required');seen_methods.update(ids)
            self.extra[cid]=dict(name=raw.name,access=raw.access,parent=parent['id'],interfaces=interfaces,raw=raw,method_ids=ids,loader=loader)
        original=[]
        with A.checked(sources.summary['layouts']).open(encoding='utf8')as stream:
            for line in stream:
                row=json.loads(line)
                if row['candidate']is not None:
                    cid=row['class_id'];require(sources.classes[cid]['origin']['sha256']==row['source_sha256'],'Original candidate Class identity differs');original.append(cid)
        self.original_receivers=original;self.receivers=original+sorted(self.extra)
        require(all(a<b for a,b in zip(self.receivers,self.receivers[1:])),'Complete candidate receiver IDs must be ordered')

    def cls(self,cid):
        if cid in self.extra:return self.extra[cid]
        if cid not in self.classes:
            host=self.sources.classes[cid];raw=self.sources.raw(host);loader=host['origin']['loader'];parent=self.sources.lookup(loader,raw.parent)if raw.parent else None;interfaces=[]
            for name in raw.interfaces:
                resolved=self.sources.lookup(loader,name);require(resolved is not None,'Original interface hierarchy must resolve');interfaces.append(resolved['id'])
            require(not raw.parent or parent is not None,'Original superclass hierarchy must resolve')
            self.classes[cid]=dict(name=raw.name,access=raw.access,parent=parent['id']if parent else None,interfaces=interfaces,raw=raw,method_ids=host['method_ids'],loader=loader)
        return self.classes[cid]

    def ancestors(self,cid):
        if cid not in self.extra:return set(self.sources.types[cid]['ancestors'])|{cid}
        cls=self.extra[cid];return{cid}|self.ancestors(cls['parent'])|set().union(*(self.ancestors(i)for i in cls['interfaces']))

    def declaration(self,cid,signature):
        key=cid,signature
        if key not in self.methods:
            cls=self.cls(cid);matches=[dict(method,UID=uid,holder=cid)for uid,method in zip(cls['method_ids'],cls['raw'].methods)if(method['name'],method['descriptor'])==signature]
            require(len(matches)<=1,'Unique original/derived declaration signature required');self.methods[key]=matches[0]if matches else None
        return self.methods[key]

    def select(self,receiver,member):
        signature=member['name'],member['descriptor'];current=receiver;chosen=None;visited=set()
        while current is not None:
            require(current not in visited and len(visited)<256,'Acyclic concrete superclass chain required');visited.add(current);candidate=self.declaration(current,signature)
            if candidate and not candidate['access']&(8|2):chosen=candidate;break
            current=self.cls(current)['parent']
        if chosen is None:
            pending=[receiver];interfaces=set();visited=set()
            while pending:
                cid=pending.pop()
                if cid in visited:continue
                visited.add(cid);require(len(visited)<=4096,'Finite original interface hierarchy required');cls=self.cls(cid)
                interfaces.update(cls['interfaces']);pending.extend(cls['interfaces'])
                if not cls['access']&0x200 and cls['parent']is not None:pending.append(cls['parent'])
            candidates=[row for cid in sorted(interfaces)if(row:=self.declaration(cid,signature))and not row['access']&(8|2)]
            maximal=[row for row in candidates if not any(row['holder']!=other['holder']and row['holder']in self.ancestors(other['holder'])for other in candidates)]
            concrete=[row for row in maximal if not row['access']&0x400]
            if len(concrete)>1:return dict(receiver=receiver,target=None,error=13)
            chosen=concrete[0]if concrete else None
        if chosen is None or chosen['access']&0x400:return dict(receiver=receiver,target=None,error=14)
        if member['interface']and not chosen['access']&1:return dict(receiver=receiver,target=None,error=15)
        return dict(receiver=receiver,target=chosen['UID'],error=0)

    def table(self,member):
        cid=member['class_id'];host=self.sources.classes[cid];cls=self.cls(cid);raw=cls['raw'];require(bool(raw.access&0x200)==member['interface']and raw.access&1,'Original public class/interface identity required')
        declaration=self.declaration(cid,(member['name'],member['descriptor']));require(declaration is not None and declaration['UID']==member['uid']and declaration['access']==member['access']and declaration['access']&9==1,'Exact public instance declaration required')
        code=raw.code(declaration);digest=hashlib.sha256(code['bytes']).hexdigest()if code else None
        require(host['origin']['sha256']==member['class_sha256']and digest==member['code_sha256'],'Original Class/Code digest required')
        rows=[self.select(receiver,member)for receiver in self.receivers if cid in self.ancestors(receiver)]
        obj=self.sources.lookup('bootstrap','java/lang/Object')['id'];array=member['uid']if cid==obj and not declaration['access']&(8|0x400)else None
        label=f'boom_handle_vtable_{member["uid"]}_{int(member["interface"])}';call=f'boom_handle_invoke_{member["uid"]}_{int(member["interface"])}'
        return dict(member=member,label=label,rows=rows,array_target=array,array_error=0 if array is not None else 13,invocation=call)


def validate_tables(image,proof):
    require(proof['verified']and proof['schema']=='original_instance_handle_dispatch_source_v1'and proof['namespace']==image.namespace_ref and proof['Source_only']and proof['complete_receiver_inventory']and not proof['receiver_pruning']and not proof['owner_initialization_requested']and not proof['original_target_execution_proven'],'Explicit Source-only complete handle table proof required')
    tables=proof['tables'];require(tables and len({(t['member']['uid'],t['member']['interface'])for t in tables})==len(tables),'Unique nonempty original handle declarations required')
    require(tables==[image.table(t['member'])for t in tables],'Independent full Class-based dispatch selection differs')
    require(A.checked(proof['assembly']).read_bytes()==render(tables).encode(),'Complete dispatch data and invocation envelope Source differs')
    require(proof['original_receiver_candidates']==len(image.original_receivers)and proof['derived_receiver_candidates']==len(image.extra),'Complete original and derived candidate counts differ')
    targets=sorted({row['target']for t in tables for row in t['rows']if row['target']is not None}|{t['array_target']for t in tables if t['array_target']is not None});require(targets==proof['selected_target_UIDs'],'Every target must remain in the canonical source inventory')
    return targets


def qualify(sources,namespace_ref,proof_ref):
    proof=json.loads(A.checked(proof_ref).read_bytes());image=Image(sources,namespace_ref);targets=validate_tables(image,proof);tables=proof['tables']
    inputs=[proof_ref,proof['assembly'],proof['handle_contracts'],*image.inputs,*proof['inputs'],A.artifact(__file__)]
    for ref in inputs:A.checked(ref)
    return dict(verified=True,proof=proof_ref,namespace=namespace_ref,tables=tables,targets=targets,original_receivers=len(image.original_receivers),derived_receivers=len(image.extra),rows=sum(len(t['rows'])for t in tables),independent_Class_selection=True,provided_methods_added=0,game_execution_proven=False,inputs=inputs,full_game_ready=False)
