"""Source-owned Object/default-interface selection for generated ordinary Classes.

Only the new receiver rows change. Original tables, constraints and thunks are
preserved. A maximal default comes from verified original Class declarations
and the locked original type hierarchy; no ancestor body is guessed. Ambiguous
or abstract-only selections are deferred. This is build tooling, not runtime.
"""
from pathlib import Path
import hashlib,importlib.util,json,types,zipfile

ROOT=Path(__file__).resolve().parents[1]
def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
I=load('inherited_dispatch_original_index','normal-lambda-indexed-dispatch-source.py')
A=load('inherited_dispatch_original_IO','original-source-delta.py')
H=load('inherited_dispatch_Source_inverses','normal-lambda-initializer-source.py')
FRAMES=load('inherited_dispatch_annotation_reader','verify-batch-frames.py')
FUNCTION=load('inherited_function_declarations','normal-lambda-function-declarations.py')
require=I.B.require


def choose(object_id,ancestors,signature,declarations,type_rows):
    """Apply superclass precedence, then unique concrete maximal interface method."""
    eligible=[row for row in declarations.values()if(row['name'],row['descriptor'])==signature and not row['access']&(8|2)]
    objects=[row for row in eligible if row['holder']==object_id];require(len(objects)<=1,'Unique original Object declaration required')
    if objects:
        require(not objects[0]['access']&0x400,'Original Object method must be concrete')
        return objects[0],dict(kind='original-Object-superclass',candidates=[objects[0]['UID']],maximal=[objects[0]['UID']])
    candidates=[row for row in eligible if row['holder']in ancestors and row['holder']!=object_id and type_rows[row['holder']]['kind']==2]
    maximal=[row for row in candidates if not any(row['holder']!=other['holder']and row['holder']in type_rows[other['holder']]['ancestors']for other in candidates)]
    concrete=[row for row in maximal if not row['access']&0x400]
    require(len(concrete)==1,'No unique concrete maximally-specific original default; error contract needs separate qualification')
    require(not concrete[0]['access']&0x100,'Native interface default is outside this original Java domain')
    return concrete[0],dict(kind='original-maximally-specific-interface',candidates=sorted(row['UID']for row in candidates),maximal=sorted(row['UID']for row in maximal))


def _check_inherited_equals(record, declaration, target, originals, selected):
    """Verify the exact abstract redeclaration before inheriting Object.equals."""
    plan = record['contract']
    iface, obj = plan['interface'], record['object_constructor']
    if iface['name'] == FUNCTION.FUNCTION:
        FUNCTION.check_object(require, plan, obj)
        members = plan['function_declarations']
    else:
        members = plan.get('comparator_declarations')
        require(isinstance(members, dict) and iface['name'] == 'java/util/Comparator'
                and (plan['sam_name'], plan['sam_descriptor']) == ('compare', '(Ljava/lang/Object;Ljava/lang/Object;)I'),
                'Expected an original Comparator declaration')
    require(declaration['holder'] == iface['class_id'] and target['holder'] == obj['class_id']
            and selected is not None, 'Expected a selected Object.equals implementation')
    for key, row, owner, digest, flags in (
            ('equals', declaration, iface['name'], iface['source_sha256'], 0x401),
            ('inherited', target, 'java/lang/Object', obj['class_sha256'], 1)):
        original = originals.get(row['UID'])
        member = members.get(key)
        require(original and isinstance(member, dict)
                and (row['name'], row['descriptor'], row['access']) == ('equals', '(Ljava/lang/Object;)Z', flags)
                and (original['holder'], original['name'], original['descriptor'], original['access'])
                == (row['holder'], row['name'], row['descriptor'], flags),
                'Different interface or Object.equals declaration')
        origin = original['original_Class_origin']
        require((owner == FUNCTION.FUNCTION or (origin['loader'] == 'bootstrap' and origin['source_id'] == 'jdk:java.base'))
                and not origin.get('transformed') and not origin.get('generated')
                and origin['sha256'] == digest and origin['binary_name'] == owner.replace('/', '.')
                and bool(original['Code_SHA256']) == (key == 'inherited')
                and member == dict(method=row['UID'], class_id=row['holder'], owner=owner, name='equals',
                                   descriptor=row['descriptor'], access=flags, loader=origin['loader'],
                                   source_id=origin['source_id'], class_sha256=digest, code_sha256=original['Code_SHA256']),
                'Different interface or Object.equals origin')


class Resolution:
    def __init__(self,proof,type_index,selection):
        self.proof=proof;self.selection=selection;self.type_index=type_index;self.inputs=[type_index];self.types={};self.methods={};self.raw={};self.cases=[]
        with zipfile.ZipFile(A.checked(type_index))as archive:
            self.types={row['id']:row for line in archive.open('types.jsonl')if(row:=json.loads(line))}
        for cls in proof['original_classes']:
            blob=A.checked(cls['class_file']).read_bytes();self.inputs.append(cls['class_file']);raw=I.B.V.I.Source(blob);first,count=cls['current_method_UID_range'];row=self.types[cls['type_id']]
            require(raw.name==cls['name']==row['name']and row['defining_loader']==cls['origin']['loader']and len(raw.methods)==count,
                'Exact original declaration/Class/type/loader identity required')
            owner,frames=FRAMES.original_methods(blob);require(owner==raw.name and len(frames)==count,'Original annotation inventory required')
            self.raw[cls['type_id']]=raw
            for ordinal,(method,frame)in enumerate(zip(raw.methods,frames)):
                code=raw.code(method);uid=first+ordinal;require((method['name'],method['descriptor'],method['access'])==(frame['name'],frame['descriptor'],frame['access']),'Original annotation/method identity')
                self.methods[uid]=dict(UID=uid,holder=cls['type_id'],name=method['name'],descriptor=method['descriptor'],access=method['access'],original_Class=cls['class_file'],original_Class_origin=cls['origin'],Code_SHA256=hashlib.sha256(code['bytes']).hexdigest()if code else None,annotations=sorted(frame['annotations']))
        require(all(row['holder']in self.types for row in self.methods.values()),'Complete locked original type rows')

    def _check_abstract(self, record, declaration, target, selected):
        _check_inherited_equals(record, declaration, target, self.methods, selected)

    def target(self,g,decl,declarations):
        signature=(decl['name'],decl['descriptor']);ancestors=g['type']['ancestors'];interface=g['contract']['interface']['class_id'];obj=g['object_constructor']['class_id']
        require(ancestors==sorted({obj,interface}|set(self.types[interface]['ancestors'])),'Exact canonical original interface ancestors required')
        require(decl['holder']in ancestors,'Original resolved declaration must be an ancestor')
        # Recheck the old projector's declarations against the independent Class reader.
        for uid,row in declarations.items():
            if (row['name'],row['descriptor'])!=signature:continue
            original=self.methods.get(uid);require(original is not None and all(row[key]==original[key]for key in('UID','holder','name','descriptor','access')),'Projector and original Class declaration differ')
        target,selection=choose(g['object_constructor']['class_id'],ancestors,signature,self.methods,self.types)
        require('Ljdk/internal/reflect/CallerSensitive;'not in target['annotations']and 'Ljava/lang/invoke/MethodHandle$PolymorphicSignature;'not in target['annotations'],
            'Special caller or polymorphic inherited dispatch needs separate semantics')
        if selection['kind']=='original-maximally-specific-interface':require(target['Code_SHA256'],'Actual concrete default Code required')
        selected=self.selection['selected_methods'].get(str(target['UID']))
        if decl['access'] & 0x400:
            self._check_abstract(g, decl, target, selected)
        if selected is not None:
            require(selected==dict(class_id=target['holder'],name=target['name'],descriptor=target['descriptor'],code_sha256=target['Code_SHA256'],source_sha256=target['original_Class_origin']['sha256']),
                'Selected original inherited method Code/source differs')
        self.cases.append(dict(type_id=g['type_id'],host=g['contract']['host']['class_id'],CP=g['contract']['constant'],resolved_UID=decl['UID'],selected_target=target,selection=selection,original_Code_selected=selected is not None,
            entry='boom_m'+str(target['UID']),normal_entry_not_body=True,owner_initialization_requested=False,Source_only=True))
        return target['UID']


_guard="""require(decl['holder']in(g['object_constructor']['class_id'],g['contract']['interface']['class_id']),
                    'Inherited non-SAM default requires an explicit resolution extension')
                target=decl['UID']"""
_resolution = [
    ("elif not decl['access']&(8|2|0x400):",
     "elif not decl['access']&(8|2|0x400) or (decl['access']==0x401 and "
     "('comparator_declarations' in g['contract'] or 'function_declarations' in g['contract'])):"),
    (_guard, 'target=RESOLVER.target(g,decl,declarations)'),
]
_expanded,RESOLUTION_INVERSE=H.project(I.B.append_dispatch_rows,_resolution,{})
_indexed,INDEX_INVERSE=H.project(I.B.append_dispatch_rows,[(row['before'],row['after'])for row in I.SOURCE_INVERSE['edits']]+_resolution,dict(header_index=I.header_index))


def append_dispatch_rows(edit,records,declarations,tables,proof,resolver):
    require(resolver.proof is proof,'Exact current original Class proof required')
    fn=types.FunctionType(_indexed.__code__,dict(_indexed.__globals__,RESOLVER=resolver),_indexed.__name__,_indexed.__defaults__)
    return fn(edit,records,declarations,tables,proof)
