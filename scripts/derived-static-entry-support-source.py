"""Shared source checks for original static LF entry types and reference maps."""
import types

def validated_slots(validator,source,namespace,carrier,*,compilation_profile):
    ids=carrier['slots'][0]['call_sites'][0]['key_model']['canonical_type_ids']
    def descriptor(text,*,terminal_member=False,allow_int_result=False):
        parameters,result=source.C.P.signature(text);allowed=('Ljava/lang/Object;','I','J','F','D')
        source.require(parameters and len(parameters)<=32 and result in(('Ljava/lang/Object;','V','I')if allow_int_result else('Ljava/lang/Object;','V'))and
            (parameters[-1]=='Ljava/lang/invoke/MemberName;')==terminal_member and all(kind in allowed for kind in(parameters[:-1]if terminal_member else parameters)),
            'Exact static Object/I/J/F/D parameters and terminal control required')
        names={'Ljava/lang/Object;':'Object','I':'I','J':'J','F':'F','D':'D','Ljava/lang/invoke/MemberName;':'MemberName'}
        return[ids[names[kind]]for kind in parameters]
    bound=types.FunctionType(validator.__code__,dict(validator.__globals__,_dmh_descriptor=descriptor),validator.__name__,validator.__defaults__)
    bound.__kwdefaults__=validator.__kwdefaults__
    return bound(namespace,carrier,compilation_profile=compilation_profile)

def reference_maps(source,namespace,carrier):
    proof=source.N.read(namespace['definition_source']);program=proof['original_entry_program']
    for reserved,compiled in zip(namespace['slots'],carrier['slots']):
        descriptor=reserved['methods'][0]['descriptor'];parameters=source.entry_parameters(descriptor);shape=source.entry_shape(descriptor,program)
        rows=compiled['methods'][0]['reference_maps'];maps={row['pc']:row for row in rows};inputs=shape['input_reference_locals'];locals_=inputs+[shape['member_local']]
        expected={program[0]['pc']:(inputs,[]),program[1]['pc']:(inputs,[0]),program[2]['pc']:(inputs,[0])};operands=[]
        for index,instruction in enumerate(program[3:-3],1):
            expected[instruction['pc']]=(locals_,list(operands))
            if index==len(parameters)or parameters[index]=='Ljava/lang/Object;':operands.append(index-1)
        expected.update({shape['cast_PC']:(locals_,list(operands)),shape['static_PC']:(locals_,list(operands)),shape['return_PC']:(locals_,[])})
        source.require(len(maps)==len(rows)==len(program)and maps.keys()==expected.keys()and all((maps[pc]['local_slots'],maps[pc]['operand_values'])==value for pc,value in expected.items()),
            'Complete original PC roots required; neither half of category2 J/D locals nor scalar operands/results are references')

def canonical_types(source,sources,namespace,carrier):
    names={'Object':'java/lang/Object','MemberName':'java/lang/invoke/MemberName','I':'I','V':'V'}
    parameters=[source.entry_parameters(row['methods'][0]['descriptor'])for row in namespace['slots']]
    for kind in('J','F','D'):
        used=any(kind in row for row in parameters)
        provided=any(kind in row['call_sites'][0].get('key_model',{}).get('canonical_type_ids',{})for row in carrier['slots']if row.get('call_sites'))
        if used or provided:names[kind]=kind
    originals={name:sources.type_names['bootstrap',value]for name,value in names.items()}
    source.require(all(row['kind']==(1 if name in('Object','MemberName')else 0)for name,row in originals.items()),'Original reference and primitive type index required')
    expected={name:row['id']for name,row in originals.items()}
    for slot in carrier['slots']:
        source.require(isinstance(slot.get('call_sites'),list)and len(slot['call_sites'])==1 and isinstance(slot['call_sites'][0].get('key_model'),dict),'One original static key model required')
        ids=slot['call_sites'][0]['key_model'].get('canonical_type_ids',{})
        source.require(all(ids.get(name)==value for name,value in expected.items()),'Static key canonical types must match the independently pinned original type index')
