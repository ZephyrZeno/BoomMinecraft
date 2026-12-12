"""Append two verified LambdaForm families after the named Species layout."""
import importlib.util
from pathlib import Path


def load(name):
    spec = importlib.util.spec_from_file_location('lookup_metadata_'+name, Path(__file__).with_name(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


E = load('emit-lookup-hidden-batch')
B, S = E.B, E.B.STATIC
R = B.CAP.B.RUNTIME
NAMED = load('named-generated-class-runtime-source')
H, require = B.H, B.require
PROFILE = 'lookup-static-reference-and-spread'
OWNERS = ('java/lang/invoke/LambdaForm$DMH', 'java/lang/invoke/LambdaForm$MH')


def _reference_pair(methods):
    require(len(methods) == 2 and methods[0]['name'] == 'invokeStatic' and methods[0]['access'] == 8 and
            (methods[1]['name'], methods[1]['descriptor'], methods[1]['access']) == ('<clinit>', '()V', 8),
            'Exact static reference entry and ClassData initializer required')
    S.entry_parameters(methods[0]['descriptor'])


def _classes(io, sources, batch, groups):
    classes, flags = {}, []
    for index, group in enumerate(groups):
        ref = group['class_file']
        blob = io.checked(ref).read_bytes()
        raw = S.C.I.Source(blob)
        owner, frames = S.F.original_methods(blob)
        require(owner == raw.name == OWNERS[index] and len(raw.methods) == len(frames) == 2
                and group['definition_profile'] == B.FAMILIES[index][0].PROFILE
                and group['definition_source'] == batch['groups'][index]['definition_source'],
                'Each group must use its own actual Class, methods and VM annotations')
        if index == 0:
            _reference_pair(raw.methods)
        facts = R.FLAGS.original(blob)
        require(facts['name'] == owner, 'Each flag row must identify its own defining Class')
        flags.append(facts)
        classes[ref['digest']['sha256']] = (blob, raw, frames)
    require(len(classes) == len(flags) == len(OWNERS) and
            all({k: v for k, v in row.items() if k != 'name'} ==
                {k: v for k, v in flags[0].items() if k != 'name'} for row in flags),
            'A shared ClassFlags row requires identical flag facts for both original Classes')
    return classes, flags


def _producer():
    changes = [(edit['before'], edit['after'].replace("len(namespace['batch_groups'])", 'len(OWNERS)'))
               for edit in R.PRODUCER_SOURCE_INVERSE['edits']]
    changes += [
        ("owner==raw.name=='java/lang/invoke/LambdaForm$MH'", 'owner==raw.name==OWNERS[0]'),
        ('F.F.flags(raw.name,frame,True,True,False)', 'F.F.flags(slot_raw.name,frame,True,True,False)'),
        ("need(record['type_id']==len(ranges)and not record['own_instance_fields'],",
         "if record['own_instance_fields']:\n"
         "                append_named_fields(rows,arena,ranges,record,N);continue\n"
         "            need(record['type_id']==len(ranges)and not record['own_instance_fields'],")]
    return H.project(R.BASE.project_units, changes,
                     dict(OWNERS=OWNERS, append_named_fields=NAMED.append_named_fields))


_PROJECT, PRODUCER_INVERSE = _producer()


def project_units(io, context, sources, batch_ref, *, progress=None):
    batch = io.read(batch_ref)
    groups = E.replay(io, context, sources, batch)
    namespace, old = io.read(batch['namespace']), context['namespace']
    classes, flags = _classes(io, sources, batch, groups)
    require(namespace['definition_profile'] == PROFILE and
            namespace['slots'] == groups[0]['slots']+groups[1]['slots'],
            'Exact ordered mixed namespace required')
    source = B.CAP.B.shadow(R.F, PROFILE=PROFILE)
    inverses = {}

    def producer_load(name):
        if name == 'derived-lambdaform-reference-typed-source':
            return source
        module = R.BASE.load(name)
        if name == 'derived-class-runtime-source':
            # Keep the old method-family checks closed. Only the qualified
            # reference family can select the extra branch.
            original = module._method_pair

            def pair(methods, injected, generic, virtual, static_init, static_key, static_reference):
                if static_reference:
                    require(not any((injected, generic, virtual, static_init, static_key)),
                            'Distinct static reference family required')
                    return _reference_pair(methods)
                return original(methods, injected, generic, virtual, static_init, static_key)

            shape, inverse = H.project(module._slot_shape,
                [("slot.get('definition_profile')=='lambdaform-dmh-static-key')",
                  "slot.get('definition_profile')=='lambdaform-dmh-static-key',"
                  "slot.get('definition_profile')==REFERENCE_PROFILE)")],
                dict(_method_pair=pair, REFERENCE_PROFILE=S.PROFILE))
            module._slot_shape = shape
            inverses['slot'] = inverse
        return module

    def validated(actual_sources, actual_old, actual):
        require(actual_sources is sources and actual_old is old and actual is namespace,
                'Only the completely replayed namespace may supply original class data')
        return classes, batch['inputs']

    run = B.CAP.B.clone(_PROJECT, load=producer_load, validate_batch=validated)
    plans, model = run(sources, context['summary'], context['prefix'], old, namespace,
                       context['units'], progress=progress)
    model.update(original_Class_sha256=None, original_Classfiles=[g['class_file'] for g in groups],
                 independently_qualified_templates=len(groups), original_class_flags=flags,
                 all_Code_and_frames_qualified_per_Class=True, named_instance_fields_reconstructed=True,
                 batch_producer_Source_inverse=PRODUCER_INVERSE, slot_Source_inverse=inverses['slot'],
                 actual_graph_installed=False, full_game_ready=False)
    model['Source_APIs'] += [io.artifact(m.__file__) for m in (E, B, R, R.BASE, R.FLAGS, NAMED, S)]
    model['Source_APIs'] += [io.artifact(__file__), batch_ref, *batch['inputs']]
    return plans, model
