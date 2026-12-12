"""Project the signature, byte-array and hidden definition tables as one candidate."""
from pathlib import Path
import copy
import importlib.util

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location('lookup_tables_'+name, ROOT/'scripts'/(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


E = load('emit-lookup-hidden-batch')
BSPC = load('method-handle-basic-signature-source')
V = load('varhandle-bytearray-namespace-source')
CAP = E.B.CAP
require = E.require


class _Bank(CAP.B.BoundBatch):
    def __init__(self, io, context):
        self.binding = CAP.admit(io, context)
        self.io = io
        self._build_views()


def _append(bank, old, namespace, names):
    retained = len(old['templates'])
    templates, slots = namespace['templates'][retained:], namespace['slots']
    require(old['templates'] == bank['templates'] == namespace['templates'][:retained]
            and old['all_slots']+slots == namespace['all_slots']
            and [s['type_id'] for s in bank['slots']] == [s['type_id'] for s in old['all_slots']]
            and len(templates) == len(E.B.FAMILIES) and len(names) == len(namespace['templates']),
            'Exact retained templates and slots and both new families required')
    model, physical = copy.deepcopy(bank['model']), copy.deepcopy(bank['slots'])
    require(model['template_internal_names'] == names[:retained]
            and names[retained:] == ['java/lang/invoke/LambdaForm$DMH', 'java/lang/invoke/LambdaForm$MH'],
            'Internal names must follow the installed prefix and match the original requests')
    policy = dict(profile=1, lookup_type_id=4925, loader_index=0, module_index=0, flags=10, initialize_mask=2,
                  class_data_mode=1, class_data_type_id=4925, class_flags=3, nullable_initializer=0,
                  static_root_cells=1, method_count=2)
    require(model['template_policies'][0] == policy and
            (namespace['lookup_type'], namespace['flags'], namespace['initialize']) == (4925, 10, 1),
            'Unchanged bootstrap Lookup ClassData policy required')
    model['template_internal_names'] = names
    for index, (template, (family, key, _)) in enumerate(zip(templates, E.B.FAMILIES), retained):
        require(template['index'] == index and template['definition_profile'] == family.PROFILE,
                'Exact ordered Lookup template required')
        selected = [s for s in slots if s['template_index'] == index]
        require(selected and all(s['definition_profile'] == family.PROFILE and s[key] == template[key]
                and s['class_file'] == template['class_file'] and s['source_sha256'] == template['class_file']['digest']['sha256']
                for s in selected), 'New slots must belong to their own original Classfile')
        model['template_sha256s'].append(template['class_file']['digest']['sha256'])
        model['template_defined_names'].append(names[index])
        model['template_definition_sources'].append(None)
        model['template_policies'].append(policy.copy())
        for slot in selected:
            cid = slot['type_id']
            entry, initializer = slot['methods']
            require(entry['name'] == ('invokeStatic' if index == retained else 'invoke')
                    and initializer['name'] == '<clinit>' and initializer['id'] == entry['id']+1
                    and entry['class_id'] == initializer['class_id'] == slot['class_id'] == cid
                    and slot['static_field']['index'] == 0, 'Original two-method and single static slot layout required')
            physical.append(dict(type_id=cid, class_descriptor='boom_class'+str(cid), type_descriptor='boom_t'+str(cid),
                class_root_symbol='boom_java_class_roots', class_root_index=cid, static_root_symbol=f'boom_s{cid}_0',
                static_root_addend=0, static_root_cells=1, first_method_uid=entry['id'], method_count=2, template_index=index))
    ids = [s['type_id'] for s in physical]
    excluded = {r['type_id'] for r in old['all_named_additions']+old['all_normal_additions']}
    require(ids == [s['type_id'] for s in namespace['all_slots']] and len(ids) == len(set(ids))
            and not excluded.intersection(ids), 'Disjoint hidden slot and ordinary/named type maps required')
    return model, physical


def project(io, context, support_ref, output):
    output = Path(output).resolve()
    require(output.is_relative_to(ROOT/'.boom') and not output.exists(), 'Fresh ignored output required')
    support = io.read(support_ref)
    emission = io.read(support['emission'])
    batch = io.read(emission['batch'])
    nsref = batch['namespace']
    ns, old = io.read(nsref), context['namespace']
    target = context['actual_parent_ref']
    require(support['verified'] and emission['verified'] and nsref == support['namespace'] == emission['namespace']
            and emission['actual_parent'] == support['actual_parent'] == target, 'Same clean parent required')
    paths = context['prefix']['base']
    with E.B.STATIC.C.S.base_scope(Path(paths['batch']), Path(paths['plan'])):
        sources = E.B.STATIC.C.Sources(Path(paths['batch']), Path(paths['plan']))
        E.replay(io, context, sources, batch)
    renderer = _Bank(io, context)
    require(ns['native_capacity_binding'] == renderer.binding, 'Actual named Lookup capacity binding required')
    prior_ref = context['components']['Source_components']['capacity']
    prior = io.read(prior_ref)
    require(prior['verified'] and prior['namespace'] == context['namespace_ref'], 'Actual prior table set required')
    models, plans = {}, []
    inputs = [support_ref, support['emission'], emission['batch'], nsref, context['namespace_ref'], target,
              prior_ref, *prior['models'].values(), *renderer.binding['inputs'], *support['inputs']]
    inputs.extend(io.artifact(m.__file__) for m in (BSPC, V, V.GET, V.SET, E, CAP, CAP.B,
                                                   renderer.renderer, renderer.renderer.B))
    inputs.append(io.artifact(__file__))
    output.mkdir(parents=True)

    def read(role):
        unit = context['units'][role]
        require(unit['role'] == role and context['objects'].count(unit['object']) == 1,
                'Each retained owner must be unique in the selected graph')
        inputs.extend((unit['assembly'], unit['object']))
        return io.checked(unit['assembly']).read_text('utf8')

    def emit(kind, role, text, model):
        unit = context['units'][role]
        model_ref = io.save(output/(kind+'-model.json'), model)
        asm = io.save(output/(kind+'.asm'), text)
        models[kind] = model_ref
        inputs.extend((model_ref, asm))
        plans.append(dict(role=role, source_kind=kind, assembly=asm, original_assembly=unit['assembly'],
                          replaced_object=unit['object'], source_model=model_ref))

    role = 'mhn-intrinsic-basic-signature-pool'
    before = io.read(prior['models']['BSPC'])
    old_sorts = io.checked(before['type_sort_table']).read_bytes()
    require(before['type_capacity'] == old['type_capacity'] and BSPC.pool_assembly(before, old_sorts) == read(role),
            'Exact prior signature sort assembly required')
    final = support['final_table']
    sorts = io.checked(final['type_sort_table']).read_bytes()
    after = dict(before, type_capacity=ns['type_capacity'], type_sort_table=final['type_sort_table'])
    require(sorts == old_sorts + bytes([1])*len(ns['slots']) and all(after[k] == final[k] for k in
            ('type_capacity', 'source_epoch', 'namespace_token', 'canonical_type_ids', 'maximum_parameter_slots')),
            'Final support signatures and the complete emitted sort table must agree')
    inputs.extend([before['type_sort_table'], final['type_sort_table']])
    emit('BSPC', role, BSPC.pool_assembly(after, sorts), after)

    files = [ROOT/'native/providers'/('varhandle_bytearray_'+op+'.asm.inc') for op in ('get', 'set')]
    inputs.extend(io.artifact(f) for f in files)
    get, put = [path.read_text('utf8') for path in files]
    roles = ['varhandle-bytearray-plain-'+op+'-'+kind for op in ('get', 'set') for kind in ('sites', 'service')]
    gm, sm = [io.read(prior['models'][k]) for k in ('GET', 'SET')]
    gm, sm, _, _, inverse = V.project(gm, sm, get, put, *[read(r) for r in roles], before, after, ns)
    gm.update(BSPC=models['BSPC'], namespace=nsref, actual_parent=target, previous_model=prior['models']['GET'])
    sm.update(BSPC=models['BSPC'], namespace=nsref, actual_parent=target, previous_model=prior['models']['SET'],
              receiver_GET_model=copy.deepcopy(gm))
    emit('GET', roles[1], V.GET.render(gm, get)['service'], gm)
    emit('SET', roles[3], V.SET.render(sm, put)['service'], sm)

    bank_ref = prior['models']['HCD']
    bank = io.read(bank_ref)
    blobs = [io.checked(t['class_file']).read_bytes() for t in ns['templates']]
    inputs.extend(t['class_file'] for t in ns['templates'])
    excluded = [s['type_id'] for s in old['all_normal_additions']+old['all_named_additions']]
    role = 'hidden-definition-bank-data'
    original, _ = renderer.data_assembly_v6(bank['model'], bank['slots'], blobs[:len(old['templates'])],
        old['type_capacity'], [s['type_id'] for s in bank['slots']], excluded_normal_ids=excluded)
    require(original == read(role), 'Exact prior definition bank assembly required')
    names = renderer.renderer.B.B.NAMES.template_names(blobs)
    model, slots = _append(bank, old, ns, names)
    text, proof = renderer.data_assembly_v6(model, slots, blobs, ns['type_capacity'],
        [s['type_id'] for s in slots], excluded_normal_ids=excluded)
    emit('HCD', role, text, dict(model=model, slots=slots, templates=ns['templates'], namespace=nsref,
         actual_parent=target, old_model=bank_ref, old_slots_and_templates_exact=True,
         all_ordinary_named_types_excluded_from_slot_map=True, source_inverse=proof))
    for ref in inputs:
        io.checked(ref)
    return io.save(output/'verification.json', dict(verified=True, Source_only=True, actual_parent=target,
        namespace=nsref, units=plans, models=models, previous_Source=prior_ref, old_BSPC=prior['models']['BSPC'],
        new_BSPC=models['BSPC'], BSPC_epoch_and_namespace_token_unchanged=True, new_hidden_reference_sorts=len(ns['slots']),
        bytearray_GET_SET_inverse=inverse, prior_hidden_slots=len(old['all_slots']), hidden_slots=len(slots),
        hidden_templates=len(blobs), new_hidden_ClassData_policy_sources=[g['definition_source'] for g in batch['groups']],
        prior_policies_and_slots_exact=True, all_named_Classes_excluded_from_hidden_slot_map=True, inputs=inputs,
        Native_executed=False, actual_graph_installed=False, full_game_ready=False))
