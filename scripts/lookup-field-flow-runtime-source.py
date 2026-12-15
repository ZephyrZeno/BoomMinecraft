"""Project a captured static reference getter into the existing hidden class runtime.

A diagnostic build supplies only the definition request. The selected server's
namespace, kernel, Java methods, native dispatch and capacity govern admission.
"""
import importlib.util
from pathlib import Path
from types import SimpleNamespace


def load(name):
    spec = importlib.util.spec_from_file_location('field_runtime_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


D = load('lookup-field-flow-support')
R = load('lookup-flow-capture-runtime-source')
T = load('lookup-flow-tables-source')
K = load('lookup-retained-kernel-source')
F, clone, require = D.FLOW, D.TOOLS.clone, D.require
KEY = 'ordinary_field_dataflow_source'


def group_view(ns, prep, preparation):
    """Build a transient one-group view without changing the sealed namespace."""
    index = len(ns['templates']) - 1
    require(ns['source_families'] == ['field'] and ns['definition_source'] == prep['definition_source']
            and ns['parent'] == prep['actual_parent'] and ns['capture'] == prep['capture']
            and ns['templates'][index][KEY] == ns['definition_source']
            and all(slot[KEY] == ns['definition_source'] for slot in ns['slots']),
            'One ordinary field getter source must own every new slot')
    group = dict(ordinal=0, template_index=index, family='field', profile=F.FIELD.PROFILE,
                 preparation=preparation, namespace=prep['namespace'], local_namespace=prep['namespace'],
                 Classfile=ns['class_file'], **{k: prep[k] for k in ('capture', 'template', 'definition_source')})
    view = dict(ns, batch_only=True, actual_parent_namespace_unchanged=True, batch_groups=[group])
    for key in ('class_file', 'definition_source', 'capture'):
        del view[key]
    R.FLOW.BASE.partition(view)
    return view


def check_objects(io, context, machine, emission_ref, prep, index):
    source, support = (io.read(machine[k]) for k in ('Code_Source', 'support_Source'))
    require(machine['verified'] and machine['complete_COFF_equal'] and len(machine['units']) == 2
            and source['original_emission'] == emission_ref and support['source'] == prep['definition_source']
            and support['normal_ClassData_initializer_preserved'] and support['no_polymorphic_call_sites']
            and support['category2_locals_are_not_roots'] and source['original_PC_and_reference_maps_retained'],
            'Both original Code and the ordinary initializer are required')
    inputs = [machine['Code_Source'], machine['support_Source']]
    roles = ('derived-hidden-original-Code-template', 'derived-Class-TYPE-static-init-literal-template')
    for part, unit, prefix in zip((source, support), machine['units'], roles, strict=True):
        require(part['verified'] and part['namespace'] == prep['namespace']
                and part['actual_parent'] == prep['actual_parent'] and part['compiler_slots'] == machine['compiler_slots']
                and unit['role'] == prefix + str(index) and unit['role'] not in context['units']
                and unit['complete_COFF_equal'] and unit['object'] != unit['canonical_object']
                and unit['object'] not in context['objects'] and io.checked(part['assembly']).read_bytes() ==
                io.checked(unit['assembly']).read_bytes() == io.checked(unit['canonical_assembly']).read_bytes(),
                'Fresh paired objects must correspond to the compiler and ClassData assembly')
        inputs.extend(unit[k] for k in ('assembly', 'canonical_assembly', 'object', 'canonical_object'))
    return inputs


def replay(io, context, sources, kernel_origin, preflight_ref, preparation, providers, emission_ref, machine_ref):
    prep, provider, emission, machine = map(io.read, (preparation, providers, emission_ref, machine_ref))
    target = context['actual_parent_ref']
    require(prep['verified'] and prep['source_only'] and prep['compiler_receipt'] == context['current_compiler']
            and emission['verified'] and emission['inputs_before_after_equal']
            and emission['all_actual_canonical_emission_JSON_equal'] and emission['independent_reference_long_maps_equal']
            and emission['original_Code_CP_PC_sequences_preserved'] and emission['source_preparation'] == preparation
            and emission['slots'] == machine['compiler_slots'] and prep['compiler'] == emission['compiler']
            and prep['actual_parent'] == machine['actual_parent'] == emission['actual_parent'] == target
            and prep['namespace'] == machine['namespace'] == emission['namespace'],
            'One original source, compiler, complete emission and destination required')
    native = io.read(provider['native_machine_provider'])
    require(provider['verified'] and native['verified'] and native['actual_build'] == target
            and not native['Java_body_provided'] and native['machine_native_body_provided']
            and native['original_Java_Code_bytes'] is None and native['native_unit']['object'] == native['linked_object']
            and native['linked_object'] != provider['retained_dispatch']
            and all(context['objects'].count(obj) == 1 for obj in (native['linked_object'], provider['retained_dispatch'])),
            'Ordinary virtual call requires its retained dispatch and assembly provider')
    ns = io.read(prep['namespace'])
    recorded = ns['native_capacity_binding']
    binding = K.admit(io, context, kernel_origin, recorded['evidence'])
    require(binding == recorded and ns == F.reserve(io, sources, context, preflight_ref,
            prep['definition_source'], binding, prep['metadata_view'], capacity=len(ns['slots'])),
            'Capacity or clean slot assignment changed')
    proof = io.read(prep['definition_source'])
    F.static_dependencies(proof, context['selection'])
    carrier = io.read(machine['compiler_slots'])
    require(carrier['actual_parent'] == target and carrier['namespace'] == prep['namespace']
            and carrier['template'] == prep['template'] and carrier['raw_Classfile'] == proof['class_file'],
            'The retained compiler slots must derive from this template')
    D.adapter(io, preflight_ref).validate(sources, ns, carrier, prep['definition_source'])
    view = group_view(ns, prep, preparation)
    inputs = [preflight_ref, preparation, providers, emission_ref, machine_ref, machine['compiler_slots'],
              prep['namespace'], prep['definition_source'], prep['template'], prep['capture'], proof['class_file'],
              provider['native_machine_provider'], provider['retained_dispatch'], native['linked_object'],
              *machine['inputs'], *emission['inputs'], *prep['inputs'], *provider['inputs'], *binding['inputs']]
    inputs.extend(check_objects(io, context, machine, emission_ref, prep, len(ns['templates']) - 1))
    inputs.extend(io.artifact(m.__file__) for m in (K, T, T.T, D, D.SUPPORT, F, F.FIELD, R, R.FLOW, R.FLOW.BASE))
    inputs.append(io.artifact(__file__))
    for ref in inputs:
        io.checked(ref)
    return view, inputs


def project_units(io, context, sources, preparation, view, inputs, *, progress=None):
    """Use the retained ordinary/named metadata writer with complete original frames."""
    group, = view['batch_groups']
    ref = group['Classfile']
    blob = io.checked(ref).read_bytes()
    raw = R.F.C.I.Source(blob)
    name, frames = R.F.F.original_methods(blob)
    require(name == raw.name == 'java/lang/invoke/LambdaForm$MH' and len(frames) == len(raw.methods) == 2
            and group['preparation'] == preparation, 'Expected the captured getter and its class initializer')
    classes = {ref['digest']['sha256']: (blob, raw, frames)}

    def validated(actual_sources, actual_old, actual):
        require(actual_sources is sources and actual_old is context['namespace'] and actual is view,
                'Only the current retained image can use this projection')
        return classes, inputs

    run = clone(R._project, validate_batch=validated)
    plans, model = run(sources, context['summary'], context['prefix'], context['namespace'], view,
                       context['units'], progress=progress)
    retained = context['namespace']['all_normal_additions']
    ids = [r['type_id'] for r in retained if r['contract']['rule'] == R.CAPTURE.F.RULE]
    model.update(original_Class_sha256=ref['digest']['sha256'], original_Classfiles=[ref],
                 independently_qualified_templates=1, named_instance_fields_reconstructed=True,
                 retained_int_capture_predicates=ids, batch_producer_Source_inverse=R.FLOW.PRODUCER_INVERSE,
                 all_Code_and_frames_qualified_per_Class=True, actual_graph_installed=False, full_game_ready=False)
    model['Source_APIs'].extend(io.artifact(m.__file__) for m in
                                (R.CAPTURE, R.CAPTURE.OLD, R.CAPTURE.F, R.FLOW.R, R.FLOW.R.BASE, R.FLOW.R.FLAGS))
    model['Source_APIs'] += inputs
    return plans, model
