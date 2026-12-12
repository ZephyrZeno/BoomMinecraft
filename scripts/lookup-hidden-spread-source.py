"""Prepare an Object[] spread LambdaForm from a verified diagnostic request.

Keep the diagnostic image as the observation origin. Use the separately
verified clean image for identities, compiler bindings and runtime limits.
"""
from pathlib import Path
import importlib.util
from types import SimpleNamespace


def load(name):
    spec = importlib.util.spec_from_file_location('lookup_spread_'+name, Path(__file__).with_name(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CAP = load('lookup-named-class-capacity-source')
REQUEST = load('lookup-hidden-request-source')
BASE = load('generated-reference-void-prepare')
SPREAD = load('generated-spread-batch-source')
SUPPORT = load('derived-lambdaform-spread-support-source')
B, ORIGINAL = CAP.B, SPREAD.F
H, require = ORIGINAL.H, ORIGINAL.require


def qualify(sources, target, capture):
    io = SimpleNamespace(read=ORIGINAL.N.read, checked=ORIGINAL.N.checked, artifact=ORIGINAL.A.artifact)
    observed, inputs = REQUEST.verify_record(io, target, capture)
    proof = ORIGINAL.qualify(sources, observed, capture)
    require(proof['schema'] == ORIGINAL.SCHEMA and proof['parent_build'] == observed and
            proof['class_file'] == io.read(capture)['classfile'], 'Complete spread observation required')
    return dict(proof, target_build=target, observed_in_distinct_process=True,
                inputs=proof['inputs']+inputs+[io.artifact(__file__)])


F = B.shadow(ORIGINAL, qualify=qualify)


def prepare(io, context, output, capture, parent_prototype, provenance_prototype, *, capacity=8):
    binding = CAP.admit(io, context)
    limit = binding['template_limit']
    target = context['actual_parent_ref']
    observed, pins = REQUEST.verify_record(io, target, capture)
    require(ORIGINAL.C.I.Source(io.checked(io.read(capture)['classfile']).read_bytes()).name == REQUEST.NAMES[0],
            'Array spread preparation requires an original MH class')
    dimensions, dim_inverse = H.project(BASE.planned_dimensions,
        [("before['templates']<64", "before['templates']<NATIVE_TEMPLATE_LIMIT")],
        dict(NATIVE_TEMPLATE_LIMIT=limit))
    leaf, reserve_inverse = H.project(F.L.reserve,
        [("len(old['templates'])<64", "len(old['templates'])<NATIVE_TEMPLATE_LIMIT")],
        dict(F._reserve.__globals__, NATIVE_TEMPLATE_LIMIT=limit, qualify=qualify))
    original_reserve = B.clone(F.reserve, _reserve=leaf)

    def reserve(*args, **kwargs):
        result = original_reserve(*args, **kwargs)
        return dict(result, native_capacity_binding=binding, native_capacity_reservation_Source_inverse=reserve_inverse)

    # Retain the original metadata, owner, compiler, method and field checks.
    # The diagnostic record is byte-verified above and again in qualify().
    core, prep_inverse = H.project(BASE.prepare, [
        ("previous=io.read(context['state']['next_definition_source']);request=io.read(previous['capture'])",
         "request=io.read(verified_capture)"),
        ("request['parent_build']==parent and previous['class_file']==request['classfile']",
         "request['parent_build']==observed_build and parent==target_build and verified_capture in verified_pins"),
        ("kind='current_authority_reference_void_intake'", "kind='lookup_spread_reference_intake'")],
        dict(F=B.shadow(F, reserve=reserve), planned_dimensions=dimensions,
             verified_capture=capture, observed_build=observed, target_build=target, verified_pins=pins))
    result = core(io, context, output, parent_prototype, provenance_prototype, capacity)
    prepared = io.read(result)
    require(prepared['capture']['digest'] == capture['digest'] and prepared['actual_parent'] == target,
            'Replayed capture and compilation target must be unchanged')
    unit = context['units']['mhn-intrinsic-basic-signature-pool']
    canonical = SUPPORT.check_current_types(io.checked(unit['assembly']).read_text('utf8'),
                                            context['namespace']['type_capacity'])
    inputs = [*prepared['inputs'], *pins, unit['assembly'], *binding['inputs']]
    inputs += [io.artifact(module.__file__) for module in (CAP, REQUEST, BASE, SPREAD, SUPPORT)]
    inputs.append(io.artifact(__file__))
    prepared.update(current_canonical_types=canonical, current_BSPC_Source=unit['assembly'],
                    current_capture=capture, observed_build=observed, target_build=target,
                    original_preparation=result, inputs=inputs, preparation_inverse=prep_inverse,
                    dimension_inverse=dim_inverse, native_capacity_binding=binding)
    ref = io.save(Path(output)/'lookup-spread-intake.json', prepared)
    return SPREAD.augment_preparation(io, context, ref, output)


# Only change the source proof replay. Preserve every original spread
# instruction, ordinary helper, array identity and per-PC reference map.
validate = B.clone(SUPPORT.validate, F=F)
_initializer = B.clone(SUPPORT._assembly, F=F, validate=validate)
assembly = B.clone(SUPPORT.assembly, _assembly=_initializer, F=F)
argument_types = SUPPORT.argument_types
return_type_id = SUPPORT.return_type_id
