"""ClassData, full kind-2 keys and per-PC GC roots for Object results."""
import importlib.util
from pathlib import Path


def load(name):
    spec = importlib.util.spec_from_file_location('static_ref_support_'+name, Path(__file__).with_name(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


F = load('derived-lambdaform-static-reference-source')
BASE = load('derived-lambdaform-static-key-support-source')
J = load('derived-lambdaform-reference-long-support-source')
V, B, H, T, K = BASE.V, BASE.B, BASE.H, BASE.T, BASE.K
require = F.require


def _edits(proof):
    return [(edit['before'], edit['after'].replace(BASE.F.PROFILE, F.PROFILE)) for edit in proof['edits']]


_checked, VALIDATOR_SOURCE_INVERSE = H.project(B._validated_slots, _edits(BASE.VALIDATOR_SOURCE_INVERSE),
                                              dict(_static_key=BASE._static_key))
_render, RENDERER_SOURCE_INVERSE = H.project(B.definition_assembly, _edits(BASE.RENDERER_SOURCE_INVERSE),
                                             dict(_static_key=BASE._static_key))
_maps, MAP_SOURCE_INVERSE = H.project(T.reference_maps, [
    ("shape['return_PC']:(locals_,[])", "shape['return_PC']:(locals_,[0])"),
    ('neither half of category2 J/D locals nor scalar operands/results are references',
     'preserve only the reference result at areturn and exclude scalar slots')], {})


def _reference_maps(namespace, carrier):
    return _maps(F, namespace, carrier)


def _canonical_types(sources, namespace, carrier):
    view = F.N.read(namespace['metadata_context'])
    owner = carrier['current_BSPC_owner']
    require(view['current_BSPC_owner'] == owner and view['actual_parent'] == namespace['parent']
            and owner['role'] == 'mhn-intrinsic-basic-signature-pool'
            and F.N.read(namespace['parent'])['objects'].count(owner['object']) == 1,
            'Unique current BSPC owner required')
    canonical = J.check_current_types(F.N.checked(owner['assembly']).read_text('utf8'),
                                      namespace['old_type_capacity'])
    for slot in carrier['slots']:
        site, = slot['call_sites']
        key = site['key_model']
        require(all(key['canonical_type_ids'].get(k) == v for k, v in J.TYPE_IDS.items()) and
                key['full_return_type_ID'] == site['return_type_id'] == canonical['canonical_type_ids']['Object']
                and key['type_capacity'] == namespace['type_capacity'],
                'The full current key must return the bootstrap Object type')
    return T.canonical_types(F, sources, namespace, carrier)


def _validate(namespace, carrier, *, compilation_profile):
    return T.validated_slots(_checked, F, namespace, carrier, compilation_profile=compilation_profile)


validate, VALIDATE_SOURCE_INVERSE = H.project(V.validate, _edits(BASE.VALIDATE_SOURCE_INVERSE) + [
    ("maps[shape['return_PC']]['operand_values']==[]", "maps[shape['return_PC']]['operand_values']==[0]"),
    ('Original input roots and non-reference integer result required',
     'Original input roots and a live reference result required')],
    dict(F=F, _validate=_validate, _reference_maps=_reference_maps, _canonical_types=_canonical_types))

_assembly, ASSEMBLY_SOURCE_INVERSE = H.project(V.assembly, [
    ('signature_kind=1', 'signature_kind=2'),
    ('int_result_is_GC_reference=False', 'result_is_GC_reference=True')],
    dict(F=F, validate=validate, _render=_render, VALIDATOR_SOURCE_INVERSE=VALIDATOR_SOURCE_INVERSE,
         RENDERER_SOURCE_INVERSE=RENDERER_SOURCE_INVERSE))


def assembly(*args):
    result = _assembly(*args)
    result.update(result_descriptor=F.OBJECT, result_JVM_slots=1, result_operand_values=1,
                  reference_map_inverse=MAP_SOURCE_INVERSE, current_type_Source=F.A.artifact(J.__file__),
                  static_reference_key_Source=F.A.artifact(K.__file__))
    return result
