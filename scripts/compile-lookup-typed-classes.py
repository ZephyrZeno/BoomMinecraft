"""Build paired x64 objects for an observed, typed method handle during startup."""
from pathlib import Path
import importlib.util


ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location('typed_build_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


GEN = load('generate-lookup-typed-classes')
ASM = load('assemble-lookup-flow-batch')
SPECIAL = load('derived-lambdaform-special-context-source')
REVIEW = load('lookup-typed-call-review')
require = GEN.require


def check_definition(context, generated, preflight, prep, emission, namespace, definition):
    """Bind the source, executable and compiler to the same newly appended template."""
    family = preflight['family']
    require(family in GEN.EMIT.RESERVE and preflight['verified'] and prep['verified'] and emission['verified']
            and preflight['selected_target'] == prep['actual_parent'] == emission['actual_parent']
            == context['actual_parent_ref'] and preflight['selected_PE'] == context['current_PE']
            and prep['compiler_receipt'] == emission['compiler_receipt'] == context['current_compiler']
            and prep['compiler'] == emission['compiler'] and prep['capture'] == definition['capture']
            and preflight['proof'] == definition and definition['verified'],
            'Expected a qualified definition for the current executable and compiler')
    require(emission['family'] == family and namespace['source_families'] == [family]
            and emission['source_preparation'] == generated['preparation']
            and prep['namespace'] == generated['namespace'] == emission['namespace']
            and namespace['definition_source'] == prep['definition_source']
            and namespace['class_file'] == definition['class_file']
            and namespace['old_namespace'] == context['namespace_ref'],
            'Mismatched family, class file, namespace or emission')
    old = context['namespace']
    index = len(old['templates'])
    require(len(namespace['templates']) == index + 1 and namespace['templates'][-1]['index'] == index
            and namespace['templates'][:-1] == old['templates'] and namespace['slots']
            and namespace['all_slots'] == old['all_slots'] + namespace['slots']
            and len(namespace['new_failure_root_spans']) == 1,
            'Expected exactly one new template with its own class slots and failure roots')
    return family


def assemble_generated(io, context, sources, assembler, generated, output):
    """Consume the verified generator result directly, without manually selecting a family."""
    output = Path(output).resolve()
    require(output.is_relative_to(ROOT / '.boom') and output != ROOT / '.boom'
            and all(not (output / name).exists() for name in
                    ('code-source-a', 'support-source-a', 'code-machine-a', 'typed-machine.json')),
            'Fresh assembly destinations under the project build directory required')
    pre, prep, emitted, local = (io.read(generated[k]) for k in
                                 ('preflight', 'preparation', 'emission', 'namespace'))
    definition = io.read(prep['definition_source'])
    family = check_definition(context, generated, pre, prep, emitted, local, definition)
    support = GEN.EMIT.SUPPORT.adapter(io, generated['preflight'], family=family)
    bank, directory = ASM.definition_bank(io, context)
    group = dict(family=family, template=prep['template'], namespace=generated['namespace'],
                 definition_source=prep['definition_source'])
    row = dict(group=group, family=family, preparation=generated['preparation'],
               emission=generated['emission'], carrier=emitted['slots'])
    inputs = [*generated.values(), prep['definition_source'], row['carrier'], directory,
              *prep['inputs'], *emitted['inputs'], *pre['inputs']]
    inputs.extend(io.artifact(m.__file__) for m in (GEN, GEN.EMIT, GEN.EMIT.SUPPORT, ASM, REVIEW, support))
    inputs.append(io.artifact(__file__))
    for ref in inputs:
        io.checked(ref)
    assembled, units = ASM.assemble_definition(
        io, context, row, output, assembler, bank, support, sources=sources,
        projector=SPECIAL if family == 'special' else ASM.REFERENCE)
    carrier = io.read(row['carrier'])
    calls = REVIEW.review(io, local, carrier, units[0], definition)
    inputs.extend(assembled[k] for k in ('machine', 'Code', 'support'))
    inputs.extend(io.read(assembled['machine'])['inputs'])
    for ref in inputs:
        io.checked(ref)
    return io.save(output / 'typed-machine.json', dict(
        verified=True, actual_parent=context['actual_parent_ref'], actual_PE=context['current_PE'],
        generated=generated, **assembled, original_call_relocations=calls, inputs=inputs,
        complete_COFF_equal=True, actual_graph_installed=False, Native_executed=False, full_game_ready=False))


def compile_classes(io, context, sources, assembler, qualification, kernel_origin, evidence,
                    prototype, output, *, capacity=8):
    """Generate and assemble one qualified class in an isolated startup build."""
    output = Path(output).resolve()
    require(output.is_relative_to(ROOT / '.boom') and not output.exists(), 'Fresh build directory required')
    output.mkdir(parents=True)
    generated = GEN.generate(io, context, sources, qualification, kernel_origin, evidence, prototype,
                             output / 'generated', capacity=capacity)
    return assemble_generated(io, context, sources, assembler, generated, output)
