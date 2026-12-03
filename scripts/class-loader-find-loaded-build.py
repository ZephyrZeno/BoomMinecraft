"""Prepare a four-ML scalar-adapter pair and a service+Core component DLL.

Native facade: complete actual/canonical COFF only, deliberately not linked.
The closed DLL contains the scalar service and an already verified Core object;
its three runtime calls are real imports from the supplied actual runtime DLL.
No placeholder Class/Trace/pool data is created. Default preparation runs no
tool. Only --execute-root runs four ML invocations and one component LINK.
"""
import argparse
import difflib
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import struct
import sys
import traceback


sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sp = importlib.util.spec_from_file_location('scalar_component_common_build', ROOT/'scripts/class-loading-build.py')
C = importlib.util.module_from_spec(sp)
sys.modules[sp.name] = C
sp.loader.exec_module(C)
artifact, checked, require, save, snapshot = C.artifact, C.checked, C.require, C.save, C.snapshot
SCHEMA = 'class_loader_find_loaded_service_plan_v1'
SERVICE = 'boom_class_loader_find_loaded'
RUNTIME_IMPORTS = ('boom_heap_contains', 'boom_object_check', 'boom_runtime_instanceof')
CORE_EXPORTS = tuple(C.EXPORTS)
DLL_EXPORTS = tuple(sorted((*CORE_EXPORTS, SERVICE)))
WIN32_IMPORTS = tuple(C.IMPORTS)


def read(ref):
    return json.loads(checked(ref).read_bytes())


def pin(path, sha256):
    result = artifact(path)
    require(result['digest']['sha256'] == sha256.lower(), 'Exact supplied receipt/binary SHA256: ' + str(path))
    return result


def import_library(raw, required, dll_name):
    """Require genuine named AMD64 code import records for each requested API."""
    require(raw.startswith(b'!<arch>\n'), 'A real COFF import-library archive is required')
    at, found = 8, {}
    while at < len(raw):
        require(at + 60 <= len(raw) and raw[at+58:at+60] == b'`\n', 'Complete archive member header')
        text = raw[at+48:at+58].strip()
        require(text and text.isdigit(), 'Archive member decimal size')
        size = int(text); begin = at + 60; end = begin + size
        require(end <= len(raw), 'Complete archive member bytes')
        member = raw[begin:end]
        if len(member) >= 20 and member[:4] == b'\0\0\xff\xff':
            _, _, version, machine, _, amount, hint, flags = struct.unpack_from('<HHHHIIHH', member)
            if version == 0:
                require(20 + amount == len(member), 'Exact short-import payload range')
                names = member[20:].split(b'\0')
                require(len(names) >= 3 and names[-1] == b'', 'Terminated short-import names')
                name = names[0].decode('ascii')
                if name in required:
                    require(name not in found and machine == 0x8664 and flags == 4 and len(names) == 3 and
                            names[1].decode('ascii').casefold() == dll_name.casefold(),
                            'Unique named AMD64 CODE import from the actual runtime: ' + name)
                    found[name] = dict(DLL=names[1].decode('ascii'), symbol=name, hint=hint,
                                       member_offset=at, machine=machine, import_kind='code', import_name_kind='name')
        at = end
        if size & 1:
            require(at < len(raw) and raw[at:at+1] == b'\n', 'Archive member padding')
            at += 1
    require(at == len(raw) and set(found) == set(required), 'Complete requested actual import-library API closure')
    return found


def object_contract(path, e):
    obj = e.COFF(path)
    try:
        return dict(exports=sorted(obj.public),
                    imports=sorted({s[0] for s in obj.symbols.values() if s[2] == 0 and s[4] == 2}),
                    typed_relocations={s['name']: [dict(offset=off, kind=kind, width=width, target=list(symbol))
                        for off, kind, width, symbol in obj.relocations(s)]
                        for s in obj.sections.values() if s['name'] != '.debug$S'})
    finally:
        obj.close()


def source_authority(ref, inputs):
    proof = read(ref)
    require(proof['schema'] == 'class_loader_find_loaded_Source_tests_v1' and proof['verified'] and
            proof['Source_only'] and proof['inputs_before_after_equal'] and
            not proof['ML_LINK_Native_JVM_executed'] and not proof['VM_loading_or_archive_or_game_progress_claimed'],
            'Completed scalar instance-native Source receipt, not a Core-only receipt')
    for name, value in proof['inputs'].items():
        inputs['scalar_Source/' + name] = value; checked(value)
    require(checked(proof['inputs']['API']) == (ROOT/'scripts/class-loader-find-loaded-source.py').resolve() and
            checked(proof['inputs']['kernel']) == (ROOT/'native/providers/class_loader_find_loaded.asm.inc').resolve() and
            checked(proof['inputs']['ABI']) == (ROOT/'native-config/class-loader-find-loaded-abi.json').resolve(),
            'Current formal scalar API/kernel/ABI')
    api = C.load_module('scalar_component_Source_API', checked(proof['inputs']['API']))
    frame = C.load_module('scalar_component_frame_Source', checked(proof['inputs']['Class_parser_and_frame']))
    native = api.project(read(proof['inputs']['class_row']), checked(proof['inputs']['original_Class']).read_bytes(), frame.original_methods)
    facade, inverse = api.assembly(native, frame.native_adapter)
    service = api.validate_kernel(checked(proof['inputs']['kernel']).read_text(encoding='utf-8'))
    require(native == proof['native'] and inverse == proof['facade_proof'] and
            checked(proof['native_assembly']).read_bytes() == facade.encode() and
            checked(proof['service_assembly']).read_bytes() == service.encode(), 'Fresh exact original declaration and full scalar Source replay')
    inputs['native_original_assembly'] = proof['native_assembly']
    inputs['service_original_assembly'] = proof['service_assembly']
    return native, dict(native=facade, service=service)


def core_authority(ref, inputs, c, e):
    built = read(ref)
    require(built['schema'] == 'class_loading_component_build_v1' and built['verified'] and built['findings'] == [] and
            built['inputs_before_after_equal'] and built['complete_actual_canonical_nondebug_COFF'] and
            built['actual_DLL_object_materialization'] and built['FRAME_count'] == 3 and built['materialized_objects'] == 1,
            'Independent completed original Core machine+PE admission')
    for name, value in built['inputs'].items():
        inputs['retained_Core/' + name] = value; checked(value)
    for name in ('source', 'ABI', 'actual_object', 'canonical_object', 'object_pair', 'physical_checkpoint', 'DLL'):
        inputs['Core/' + name] = built[name]; checked(built[name])
    require(checked(built['source']) == (ROOT/'native/runtime/class_loading.asm').resolve() and
            checked(built['ABI']) == (ROOT/'native-config/class-loading-abi.json').resolve(), 'Current exact Core Source and ABI')
    pair, physical = read(built['object_pair']), read(built['physical_checkpoint'])
    require(pair['verified'] and pair['actual_object'] == built['actual_object'] and pair['canonical_object'] == built['canonical_object'] and
            pair['inputs_before_after_equal'] and physical['verified'] and physical['inputs_before_after_equal'] and
            physical['materialized_objects'] == 1 and not physical['pending_named_targets'], 'Existing actual Core object and complete physical proof')
    normalized = c.normalized_coff(checked(built['actual_object']))
    require(normalized == c.normalized_coff(checked(built['canonical_object'])) == pair['normalized'], 'Reused actual Core is still its complete canonical COFF')
    symbols = object_contract(checked(built['actual_object']), e)
    require(symbols['exports'] == sorted(CORE_EXPORTS) and symbols['imports'] == list(WIN32_IMPORTS), 'Exact retained Core public/import scope')
    return dict(actual_object=built['actual_object'], canonical_object=built['canonical_object'],
                normalized=normalized, symbols=symbols, retained_machine_authority=ref)


def runtime_authority(inputs, e, bind_sources=False):
    dll = checked(inputs['runtime_DLL']); meta = read(inputs['runtime_metadata'])
    require(meta['implementation_language'] == 'x86-64 MASM assembly' and not meta['java_runtime'] and
            not meta['rust_runtime'] and not meta['c_runtime'] and meta['sha256'] == inputs['runtime_DLL']['digest']['sha256'],
            'Actual pure-assembly runtime metadata/binary identity')
    sources = {}
    for category in ('sources', 'data_sources'):
        for name, sha256 in meta[category].items():
            path = ROOT / name
            require(not Path(name).is_absolute() and path.resolve().is_relative_to(ROOT), 'Runtime Source remains in the project')
            ref = pin(path, sha256); key = 'runtime_' + category + '/' + name
            if bind_sources:
                inputs[key] = ref
            else:
                require(inputs.get(key) == ref, 'Runtime Source is included in the complete input closure: ' + name)
            sources[category + '/' + name] = ref
    image = e.PE(dll.read_bytes())
    er, size = image.directories[0]
    exports = {}
    for name in RUNTIME_IMPORTS:
        require(name in image.exports and not er <= image.exports[name] < er + size, 'Actual runtime function export, not a forwarder: ' + name)
        rva = image.exports[name]; section = image.virtual_section(rva, 1)
        require(section['flags'] & 0x20000000 and not section['flags'] & 0x80000000,
                'Actual runtime export points to executable nonwritable code: ' + name)
        exports[name] = dict(RVA=rva, section=section['name'], first_bytes=image.at(rva, 16).hex())
    archive = import_library(checked(inputs['runtime_import_library']).read_bytes(), RUNTIME_IMPORTS, 'boom-runtime.dll')
    return dict(DLL=inputs['runtime_DLL'], import_library=inputs['runtime_import_library'], metadata=inputs['runtime_metadata'],
                sources=sources, actual_executable_exports=exports, genuine_short_imports=archive, interpreted_or_loaded=False)


def source_contract(text, exports, imports, frames):
    require(re.findall(r'^PUBLIC (\w+)$', text, re.M) == list(exports) and
            sorted(re.findall(r'^EXTERN (\w+):(?:PROC|BYTE)$', text, re.M)) == sorted(imports) and
            re.findall(r'^(\w+) PROC FRAME$', text, re.M) == list(frames) and
            len(re.findall(r'^END[ \t]*$', text, re.M)) == 1 and not re.search(r'^\s*INCLUDE(?:LIB)?\b', text, re.M | re.I),
            'Exact complete scalar TU public/import/FRAME contract')
    return dict(exports=list(exports), imports=sorted(imports), framed_procedures=list(frames), FRAME_count=len(frames),
                source_sha256=hashlib.sha256(text.encode()).hexdigest(), source_bytes=len(text.encode()))


def contracts(native, text):
    uid, cid = native['method'], native['class_id']
    return dict(
        native=source_contract(text['native'], [f'boom_m{uid}', f'boom_m{uid}_native'],
            [f'boom_class{cid}', 'boom_class_ensure32', SERVICE, 'boom_class_loading_find_pool', 'boom_trace_enter',
             'boom_trace_leave', f'boom_trace_method{uid}', 'boom_trace_pool'], [f'boom_m{uid}']),
        service=source_contract(text['service'], [SERVICE], [*RUNTIME_IMPORTS, 'boom_class_loading_find'], [SERVICE]))


def response_text(paths, core, inputs):
    response = ['/NOLOGO', '/DLL', '/NOENTRY', '/NODEFAULTLIB', '/MACHINE:X64', '/INCREMENTAL:NO', '/OPT:NOICF',
                '/DYNAMICBASE', '/NXCOMPAT', '/Brepro', '/OUT:"' + paths['DLL'] + '"',
                '/IMPLIB:"' + paths['import_library'] + '"']
    response += ['/EXPORT:' + name for name in DLL_EXPORTS]
    for path in (paths['service_actual_object'], core['actual_object']['path'],
                 inputs['runtime_import_library']['path'], inputs['kernel32_library']['path']):
        require(not any(value in str(path) for value in ('"', '\r', '\n')), 'One quoted response-file input per line')
        response.append('"' + str(path) + '"')
    return '\n'.join(response) + '\n'


def plan_scope(plan):
    require(plan['schema'] == SCHEMA and plan['prepared'] and plan['inputs_before_after_equal'] and
            plan['planned_process_counts'] == dict(ML=4, LINK=1) and plan['paired_units'] == 2 and
            plan['linked_new_units'] == ['service'] and plan['linked_retained_units'] == ['Core'] and
            all(plan[key] is False for key in ('native_facade_linked', 'native_facade_executed',
                'placeholder_VM_data_created', 'real_heap_fixture_executed', 'original_game_started')),
            'Exact four-ML paired facade/service and service+Core-only component scope')


def prepare(args):
    out = C.ignored(args.output); require(not out.exists(), 'Fresh scalar component output required')
    source_ref = pin(args.source_verification, args.source_verification_sha256)
    core_ref = pin(args.core_build, args.core_build_sha256)
    runtime_ref = pin(args.runtime_dll, args.runtime_sha256)
    tools = args.tools_dir.resolve(strict=True)
    inputs = dict(builder=artifact(__file__), common_build_tool=artifact(C.__file__), source_verification=source_ref,
        Core_build=core_ref, runtime_DLL=runtime_ref, runtime_import_library=artifact(args.runtime_lib),
        runtime_metadata=artifact(args.runtime_metadata), COFF_reader=artifact(C.COFF_READER),
        PE_reader=artifact(args.pe_reader), PE_base_reader=artifact(args.pe_base_reader),
        assembler=artifact(tools/'ml64.exe'), linker=artifact(tools/'link.exe'),
        kernel32_library=artifact(args.kernel32_lib), Python_interpreter=artifact(sys.executable))
    for file in sorted(tools.glob('*.dll'), key=lambda p:p.name.casefold()): inputs['tool_DLL/'+file.name] = artifact(file)
    c, e = C.readers(inputs)
    native, text = source_authority(source_ref, inputs)
    core = core_authority(core_ref, inputs, c, e)
    runtime = runtime_authority(inputs, e, bind_sources=True)
    contract = contracts(native, text)
    require(snapshot(inputs) == inputs, 'Complete scalar Source/Core/runtime/tool closure before preparation')
    out.mkdir(parents=True)
    paths = {key: str(out/value) for key,value in dict(DLL='class-loader-find-loaded.dll', import_library='class-loader-find-loaded.lib',
        export_object='class-loader-find-loaded.exp', runtime_copy='boom-runtime.dll', link_response='link.rsp', LINK_log='link.log',
        pair_checkpoint='machine-pairs.json', link_checkpoint='component-link.json', PE_checkpoint='physical-checkpoint.json',
        build_receipt='build.json', failure_receipt='first-failure.json').items()}
    commands=[]
    for role in ('native','service'):
        for variant in ('actual','canonical'):
            prefix=role+'_'+variant
            paths[prefix+'_assembly']=str(out/(prefix+'.asm'));paths[prefix+'_object']=str(out/(prefix+'.obj'));paths[prefix+'_log']=str(out/(prefix+'-ml.log'))
            with Path(paths[prefix+'_assembly']).open('xb')as stream:stream.write(text[role].encode())
            inputs[prefix+'_assembly']=artifact(paths[prefix+'_assembly'])
            commands.append(dict(stage=prefix+'_ML', argv=[inputs['assembler']['path'],'/nologo','/c','/Fo'+paths[prefix+'_object'],paths[prefix+'_assembly']],log=paths[prefix+'_log']))
    with Path(paths['link_response']).open('x',encoding='utf-8',newline='\n')as stream:stream.write(response_text(paths, core, inputs))
    inputs['link_response']=artifact(paths['link_response'])
    commands.append(dict(stage='service_Core_LINK',argv=[inputs['linker']['path'],'@'+paths['link_response']],log=paths['LINK_log']))
    require(snapshot(inputs)==inputs,'Complete unchanged scalar plan inputs')
    plan=dict(schema=SCHEMA,prepared=True,output=str(out),native=native,contracts=contract,inputs=inputs,
        inputs_before_after_equal=True,commands=commands,output_paths=paths,Core=core,runtime=runtime,
        planned_process_counts=dict(ML=4,LINK=1),paired_units=2,linked_new_units=['service'],linked_retained_units=['Core'],
        native_facade_linked=False,native_facade_executed=False,placeholder_VM_data_created=False,
        real_heap_fixture_executed=False,original_game_started=False)
    plan_scope(plan)
    return save(out/'plan.json',plan)


def replace_refs(inputs, replacements):
    return {key: next((after for before, after in replacements if value == before), value)
            for key, value in inputs.items()}


def live_plan_inputs(plan, previous_builder=None):
    if previous_builder is None:
        return dict(plan['inputs'])
    original = plan['inputs']['builder']
    require(previous_builder['digest'] == original['digest'] and
            checked(previous_builder) == C.ignored(previous_builder['path']) and
            checked(previous_builder) != Path(__file__).resolve(), 'Only exact retained old builder bytes can replace its old input path')
    return replace_refs(plan['inputs'], [(original, previous_builder)])


def context(plan_ref, previous_builder=None):
    plan=read(plan_ref)
    plan_scope(plan)
    out=C.ignored(plan['output']);require(checked(plan_ref).parent==out,'Plan/output binding')
    current = live_plan_inputs(plan, previous_builder)
    require(Path(plan['inputs']['builder']['path']).resolve()==Path(__file__).resolve() and snapshot(current)==current, 'Exact scalar builder version and all remaining immutable inputs')
    c,e=C.readers(plan['inputs'])
    native,text=source_authority(plan['inputs']['source_verification'],dict(plan['inputs']))
    require(native==plan['native'] and runtime_authority(plan['inputs'],e)==plan['runtime'], 'Fresh scalar Source and real runtime export/import join')
    require(core_authority(plan['inputs']['Core_build'],dict(plan['inputs']),c,e)==plan['Core'], 'Same verified actual retained Core object')
    require(contracts(native, text) == plan['contracts'], 'Public/import/FRAME contracts derive from the exact original scalar declaration')
    p=plan['output_paths'];expected=[]
    require(checked(plan['inputs']['link_response']).read_bytes() == response_text(p, plan['Core'], plan['inputs']).encode(),
            'Exact LINK response contains only service, retained Core and actual provider libraries')
    for role in ('native','service'):
        require(source_contract(text[role],plan['contracts'][role]['exports'],plan['contracts'][role]['imports'],plan['contracts'][role]['framed_procedures'])==plan['contracts'][role], 'Exact current TU contract')
        for variant in ('actual','canonical'):
            name=role+'_'+variant
            require(checked(plan['inputs'][name+'_assembly']).read_bytes()==text[role].encode(),'Whole original actual/canonical TU equality')
            expected.append(dict(stage=name+'_ML',argv=[plan['inputs']['assembler']['path'],'/nologo','/c','/Fo'+p[name+'_object'],p[name+'_assembly']],log=p[name+'_log']))
    expected.append(dict(stage='service_Core_LINK',argv=[plan['inputs']['linker']['path'],'@'+p['link_response']],log=p['LINK_log']))
    require(plan['commands']==expected,'Only the four exact ML commands and one component LINK')
    for file in p.values():require(C.ignored(file).parent==out,'All outputs stay in the immutable scalar directory')
    return plan,c,e


def source_upgrade(original, retained, current):
    require(original['digest'] == retained['digest'] and original['path'] == current['path'], 'Exact retained prior version of the same formal Source file')
    before, after = checked(retained).read_bytes(), checked(current).read_bytes()
    old_lines, new_lines = before.splitlines(keepends=True), after.splitlines(keepends=True)
    changes = [dict(old_start=a0, old_end=a1, new_start=b0, new_end=b1,
                    old=b''.join(old_lines[a0:a1]).decode(), new=b''.join(new_lines[b0:b1]).decode())
               for tag,a0,a1,b0,b1 in difflib.SequenceMatcher(None,old_lines,new_lines,autojunk=False).get_opcodes() if tag != 'equal']
    result = dict(original=original, retained_before=retained, current=current, changes=changes)
    check_upgrade(result)
    return result


def check_upgrade(upgrade):
    require(upgrade['original']['digest'] == upgrade['retained_before']['digest'] and
            upgrade['original']['path'] == upgrade['current']['path'], 'One precisely retained formal Source version')
    before = checked(upgrade['retained_before']).read_bytes()
    lines = checked(upgrade['current']).read_bytes().splitlines(keepends=True)
    for change in reversed(upgrade['changes']):
        require(b''.join(lines[change['new_start']:change['new_end']]).decode() == change['new'], 'Exact Source inverse new slice')
        lines[change['new_start']:change['new_end']] = change['old'].encode().splitlines(keepends=True)
    require(b''.join(lines) == before, 'Whole repaired formal Source inverse equals the exact retained original bytes')


def bridge_inputs(bridge):
    plan, build, tests = read(bridge['original_plan']), read(bridge['completed_build']), read(bridge['previous_Source_verification'])
    old_builder, old_test = bridge['builder_upgrade'], bridge['test_upgrade']
    require(old_builder['original'] == plan['inputs']['builder'] == tests['inputs']['builder'] and
            old_test['original'] == tests['inputs']['build_Source_test'] and build['plan'] == bridge['original_plan'],
            'Source replacements bind only the exact old builder/test references in the old plan, completed build and Source receipt')
    substitutions = [(item['original'], item['retained_before']) for item in (old_builder, old_test)]
    result = {name:bridge[name] for name in ('original_plan','completed_build','previous_Source_verification')}
    for label,item in (('builder',old_builder),('test',old_test)):
        result[label+'_before'] = item['retained_before']; result[label+'_current'] = item['current']
    for prefix,rows in (('plan',plan['inputs']),('build',build['inputs']),('previous_Source_tests',tests['inputs'])):
        result.update({prefix+'/'+key:value for key,value in replace_refs(rows,substitutions).items()})
    result.update({'artifact/'+key:value for key,value in build['artifact_hashes'].items()})
    return result


def bridge_context(bridge_ref):
    bridge = read(bridge_ref)
    require(bridge['schema'] == 'class_loader_find_loaded_readonly_verification_bridge_v1' and bridge['prepared'] and
            bridge['Source_only'] and bridge['planned_process_counts'] == dict(ML=0,LINK=0) and
            bridge['inputs_before_after_equal'] and not bridge['original_artifacts_modified'] and
            checked(bridge_ref).parent == C.ignored(bridge['output']), 'Read-only zero-tool Source bridge in a separate ignored directory')
    for name,path in (('builder_upgrade',Path(__file__).resolve()),('test_upgrade',ROOT/'tests/class_loader_find_loaded_build_source.py')):
        require(checked(bridge[name]['current']) == path.resolve(), 'Current exact formal builder/test Source version')
        check_upgrade(bridge[name])
    tests = read(bridge['previous_Source_verification'])
    require(tests['schema'] == 'class_loader_find_loaded_build_Source_tests_v1' and tests['verified'] and tests['Source_only'] and
            tests['inputs_before_after_equal'] and tests['negative_case_count'] >= 59 and tests['executed_process_counts'] == dict(ML=0,LINK=0),
            'Retained successful original Source negatives remain immutable evidence')
    inputs = bridge_inputs(bridge)
    require(inputs == bridge['inputs'] and snapshot(inputs) == inputs, 'Exact complete bridge input closure; no implicit stale-input exception')
    context(bridge['original_plan'],bridge['builder_upgrade']['retained_before'])
    return bridge


def prepare_bridge(args):
    out = C.ignored(args.output); require(not out.exists(), 'Fresh immutable read-only bridge output')
    plan_ref = pin(args.prior_plan,args.prior_plan_sha256)
    build_ref = pin(args.completed_build,args.completed_build_sha256)
    tests_ref = pin(args.previous_source_verification,args.previous_source_verification_sha256)
    plan, tests = read(plan_ref),read(tests_ref)
    bridge = dict(schema='class_loader_find_loaded_readonly_verification_bridge_v1',prepared=True,Source_only=True,output=str(out),
        original_plan=plan_ref,completed_build=build_ref,previous_Source_verification=tests_ref,
        builder_upgrade=source_upgrade(plan['inputs']['builder'],artifact(args.previous_builder),artifact(__file__)),
        test_upgrade=source_upgrade(tests['inputs']['build_Source_test'],artifact(args.previous_source_test),artifact(ROOT/'tests/class_loader_find_loaded_build_source.py')),
        planned_process_counts=dict(ML=0,LINK=0),inputs_before_after_equal=True,original_artifacts_modified=False,
        native_facade_linked=False,component_Native_executed=False,original_game_started=False)
    bridge['inputs'] = bridge_inputs(bridge)
    require(snapshot(bridge['inputs']) == bridge['inputs'], 'Source bridge preparation closes all current and precisely retained inputs')
    context(plan_ref,bridge['builder_upgrade']['retained_before'])
    out.mkdir(parents=True)
    return save(out/'bridge.json',bridge)


def pairs(plan,c,e):
    result={};p=plan['output_paths']
    for role in ('native','service'):
        actual=c.normalized_coff(p[role+'_actual_object']);canonical=c.normalized_coff(p[role+'_canonical_object'])
        symbols=object_contract(p[role+'_actual_object'],e);want=plan['contracts'][role]
        require(actual==canonical and symbols['exports']==sorted(want['exports']) and symbols['imports']==want['imports'], 'Exact complete scalar '+role+' COFF pair and symbol scope')
        require(actual['sections']['.pdata']['size']==12 and actual['sections']['.pdata']['relocations']==3,'One complete FRAME in each scalar TU')
        result[role]=dict(verified=True,actual_object=artifact(p[role+'_actual_object']),canonical_object=artifact(p[role+'_canonical_object']),
            normalized=actual,normalized_sha256=hashlib.sha256(json.dumps(actual,sort_keys=True,separators=(',',':')).encode()).hexdigest(),
            symbols=symbols,FRAME_count=1,complete_nondebug_bytes_flags_symbols_auxiliary_typed_relocations_unwind_equal=True,
            linked_in_component=(role=='service'))
    return result


def dll_imports(image,raw):
    expected={'boom-runtime.dll':set(RUNTIME_IMPORTS),'kernel32.dll':set(WIN32_IMPORTS)}
    directory,size=image.directories[1];require(directory and size>=60,'Complete two-provider DLL import directory')
    def name(rva):
        at=image.offset(rva);end=raw.find(b'\0',at,at+512);require(end>=at,'Bounded import string');return raw[at:end].decode('ascii')
    rows=[];terminated=False
    for at in range(directory,directory+size-19,20):
        original,stamp,forwarder,label,first=struct.unpack('<5I',image.at(at,20))
        if not any((original,stamp,forwarder,label,first)):terminated=True;break
        dll=name(label).casefold();require(dll in expected and first,'Only actual runtime and SDK providers')
        for i in range(17):
            value=struct.unpack('<Q',image.at((original or first)+8*i,8))[0]
            if not value:break
            require(i<16 and value>>63==0,'No hidden ordinal import')
            symbol=name(value+2);require(symbol in expected[dll] and image.iats[symbol]==first+8*i,'Exact real named provider/IAT target')
            rows.append(dict(DLL=dll,symbol=symbol,IAT_RVA=first+8*i))
    require(terminated and len(rows)==7 and {d:{r['symbol']for r in rows if r['DLL']==d}for d in expected}==expected,'Complete exact seven imports from both real providers')
    return rows


def physical(plan,e,paired):
    p=plan['output_paths'];raw=Path(p['DLL']).read_bytes();image=e.PE(raw)
    require(set(image.exports)==set(DLL_EXPORTS) and len(image.frames)==4,'Only scalar service plus three Core exports/frames in actual DLL')
    imports=dll_imports(image,raw);known={};pending=[];proofs=[];permissions=[]
    for role,path,normalized,frames in [('service',p['service_actual_object'],paired['service']['normalized'],1),
        ('Core',checked(plan['Core']['actual_object']),plan['Core']['normalized'],3)]:
        proof=e.materialize(image,path,role,known,pending)
        require(proof['verified'] and proof['runtime_function_count']==frames and
            proof['all_source_bound_COFF_sections_bytes_relocations_initial_BSS_and_unwind_materialized'],'Whole actual '+role+' object in the DLL')
        for section,base in proof['section_bases'].items():
            source=normalized['sections'][section]
            if not source['size']:continue
            area=image.virtual_section(base,source['size'])
            require(all(bool(source['flags']&bit)==bool(area['flags']&bit)for bit in (0x20000000,0x40000000,0x80000000)), 'Exact complete object R/W/X permissions')
            permissions.append(dict(role=role,section=section,RVA=base,bytes=source['size'],source_flags=source['flags'],PE_flags=area['flags']))
        proofs.append(proof)
    require(not pending and set(tuple(r)for proof in proofs for r in proof['runtime_functions'])==set(image.frames), 'Every named relocation and all four runtime-function records closed')
    pdata,pdata_size=image.directories[3];require(pdata_size==48,'Exactly all twelve typed exception-table fields')
    area=image.virtual_section(pdata,pdata_size)
    for normalized in (paired['service']['normalized'], plan['Core']['normalized']):
        require(all(bool(normalized['sections']['.pdata']['flags'] & bit) == bool(area['flags'] & bit)
                    for bit in (0x20000000, 0x40000000, 0x80000000)), 'Exact source exception-table R/W/X permissions')
    require(not area['flags']&0xA0000000 and area['flags']&0x40000000 and
        not any(s['flags']&0x20000000 and s['flags']&0x80000000 for s in image.sections),'Readonly exception table and no writable executable range')
    return dict(verified=True,DLL=artifact(p['DLL']),materialized_objects=2,objects=proofs,section_permissions=permissions,
        actual_exports=image.exports,actual_runtime_functions=image.frames,actual_IAT=image.iats,complete_import_table=imports,
        pending_named_targets=pending,complete_pdata_twelve_typed_relocations_exact=True,
        native_facade_linked=False,native_facade_executed=False,real_heap_fixture_executed=False,original_game_started=False)


def directory_snapshot(path):
    return {str(file.relative_to(path)):artifact(file) for file in sorted(Path(path).rglob('*')) if file.is_file()}


def verify_completed(plan_ref, previous_builder=None, expected_build=None):
    """Recompute existing evidence, write nothing, and return the original receipt."""
    plan,c,e=context(plan_ref,previous_builder); p=plan['output_paths']; out=Path(plan['output'])
    require(Path(p['build_receipt']).is_file(), 'Read-only --verify-existing requires an already completed build receipt')
    build_ref=artifact(p['build_receipt'])
    require(expected_build is None or build_ref == expected_build, 'Exact completed build requested by the Source bridge')
    before=directory_snapshot(out); built=read(build_ref)
    require(built['schema']=='class_loader_find_loaded_component_build_v1' and built['verified'] and built['findings']==[] and
            built['plan']==plan_ref and built['inputs_before_after_equal'] and built['process_counts']==dict(ML=4,LINK=1) and
            built['paired_units']==built['materialized_objects']==2 and built['native_facade_paired_COFF'] and built['service_and_retained_Core_linked'] and
            all(built[key] is False for key in ('native_facade_linked','native_facade_executed','real_heap_fixture_executed','component_Native_executed','original_game_started')),
            'Exact completed paired-facade/service and actual service+Core build scope')
    pair_ref,link_ref,pe_ref=(artifact(p[key]) for key in ('pair_checkpoint','link_checkpoint','PE_checkpoint'))
    require((built['paired_COFF'],built['link_checkpoint'],built['physical_checkpoint'])==(pair_ref,link_ref,pe_ref) and
            built['source_verification']==plan['inputs']['source_verification'] and built['Core_build']==plan['inputs']['Core_build'] and
            built['runtime']==plan['runtime'], 'Completed Source/Core/runtime/checkpoint references')
    stored,link,proof=read(pair_ref),read(link_ref),read(pe_ref)
    paired=pairs(plan,c,e)
    require(stored['verified'] and stored['plan']==link['plan']==proof['plan']==plan_ref and stored['units']==paired and
            stored['inputs']==link['inputs']==plan['inputs'] and stored['inputs_before_after_equal'] and
            link['verified'] and link['inputs_before_after_equal'] and link['pairs']==pair_ref and link['LINK_count']==1 and
            link['natural_link_exit']==0 and not link['native_facade_linked'] and
            link['actual_linked_objects']==[paired['service']['actual_object'],plan['Core']['actual_object']],
            'Whole actual pairs and unique natural LINK remain bound to the exact original plan')
    require(link['DLL']==built['DLL']==artifact(p['DLL']) and link['runtime_copy']==built['runtime_copy']==artifact(p['runtime_copy']) and
            link['runtime_copy']['digest']==plan['inputs']['runtime_DLL']['digest'], 'Exact original actual DLL and actual runtime dependency copy')
    processes=stored['processes']+[link['process']]
    require(built['processes']==processes and len(processes)==5, 'All original process records are unchanged')
    for process,command in zip(processes,plan['commands']):
        require(process['stage']==command['stage'] and process['argv']==command['argv'] and process['exit_code']==0 and
                checked(process['log'])==Path(command['log']), 'Each original planned ML/LINK command and natural zero log')
    validation=dict(plan['inputs'],paired_checkpoint=pair_ref,link_checkpoint=link_ref,DLL=artifact(p['DLL']),runtime_copy=artifact(p['runtime_copy']))
    for role in paired:
        for name in ('actual_object','canonical_object'):validation[role+'/'+name]=paired[role][name]
    require(built['inputs']==proof['inputs']==validation and proof['inputs_before_after_equal'], 'Original validation input dictionary remains complete')
    current=replace_refs(validation,[(plan['inputs']['builder'],previous_builder)]) if previous_builder is not None else validation
    all_inputs=dict(current,original_plan=plan_ref,completed_build=build_ref,physical_checkpoint=pe_ref)
    all_inputs.update({'artifact/'+name:value for name,value in built['artifact_hashes'].items()})
    require(snapshot(all_inputs)==all_inputs, 'Complete existing Source/COFF/DLL/artifact closure before read-only verification')
    expected_products={name:artifact(path) for name,path in p.items() if name!='build_receipt' and Path(path).is_file()}
    require(expected_products==built['artifact_hashes'], 'Every original produced artifact is present with its exact original hash')
    fresh=json.loads(json.dumps(physical(plan,e,paired)))
    require(proof==dict(plan=plan_ref,inputs=validation,inputs_before_after_equal=True,**fresh), 'Fresh complete two-object actual PE proof equals the immutable physical checkpoint')
    require(snapshot(all_inputs)==all_inputs and directory_snapshot(out)==before and artifact(p['build_receipt'])==build_ref,
            'Read-only verification changed no original input, receipt, checkpoint or output-directory artifact')
    return build_ref


def execute_or_verify(plan_ref,execute,previous_builder=None,expected_build=None):
    if not execute:
        return verify_completed(plan_ref,previous_builder,expected_build)
    require(previous_builder is None and expected_build is None, 'A Source verification bridge cannot execute machine tools')
    plan,c,e=context(plan_ref);p=plan['output_paths'];out=Path(plan['output']);processes=[];stage='paired_COFF'
    require(not Path(p['build_receipt']).exists(),'Completed scalar build is immutable')
    try:
        if execute:
            require(not any(Path(p[x]).exists()for x in ('native_actual_object','native_canonical_object','service_actual_object','service_canonical_object','DLL','pair_checkpoint','link_checkpoint')),'Never rerun a prior scalar ML/LINK attempt')
            for command in plan['commands'][:4]:
                processes.append(C.run(command,out,Path(plan['inputs']['assembler']['path']).parent))
                require(processes[-1]['exit_code']==0,'Natural ML failure; retain '+command['log'])
            require(snapshot(plan['inputs'])==plan['inputs'],'All scalar Source/runtime/Core/tool inputs unchanged after4ML')
            paired=pairs(plan,c,e)
            pair_ref=save(p['pair_checkpoint'],dict(verified=True,plan=plan_ref,inputs=plan['inputs'],inputs_before_after_equal=True,units=paired,processes=processes))
            stage='service_Core_LINK';processes.append(C.run(plan['commands'][4],out,Path(plan['inputs']['linker']['path']).parent))
            require(processes[-1]['exit_code']==0,'Natural LINK failure; retain '+p['LINK_log'])
            with Path(p['runtime_copy']).open('xb')as stream:stream.write(checked(plan['inputs']['runtime_DLL']).read_bytes())
            require(artifact(p['runtime_copy'])['digest']==plan['inputs']['runtime_DLL']['digest'] and snapshot(plan['inputs'])==plan['inputs'],'Exact actual runtime dependency copy and unchanged LINK inputs')
            link_ref=save(p['link_checkpoint'],dict(verified=True,plan=plan_ref,pairs=pair_ref,DLL=artifact(p['DLL']),
                runtime_copy=artifact(p['runtime_copy']),LINK_count=1,natural_link_exit=0,process=processes[-1],inputs=plan['inputs'],inputs_before_after_equal=True,
                actual_linked_objects=[paired['service']['actual_object'],plan['Core']['actual_object']],native_facade_linked=False))
        else:
            pair_ref,link_ref=artifact(p['pair_checkpoint']),artifact(p['link_checkpoint'])
            stored,link=read(pair_ref),read(link_ref)
            require(stored['verified'] and link['verified'] and stored['plan']==link['plan']==plan_ref and
                link['pairs']==pair_ref and stored['inputs']==link['inputs']==plan['inputs'] and
                stored['inputs_before_after_equal'] and link['inputs_before_after_equal'] and link['LINK_count']==1 and link['natural_link_exit']==0 and not link['native_facade_linked'],'Existing exact completed four-ML/one-LINK checkpoints')
            checked(link['DLL']);checked(link['runtime_copy']);paired=pairs(plan,c,e)
            require(paired==stored['units'] and link['DLL'] == artifact(p['DLL']) and
                    link['runtime_copy'] == artifact(p['runtime_copy']) and
                    link['runtime_copy']['digest'] == plan['inputs']['runtime_DLL']['digest'] and
                    link['actual_linked_objects'] == [paired['service']['actual_object'], plan['Core']['actual_object']],
                    'Existing pair proof, actual runtime copy and service+Core object closure')
            processes=stored['processes']+[link['process']]
        require(len(processes) == len(plan['commands']), 'Exactly all four natural ML exits and the unique LINK exit')
        for process, command in zip(processes, plan['commands']):
            require(process['stage'] == command['stage'] and process['argv'] == command['argv'] and
                    process['exit_code'] == 0 and checked(process['log']) == Path(command['log']),
                    'Exact planned process and immutable log for every natural zero exit')
        stage='actual_two_object_PE_materialization'
        validation=dict(plan['inputs'],paired_checkpoint=pair_ref,link_checkpoint=link_ref,DLL=artifact(p['DLL']),runtime_copy=artifact(p['runtime_copy']))
        for role in paired:
            for name in ('actual_object','canonical_object'):validation[role+'/'+name]=paired[role][name]
        require(snapshot(validation)==validation,'Closed complete actual scalar validation inputs')
        if Path(p['PE_checkpoint']).exists():
            pe_ref=artifact(p['PE_checkpoint']);proof=read(pe_ref)
            require(proof['verified'] and proof['plan']==plan_ref and proof['inputs']==validation and proof['inputs_before_after_equal'] and
                proof['materialized_objects']==2 and not proof['pending_named_targets'] and not proof['native_facade_linked'],'Only exact completed physical checkpoint may be reused')
        else:
            proof=physical(plan,e,paired);require(snapshot(validation)==validation,'All inputs unchanged after actual PE materialization')
            pe_ref=save(p['PE_checkpoint'],dict(plan=plan_ref,inputs=validation,inputs_before_after_equal=True,**proof))
        require(snapshot(validation)==validation,'Final complete scalar Source/COFF/runtime/DLL closure')
        products={name:artifact(path)for name,path in p.items()if Path(path).is_file()}
        return save(p['build_receipt'],dict(schema='class_loader_find_loaded_component_build_v1',verified=True,plan=plan_ref,
            source_verification=plan['inputs']['source_verification'],Core_build=plan['inputs']['Core_build'],runtime=plan['runtime'],
            paired_COFF=pair_ref,link_checkpoint=link_ref,physical_checkpoint=pe_ref,DLL=validation['DLL'],runtime_copy=validation['runtime_copy'],
            inputs=validation,inputs_before_after_equal=True,artifact_hashes=products,process_counts=dict(ML=4,LINK=1),processes=processes,
            paired_units=2,materialized_objects=2,native_facade_paired_COFF=True,native_facade_linked=False,native_facade_executed=False,
            service_and_retained_Core_linked=True,real_heap_fixture_executed=False,component_Native_executed=False,original_game_started=False,findings=[]))
    except BaseException as error:
        if not Path(p['failure_receipt']).exists():
            save(p['failure_receipt'],dict(verified=False,plan=plan_ref,failed_stage=stage,error=repr(error),traceback=traceback.format_exc(),completed_processes=processes,
                existing_artifacts={name:artifact(path)for name,path in p.items()if Path(path).is_file()},initial_inputs=plan['inputs'],final_inputs=snapshot(plan['inputs']),
                native_facade_linked=False,component_Native_executed=False,original_game_started=False))
        raise


def verify_bridge(bridge_ref):
    bridge=bridge_context(bridge_ref)
    result=execute_or_verify(bridge['original_plan'],False,bridge['builder_upgrade']['retained_before'],bridge['completed_build'])
    require(snapshot(bridge['inputs'])==bridge['inputs'] and artifact(bridge_ref['path'])==bridge_ref,
            'Current and retained Source bridge inputs also remain unchanged after read-only verification')
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    location=parser.add_mutually_exclusive_group(required=True);location.add_argument('--output',type=Path);location.add_argument('--plan',type=Path);location.add_argument('--bridge',type=Path)
    parser.add_argument('--plan-sha256');parser.add_argument('--bridge-sha256')
    for name in ('prior-plan','completed-build','previous-builder','previous-source-test','previous-source-verification'):
        parser.add_argument('--'+name,type=Path)
    for name in ('prior-plan-sha256','completed-build-sha256','previous-source-verification-sha256'):
        parser.add_argument('--'+name)
    for name in ('source-verification','core-build','runtime-dll','runtime-lib','runtime-metadata','pe-reader','pe-base-reader'):
        parser.add_argument('--'+name,type=Path)
    for name in ('source-verification-sha256','core-build-sha256','runtime-sha256'):parser.add_argument('--'+name)
    parser.add_argument('--tools-dir',type=Path,default=C.TOOLS);parser.add_argument('--kernel32-lib',type=Path,default=C.SDK)
    mode=parser.add_mutually_exclusive_group();mode.add_argument('--execute-root',action='store_true');mode.add_argument('--verify-existing',action='store_true')
    args=parser.parse_args()
    if args.output and args.prior_plan:
        require(all(getattr(args,key) for key in ('prior_plan_sha256','completed_build','completed_build_sha256','previous_builder',
            'previous_source_test','previous_source_verification','previous_source_verification_sha256')) and
            not args.execute_root and not args.verify_existing, 'Explicit retained Source/plan/build/test authority; Source bridge preparation executes no tools')
        result=prepare_bridge(args)
    elif args.bridge:
        require(args.bridge_sha256 and not args.execute_root, 'A pinned verification bridge can only perform read-only validation')
        ref=pin(args.bridge,args.bridge_sha256)
        result=verify_bridge(ref) if args.verify_existing else (bridge_context(ref) and ref)
    elif args.output:
        require(all(getattr(args,k)for k in ('source_verification','core_build','runtime_dll','runtime_lib','runtime_metadata','pe_reader','pe_base_reader','source_verification_sha256','core_build_sha256','runtime_sha256')) and
            not args.plan_sha256 and not args.verify_existing,'Explicit Source/Core/runtime/reader authority inputs for fresh preparation')
        ref=prepare(args)
        result=execute_or_verify(ref,True) if args.execute_root else ref
    else:
        require(args.plan_sha256,'Existing plan requires its full immutable SHA256');ref=pin(args.plan,args.plan_sha256)
        result=execute_or_verify(ref,args.execute_root) if args.execute_root or args.verify_existing else (context(ref) and ref)
    print(json.dumps(dict(result=result,executed_root_tools=args.execute_root,read_only_verification=args.verify_existing,
        native_facade_linked=False,component_Native_executed=False,original_game_started=False)))


if __name__=='__main__':main()
