# Original loading and deferred symbolic linking

The locked vanilla classpath does not contain Commons CSV. The original
CsvLogEventLayout and AbstractCsvLayout nevertheless load and register as Log4j
plugins on the locked JDK21 reference. Subsequent reflection over their signatures
causes NoClassDefFoundError with a ClassNotFoundException cause. The plugin
registration path only loads the Class and stores its reference.

Requiring every method to be executable before loading the Class stopped the
ASM image too early. Definition structure and Code qualification are now separate,
following the loading, linking and initialization stages in
[JVMS21 chapter5](https://docs.oracle.com/javase/specs/jvms/se21/html/jvms-5.html#jvms-5.4).

## Definition selection

`class-structural-source.py` reopens whole original Classes, compiler shards and
current TYPE/JCLS/MHRM/NMTH metadata. It preserves every method UID, descriptor and
Code SHA, unresolved signature entries, all original fields, and the separate
static-field/ConstantValue directory. Constructors remain in the complete
original and MHRM inventories but are excluded from NMTH's normal-method view.
This selection grants neither constructor reflection nor executable Code.

The shared reader retains its strict abstract-interface profile by default:
174 interfaces/377 declarations and10 regression cases pass. Structural selection
accepts1170 same-JAR Classes;33 lack required metadata. Full hierarchy/module/
package/PD checks reduce the archive to936 App definitions plus Object.
The existing4716 Code qualifications remain;499 Code entries are explicitly
unadmitted and the model's complete Code flag is false. No loaded, verified,
linked or initialized state is seeded. Eight structural tests and independent
review cover actual input replay, unresolved signatures, constructor/static-field
views, profile isolation, epochs and rehashed-record tampering.

Only two data units changed:4ML, one403-object LINK and complete COFF-to-PE checks
of16 new/replaced objects pass. The original entry naturally exits70/kind20;
System and resource cleanup pass, while Main markers remain000. Read-only hardware
observation confirms both CSV Classes committed,112 App definitions completed and
1024 archive root slots cleared. Next is DeleteAction50925/NameID44138, whose
hierarchy needs bootstrap Runnable4640; current acquisition only admits Object
as a bootstrap dependency. The CSV methods were not thereby executed.

## Compiler lowering

The nominal verifier retains a method-local DeferredReference for an absent
descriptor name. It is not a Java TYPE ID and cannot cross the managed development
host ABI. Passing or returning the reference does not itself resolve the name.
A missing CP owner produces an explicit resolution-failure binding at the original
instruction, preserving PC/UID, previous side effects, branches and handlers.
A helper returning a healthy result is explicitly rejected.

The generic development command `boom-deferred-source --request <request.json>`
uses the original IR/JARs and the production verifier/emitter. Requests contain
`ir_root`, `input_fingerprint`, unique `class_ids`, an `archives` map keyed by
source ID, and a fresh ignored `output` directory. The normal boom binary remains
Cargo's default; the player launcher has no compiler controls.

All11 original Java methods in Classes51370/51384 emitted ASM Source without
diagnostics. Four missing-owner helper imports remain unimplemented. The current
game Context has no implicit exception VM at offset24, so kind9 alone cannot be
advertised as a materialized Java Throwable. Actual NCDFE construction/cause,
typed pending propagation, reflection, resolution caching and transformed-loader
cases still require binding and machine verification.

All270 Rust library tests pass, including15 batch compiler tests. New checks cover
null references, skipped missing-owner branches, side effects, resolution before
receiver-null checks, distinct symbolic types, original handlers and scalar/array
compatibility. These are compiler-host tests and ASM Source emission, not execution
of those11 methods in the game image.

The composable `class_resolution_missing.asm.inc` now has a Source-only producer
and four regression groups with eight rejected cases. It preserves full pending
QWORD guards and original failure origins, and plans calls to original CNFE(String),
NCDFE(String), and the synchronized Throwable.initCause normal entry before
publishing a real typed pending exception. Four actual deferred imports get tail
shims; seven additional bindings remain inventory only. No production Pool is
generated: the closed-profile and per-name negative gates stay zero. Original
Class/Code and all generated Source replay, including a read-only verification
mode, pass. This bridge has no ML/LINK/Native admission and is not in the game image.

A separate input inventory checks all31 locked JARs, their Java21 effective class
entries, and the locked extracted JDK classes for the two Commons CSV names.
Neither name is present. These input facts alone do not establish the actual
loader's fixed search policy, lifetime, transform exclusions or positive-first
lookup behavior; they do not enable the bridge. Catalog omission or coverage0
continues to be insufficient evidence of absence.

| Ignored evidence | SHA256 |
| --- | --- |
| `.boom/class-structural-admission-v722-a/source-c/verification.json` | `452e14ad1eb546045885b9dc5771f8828df595ef59c988b218cae0225113d822` |
| `.boom/class-archive-family-v722-a/source-a/verification.json` | `48a72aded55082a3c7ee17a78108484c459a56090a94d65f39af8af78167b40d` |
| `.boom/class-shared-archive-v718-a/run-e/execution.json` | `f7b2c725a8332d09aa1bc6b97684b6af8ca3493e2123b66b96f35b0c6888cb32` |
| `.boom/class-shared-archive-v718-a/run-e/strict-reports.json` | `20ebefaa64b325e0add94533242c6e65f62b12c6267611dd92f19befe12c36e0` |
| `.boom/class-shared-archive-observe-v721-a/capture-e/observation/first-target-kind.json` | `7e582077d7efd2d08d67cde455aa5ed50b53a87c024c2e7ecad6215bba879256` |
| `.boom/deferred-linkage-v722-a/source-a/verification.json` | `8042db7184e9cc6d8a59ef0039e1558a873bbc8e3f281a53c454b908450e447f` |
| `.boom/deferred-linkage-v722-a/tests-a.json` | `2a8fcdf3a236c491140c0a2ee561b5d3c56f238b68e60cbb7f0e4613c36f41ea` |

The403-object graph has no graphics objects. Full client startup, world creation
and game performance remain unverified. JVM results are development references;
all delivered game execution remains ASM.
