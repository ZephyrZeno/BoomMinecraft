# Source admission for the observed static Void LambdaForm

The next captured939-byte `java/lang/invoke/LambdaForm$DMH` has original entry
`invokeStatic(Object,Object,I,Object)V`, access8 and18 Code bytes. Its internal
CP24 call atPC14 is the original static signature-polymorphic
`MethodHandle.linkToStatic(Object,I,Object,MemberName)V`. It ends atPC17 with
`return`. Its initializer is the original12-byte ClassData initializer. The
single static final `_D_0` remains a LambdaForm reference; lookup4925, bootstrap
loader/module, ClassData4925, flags10 and initialize1 are unchanged.

`scripts/derived-class-namespace-source.py` and
`scripts/derived-class-runtime-source.py` share the same explicit DMH descriptor
domain: the preceding `(Object,Object,I)Object` entry and this
`(Object,Object,I,Object)V` entry. They preserve original descriptors, Code
bytes/hashes, annotation-derived Frame flags and all retained identities.
Other input scalars, primitive results, erasing I to Object, and other hidden
definition flags are not enabled by this change. The original MH profile is
unchanged. Namespace reservation remains source-only; it does not define or
execute a Class.

The namespace producer adds only a descriptor validation step before its
unchanged reservation/output logic. The runtime producer changes only method
admission; its nineteen source emission algorithms and UFMP dimension handling
are unchanged. A Void method parameter/result does not add a primitive field,
change the static reference layout or replace any earlier method body.

Actual executable support still requires the compiler's original Void stack
effect, matching mode3 Site return metadata and an independently verified ASM
Void return path. No object result, boxing, ordinary Code0 native body or
reflection adapter is inferred here. The existing HCD ABI3 needs another exact
template and fresh source-bound identities, not a relaxed name/byte guard.

`tests/derived_class_void_source.py` exercises both producers through real
Classfile parsers and isolated JSON/ASM source fixtures: fresh namespace IDs,
Void descriptors/Code, previous Object-result DMH and MH profiles, exact scalar
limits, original flags, Code and Frame checks. Its synthetic parent/source
metadata is not a linked-PE or original-Java execution claim. Actual captured
input and retained-template compatibility are checked separately during the
development source handoff. These source checks run no assembler or Guest.
