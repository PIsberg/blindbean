package se.deversity.blindbean.processor;

import se.deversity.blindbean.annotations.BlindEntity;
import se.deversity.blindbean.annotations.BlindNested;
import se.deversity.blindbean.annotations.Homomorphic;
import se.deversity.blindbean.annotations.Scheme;
import com.google.auto.service.AutoService;

import javax.annotation.processing.AbstractProcessor;
import javax.annotation.processing.Processor;
import javax.annotation.processing.RoundEnvironment;
import javax.annotation.processing.SupportedAnnotationTypes;
import javax.lang.model.SourceVersion;
import javax.lang.model.element.Element;
import javax.lang.model.element.ElementKind;
import javax.lang.model.element.ExecutableElement;
import javax.lang.model.element.Modifier;
import javax.lang.model.element.TypeElement;
import javax.lang.model.element.VariableElement;
import javax.lang.model.util.ElementFilter;
import javax.lang.model.type.TypeKind;
import javax.lang.model.type.MirroredTypeException;
import javax.lang.model.type.TypeMirror;
import javax.tools.Diagnostic;
import javax.tools.JavaFileObject;
import java.io.IOException;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import se.deversity.vibetags.annotations.AIContext;
import se.deversity.vibetags.annotations.AIFeatureFlag;
import se.deversity.vibetags.annotations.AIIgnore;
import se.deversity.vibetags.annotations.AIStrictClasspath;

@SupportedAnnotationTypes({
    "se.deversity.blindbean.annotations.BlindEntity",
    "se.deversity.blindbean.annotations.Homomorphic"
})
@AutoService(Processor.class)
@AIContext(focus = "Strictly maintain high-performance AST compilation speed", avoids = "Heavy internal object allocations")
@AIStrictClasspath
public class HomomorphicProcessor extends AbstractProcessor {

    /**
     * The newest source version this JDK knows about, rather than a hard-coded constant.
     *
     * <p>This deliberately replaces {@code @SupportedSourceVersion(SourceVersion.RELEASE_26)}. An
     * annotation value must be a compile-time constant, so naming {@code RELEASE_26} pinned the
     * processor to a JDK whose {@code javax.lang.model} declares that constant: compiling against
     * the JDK 25 API failed outright with "an enum annotation value must be an enum constant", and
     * running on a newer JDK would have produced a "source value 27 is out of date" warning on
     * every consumer build. {@code latestSupported()} is the documented alternative and tracks the
     * running compiler.
     */
    @Override
    public SourceVersion getSupportedSourceVersion() {
        return SourceVersion.latestSupported();
    }

    /** Immutable model for one @Homomorphic field. */
    private record FieldModel(String name, String capName, Scheme scheme, String typeName, int scale) {}

    /**
     * Every {@code type()} with an encoding, by canonical name. Anything else is a compile error:
     * it used to fall through to the scheme's default mapping, so {@code type = UUID.class}
     * compiled and quietly generated {@code encryptX(BigInteger)}. {@code java.lang.Void} is the
     * annotation's default and asks for that default mapping on purpose.
     */
    private static final Set<String> SUPPORTED_TYPES = Set.of(
        "java.lang.Void", "void",
        "byte", "short", "int", "long",
        "java.lang.Byte", "java.lang.Short", "java.lang.Integer", "java.lang.Long",
        "float", "double", "java.lang.Float", "java.lang.Double",
        "boolean", "java.lang.Boolean",
        "java.lang.String", "java.math.BigInteger", "java.math.BigDecimal", "byte[]",
        "java.time.Instant", "java.time.LocalDate", "java.time.Duration",
        "short[]", "int[]", "long[]", "float[]", "double[]");

    // ── Type groups ──────────────────────────────────────────────────────────
    // Every supported type is encoded to something a scheme can actually hold: an integer for
    // Paillier, a slot vector for BFV/CKKS. These say which bucket a declared type falls in.

    /** Exact decimals — stored as an unscaled integer at a fixed scale. Paillier only. */
    private boolean isBigDecimal(String t) { return t.equals("java.math.BigDecimal"); }

    /** Opaque bytes. Paillier only; no arithmetic is meaningful on a blob. */
    private boolean isByteArray(String t) { return t.equals("byte[]"); }

    /**
     * java.time values that reduce to a single number. Instant and LocalDate are *points*: adding
     * two of them is meaningless, so they get no arithmetic. A Duration is a *quantity*, so it does.
     */
    private boolean isTemporalPoint(String t) {
        return t.equals("java.time.Instant") || t.equals("java.time.LocalDate");
    }
    private boolean isDuration(String t) { return t.equals("java.time.Duration"); }
    private boolean isTemporal(String t) { return isTemporalPoint(t) || isDuration(t); }

    /**
     * Instant and Duration are stored as nanoseconds since #223; before that they were
     * milliseconds, and nothing in a Paillier ciphertext says which. The unit cannot ride in the
     * plaintext (Duration supports add and sub, so any additive marker cancels out in a - b), so it
     * rides in the stored column: a new value is {@link #NANOS_MARKER} followed by the ciphertext
     * hex, and a column without it is a legacy millisecond value. Hex, so the column stays hex.
     * LocalDate is day-granular and was never lossy, so it has no marker.
     */
    private boolean isNanosTemporal(String t) {
        return t.equals("java.time.Instant") || isDuration(t);
    }

    /** ASCII "BBTN" plus a version byte. A legacy column opens with it by chance at about 2^-40. */
    private static final String NANOS_MARKER = "4242544e01";

    /** The statement that stores {@code ctExpr}, marking it as nanoseconds where the field needs it. */
    private String storeStatement(FieldModel f, String ctExpr) {
        String marker = isNanosTemporal(f.typeName()) ? "\"" + NANOS_MARKER + "\" + " : "";
        return "entity.set" + f.capName() + "(" + marker + ctExpr + ".hexData());";
    }

    /** {@code BigInteger} nanoseconds of an Instant ({@code getEpochSecond}) or Duration ({@code getSeconds}). */
    private String nanosExpr(String typeName, String var) {
        String seconds = typeName.equals("java.time.Instant") ? var + ".getEpochSecond()" : var + ".getSeconds()";
        return "java.math.BigInteger.valueOf(" + seconds + ").multiply(java.math.BigInteger.valueOf(1_000_000_000L))"
            + ".add(java.math.BigInteger.valueOf(" + var + ".getNano()))";
    }

    /** Integer vectors — BFV slots. Note byte[] is deliberately NOT here; it is a Paillier blob. */
    private boolean isBfvArray(String t) {
        return t.equals("long[]") || t.equals("int[]") || t.equals("short[]");
    }

    /** Real vectors — CKKS slots, the scheme's actual purpose. */
    private boolean isCkksArray(String t) {
        return t.equals("double[]") || t.equals("float[]");
    }

    private boolean isArray(String t) { return isBfvArray(t) || isCkksArray(t); }

    /** Element type of an array type, e.g. "int[]" -> "int". */
    private String elementType(String t) { return t.substring(0, t.length() - 2); }

    /**
     * Reference types can be null; primitives cannot. Decides whether a null guard is emitted.
     *
     * <p>Enumerated deliberately rather than matched on a {@code java.lang.} prefix: the default
     * {@code type()} is {@code java.lang.Void}, which shares that prefix but is emitted as a
     * primitive {@code long}/{@code double} — a null guard there does not compile.
     */
    private boolean isNullable(String t) {
        return t.equals("java.lang.String") || t.equals("java.math.BigInteger")
            || isBigDecimal(t) || isByteArray(t) || isTemporal(t) || isArray(t)
            || isBoxedScalar(t);
    }

    /** Long / Integer / Double / Boolean etc. — a nullable scalar. */
    private boolean isBoxedScalar(String t) {
        return t.startsWith("java.lang.")
            && !t.equals("java.lang.String")
            && (isIntegral(t) || isFloatingPoint(t) || t.equals("java.lang.Boolean"));
    }

    /**
     * The parameter type of {@code encryptX} for a scalar.
     *
     * <p>Boxed scalars deliberately take the <em>primitive</em> — an established choice in this
     * processor, and one its tests assert. So a boxed field is nullable on the way OUT (a null
     * column decrypts to null) but not on the way in; to store a null, set the entity's field to
     * null directly. The reference types below (BigDecimal, byte[], java.time, arrays, String)
     * take a reference and therefore accept null on both sides.
     */
    private String scalarParamType(String t) {
        // Boolean is a boxed scalar like the rest and takes the primitive on the way in;
        // a boxed parameter would NPE on auto-unboxing instead of storing anything useful.
        if (t.equals("java.lang.Boolean")) return "boolean";
        return getPrimitiveType(t);
    }

    /** Does encryptX take a reference (and so accept null), as opposed to a primitive? */
    private boolean encryptTakesReference(String t) {
        return t.equals("java.lang.String") || t.equals("java.math.BigInteger")
            || isBigDecimal(t) || isByteArray(t) || isTemporal(t) || isArray(t);
    }

    @Override
    public boolean process(Set<? extends TypeElement> annotations, RoundEnvironment roundEnv) {
        // Warn about @Homomorphic on non-@BlindEntity classes, unless an entity in this round
        // extends the class: its fields are generated into that entity's wrapper (#99), so they
        // are not skipped and a "skipping" warning would be false.
        List<TypeMirror> entityTypes = new ArrayList<>();
        for (Element entity : roundEnv.getElementsAnnotatedWith(BlindEntity.class)) {
            entityTypes.add(entity.asType());
        }
        var types = processingEnv.getTypeUtils();
        for (Element element : roundEnv.getElementsAnnotatedWith(Homomorphic.class)) {
            Element enclosing = element.getEnclosingElement();
            if (enclosing != null && enclosing.getAnnotation(BlindEntity.class) != null) {
                continue;
            }
            boolean inherited = enclosing != null && entityTypes.stream().anyMatch(entity ->
                types.isSubtype(types.erasure(entity), types.erasure(enclosing.asType())));
            if (!inherited) {
                processingEnv.getMessager().printMessage(
                    Diagnostic.Kind.WARNING,
                    "@Homomorphic field '" + element.getSimpleName()
                        + "' is not inside a @BlindEntity class, and no @BlindEntity in this "
                        + "compilation extends it — skipping",
                    element);
            }
        }

        for (Element element : roundEnv.getElementsAnnotatedWith(BlindEntity.class)) {
            if (element.getKind() == ElementKind.RECORD) {
                // Not an oversight. The wrapper writes back in place — entity.setX(hex) — and a
                // record's components are final, so there is nothing to write to. Supporting
                // records means a different generated API that returns a new record rather than
                // mutating one, which is a design, not a patch.
                processingEnv.getMessager().printMessage(Diagnostic.Kind.ERROR,
                    "@BlindEntity does not support records: the generated wrapper stores each "
                    + "ciphertext by calling setX(...) on the entity, and a record's components are "
                    + "final. Use a class with a getter and setter per @Homomorphic field.",
                    element);
                continue;
            }
            if (element.getKind() != ElementKind.CLASS) {
                processingEnv.getMessager().printMessage(
                    Diagnostic.Kind.ERROR, "@BlindEntity only applies to classes", element);
                continue;
            }

            TypeElement typeElement = (TypeElement) element;
            if (!validateEntity(typeElement)) {
                continue;
            }

            List<FieldModel> fields = collectFields(typeElement);
            if (fields == null) {
                // collectFields already emitted errors
                continue;
            }

            List<NestedModel> nested = collectNested(typeElement);
            if (nested == null) {
                continue;
            }

            String className   = typeElement.getSimpleName().toString();
            String packageName = processingEnv.getElementUtils()
                    .getPackageOf(typeElement).getQualifiedName().toString();
            generateBlindWrapper(packageName, className, typeElement, fields, nested);
        }
        return true;
    }

    /** A @BlindNested field: the accessor reaches into another entity's wrapper. */
    private record NestedModel(String name, String capName, String wrapperType) {}

    /**
     * Collects @BlindNested fields. The field's type must itself be a @BlindEntity — otherwise the
     * wrapper it names would not exist, and the failure would surface as a bewildering
     * "cannot find symbol XBlindWrapper" in generated code the author never wrote.
     */
    private List<NestedModel> collectNested(TypeElement typeElement) {
        List<NestedModel> result = new ArrayList<>();
        boolean hadError = false;

        List<ExecutableElement> methods = ElementFilter.methodsIn(
            processingEnv.getElementUtils().getAllMembers(typeElement));

        List<VariableElement> fields = fieldsInHierarchy(typeElement, BlindNested.class);
        if (fields == null) {
            return null;
        }
        for (VariableElement field : fields) {
            if (field.getAnnotation(BlindNested.class) == null) {
                continue;
            }
            String fieldName = field.getSimpleName().toString();
            String capName = Character.toUpperCase(fieldName.charAt(0)) + fieldName.substring(1);

            if (field.getAnnotation(Homomorphic.class) != null) {
                processingEnv.getMessager().printMessage(Diagnostic.Kind.ERROR,
                    "Field '" + fieldName + "' is both @Homomorphic and @BlindNested. A field is "
                    + "either an encrypted value or a nested entity, not both.", field);
                hadError = true;
                continue;
            }

            Element fieldType = processingEnv.getTypeUtils().asElement(field.asType());
            if (fieldType == null || fieldType.getAnnotation(BlindEntity.class) == null) {
                processingEnv.getMessager().printMessage(Diagnostic.Kind.ERROR,
                    "@BlindNested field '" + fieldName + "' has type " + field.asType()
                    + ", which is not a @BlindEntity — so it has no generated wrapper to reach into. "
                    + "Annotate that type with @BlindEntity, or drop @BlindNested from this field.",
                    field);
                hadError = true;
                continue;
            }

            String getterName = "get" + capName;
            boolean hasGetter = methods.stream().anyMatch(m ->
                m.getSimpleName().contentEquals(getterName)
                && m.getParameters().isEmpty()
                && m.getModifiers().contains(Modifier.PUBLIC));
            if (!hasGetter) {
                processingEnv.getMessager().printMessage(Diagnostic.Kind.ERROR,
                    "@BlindNested field '" + fieldName + "' needs a public " + getterName + "().",
                    field);
                hadError = true;
                continue;
            }

            // Fully qualified, so the nested entity can live in any package.
            TypeElement nestedType = (TypeElement) fieldType;
            String pkg = processingEnv.getElementUtils()
                    .getPackageOf(nestedType).getQualifiedName().toString();
            String wrapper = (pkg.isEmpty() ? "" : pkg + ".")
                           + nestedType.getSimpleName() + "BlindWrapper";

            result.add(new NestedModel(fieldName, capName, wrapper));
        }
        return hadError ? null : result;
    }

    // ── Validation ────────────────────────────────────────────────────────

    private boolean validateEntity(TypeElement typeElement) {
        boolean ok = true;

        if (typeElement.getModifiers().contains(Modifier.ABSTRACT)) {
            processingEnv.getMessager().printMessage(
                Diagnostic.Kind.ERROR,
                "@BlindEntity class must not be abstract",
                typeElement);
            ok = false;
        }

        // Note: some entities only have parameterized constructors (like Wallet) — that is fine;
        // the wrapper just wraps an existing instance. We only require one constructor to exist.
        // (Relax: just check the class is not an interface — already handled by KIND check.)

        return ok;
    }

    /**
     * The entity's own fields, then each superclass's up to {@code Object}, most-derived first.
     * Scanning only {@code getEnclosedElements()} silently dropped an annotated field declared on a
     * superclass (#99): the build passed and the field had no generated API. The accessors were
     * already looked up with {@code getAllMembers}, which does include inherited ones.
     *
     * <p>A superclass field carrying {@code annotation} whose name a more-derived class reuses is a
     * compile error: both would generate the same methods, and {@code getX()} can only mean one of
     * them. Returns null after reporting it.
     */
    private List<VariableElement> fieldsInHierarchy(TypeElement typeElement,
                                                             Class<? extends java.lang.annotation.Annotation> annotation) {
        List<VariableElement> result = new ArrayList<>();
        java.util.Map<String, TypeElement> seen = new java.util.HashMap<>();
        boolean hadError = false;
        TypeElement current = typeElement;
        while (current != null) {
            for (VariableElement field : ElementFilter.fieldsIn(current.getEnclosedElements())) {
                String name = field.getSimpleName().toString();
                TypeElement redeclaredIn = seen.putIfAbsent(name, current);
                if (redeclaredIn == null) {
                    result.add(field);
                } else if (field.getAnnotation(annotation) != null) {
                    processingEnv.getMessager().printMessage(Diagnostic.Kind.ERROR,
                        "@" + annotation.getSimpleName() + " field '" + name + "' declared in "
                        + current.getQualifiedName() + " is redeclared in " + redeclaredIn.getQualifiedName()
                        + ", so the generated wrapper cannot tell them apart. Rename one of them.",
                        typeElement);
                    hadError = true;
                }
            }
            TypeMirror superclass = current.getSuperclass();
            current = superclass.getKind() == TypeKind.DECLARED
                ? (TypeElement) processingEnv.getTypeUtils().asElement(superclass)
                : null;
            if (current != null && current.getQualifiedName().contentEquals("java.lang.Object")) {
                current = null;
            }
        }
        return hadError ? null : result;
    }

    /**
     * Whether the generated wrapper, which lives in the entity's package but is not a subclass,
     * can call {@code m}: public, or non-private and declared in that same package. An inherited
     * protected accessor from another package used to pass validation and then fail to compile in
     * generated code.
     */
    private boolean callableFromWrapper(ExecutableElement m, TypeElement entity) {
        if (m.getModifiers().contains(Modifier.PUBLIC)) {
            return true;
        }
        if (m.getModifiers().contains(Modifier.PRIVATE)) {
            return false;
        }
        var elements = processingEnv.getElementUtils();
        return elements.getPackageOf(m).equals(elements.getPackageOf(entity));
    }

    /**
     * Walks enclosed elements, collects @Homomorphic fields, validates each.
     * Returns null (not an empty list) if any field had a hard error.
     */
    private List<FieldModel> collectFields(TypeElement typeElement) {
        List<FieldModel> result = new ArrayList<>();
        boolean hadError = false;

        List<ExecutableElement> methods = ElementFilter.methodsIn(
            processingEnv.getElementUtils().getAllMembers(typeElement));

        List<VariableElement> fields = fieldsInHierarchy(typeElement, Homomorphic.class);
        if (fields == null) {
            return null;
        }
        for (VariableElement field : fields) {
            Homomorphic ann = field.getAnnotation(Homomorphic.class);
            if (ann == null) continue;

            String fieldName = field.getSimpleName().toString();
            String capName   = Character.toUpperCase(fieldName.charAt(0)) + fieldName.substring(1);

            // 1. Field type must be String
            if (field.asType().getKind() != TypeKind.DECLARED
                    || !field.asType().toString().equals("java.lang.String")) {
                processingEnv.getMessager().printMessage(
                    Diagnostic.Kind.ERROR,
                    "@Homomorphic field '" + fieldName + "' must be of type String "
                        + "(hex ciphertext storage); found: " + field.asType(),
                    field);
                hadError = true;
                continue;
            }

            // 2. Getter must exist: public String getXxx()
            final String getterName = "get" + capName;
            boolean hasGetter = methods.stream().anyMatch(m ->
                m.getSimpleName().toString().equals(getterName)
                && m.getParameters().isEmpty()
                && m.getReturnType().toString().equals("java.lang.String")
                && callableFromWrapper(m, typeElement));
            if (!hasGetter) {
                processingEnv.getMessager().printMessage(
                    Diagnostic.Kind.ERROR,
                    "@Homomorphic field '" + fieldName + "' is missing getter '"
                        + getterName + "(): String' (public, or non-private in the entity's package, "
                        + "so the generated wrapper can call it)",
                    field);
                hadError = true;
                continue;
            }

            // 3. Setter must exist: public void setXxx(String)
            final String setterName = "set" + capName;
            boolean hasSetter = methods.stream().anyMatch(m ->
                m.getSimpleName().toString().equals(setterName)
                && m.getParameters().size() == 1
                && m.getParameters().get(0).asType().toString().equals("java.lang.String")
                && m.getReturnType().getKind() == TypeKind.VOID
                && callableFromWrapper(m, typeElement));
            if (!hasSetter) {
                processingEnv.getMessager().printMessage(
                    Diagnostic.Kind.ERROR,
                    "@Homomorphic field '" + fieldName + "' is missing setter '"
                        + setterName + "(String): void' (public, or non-private in the entity's package, "
                        + "so the generated wrapper can call it)",
                    field);
                hadError = true;
                continue;
            }

            // 4. Resolve the declared type
            Scheme scheme = ann.scheme();
            TypeMirror typeMirror = null;
            try {
                ann.type();
            } catch (MirroredTypeException e) {
                typeMirror = e.getTypeMirror();
            }
            String typeName = typeMirror != null ? typeMirror.toString() : "java.lang.Void";

            // 5. Type-scheme compatibility — emit errors at compile time rather than
            //    generating methods that unconditionally throw at runtime.
            boolean isFhe  = (scheme == Scheme.BFV || scheme == Scheme.CKKS);
            boolean isBfv  = (scheme == Scheme.BFV);
            boolean isCkks = (scheme == Scheme.CKKS);

            if (!SUPPORTED_TYPES.contains(typeName)) {
                processingEnv.getMessager().printMessage(Diagnostic.Kind.ERROR,
                    "@Homomorphic field '" + fieldName + "': " + typeName + " is not a supported type, "
                    + "so there is no encoding for it. Supported: byte, short, int, long, float, double, "
                    + "boolean (and their boxed forms), String, BigInteger, BigDecimal, byte[], Instant, "
                    + "LocalDate, Duration, short[], int[], long[], float[], double[]. Convert to one of "
                    + "these, or omit type() for the scheme's default.",
                    field);
                hadError = true;
                continue;
            }
            if (typeName.equals("java.math.BigInteger") && isFhe) {
                processingEnv.getMessager().printMessage(Diagnostic.Kind.ERROR,
                    "@Homomorphic field '" + fieldName + "': BigInteger requires Scheme.PAILLIER; a "
                    + scheme + " slot cannot hold an arbitrary-precision integer. "
                    + "Change to @Homomorphic(scheme = Scheme.PAILLIER, type = java.math.BigInteger.class).",
                    field);
                hadError = true;
                continue;
            }
            if (typeName.equals("java.lang.String") && isFhe) {
                processingEnv.getMessager().printMessage(Diagnostic.Kind.ERROR,
                    "@Homomorphic field '" + fieldName + "': String fields require Scheme.PAILLIER; "
                    + "Scheme." + scheme + " does not support string encoding. "
                    + "Change to @Homomorphic(scheme = Scheme.PAILLIER, type = String.class).",
                    field);
                hadError = true;
                continue;
            }
            if (isFloatingPoint(typeName) && !isCkks) {
                processingEnv.getMessager().printMessage(Diagnostic.Kind.ERROR,
                    "@Homomorphic field '" + fieldName + "': float/double fields require Scheme.CKKS; "
                    + "found Scheme." + scheme + ". "
                    + "Change to @Homomorphic(scheme = Scheme.CKKS, type = " + typeName + ".class).",
                    field);
                hadError = true;
                continue;
            }
            if (isBfvArray(typeName) && !isBfv) {
                processingEnv.getMessager().printMessage(Diagnostic.Kind.ERROR,
                    "@Homomorphic field '" + fieldName + "': " + typeName + " fields require Scheme.BFV for SIMD batching; "
                    + "found Scheme." + scheme + ". "
                    + "Change to @Homomorphic(scheme = Scheme.BFV, type = " + typeName + ".class).",
                    field);
                hadError = true;
                continue;
            }
            if (isCkksArray(typeName) && !isCkks) {
                processingEnv.getMessager().printMessage(Diagnostic.Kind.ERROR,
                    "@Homomorphic field '" + fieldName + "': " + typeName + " fields require Scheme.CKKS — "
                    + "it is the only scheme here that encodes real numbers. Found Scheme." + scheme + ". "
                    + "Change to @Homomorphic(scheme = Scheme.CKKS, type = " + typeName + ".class).",
                    field);
                hadError = true;
                continue;
            }
            if ((isBigDecimal(typeName) || isByteArray(typeName) || isTemporal(typeName))
                    && scheme != Scheme.PAILLIER) {
                processingEnv.getMessager().printMessage(Diagnostic.Kind.ERROR,
                    "@Homomorphic field '" + fieldName + "': " + typeName + " is encoded as an exact integer, "
                    + "which requires Scheme.PAILLIER; found Scheme." + scheme + ". "
                    + (isBigDecimal(typeName)
                        ? "CKKS could hold it, but only approximately — never use it for money."
                        : "")
                    + " Change to @Homomorphic(scheme = Scheme.PAILLIER, type = " + typeName + ".class).",
                    field);
                hadError = true;
                continue;
            }

            int scale = ann.scale();
            if (scale != 0 && !isBigDecimal(typeName)) {
                processingEnv.getMessager().printMessage(Diagnostic.Kind.ERROR,
                    "@Homomorphic field '" + fieldName + "': scale() only applies to BigDecimal fields; "
                    + typeName + " has no decimal places to fix.",
                    field);
                hadError = true;
                continue;
            }
            if (scale < 0) {
                processingEnv.getMessager().printMessage(Diagnostic.Kind.ERROR,
                    "@Homomorphic field '" + fieldName + "': scale() must not be negative.", field);
                hadError = true;
                continue;
            }

            result.add(new FieldModel(fieldName, capName, scheme, typeName, scale));
        }

        return hadError ? null : result;
    }

    // ── Code generation ───────────────────────────────────────────────────

    @AIFeatureFlag(flag = "blindbean.apt.async", defaultValue = false)
    private void generateBlindWrapper(String packageName, String className,
                                      TypeElement typeElement, List<FieldModel> fields,
                                      List<NestedModel> nested) {
        String wrapperName = className + "BlindWrapper";
        try {
            // An entity in the unnamed package has an empty packageName: no leading dot, and no
            // package clause below, since "package ;" is not Java.
            JavaFileObject builderFile = processingEnv.getFiler()
                .createSourceFile(packageName.isEmpty() ? wrapperName : packageName + "." + wrapperName,
                                  typeElement);

            boolean needsBigInteger = fields.stream().anyMatch(f -> f.scheme() == Scheme.PAILLIER);
            boolean needsFhe        = fields.stream()
                .anyMatch(f -> f.scheme() == Scheme.BFV || f.scheme() == Scheme.CKKS);
            boolean asyncEnabled    = typeElement.getAnnotation(BlindEntity.class).async()
                                       || "true".equalsIgnoreCase(System.getProperty("blindbean.apt.async"));

            try (PrintWriter out = new PrintWriter(builderFile.openWriter())) {
                // Header
                out.println("// Generated by BlindBean HomomorphicProcessor — do not edit");
                if (!packageName.isEmpty()) {
                    out.println("package " + packageName + ";");
                }
                out.println();

                // Imports
                out.println("import se.deversity.blindbean.core.Ciphertext;");
                out.println("import se.deversity.blindbean.math.BlindMath;");
                out.println("import se.deversity.blindbean.context.BlindContext;");
                out.println("import se.deversity.blindbean.context.BlindRotation;");
                out.println("import se.deversity.blindbean.annotations.Scheme;");
                if (needsBigInteger) {
                    out.println("import java.math.BigInteger;");
                }
                if (needsFhe) {
                    out.println("import se.deversity.blindbean.fhe.FheCiphertextNative;");
                    out.println("import se.deversity.blindbean.fhe.FheContext;");
                }
                if (asyncEnabled) {
                    out.println("import se.deversity.blindbean.async.BlindAsync;");
                    out.println("import java.util.concurrent.CompletableFuture;");
                }
                out.println();

                // Class declaration. The entity is named by its canonical name, not its simple
                // name: a static member class (Bank.Account) is not in scope as "Account" from a
                // top-level wrapper in the same package.
                String entityType = typeElement.getQualifiedName().toString();
                out.println("public class " + wrapperName + " {");
                out.println("    private final " + entityType + " entity;");
                out.println();
                out.println("    public " + wrapperName + "(" + entityType + " entity) {");
                out.println("        this.entity = entity;");
                out.println("    }");

                // Per-field methods
                for (FieldModel f : fields) {
                    // Arithmetic is generated only where it MEANS something. Adding two encoded
                    // strings or two blobs corrupts them; adding two Instants ("Tuesday plus
                    // Thursday") is nonsense. A Duration is a quantity, so it adds fine.
                    boolean mathSupported = !f.typeName().equals("java.lang.String")
                                         && !f.typeName().equals("boolean")
                                         && !f.typeName().equals("java.lang.Boolean")
                                         && !isByteArray(f.typeName())
                                         && !isTemporalPoint(f.typeName());

                    out.println();
                    emitGetCiphertext(out, f);
                    if (asyncEnabled) { out.println(); emitGetCiphertextAsync(out, f); }
                    out.println();
                    emitEncrypt(out, f);
                    if (asyncEnabled) { out.println(); emitEncryptAsync(out, f); }
                    out.println();
                    emitDecrypt(out, f);
                    if (asyncEnabled) { out.println(); emitDecryptAsync(out, f); }

                    // Rotation is ciphertext-level: it applies to every field regardless of scheme
                    // or encoded type — String and boolean included.
                    out.println();
                    emitRotate(out, f);
                    if (asyncEnabled) { out.println(); emitRotateAsync(out, f); }

                    if (mathSupported) {
                        out.println();
                        emitAdd(out, f);
                        if (asyncEnabled) { out.println(); emitAddAsync(out, f); }
                        out.println();
                        emitSub(out, f);
                        if (asyncEnabled) { out.println(); emitSubAsync(out, f); }
                        out.println();
                        emitAddPlain(out, f);
                        if (asyncEnabled) { out.println(); emitAddPlainAsync(out, f); }
                        out.println();
                        emitSubPlain(out, f);
                        if (asyncEnabled) { out.println(); emitSubPlainAsync(out, f); }
                        if (f.scheme() == Scheme.BFV || f.scheme() == Scheme.CKKS) {
                            out.println();
                            emitMultiply(out, f);
                            if (asyncEnabled) { out.println(); emitMultiplyAsync(out, f); }
                            out.println();
                            emitMulPlain(out, f);
                            if (asyncEnabled) { out.println(); emitMulPlainAsync(out, f); }
                        }
                    }
                }

                // Nested entities: hand back the inner entity's own wrapper, so everything it
                // supports is reachable without wrapping it by hand at every call site.
                for (NestedModel n : nested) {
                    out.println();
                    out.println("    /** The nested entity's wrapper, or null if the entity is null. */");
                    out.println("    public " + n.wrapperType() + " " + n.name() + "() {");
                    out.println("        var inner = entity.get" + n.capName() + "();");
                    out.println("        return inner == null ? null : new " + n.wrapperType() + "(inner);");
                    out.println("    }");
                }

                out.println("}");
            }
        } catch (IOException e) {
            processingEnv.getMessager().printMessage(Diagnostic.Kind.ERROR, e.toString());
        }
    }

    // ── Per-method emitters ───────────────────────────────────────────────

    private void emitGetCiphertext(PrintWriter out, FieldModel f) {
        out.println("    public Ciphertext getCiphertext" + f.capName() + "() {");
        if (isNanosTemporal(f.typeName())) {
            out.println("        String stored = entity.get" + f.capName() + "();");
            out.println("        if (stored != null && stored.startsWith(\"" + NANOS_MARKER + "\")) {");
            out.println("            return new Ciphertext(stored.substring(" + NANOS_MARKER.length() + "), Scheme.PAILLIER);");
            out.println("        }");
            out.println("        // Written by the millisecond encoding: hand out nanoseconds, so arithmetic and callers");
            out.println("        // only ever see one unit. The stored column is left as it is.");
            out.println("        var paillier = BlindContext.getPaillier();");
            out.println("        return paillier.encrypt(paillier.decryptSigned(new Ciphertext(stored, Scheme.PAILLIER))");
            out.println("            .multiply(java.math.BigInteger.valueOf(1_000_000L)));");
            out.println("    }");
            return;
        }
        out.println("        return new Ciphertext(entity.get" + f.capName() + "(), Scheme." + f.scheme().name() + ");");
        out.println("    }");
    }

    /**
     * A reference-typed field can be null, and null must survive a round trip — encrypting null
     * writes null, and decrypting a null column returns null rather than throwing on a
     * zero-length hex string.
     */
    private void emitNullGuardOnEncrypt(PrintWriter out, FieldModel f) {
        // Only where the parameter is a reference. A boxed scalar takes the primitive here, so a
        // null check would not compile.
        if (!encryptTakesReference(f.typeName())) return;
        out.println("        if (plain == null) { entity.set" + f.capName() + "(null); return; }");
    }

    private void emitNullGuardOnDecrypt(PrintWriter out, FieldModel f) {
        if (!isNullable(f.typeName())) return;
        out.println("        if (entity.get" + f.capName() + "() == null) return null;");
    }

    private void emitEncrypt(PrintWriter out, FieldModel f) {
        String typeName = f.typeName();

        // ── Types added on top of the original scalar/long[] set ──────────────
        if (isBigDecimal(typeName)) {
            out.println("    public void encrypt" + f.capName() + "(java.math.BigDecimal plain) {");
            emitNullGuardOnEncrypt(out, f);
            out.println("        // Fixed scale: the unscaled integer IS the plaintext. Rounding here would");
            out.println("        // silently lose a cent, so a value with more decimals is rejected instead.");
            out.println("        java.math.BigDecimal fixed = plain.setScale(" + f.scale()
                        + ", java.math.RoundingMode.UNNECESSARY);");
            out.println("        Ciphertext ct = BlindContext.getPaillier().encrypt(fixed.unscaledValue());");
            out.println("        entity.set" + f.capName() + "(ct.hexData());");
            out.println("    }");
            return;
        }
        if (isByteArray(typeName)) {
            out.println("    public void encrypt" + f.capName() + "(byte[] plain) {");
            emitNullGuardOnEncrypt(out, f);
            out.println("        // A BigInteger drops leading zero bytes, so a 0x01 marker is prepended and");
            out.println("        // stripped on the way out — otherwise {0x00, 0x7f} would decrypt as {0x7f}.");
            out.println("        byte[] marked = new byte[plain.length + 1];");
            out.println("        marked[0] = 1;");
            out.println("        System.arraycopy(plain, 0, marked, 1, plain.length);");
            out.println("        Ciphertext ct = BlindContext.getPaillier().encrypt(new java.math.BigInteger(1, marked));");
            out.println("        entity.set" + f.capName() + "(ct.hexData());");
            out.println("    }");
            return;
        }
        if (isTemporal(typeName)) {
            String encode = isNanosTemporal(typeName)
                ? nanosExpr(typeName, "plain")
                : "java.math.BigInteger.valueOf(plain.toEpochDay())";   // LocalDate
            out.println("    public void encrypt" + f.capName() + "(" + typeName + " plain) {");
            emitNullGuardOnEncrypt(out, f);
            out.println("        Ciphertext ct = BlindContext.getPaillier().encrypt(" + encode + ");");
            out.println("        " + storeStatement(f, "ct"));
            out.println("    }");
            return;
        }
        if (isArray(typeName)) {
            boolean bfv = isBfvArray(typeName);
            out.println("    public void encrypt" + f.capName() + "(" + typeName + " plain) {");
            emitNullGuardOnEncrypt(out, f);
            out.println("        FheContext ctx = BlindContext.getFheContext();");
            String arg = emitSlotConversion(out, typeName);
            out.println("        try (FheCiphertextNative ct = new FheCiphertextNative(ctx."
                        + (bfv ? "encryptLongArray" : "encryptDoubleArray") + "(" + arg + "), ctx)) {");
            out.println("            entity.set" + f.capName() + "(ct.toBlindCiphertext().hexData());");
            out.println("        }");
            out.println("    }");
            return;
        }

        if (typeName.equals("java.lang.String")) {
            out.println("    public void encrypt" + f.capName() + "(String plain) {");
            emitNullGuardOnEncrypt(out, f);
            if (f.scheme() == Scheme.PAILLIER) {
                // The bytes become an unsigned magnitude, and a magnitude has no leading zero bytes,
                // so a leading U+0000 (UTF-8 0x00) would vanish on the way back (#222). Refused
                // rather than marked: a marker would change the format of every stored String.
                out.println("        if (!plain.isEmpty() && plain.charAt(0) == '\\u0000') {");
                out.println("            throw new IllegalArgumentException(\"Field '" + f.name()
                    + "' cannot hold a String that starts with U+0000: the encoding drops leading NUL characters\");");
                out.println("        }");
                out.println("        java.math.BigInteger encoded = new java.math.BigInteger(1, plain.getBytes(java.nio.charset.StandardCharsets.UTF_8));");
                out.println("        Ciphertext ct = BlindContext.getPaillier().encrypt(encoded);");
                out.println("        entity.set" + f.capName() + "(ct.hexData());");
            } else {
                out.println("        throw new UnsupportedOperationException(\"String encryption not supported securely on FHE without batching\");");
            }
            out.println("    }");
        } else if (typeName.equals("boolean") || typeName.equals("java.lang.Boolean")) {
            out.println("    public void encrypt" + f.capName() + "(" + scalarParamType(typeName) + " plain) {");
            emitNullGuardOnEncrypt(out, f);
            if (f.scheme() == Scheme.PAILLIER) {
                out.println("        Ciphertext ct = BlindContext.getPaillier().encrypt(plain ? java.math.BigInteger.ONE : java.math.BigInteger.ZERO);");
                out.println("        entity.set" + f.capName() + "(ct.hexData());");
            } else if (f.scheme() == Scheme.BFV) {
                out.println("        FheContext ctx = BlindContext.getFheContext();");
                out.println("        try (FheCiphertextNative ct = new FheCiphertextNative(ctx.encryptLong(plain ? 1L : 0L), ctx)) {");
                out.println("            entity.set" + f.capName() + "(ct.toBlindCiphertext().hexData());");
                out.println("        }");
            } else {
                out.println("        FheContext ctx = BlindContext.getFheContext();");
                out.println("        try (FheCiphertextNative ct = new FheCiphertextNative(ctx.encryptDouble(plain ? 1.0 : 0.0), ctx)) {");
                out.println("            entity.set" + f.capName() + "(ct.toBlindCiphertext().hexData());");
                out.println("        }");
            }
            out.println("    }");
        } else if (isIntegral(typeName)) {
            String pType = scalarParamType(typeName);
            switch (f.scheme()) {
                case PAILLIER -> {
                    out.println("    public void encrypt" + f.capName() + "(" + pType + " plain) {");
                    emitNullGuardOnEncrypt(out, f);
                    out.println("        Ciphertext ct = BlindContext.getPaillier().encrypt(java.math.BigInteger.valueOf(plain));");
                    out.println("        entity.set" + f.capName() + "(ct.hexData());");
                    out.println("    }");
                }
                case BFV -> {
                    out.println("    public void encrypt" + f.capName() + "(" + pType + " plain) {");
                    emitNullGuardOnEncrypt(out, f);
                    out.println("        FheContext ctx = BlindContext.getFheContext();");
                    out.println("        try (FheCiphertextNative ct = new FheCiphertextNative(ctx.encryptLong((long)plain), ctx)) {");
                    out.println("            entity.set" + f.capName() + "(ct.toBlindCiphertext().hexData());");
                    out.println("        }");
                    out.println("    }");
                }
                case CKKS -> {
                    out.println("    public void encrypt" + f.capName() + "(" + pType + " plain) {");
                    emitNullGuardOnEncrypt(out, f);
                    out.println("        FheContext ctx = BlindContext.getFheContext();");
                    out.println("        try (FheCiphertextNative ct = new FheCiphertextNative(ctx.encryptDouble((double)plain), ctx)) {");
                    out.println("            entity.set" + f.capName() + "(ct.toBlindCiphertext().hexData());");
                    out.println("        }");
                    out.println("    }");
                }
            }
        } else if (isFloatingPoint(typeName)) {
            String pType = scalarParamType(typeName);
            if (f.scheme() == Scheme.CKKS) {
                out.println("    public void encrypt" + f.capName() + "(" + pType + " plain) {");
                emitNullGuardOnEncrypt(out, f);
                out.println("        FheContext ctx = BlindContext.getFheContext();");
                out.println("        try (FheCiphertextNative ct = new FheCiphertextNative(ctx.encryptDouble((double)plain), ctx)) {");
                out.println("            entity.set" + f.capName() + "(ct.toBlindCiphertext().hexData());");
                out.println("        }");
                out.println("    }");
            } else {
                out.println("    public void encrypt" + f.capName() + "(" + pType + " plain) {");
                out.println("        throw new UnsupportedOperationException(\"Floating point types require Scheme.CKKS\");");
                out.println("    }");
            }
        } else if (typeName.equals("long[]")) {
            if (f.scheme() == Scheme.BFV) {
                out.println("    public void encrypt" + f.capName() + "(long[] plain) {");
                out.println("        FheContext ctx = BlindContext.getFheContext();");
                out.println("        try (FheCiphertextNative ct = new FheCiphertextNative(ctx.encryptLongArray(plain), ctx)) {");
                out.println("            entity.set" + f.capName() + "(ct.toBlindCiphertext().hexData());");
                out.println("        }");
                out.println("    }");
            } else {
                out.println("    public void encrypt" + f.capName() + "(long[] plain) {");
                out.println("        throw new UnsupportedOperationException(\"long[] array batching is exclusively supported by Scheme.BFV\");");
                out.println("    }");
            }
        } else {
            // Default mapping
            switch (f.scheme()) {
                case PAILLIER -> {
                    out.println("    public void encrypt" + f.capName() + "(java.math.BigInteger plain) {");
                    // No-op unless the declared type is a nullable reference (BigInteger);
                    // the java.lang.Void default emits no guard, exactly as before.
                    emitNullGuardOnEncrypt(out, f);
                    out.println("        Ciphertext ct = BlindContext.getPaillier().encrypt(plain);");
                    out.println("        entity.set" + f.capName() + "(ct.hexData());");
                    out.println("    }");
                }
                case BFV -> {
                    out.println("    public void encrypt" + f.capName() + "(long plain) {");
                    out.println("        FheContext ctx = BlindContext.getFheContext();");
                    out.println("        try (FheCiphertextNative ct = new FheCiphertextNative(ctx.encryptLong(plain), ctx)) {");
                    out.println("            entity.set" + f.capName() + "(ct.toBlindCiphertext().hexData());");
                    out.println("        }");
                    out.println("    }");
                }
                case CKKS -> {
                    out.println("    public void encrypt" + f.capName() + "(double plain) {");
                    out.println("        FheContext ctx = BlindContext.getFheContext();");
                    out.println("        try (FheCiphertextNative ct = new FheCiphertextNative(ctx.encryptDouble(plain), ctx)) {");
                    out.println("            entity.set" + f.capName() + "(ct.toBlindCiphertext().hexData());");
                    out.println("        }");
                    out.println("    }");
                }
            }
        }
    }

    private void emitDecrypt(PrintWriter out, FieldModel f) {
        String typeName = f.typeName();

        if (isBigDecimal(typeName)) {
            out.println("    public java.math.BigDecimal decrypt" + f.capName() + "() {");
            emitNullGuardOnDecrypt(out, f);
            out.println("        java.math.BigInteger unscaled = BlindContext.getPaillier().decryptSigned(getCiphertext" + f.capName() + "());");
            out.println("        return new java.math.BigDecimal(unscaled, " + f.scale() + ");");
            out.println("    }");
            return;
        }
        if (isByteArray(typeName)) {
            out.println("    public byte[] decrypt" + f.capName() + "() {");
            emitNullGuardOnDecrypt(out, f);
            out.println("        java.math.BigInteger encoded = BlindContext.getPaillier().decrypt(getCiphertext" + f.capName() + "());");
            out.println("        byte[] raw = encoded.toByteArray();");
            out.println("        // Drop BigInteger's sign byte if it added one, then the 0x01 length marker.");
            out.println("        int off = (raw[0] == 0) ? 1 : 0;");
            out.println("        return java.util.Arrays.copyOfRange(raw, off + 1, raw.length);");
            out.println("    }");
            return;
        }
        if (isTemporal(typeName)) {
            out.println("    public " + typeName + " decrypt" + f.capName() + "() {");
            emitNullGuardOnDecrypt(out, f);
            if (!isNanosTemporal(typeName)) {   // LocalDate
                emitRangeCheckedPaillierDecode(out, f, 63, "long", "getCiphertext" + f.capName() + "()");
                out.println("        return java.time.LocalDate.ofEpochDay(v.longValue());");
                out.println("    }");
                return;
            }
            boolean instant = typeName.equals("java.time.Instant");
            out.println("        String stored = entity.get" + f.capName() + "();");
            out.println("        if (!stored.startsWith(\"" + NANOS_MARKER + "\")) {");
            out.println("            // A legacy column, written by the millisecond encoding.");
            out.println("            java.math.BigInteger v = BlindContext.getPaillier().decryptSigned(new Ciphertext(stored, Scheme.PAILLIER));");
            emitRangeCheck(out, f, "v", 63, "long", "            ");
            out.println("            return " + (instant ? "java.time.Instant.ofEpochMilli" : "java.time.Duration.ofMillis") + "(v.longValue());");
            out.println("        }");
            out.println("        java.math.BigInteger v = BlindContext.getPaillier().decryptSigned(");
            out.println("            new Ciphertext(stored.substring(" + NANOS_MARKER.length() + "), Scheme.PAILLIER));");
            out.println("        java.math.BigInteger[] secondsAndNanos = v.divideAndRemainder(java.math.BigInteger.valueOf(1_000_000_000L));");
            emitRangeCheck(out, f, "secondsAndNanos[0]", 63, "long seconds", "        ");
            out.println("        // The remainder takes the sign of v; both factories normalise a negative adjustment.");
            out.println("        return " + (instant ? "java.time.Instant.ofEpochSecond" : "java.time.Duration.ofSeconds")
                + "(secondsAndNanos[0].longValue(), secondsAndNanos[1].longValue());");
            out.println("    }");
            return;
        }
        if (isBfvArray(typeName)) {
            String elem = elementType(typeName);
            out.println("    public " + typeName + " decrypt" + f.capName() + "() {");
            emitNullGuardOnDecrypt(out, f);
            out.println("        FheContext ctx = BlindContext.getFheContext();");
            out.println("        try (FheCiphertextNative ct = FheCiphertextNative.fromBlindCiphertext(ctx, getCiphertext" + f.capName() + "())) {");
            out.println("            long[] slots = ctx.decryptLongArray(ct.handle());");
            if (typeName.equals("long[]")) {
                out.println("            return slots;");
            } else {
                out.println("            " + typeName + " result = new " + elem + "[slots.length];");
                out.println("            for (int i = 0; i < slots.length; i++) {");
                emitBfvRangeCheck(out, elem, "slots[i]", "slot \" + i + \" of field '" + f.name() + "'", "                ");
                out.println("                result[i] = (" + elem + ") slots[i];");
                out.println("            }");
                out.println("            return result;");
            }
            out.println("        }");
            out.println("    }");
            return;
        }
        if (isCkksArray(typeName)) {
            String elem = elementType(typeName);
            out.println("    public " + typeName + " decrypt" + f.capName() + "() {");
            emitNullGuardOnDecrypt(out, f);
            out.println("        FheContext ctx = BlindContext.getFheContext();");
            out.println("        try (FheCiphertextNative ct = FheCiphertextNative.fromBlindCiphertext(ctx, getCiphertext" + f.capName() + "())) {");
            out.println("            double[] slots = ctx.decryptDoubleArray(ct.handle());");
            if (typeName.equals("double[]")) {
                out.println("            return slots;");
            } else {
                out.println("            " + typeName + " result = new " + elem + "[slots.length];");
                out.println("            for (int i = 0; i < slots.length; i++) result[i] = (" + elem + ") slots[i];");
                out.println("            return result;");
            }
            out.println("        }");
            out.println("    }");
            return;
        }

        if (typeName.equals("java.lang.String")) {
            out.println("    public String decrypt" + f.capName() + "() {");
            emitNullGuardOnDecrypt(out, f);
            if (f.scheme() == Scheme.PAILLIER) {
                out.println("        java.math.BigInteger encoded = BlindContext.getPaillier().decrypt(getCiphertext" + f.capName() + "());");
                out.println("        if (encoded.signum() == 0) return \"\";");
                out.println("        byte[] raw = encoded.toByteArray();");
                out.println("        // encrypt() encoded the UTF-8 bytes as an unsigned magnitude, so drop the");
                out.println("        // sign byte toByteArray() prepends when the leading byte is >= 0x80");
                out.println("        int off = (raw[0] == 0) ? 1 : 0;");
                out.println("        return new String(raw, off, raw.length - off, java.nio.charset.StandardCharsets.UTF_8);");
            } else {
                out.println("        throw new UnsupportedOperationException(\"String decryption not supported on FHE.\");");
            }
            out.println("    }");
        } else if (typeName.equals("boolean") || typeName.equals("java.lang.Boolean")) {
            // A boxed Boolean must return the boxed type: the null guard below emits
            // `return null;`, which does not compile against a primitive return.
            String rType = typeName.equals("java.lang.Boolean") ? "Boolean" : "boolean";
            out.println("    public " + rType + " decrypt" + f.capName() + "() {");
            emitNullGuardOnDecrypt(out, f);
            if (f.scheme() == Scheme.PAILLIER) {
                out.println("        return java.math.BigInteger.ZERO.compareTo(BlindContext.getPaillier().decrypt(getCiphertext" + f.capName() + "())) != 0;");
            } else if (f.scheme() == Scheme.BFV) {
                out.println("        FheContext ctx = BlindContext.getFheContext();");
                out.println("        try (FheCiphertextNative ct = FheCiphertextNative.fromBlindCiphertext(ctx, getCiphertext" + f.capName() + "())) {");
                out.println("            return ctx.decryptLong(ct.handle()) != 0L;");
                out.println("        }");
            } else {
                // CKKS decrypts an encrypted 0.0 to 0.0 plus noise, never exactly 0.0, so comparing
                // against 0.0 read nearly every false as true. Round to the nearest integer first.
                out.println("        FheContext ctx = BlindContext.getFheContext();");
                out.println("        try (FheCiphertextNative ct = FheCiphertextNative.fromBlindCiphertext(ctx, getCiphertext" + f.capName() + "())) {");
                out.println("            return Math.round(ctx.decryptDouble(ct.handle())) != 0L;");
                out.println("        }");
            }
            out.println("    }");
        } else if (isIntegral(typeName)) {
            String pType = getPrimitiveType(typeName);
            switch (f.scheme()) {
                case PAILLIER -> {
                    String rType = boxedDecryptReturnType(f);
                    out.println("    public " + f.typeName() + " decrypt" + f.capName() + "() {");
                    emitNullGuardOnDecrypt(out, f);
                    int bits = switch (pType) {
                        case "byte"  -> 7;
                        case "short" -> 15;
                        case "int"   -> 31;
                        default      -> 63;
                    };
                    emitRangeCheckedPaillierDecode(out, f, bits, pType, "getCiphertext" + f.capName() + "()");
                    out.println("        return (" + rType + ")(" + pType + ")v.longValue();");
                    out.println("    }");
                }
                case BFV -> {
                    String rType = boxedDecryptReturnType(f);
                    out.println("    public " + f.typeName() + " decrypt" + f.capName() + "() {");
                    emitNullGuardOnDecrypt(out, f);
                    out.println("        FheContext ctx = BlindContext.getFheContext();");
                    out.println("        try (FheCiphertextNative ct = FheCiphertextNative.fromBlindCiphertext(ctx, getCiphertext" + f.capName() + "())) {");
                    out.println("            long v = ctx.decryptLong(ct.handle());");
                    emitBfvRangeCheck(out, pType, "v", "field '" + f.name() + "'", "            ");
                    out.println("            return (" + rType + ")(" + pType + ")v;");
                    out.println("        }");
                    out.println("    }");
                }
                case CKKS -> {
                    String rType = boxedDecryptReturnType(f);
                    out.println("    public " + f.typeName() + " decrypt" + f.capName() + "() {");
                    emitNullGuardOnDecrypt(out, f);
                    // Round, never cast: CKKS hands back 41.9999999 as often as 42.0000001, and a
                    // cast truncates toward zero, so about half of all decrypts lost one.
                    out.println("        FheContext ctx = BlindContext.getFheContext();");
                    out.println("        try (FheCiphertextNative ct = FheCiphertextNative.fromBlindCiphertext(ctx, getCiphertext" + f.capName() + "())) {");
                    out.println("            double v = ctx.decryptDouble(ct.handle());");
                    emitCkksRangeCheck(out, f, pType);
                    out.println("            return (" + rType + ")(" + pType + ")Math.round(v);");
                    out.println("        }");
                    out.println("    }");
                }
            }
        } else if (isFloatingPoint(typeName)) {
            String pType = getPrimitiveType(typeName);
            if (f.scheme() == Scheme.CKKS) {
                String rType = boxedDecryptReturnType(f);
                out.println("    public " + f.typeName() + " decrypt" + f.capName() + "() {");
                emitNullGuardOnDecrypt(out, f);
                out.println("        FheContext ctx = BlindContext.getFheContext();");
                out.println("        try (FheCiphertextNative ct = FheCiphertextNative.fromBlindCiphertext(ctx, getCiphertext" + f.capName() + "())) {");
                out.println("            return (" + rType + ")(" + pType + ")ctx.decryptDouble(ct.handle());");
                out.println("        }");
                out.println("    }");
            } else {
                out.println("    public " + f.typeName() + " decrypt" + f.capName() + "() {");
                emitNullGuardOnDecrypt(out, f);
                out.println("        throw new UnsupportedOperationException(\"Floating point types require Scheme.CKKS\");");
                out.println("    }");
            }
        } else if (typeName.equals("long[]")) {
            if (f.scheme() == Scheme.BFV) {
                out.println("    public long[] decrypt" + f.capName() + "() {");
                emitNullGuardOnDecrypt(out, f);
                out.println("        FheContext ctx = BlindContext.getFheContext();");
                out.println("        try (FheCiphertextNative ct = FheCiphertextNative.fromBlindCiphertext(ctx, getCiphertext" + f.capName() + "())) {");
                out.println("            return ctx.decryptLongArray(ct.handle());");
                out.println("        }");
                out.println("    }");
            } else {
                out.println("    public long[] decrypt" + f.capName() + "() {");
                emitNullGuardOnDecrypt(out, f);
                out.println("        throw new UnsupportedOperationException(\"long[] array batching is exclusively supported by Scheme.BFV\");");
                out.println("    }");
            }
        } else {
            // Default mapping
            switch (f.scheme()) {
                case PAILLIER -> {
                    out.println("    public java.math.BigInteger decrypt" + f.capName() + "() {");
                    emitNullGuardOnDecrypt(out, f);
                    out.println("        return BlindContext.getPaillier().decryptSigned(getCiphertext" + f.capName() + "());");
                    out.println("    }");
                }
                case BFV -> {
                    out.println("    public long decrypt" + f.capName() + "() {");
                    emitNullGuardOnDecrypt(out, f);
                    out.println("        FheContext ctx = BlindContext.getFheContext();");
                    out.println("        try (FheCiphertextNative ct = FheCiphertextNative.fromBlindCiphertext(ctx, getCiphertext" + f.capName() + "())) {");
                    out.println("            return ctx.decryptLong(ct.handle());");
                    out.println("        }");
                    out.println("    }");
                }
                case CKKS -> {
                    out.println("    public double decrypt" + f.capName() + "() {");
                    emitNullGuardOnDecrypt(out, f);
                    out.println("        FheContext ctx = BlindContext.getFheContext();");
                    out.println("        try (FheCiphertextNative ct = FheCiphertextNative.fromBlindCiphertext(ctx, getCiphertext" + f.capName() + "())) {");
                    out.println("            return ctx.decryptDouble(ct.handle());");
                    out.println("        }");
                    out.println("    }");
                }
            }
        }
    }

    /**
     * Emits the key-rotation hook: re-encrypts the stored ciphertext under the session's target
     * keys and writes it straight back to the entity, so the plaintext never surfaces to the
     * caller.
     */
    private void emitRotate(PrintWriter out, FieldModel f) {
        out.println("    public void rotate" + f.capName() + "(BlindRotation rotation) {");
        // A null column has nothing to rotate. The stored field is a String for every declared
        // type — primitives included — so this guard is unconditional: without it the first null
        // row kills an entire rotation batch with an NPE thrown from generated code.
        out.println("        if (entity.get" + f.capName() + "() == null) return;");
        if (isNanosTemporal(f.typeName())) {
            // Rotate the stored ciphertext as it is, unit and all. Going through getCiphertext
            // would upgrade a legacy column under whatever key the thread holds, which during a
            // rotation need not be the one that wrote it. Rotation preserves the plaintext, so a
            // legacy column stays a legacy column and a marked one keeps its marker.
            out.println("        String stored = entity.get" + f.capName() + "();");
            out.println("        boolean nanos = stored.startsWith(\"" + NANOS_MARKER + "\");");
            out.println("        Ciphertext rotated = rotation.rotate(new Ciphertext(nanos ? stored.substring("
                + NANOS_MARKER.length() + ") : stored, Scheme.PAILLIER));");
            out.println("        entity.set" + f.capName() + "((nanos ? \"" + NANOS_MARKER + "\" : \"\") + rotated.hexData());");
            out.println("    }");
            return;
        }
        out.println("        Ciphertext rotated = rotation.rotate(getCiphertext" + f.capName() + "());");
        out.println("        entity.set" + f.capName() + "(rotated.hexData());");
        out.println("    }");
    }

    private void emitRotateAsync(PrintWriter out, FieldModel f) {
        emitRunAsync(out, "rotate", f.capName(), "BlindRotation", "rotation");
    }

    private void emitAdd(PrintWriter out, FieldModel f) {
        out.println("    public void add" + f.capName() + "(Ciphertext other) {");
        out.println("        Ciphertext sum = BlindMath.add(getCiphertext" + f.capName() + "(), other);");
        out.println("        " + storeStatement(f, "sum"));
        out.println("    }");
    }

    private void emitSub(PrintWriter out, FieldModel f) {
        out.println("    public void sub" + f.capName() + "(Ciphertext other) {");
        out.println("        Ciphertext diff = BlindMath.subtract(getCiphertext" + f.capName() + "(), other);");
        out.println("        " + storeStatement(f, "diff"));
        out.println("    }");
    }

    /**
     * The plaintext overload of a homomorphic op ({@code addX(42)} rather than
     * {@code addX(someCiphertext)}) for the types added beyond the original scalar set. Each one
     * encrypts the operand under the field's own scheme and delegates to the ciphertext overload,
     * so the encoding stays in exactly one place — the same one {@code encryptX} uses.
     *
     * @return true if it handled the type, leaving the caller nothing to do
     */
    private boolean emitPlainOverloadForNewTypes(PrintWriter out, FieldModel f, String op) {
        String t = f.typeName();
        String m = op + f.capName();

        if (isBigDecimal(t)) {
            out.println("    public void " + m + "(java.math.BigDecimal plain) {");
            out.println("        java.math.BigDecimal fixed = plain.setScale(" + f.scale()
                        + ", java.math.RoundingMode.UNNECESSARY);");
            out.println("        " + m + "(BlindContext.getPaillier().encrypt(fixed.unscaledValue()));");
            out.println("    }");
            return true;
        }
        if (isDuration(t)) {
            out.println("    public void " + m + "(java.time.Duration plain) {");
            out.println("        " + m + "(BlindContext.getPaillier().encrypt(" + nanosExpr(t, "plain") + "));");
            out.println("    }");
            return true;
        }
        if (isArray(t)) {
            boolean bfv = isBfvArray(t);
            out.println("    public void " + m + "(" + t + " plain) {");
            out.println("        FheContext ctx = BlindContext.getFheContext();");
            String arg = emitSlotConversion(out, t);
            out.println("        try (FheCiphertextNative ct = new FheCiphertextNative(ctx."
                        + (bfv ? "encryptLongArray" : "encryptDoubleArray") + "(" + arg + "), ctx)) {");
            out.println("            " + m + "(ct.toBlindCiphertext());");
            out.println("        }");
            out.println("    }");
            return true;
        }
        return false;
    }

    /**
     * Widens {@code plain} to the slot type the bridge takes — {@code long[]} for BFV,
     * {@code double[]} for CKKS — and returns the expression to pass. When the field is already the
     * slot type there is nothing to widen, so {@code plain} is passed straight through rather than
     * aliased through a pointless local.
     */
    private String emitSlotConversion(PrintWriter out, String typeName) {
        boolean bfv = isBfvArray(typeName);
        String slotType = bfv ? "long" : "double";
        if (typeName.equals(slotType + "[]")) {
            return "plain";
        }
        out.println("        " + slotType + "[] slots = new " + slotType + "[plain.length];");
        out.println("        for (int i = 0; i < plain.length; i++) slots[i] = plain[i];");
        return "slots";
    }

    private void emitAddPlain(PrintWriter out, FieldModel f) {
        if (emitPlainOverloadForNewTypes(out, f, "add")) return;
        switch (f.scheme()) {
            case PAILLIER -> {
                out.println("    public void add" + f.capName() + "(BigInteger plain) {");
                out.println("        Ciphertext ct = BlindContext.getPaillier().encrypt(plain);");
                out.println("        add" + f.capName() + "(ct);");
                out.println("    }");
            }
            case BFV -> {
                out.println("    public void add" + f.capName() + "(long plain) {");
                out.println("        FheContext ctx = BlindContext.getFheContext();");
                out.println("        try (FheCiphertextNative ct = new FheCiphertextNative(ctx.encryptLong(plain), ctx)) {");
                out.println("            add" + f.capName() + "(ct.toBlindCiphertext());");
                out.println("        }");
                out.println("    }");
            }
            case CKKS -> {
                out.println("    public void add" + f.capName() + "(double plain) {");
                out.println("        FheContext ctx = BlindContext.getFheContext();");
                out.println("        try (FheCiphertextNative ct = new FheCiphertextNative(ctx.encryptDouble(plain), ctx)) {");
                out.println("            add" + f.capName() + "(ct.toBlindCiphertext());");
                out.println("        }");
                out.println("    }");
            }
            default -> throw new IllegalStateException("Unsupported scheme: " + f.scheme());
        }
    }

    private void emitSubPlain(PrintWriter out, FieldModel f) {
        if (emitPlainOverloadForNewTypes(out, f, "sub")) return;
        switch (f.scheme()) {
            case PAILLIER -> {
                out.println("    public void sub" + f.capName() + "(BigInteger plain) {");
                out.println("        Ciphertext ct = BlindContext.getPaillier().encrypt(plain);");
                out.println("        sub" + f.capName() + "(ct);");
                out.println("    }");
            }
            case BFV -> {
                out.println("    public void sub" + f.capName() + "(long plain) {");
                out.println("        FheContext ctx = BlindContext.getFheContext();");
                out.println("        try (FheCiphertextNative ct = new FheCiphertextNative(ctx.encryptLong(plain), ctx)) {");
                out.println("            sub" + f.capName() + "(ct.toBlindCiphertext());");
                out.println("        }");
                out.println("    }");
            }
            case CKKS -> {
                out.println("    public void sub" + f.capName() + "(double plain) {");
                out.println("        FheContext ctx = BlindContext.getFheContext();");
                out.println("        try (FheCiphertextNative ct = new FheCiphertextNative(ctx.encryptDouble(plain), ctx)) {");
                out.println("            sub" + f.capName() + "(ct.toBlindCiphertext());");
                out.println("        }");
                out.println("    }");
            }
            default -> throw new IllegalStateException("Unsupported scheme: " + f.scheme());
        }
    }

    private void emitMultiply(PrintWriter out, FieldModel f) {
        out.println("    public void mul" + f.capName() + "(Ciphertext other) {");
        out.println("        Ciphertext product = BlindMath.multiply(getCiphertext" + f.capName() + "(), other);");
        out.println("        entity.set" + f.capName() + "(product.hexData());");
        out.println("    }");
    }

    private void emitMulPlain(PrintWriter out, FieldModel f) {
        // mul is only reached for BFV/CKKS (Paillier cannot multiply), so BigDecimal/Duration —
        // both Paillier-only — never land here.
        if (emitPlainOverloadForNewTypes(out, f, "mul")) return;
        switch (f.scheme()) {
            case BFV -> {
                out.println("    public void mul" + f.capName() + "(long plain) {");
                out.println("        FheContext ctx = BlindContext.getFheContext();");
                out.println("        try (FheCiphertextNative ct = new FheCiphertextNative(ctx.encryptLong(plain), ctx)) {");
                out.println("            mul" + f.capName() + "(ct.toBlindCiphertext());");
                out.println("        }");
                out.println("    }");
            }
            case CKKS -> {
                out.println("    public void mul" + f.capName() + "(double plain) {");
                out.println("        FheContext ctx = BlindContext.getFheContext();");
                out.println("        try (FheCiphertextNative ct = new FheCiphertextNative(ctx.encryptDouble(plain), ctx)) {");
                out.println("            mul" + f.capName() + "(ct.toBlindCiphertext());");
                out.println("        }");
                out.println("    }");
            }
            default -> throw new IllegalStateException("Unsupported scheme: " + f.scheme());
        }
    }

    // ── Async emit helpers ────────────────────────────────────────────────

    private void emitGetCiphertextAsync(PrintWriter out, FieldModel f) {
        emitSupplyAsync(out, "getCiphertext", f.capName(), "Ciphertext");
    }

    private void emitEncryptAsync(PrintWriter out, FieldModel f) {
        emitRunAsync(out, "encrypt", f.capName(), encryptParamType(f), "plain");
    }

    /**
     * Emits {@code v}, the field's exact signed Paillier plaintext, and a check that it fits in
     * {@code bits} magnitude bits. Paillier holds the exact sum, so a homomorphic add or sub that
     * left the field's range is detectable here; narrowing with {@code longValue()} and a cast
     * would turn it into a plausible wrong number instead (#220). {@code bitLength()} excludes the
     * sign, so {@code <= 31} is exactly the {@code int} range, MIN_VALUE included. The message names
     * the field and type but never the value: it is decrypted plaintext.
     */
    private void emitRangeCheckedPaillierDecode(PrintWriter out, FieldModel f, int bits, String typeLabel, String ctExpr) {
        out.println("        java.math.BigInteger v = BlindContext.getPaillier().decryptSigned(" + ctExpr + ");");
        emitRangeCheck(out, f, "v", bits, typeLabel, "        ");
    }

    private void emitRangeCheck(PrintWriter out, FieldModel f, String var, int bits, String typeLabel, String indent) {
        out.println(indent + "if (" + var + ".bitLength() > " + bits + ") {");
        out.println(indent + "    throw new ArithmeticException(\"Decrypted value of field '" + f.name()
            + "' does not fit in " + typeLabel + ": a homomorphic add or sub overflowed the field's range\");");
        out.println(indent + "}");
    }

    /**
     * The BFV twin of {@link #emitRangeCheck}: refuses a slot value that {@code type} cannot hold.
     * Two {@code short}s at 30,000 add to 60,000, well inside a slot, and the narrowing cast made it
     * -5,536. Emitted for {@code byte} and {@code short} only: a slot is about 20 bits, so nothing
     * it can carry leaves the range of {@code int} or {@code long}.
     *
     * @param what the start of the sentence in the message, as it stands inside a string literal
     */
    private void emitBfvRangeCheck(PrintWriter out, String type, String value, String what, String indent) {
        String box = switch (type) {
            case "byte"  -> "Byte";
            case "short" -> "Short";
            default      -> null;
        };
        if (box == null) return;
        out.println(indent + "if (" + value + " < " + box + ".MIN_VALUE || " + value + " > " + box + ".MAX_VALUE) {");
        out.println(indent + "    throw new ArithmeticException(\"Decrypted value of " + what
            + " does not fit in " + type + ": a homomorphic operation overflowed the field's range\");");
        out.println(indent + "}");
    }

    /**
     * Refuses a CKKS value whose rounding leaves the integral type. The bounds are half a unit
     * outside the type's own, matching {@code Math.round}, and the comparison is written so that a
     * NaN fails it. {@code long} needs it as well: {@code Math.round} saturates there, which would
     * return {@code Long.MAX_VALUE} for any larger sum.
     */
    private void emitCkksRangeCheck(PrintWriter out, FieldModel f, String type) {
        String box = switch (type) {
            case "byte"  -> "Byte";
            case "short" -> "Short";
            case "int"   -> "Integer";
            default      -> "Long";
        };
        out.println("            if (!(v >= " + box + ".MIN_VALUE - 0.5 && v < " + box + ".MAX_VALUE + 0.5)) {");
        out.println("                throw new ArithmeticException(\"Decrypted value of field '" + f.name()
            + "' does not fit in " + type + ": a homomorphic operation overflowed the field's range\");");
        out.println("            }");
    }

    private void emitDecryptAsync(PrintWriter out, FieldModel f) {
        emitSupplyAsync(out, "decrypt", f.capName(), boxedDecryptReturnType(f));
    }

    private void emitAddAsync(PrintWriter out, FieldModel f) {
        emitRunAsync(out, "add", f.capName(), "Ciphertext", "other");
    }

    private void emitSubAsync(PrintWriter out, FieldModel f) {
        emitRunAsync(out, "sub", f.capName(), "Ciphertext", "other");
    }

    private void emitAddPlainAsync(PrintWriter out, FieldModel f) {
        emitRunAsync(out, "add", f.capName(), plainMathParamType(f), "plain");
    }

    private void emitSubPlainAsync(PrintWriter out, FieldModel f) {
        emitRunAsync(out, "sub", f.capName(), plainMathParamType(f), "plain");
    }

    private void emitMultiplyAsync(PrintWriter out, FieldModel f) {
        emitRunAsync(out, "mul", f.capName(), "Ciphertext", "other");
    }

    private void emitMulPlainAsync(PrintWriter out, FieldModel f) {
        emitRunAsync(out, "mul", f.capName(), plainMathParamType(f), "plain");
    }

    /** Emits a {@code CompletableFuture<Void>} method delegating to {@code BlindAsync.runAsync}. */
    private void emitRunAsync(PrintWriter out, String prefix, String capName, String paramType, String paramName) {
        out.println("    public CompletableFuture<Void> " + prefix + capName + "Async(" + paramType + " " + paramName + ") {");
        out.println("        return BlindAsync.runAsync(() -> " + prefix + capName + "(" + paramName + "));");
        out.println("    }");
    }

    /** Emits a {@code CompletableFuture<T>} no-arg method delegating to {@code BlindAsync.supplyAsync}. */
    private void emitSupplyAsync(PrintWriter out, String prefix, String capName, String returnType) {
        out.println("    public CompletableFuture<" + returnType + "> " + prefix + capName + "Async() {");
        out.println("        return BlindAsync.supplyAsync(() -> " + prefix + capName + "());");
        out.println("    }");
    }

    // ── Type helpers ──────────────────────────────────────────────────────

    /** Returns the Java source type for the encrypt() parameter of this field. */
    private String encryptParamType(FieldModel f) {
        String typeName = f.typeName();
        if (typeName.equals("java.lang.String"))                          return "String";
        if (typeName.equals("boolean") || typeName.equals("java.lang.Boolean")) return scalarParamType(typeName);
        // These are taken and returned as themselves.
        if (isBigDecimal(typeName) || isByteArray(typeName) || isTemporal(typeName)
                || isArray(typeName))                                     return typeName;
        if (isIntegral(typeName))                                         return scalarParamType(typeName);
        if (isFloatingPoint(typeName))                                    return scalarParamType(typeName);
        return switch (f.scheme()) {
            case PAILLIER -> "java.math.BigInteger";
            case BFV      -> "long";
            case CKKS     -> "double";
            default       -> "java.math.BigInteger";
        };
    }

    /**
     * Returns the boxed Java source type for the decrypt() return value,
     * suitable as a {@code CompletableFuture<T>} type argument.
     */
    private String boxedDecryptReturnType(FieldModel f) {
        String typeName = f.typeName();
        if (typeName.equals("java.lang.String"))                          return "String";
        if (typeName.equals("boolean") || typeName.equals("java.lang.Boolean")) return "Boolean";
        // Already reference types — usable as a CompletableFuture parameter as they stand.
        if (isBigDecimal(typeName) || isByteArray(typeName) || isTemporal(typeName)
                || isArray(typeName))                                     return typeName;
        if (isIntegral(typeName))                                         return getBoxedType(typeName);
        if (isFloatingPoint(typeName))                                    return getBoxedType(typeName);
        return switch (f.scheme()) {
            case PAILLIER -> "java.math.BigInteger";
            case BFV      -> "Long";
            case CKKS     -> "Double";
            default       -> "java.math.BigInteger";
        };
    }

    /**
     * Returns the Java source type for the plain-value overload of add/sub/mul.
     *
     * <p>Must name the same type as the sync overload the async one delegates to. The types
     * {@link #emitPlainOverloadForNewTypes} handles take the field's own type, so they have to be
     * listed here too: falling through to the scheme default once made {@code addPriceAsync}
     * call an {@code addPrice(BigInteger)} that a BigDecimal field does not have, and the
     * consumer's build failed inside generated code.
     */
    private String plainMathParamType(FieldModel f) {
        String typeName = f.typeName();
        if (isBigDecimal(typeName) || isDuration(typeName) || isArray(typeName)) return typeName;
        return switch (f.scheme()) {
            case PAILLIER -> "BigInteger";
            case BFV      -> "long";
            case CKKS     -> "double";
            default       -> throw new IllegalStateException("Unsupported scheme: " + f.scheme());
        };
    }

    @AIIgnore(reason = "Pure internal type-dispatch helper — not part of the public processor API")
    private boolean isIntegral(String typeName) {
        return typeName.equals("byte")   || typeName.equals("java.lang.Byte") ||
               typeName.equals("short")  || typeName.equals("java.lang.Short") ||
               typeName.equals("int")    || typeName.equals("java.lang.Integer") ||
               typeName.equals("long")   || typeName.equals("java.lang.Long");
    }

    @AIIgnore(reason = "Pure internal type-dispatch helper — not part of the public processor API")
    private boolean isFloatingPoint(String typeName) {
        return typeName.equals("float")  || typeName.equals("java.lang.Float") ||
               typeName.equals("double") || typeName.equals("java.lang.Double");
    }

    @AIIgnore(reason = "Pure internal type-mapping helper — not part of the public processor API")
    private String getPrimitiveType(String typeName) {
        return switch (typeName) {
            case "java.lang.Byte"    -> "byte";
            case "java.lang.Short"   -> "short";
            case "java.lang.Integer" -> "int";
            case "java.lang.Long"    -> "long";
            case "java.lang.Float"   -> "float";
            case "java.lang.Double"  -> "double";
            default -> typeName;
        };
    }

    @AIIgnore(reason = "Pure internal type-mapping helper — not part of the public processor API")
    private String getBoxedType(String typeName) {
        return switch (typeName) {
            case "byte"   -> "Byte";
            case "short"  -> "Short";
            case "int"    -> "Integer";
            case "long"   -> "Long";
            case "float"  -> "Float";
            case "double" -> "Double";
            case "java.lang.Byte"    -> "Byte";
            case "java.lang.Short"   -> "Short";
            case "java.lang.Integer" -> "Integer";
            case "java.lang.Long"    -> "Long";
            case "java.lang.Float"   -> "Float";
            case "java.lang.Double"  -> "Double";
            default -> typeName;
        };
    }
}
