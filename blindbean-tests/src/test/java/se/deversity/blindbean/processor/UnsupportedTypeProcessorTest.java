package se.deversity.blindbean.processor;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import javax.tools.Diagnostic;
import javax.tools.DiagnosticCollector;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.ToolProvider;

import java.io.IOException;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A {@code type()} the processor has no encoding for is a compile error.
 *
 * <p>It used to fall through to the scheme's default, so {@code type = UUID.class} compiled and
 * generated {@code encryptId(BigInteger)}: the declared type was ignored without a word.
 * {@code BigInteger} on BFV or CKKS was worse, since the default there is a primitive and the
 * generated null guard does not compile: the build failed inside code the author never wrote.
 */
class UnsupportedTypeProcessorTest {

    private record Result(String errors, boolean wrapperGenerated) {}

    private static Result compile(String scheme, String type, Path tmp) throws IOException {
        Path gen = Files.createDirectories(tmp.resolve("gen"));
        Path classes = Files.createDirectories(tmp.resolve("classes"));
        Path src = tmp.resolve("Odd.java");
        Files.writeString(src, """
            package com.example.apt;
            import se.deversity.blindbean.annotations.*;
            @BlindEntity
            public class Odd {
                @Homomorphic(scheme = Scheme.%s%s)
                private String value;
                public String getValue() { return value; }
                public void setValue(String v) { this.value = v; }
            }
            """.formatted(scheme, type.isEmpty() ? "" : ", type = " + type + ".class"));

        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        DiagnosticCollector<JavaFileObject> diagnostics = new DiagnosticCollector<>();
        String cp = System.getProperty("java.class.path");
        try (StandardJavaFileManager fm = compiler.getStandardFileManager(diagnostics, Locale.ROOT, null)) {
            compiler.getTask(new StringWriter(), fm, diagnostics, List.of(
                "-classpath", cp, "-processorpath", cp,
                "-processor", "se.deversity.blindbean.processor.HomomorphicProcessor",
                "-s", gen.toString(), "-d", classes.toString(),
                "--release", String.valueOf(Runtime.version().feature()),
                "--add-modules", "jdk.incubator.vector"), null,
                fm.getJavaFileObjects(src.toFile())).call();
        }
        StringBuilder errors = new StringBuilder();
        for (Diagnostic<? extends JavaFileObject> d : diagnostics.getDiagnostics()) {
            if (d.getKind() == Diagnostic.Kind.ERROR) {
                errors.append(d.getMessage(Locale.ROOT)).append('\n');
            }
        }
        return new Result(errors.toString(),
            Files.exists(gen.resolve("com/example/apt/OddBlindWrapper.java")));
    }

    @ParameterizedTest(name = "{1} on {0}")
    @CsvSource({
        "PAILLIER, java.util.UUID",
        "PAILLIER, char",
        "PAILLIER, java.time.LocalDateTime",
        "PAILLIER, Object",
        "PAILLIER, String[]",
        "PAILLIER, Long[]",
        "BFV,      char[]",
        "BFV,      java.util.UUID",
        "CKKS,     java.util.UUID",
    })
    void aTypeWithNoEncodingIsACompileError(String scheme, String type, @TempDir Path tmp) throws Exception {
        Result r = compile(scheme, type, tmp);
        assertTrue(r.errors().contains("'value'"), "the error must name the field, got: " + r.errors());
        assertTrue(r.errors().contains("is not a supported type"), r.errors());
        assertFalse(r.wrapperGenerated(), "no wrapper may be generated for it");
    }

    @ParameterizedTest(name = "BigInteger on {0}")
    @CsvSource({"BFV", "CKKS"})
    void bigIntegerNeedsPaillier(String scheme, @TempDir Path tmp) throws Exception {
        Result r = compile(scheme, "java.math.BigInteger", tmp);
        assertTrue(r.errors().contains("requires Scheme.PAILLIER"),
            "the error must name the fix, not a line of generated code: " + r.errors());
        assertFalse(r.wrapperGenerated());
    }

    @ParameterizedTest(name = "{1} on {0}")
    @CsvSource({
        "PAILLIER, ''", "BFV, ''", "CKKS, ''",            // type() omitted: the scheme's default
        "PAILLIER, java.math.BigInteger", "PAILLIER, long", "PAILLIER, Byte", "PAILLIER, Boolean",
        "PAILLIER, java.math.BigDecimal", "PAILLIER, byte[]", "PAILLIER, java.time.Instant",
        "PAILLIER, java.time.LocalDate", "PAILLIER, java.time.Duration", "PAILLIER, String",
        "BFV, int", "BFV, Short", "BFV, boolean", "BFV, short[]", "BFV, int[]", "BFV, long[]",
        "CKKS, long", "CKKS, Double", "CKKS, float", "CKKS, boolean", "CKKS, float[]", "CKKS, double[]",
    })
    void everySupportedPairingStillCompiles(String scheme, String type, @TempDir Path tmp) throws Exception {
        Result r = compile(scheme, type, tmp);
        assertEquals("", r.errors());
        assertTrue(r.wrapperGenerated());
    }

    @Test
    void theErrorListsWhatIsSupported(@TempDir Path tmp) throws Exception {
        String errors = compile("PAILLIER", "java.util.UUID", tmp).errors();
        for (String supported : new String[] {"BigDecimal", "byte[]", "Instant", "double[]", "long[]"}) {
            assertTrue(errors.contains(supported), "missing " + supported + " in: " + errors);
        }
    }
}
