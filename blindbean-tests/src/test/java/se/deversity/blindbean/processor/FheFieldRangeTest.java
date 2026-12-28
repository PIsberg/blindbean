package se.deversity.blindbean.processor;

import se.deversity.blindbean.context.BlindContext;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.tools.Diagnostic;
import javax.tools.DiagnosticCollector;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.ToolProvider;

import java.io.StringWriter;
import java.lang.reflect.InvocationTargetException;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A BFV or CKKS result that left the field's range must throw, as a Paillier one does (#220).
 *
 * <p>#220 fixed the Paillier decoder only. The FHE decoders kept a bare cast, so two {@code short}
 * fields at 30,000 added homomorphically decrypted as -5,536: the slot held 60,000, comfortably
 * inside BFV's range, and the last step of the decode threw it away.
 */
@Tag("native")
class FheFieldRangeTest {

    @AfterEach
    void teardown() {
        BlindContext.clear();
    }

    /** One generated wrapper over a single field "v" of the given scheme and type. */
    private static final class Field implements AutoCloseable {
        private final URLClassLoader loader;
        private final Class<?> wrapperClass;
        private final Object wrapper;

        Field(String scheme, String type, Path tmp) throws Exception {
            Path gen = Files.createDirectories(tmp.resolve("gen"));
            Path classes = Files.createDirectories(tmp.resolve("classes"));
            Path src = tmp.resolve("Ranged.java");
            Files.writeString(src, """
                package com.example.apt;
                import se.deversity.blindbean.annotations.*;
                @BlindEntity
                public class Ranged {
                    @Homomorphic(scheme = Scheme.%s, type = %s.class)
                    private String v;
                    public String getV() { return v; }
                    public void setV(String v) { this.v = v; }
                }
                """.formatted(scheme, type));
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
            assertTrue(diagnostics.getDiagnostics().stream().noneMatch(d -> d.getKind() == Diagnostic.Kind.ERROR),
                () -> diagnostics.getDiagnostics().toString());
            loader = new URLClassLoader(new URL[] {classes.toUri().toURL()},
                Thread.currentThread().getContextClassLoader());
            Class<?> entity = loader.loadClass("com.example.apt.Ranged");
            wrapperClass = loader.loadClass("com.example.apt.RangedBlindWrapper");
            wrapper = wrapperClass.getConstructor(entity).newInstance(entity.getConstructor().newInstance());
        }

        void call(String method, Class<?> param, Object arg) throws Exception {
            wrapperClass.getMethod(method, param).invoke(wrapper, arg);
        }

        Object decrypt() throws Exception {
            return wrapperClass.getMethod("decryptV").invoke(wrapper);
        }

        void assertOverflows(String typeLabel) {
            InvocationTargetException e = assertThrows(InvocationTargetException.class, this::decrypt,
                "a value outside " + typeLabel + " must be refused, not narrowed");
            ArithmeticException cause = assertInstanceOf(ArithmeticException.class, e.getCause());
            assertTrue(cause.getMessage().contains("'v'"), cause.getMessage());
            assertTrue(cause.getMessage().contains(typeLabel), cause.getMessage());
        }

        @Override
        public void close() throws Exception {
            loader.close();
        }
    }

    @Test
    void aBfvShortSumOutsideTheRangeThrows(@TempDir Path tmp) throws Exception {
        BlindContext.initBfv(8192);
        try (Field f = new Field("BFV", "short", tmp)) {
            f.call("encryptV", short.class, (short) 30_000);
            f.call("addV", long.class, 2_767L);
            assertEquals(Short.MAX_VALUE, f.decrypt(), "the last value that fits must still decrypt");
            f.call("addV", long.class, 1L);
            f.assertOverflows("short");

            f.call("encryptV", short.class, Short.MIN_VALUE);
            assertEquals(Short.MIN_VALUE, f.decrypt());
            f.call("subV", long.class, 1L);
            f.assertOverflows("short");
        }
    }

    @Test
    void aBfvBoxedByteProductOutsideTheRangeThrows(@TempDir Path tmp) throws Exception {
        BlindContext.initBfv(8192);
        try (Field f = new Field("BFV", "Byte", tmp)) {
            f.call("encryptV", byte.class, (byte) 64);
            f.call("mulV", long.class, 4L);   // 256, which a cast turns into a clean 0
            f.assertOverflows("byte");
        }
    }

    @Test
    void aBfvShortArraySumOutsideTheRangeThrowsAndNamesTheSlot(@TempDir Path tmp) throws Exception {
        BlindContext.initBfv(8192);
        try (Field f = new Field("BFV", "short[]", tmp)) {
            f.call("encryptV", short[].class, new short[] {1, 30_000, Short.MIN_VALUE});
            short[] slots = (short[]) f.decrypt();
            assertArrayEquals(new short[] {1, 30_000, Short.MIN_VALUE}, java.util.Arrays.copyOf(slots, 3));

            f.call("addV", short[].class, new short[] {1, 30_000, 0});
            f.assertOverflows("short");
            InvocationTargetException e = assertThrows(InvocationTargetException.class, f::decrypt);
            assertTrue(e.getCause().getMessage().contains("slot 1"), e.getCause().getMessage());
        }
    }

    @Test
    void aCkksIntSumOutsideTheRangeThrows(@TempDir Path tmp) throws Exception {
        BlindContext.initCkks(8192, Math.pow(2, 40));
        try (Field f = new Field("CKKS", "int", tmp)) {
            f.call("encryptV", int.class, 2_000_000_000);
            assertEquals(2_000_000_000, f.decrypt());
            f.call("addV", double.class, 2_000_000_000d);
            f.assertOverflows("int");
        }
    }

    @Test
    void aCkksLongSumOutsideTheRangeThrowsRatherThanSaturating(@TempDir Path tmp) throws Exception {
        BlindContext.initCkks(8192, Math.pow(2, 40));
        try (Field f = new Field("CKKS", "long", tmp)) {
            f.call("encryptV", long.class, 9_000_000_000_000_000_000L);
            f.call("addV", double.class, 9e18);
            f.assertOverflows("long");
        }
    }
}
