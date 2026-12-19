package com.rynez.javashellradar.detector;

import com.rynez.javashellradar.detector.rules.CodeSourceVerifierDetector;
import com.rynez.javashellradar.detector.score.RiskLevel;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class CodeSourceVerifierDetectorTest {
    @TempDir
    File temporaryDirectory;

    @Test
    public void mismatchShouldPreventTrustedArchiveDiscountWithoutAddingRiskScore() throws Exception {
        File archive = new File(temporaryDirectory, "sample.jar");
        JarOutputStream output = new JarOutputStream(new FileOutputStream(archive));
        output.putNextEntry(new JarEntry("sample/Verified.class"));
        output.write(new byte[] { 1, 2, 3 });
        output.closeEntry();
        output.close();

        DetectionContext context = new DetectionContext();
        context.setClassName("sample.Verified");
        context.setLocation(archive.toURI().toURL().toString());
        context.setCodeSourceBytecodeCompared(true);
        context.setCodeSourceBytecodeMatch(false);
        DetectionResult result = new DetectionResult(context);
        result.addEvidence(new Evidence("fixture", "command-behavior", "fixture", 60, "command"));

        new CodeSourceVerifierDetector().detect(context, result);

        Evidence mismatch = evidence(result, "memory-disk-bytecode-mismatch");
        Evidence trusted = evidence(result, "local-class-verified");
        assertNotNull(mismatch);
        assertEquals(0, mismatch.getScore());
        assertNotNull(trusted);
        assertEquals(0, trusted.getScore());
        assertEquals(60, result.getScore());
    }

    @Test
    public void springBootNestedJarShouldVerifyBenignWebFluxFilterAndDiscountToZero() throws Exception {
        byte[] filterBytes = benignWebFluxFilterBytes("run/halo/app/infra/ui/ProxyFilter");
        byte[] frameworkBytes = benignWebFluxFilterBytes("org/springframework/boot/webflux/autoconfigure/error/AbstractErrorWebExceptionHandler");
        File fatJar = buildSpringBootFatJar(
                "run/halo/app/infra/ui/ProxyFilter.class", filterBytes,
                "BOOT-INF/lib/spring-boot-webflux-4.1.2.jar",
                "org/springframework/boot/webflux/autoconfigure/error/AbstractErrorWebExceptionHandler.class",
                frameworkBytes);

        String appLocation = "jar:nested:" + fatJar.toURI().getRawPath() + "/!BOOT-INF/classes/!/";
        DetectionContext appCtx = new DetectionContext();
        appCtx.setClassName("run.halo.app.infra.ui.ProxyFilter");
        appCtx.setLocation(appLocation);
        appCtx.setBytecode(filterBytes);
        appCtx.setCodeSourceBytecodeCompared(true);
        appCtx.setCodeSourceBytecodeMatch(true);
        DetectionResult appResult = DefaultDetectorChains.outlook().detect(appCtx);
        appResult.addEvidence(new Evidence("interface", "servlet-interface", "WebFilter", 10, "interface"));
        DefaultDetectorChains.bytecode().detect(appCtx, appResult);
        DefaultDetectorChains.finalVerification().detect(appCtx, appResult);

        assertNotNull(evidence(appResult, "local-class-verified"));
        assertEquals(-35, evidence(appResult, "local-class-verified").getScore());
        assertTrue(appResult.getScore() <= 0);
        assertEquals(RiskLevel.NONE, appResult.getRiskLevel());

        String fwLocation = "jar:nested:" + fatJar.toURI().getRawPath()
                + "/!BOOT-INF/lib/spring-boot-webflux-4.1.2.jar!/";
        DetectionContext fwCtx = new DetectionContext();
        fwCtx.setClassName("org.springframework.boot.webflux.autoconfigure.error.AbstractErrorWebExceptionHandler");
        fwCtx.setLocation(fwLocation);
        fwCtx.setBytecode(frameworkBytes);
        DetectionResult fwResult = DefaultDetectorChains.outlook().detect(fwCtx);
        fwResult.addEvidence(new Evidence("interface", "servlet-interface", "WebExceptionHandler", 10, "interface"));
        DefaultDetectorChains.bytecode().detect(fwCtx, fwResult);
        DefaultDetectorChains.finalVerification().detect(fwCtx, fwResult);

        assertNotNull(evidence(fwResult, "local-class-verified"));
        assertNotNull(evidence(fwResult, "verified-framework-infrastructure"));
        assertTrue(fwResult.getScore() <= 0);
        assertEquals(RiskLevel.NONE, fwResult.getRiskLevel());
    }

    @Test
    public void trojanizedOnDiskWebFluxFilterWithCommandExecShouldStillAlert() throws Exception {
        byte[] maliciousBytes = maliciousOnDiskWebFluxFilterBytes("com/app/EvilWebFilter");
        File fatJar = buildSpringBootFatJar(
                "com/app/EvilWebFilter.class", maliciousBytes,
                null, null, null);
        String appLocation = "jar:nested:" + fatJar.toURI().getRawPath() + "/!BOOT-INF/classes/!/";

        DetectionContext ctx = new DetectionContext();
        ctx.setClassName("com.app.EvilWebFilter");
        ctx.setLocation(appLocation);
        ctx.setBytecode(maliciousBytes);
        ctx.setCodeSourceBytecodeCompared(true);
        ctx.setCodeSourceBytecodeMatch(true);
        DetectionResult result = DefaultDetectorChains.outlook().detect(ctx);
        result.addEvidence(new Evidence("interface", "servlet-interface", "WebFilter", 10, "interface"));
        DefaultDetectorChains.bytecode().detect(ctx, result);
        DefaultDetectorChains.finalVerification().detect(ctx, result);

        assertEquals(-10, evidence(result, "local-class-verified").getScore());
        assertTrue(result.getScore() >= 30);
        assertEquals(RiskLevel.MEDIUM, result.getRiskLevel());
    }

    @Test
    public void hiddenLambdaOfVerifiedOnDiskHostClassShouldNotFlagMissingWhileSpoofedLambdaStillFlags() throws Exception {
        byte[] hostBytes = benignWebFluxFilterBytes("run/halo/app/endpoint/AttachmentEndpoint");
        File fatJar = buildSpringBootFatJar(
                "run/halo/app/endpoint/AttachmentEndpoint.class", hostBytes,
                null, null, null);
        String appLocation = "jar:nested:" + fatJar.toURI().getRawPath() + "/!BOOT-INF/classes/!/";

        DetectionContext hiddenCtx = new DetectionContext();
        hiddenCtx.setClassName("run.halo.app.endpoint.AttachmentEndpoint$$Lambda/0x00007f60b0b1d238");
        hiddenCtx.setLocation(appLocation);
        DetectionResult hiddenResult = new DetectionResult(hiddenCtx);
        hiddenResult.addEvidence(new Evidence("interface", "servlet-interface", "HandlerFunction", 10, "interface"));
        new CodeSourceVerifierDetector().detect(hiddenCtx, hiddenResult);
        assertNull(evidence(hiddenResult, "local-class-missing"));
        assertEquals(10, hiddenResult.getScore());

        DetectionContext spoofCtx = new DetectionContext();
        spoofCtx.setClassName("run.halo.app.endpoint.AttachmentEndpoint$$Lambda$7");
        spoofCtx.setLocation(appLocation);
        DetectionResult spoofResult = new DetectionResult(spoofCtx);
        spoofResult.addEvidence(new Evidence("interface", "servlet-interface", "HandlerFunction", 10, "interface"));
        new CodeSourceVerifierDetector().detect(spoofCtx, spoofResult);
        assertNotNull(evidence(spoofResult, "local-class-missing"));
        assertEquals(30, spoofResult.getScore());

        DetectionContext orphanCtx = new DetectionContext();
        orphanCtx.setClassName("run.halo.app.endpoint.NotOnDisk$$Lambda/0x00007f60b0b1d238");
        orphanCtx.setLocation(appLocation);
        DetectionResult orphanResult = new DetectionResult(orphanCtx);
        orphanResult.addEvidence(new Evidence("interface", "servlet-interface", "HandlerFunction", 10, "interface"));
        new CodeSourceVerifierDetector().detect(orphanCtx, orphanResult);
        assertNotNull(evidence(orphanResult, "local-class-missing"));
        assertEquals(30, orphanResult.getScore());
    }

    private File buildSpringBootFatJar(String appClassEntry, byte[] appBytes,
                                       String nestedJarPath, String nestedClassEntry, byte[] nestedBytes) throws Exception {
        File fatJar = new File(temporaryDirectory, "boot-app.jar");
        JarOutputStream out = new JarOutputStream(new FileOutputStream(fatJar));
        out.putNextEntry(new JarEntry("BOOT-INF/classes/" + appClassEntry));
        out.write(appBytes);
        out.closeEntry();
        if (nestedJarPath != null && nestedClassEntry != null && nestedBytes != null) {
            ByteArrayOutputStream innerBuf = new ByteArrayOutputStream();
            JarOutputStream inner = new JarOutputStream(innerBuf);
            inner.putNextEntry(new JarEntry(nestedClassEntry));
            inner.write(nestedBytes);
            inner.closeEntry();
            inner.close();
            out.putNextEntry(new JarEntry(nestedJarPath));
            out.write(innerBuf.toByteArray());
            out.closeEntry();
        }
        out.close();
        return fatJar;
    }

    private static byte[] benignWebFluxFilterBytes(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC, "filter", "()V", null, null);
        mv.visitCode();
        mv.visitInsn(Opcodes.ACONST_NULL);
        mv.visitMethodInsn(Opcodes.INVOKEINTERFACE, "org/springframework/web/server/ServerWebExchange", "getRequest", "()Lorg/springframework/http/server/reactive/ServerHttpRequest;", true);
        mv.visitInsn(Opcodes.POP);
        mv.visitInsn(Opcodes.ACONST_NULL);
        mv.visitMethodInsn(Opcodes.INVOKEINTERFACE, "org/springframework/web/server/ServerWebExchange", "getResponse", "()Lorg/springframework/http/server/reactive/ServerHttpResponse;", true);
        mv.visitInsn(Opcodes.POP);
        mv.visitInsn(Opcodes.ACONST_NULL);
        mv.visitMethodInsn(Opcodes.INVOKEINTERFACE, "org/springframework/http/server/reactive/ServerHttpRequest", "getHeaders", "()Lorg/springframework/http/HttpHeaders;", true);
        mv.visitInsn(Opcodes.POP);
        mv.visitInsn(Opcodes.ACONST_NULL);
        mv.visitInsn(Opcodes.ACONST_NULL);
        mv.visitMethodInsn(Opcodes.INVOKEINTERFACE, "org/springframework/http/server/reactive/ServerHttpResponse", "writeWith", "(Lorg/reactivestreams/Publisher;)Lreactor/core/publisher/Mono;", true);
        mv.visitInsn(Opcodes.POP);
        mv.visitInsn(Opcodes.ACONST_NULL);
        mv.visitInsn(Opcodes.ACONST_NULL);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "reactor/core/publisher/Mono", "flatMap", "(Ljava/util/function/Function;)Lreactor/core/publisher/Mono;", false);
        mv.visitInsn(Opcodes.POP);
        mv.visitInsn(Opcodes.ACONST_NULL);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "reactor/core/publisher/Flux", "subscribe", "()Lreactor/core/Disposable;", false);
        mv.visitInsn(Opcodes.POP);
        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(3, 1);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] maliciousOnDiskWebFluxFilterBytes(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC, "filter", "()V", null, null);
        mv.visitCode();
        mv.visitInsn(Opcodes.ACONST_NULL);
        mv.visitMethodInsn(Opcodes.INVOKEINTERFACE, "org/springframework/web/server/ServerWebExchange", "getRequest", "()Lorg/springframework/http/server/reactive/ServerHttpRequest;", true);
        mv.visitInsn(Opcodes.POP);
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/Runtime", "getRuntime", "()Ljava/lang/Runtime;", false);
        mv.visitLdcInsn("id");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/Runtime", "exec", "(Ljava/lang/String;)Ljava/lang/Process;", false);
        mv.visitInsn(Opcodes.POP);
        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(3, 1);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static Evidence evidence(DetectionResult result, String rule) {
        for (int i = 0; i < result.getEvidenceList().size(); i++) {
            Evidence current = result.getEvidenceList().get(i);
            if (rule.equals(current.getRuleName())) {
                return current;
            }
        }
        return null;
    }
}
