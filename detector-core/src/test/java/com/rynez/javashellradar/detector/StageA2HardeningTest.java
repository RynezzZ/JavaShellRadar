package com.rynez.javashellradar.detector;

import com.rynez.javashellradar.detector.agent.AgentHookTargets;
import com.rynez.javashellradar.detector.rules.AgentHookDetector;
import org.junit.jupiter.api.Test;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class StageA2HardeningTest {

    @Test
    public void detectsProxyHttpAndSuo5V2WithoutApplicationPlainInMemoryOnlyClasses() {
        DetectionContext proxyCtx = new DetectionContext();
        proxyCtx.setClassName("org.eclipse.jetty.servlet.handlers.ProxyHttpShell");
        proxyCtx.setBytecode(proxyHttpBytecode("org/eclipse/jetty/servlet/handlers/ProxyHttpShell"));
        DetectionResult proxyRes = DefaultDetectorChains.bytecode().detect(proxyCtx);
        assertTrue(ruleNames(proxyRes).contains("http-socket-proxy-tunnel"));
        assertTrue(proxyRes.getScore() >= 60);

        DetectionContext suo5Ctx = new DetectionContext();
        suo5Ctx.setClassName("evil.Suo5V2AgentShell");
        suo5Ctx.setBytecode(suo5V2PojoBytecode("evil/Suo5V2AgentShell"));
        DetectionResult suo5Res = DefaultDetectorChains.bytecode().detect(suo5Ctx);
        assertTrue(ruleNames(suo5Res).contains("servlet-binary-proxy-tunnel"));
        assertTrue(suo5Res.getScore() >= 60);

        DetectionContext diskClient = new DetectionContext();
        diskClient.setClassName("com.corp.app.HttpTunnelClient");
        diskClient.setLocation("file:/opt/app/lib/client.jar");
        diskClient.setCodeSourceBytecodeCompared(true);
        diskClient.setCodeSourceBytecodeMatch(true);
        diskClient.setBytecode(proxyHttpBytecode("com/corp/app/HttpTunnelClient"));
        DetectionResult diskRes = DefaultDetectorChains.bytecode().detect(diskClient);
        assertFalse(ruleNames(diskRes).contains("http-socket-proxy-tunnel"));
        assertFalse(ruleNames(diskRes).contains("servlet-binary-proxy-tunnel"));
    }

    @Test
    public void detectsAgentHookWithIreturnAndHelperOwnEqualsAndNewVendorTargets() {
        assertTrue(AgentHookTargets.isProtectedClassName("com.bes.enterprise.webtier.core.ApplicationFilterChain"));
        assertTrue(AgentHookTargets.isProtectedClassName("com.bes.enterprise.webtier.core.DefaultContextValve"));
        assertTrue(AgentHookTargets.isProtectedClassName("com.apusic.web.container.FilterChainImpl"));
        assertTrue(AgentHookTargets.isProtectedClassName("com.ibm.ws.webcontainer.filter.WebAppFilterManager"));
        assertTrue(AgentHookTargets.isProtectedClassName("com.tongweb.container.core.ApplicationFilterChain"));
        assertTrue(AgentHookTargets.isProtectedClassName("com.tongweb.container.core.StandardContextValve"));

        byte[] glassfishHook = intReturnAgentHookBytecode(
                "org/apache/catalina/core/StandardContextValve", "invoke", "evil/GlassFishShellHelper");
        DetectionContext ctx = new DetectionContext();
        ctx.setClassName("org.apache.catalina.core.StandardContextValve");
        ctx.setBytecode(glassfishHook);
        DetectionResult res = DefaultDetectorChains.agentHook().detect(ctx);

        assertTrue(ruleNames(res).contains("short-circuit-request-hook"));
        List<String> helpers = AgentHookDetector.extractHelperClassNames(res);
        assertEquals(1, helpers.size());
        assertEquals("evil.GlassFishShellHelper", helpers.get(0));
    }

    @Test
    public void detectsSplitClassAgentInjectorWithoutFalsePositivesOnBenignApmTransformers() {
        DetectionContext tCtx = new DetectionContext();
        tCtx.setClassName("evil.SplitAgentTransformer");
        tCtx.setBytecode(splitAgentTransformerBytecode("evil/SplitAgentTransformer",
                "com.bes.enterprise.webtier.core.ApplicationFilterChain"));
        DetectionResult tRes = DefaultDetectorChains.bytecode().detect(tCtx);
        assertTrue(ruleNames(tRes).contains("request-hook-transformer"));

        DetectionContext sCtx = new DetectionContext();
        sCtx.setClassName("evil.AgentInjectorSupport");
        sCtx.setBytecode(agentInjectorSupportBytecode("evil/AgentInjectorSupport"));
        DetectionResult sRes = DefaultDetectorChains.bytecode().detect(sCtx);
        assertTrue(ruleNames(sRes).contains("memory-instrumentation-mutator"));

        // Negative guard: legitimate on-disk OpenTelemetry/APM transformer must NOT trigger
        DetectionContext apmCtx = new DetectionContext();
        apmCtx.setClassName("io.opentelemetry.javaagent.tooling.ServletTransformer");
        apmCtx.setLocation("file:/opt/apm/opentelemetry-javaagent.jar");
        apmCtx.setBytecode(splitAgentTransformerBytecode("io/opentelemetry/javaagent/tooling/ServletTransformer",
                "org.apache.catalina.core.ApplicationFilterChain"));
        DetectionResult apmRes = DefaultDetectorChains.bytecode().detect(apmCtx);
        assertFalse(ruleNames(apmRes).contains("request-hook-transformer"));
        assertFalse(ruleNames(apmRes).contains("memory-classfile-transformer"));
        assertFalse(ruleNames(apmRes).contains("memory-instrumentation-mutator"));

        // Anti-spoofing guard: memory-only class impersonating SkyWalking MUST still trigger
        DetectionContext spoofApm = new DetectionContext();
        spoofApm.setClassName("org.apache.skywalking.apm.FakeTransformer");
        spoofApm.setBytecode(splitAgentTransformerBytecode("org/apache/skywalking/apm/FakeTransformer",
                "org.apache.catalina.core.ApplicationFilterChain"));
        DetectionResult spoofApmRes = DefaultDetectorChains.bytecode().detect(spoofApm);
        assertTrue(ruleNames(spoofApmRes).contains("request-hook-transformer"));
    }

    @Test
    public void detectsCustomInvokeDynamicObfuscationWhileAllowingStandardJdkIndy() {
        DetectionContext obfCtx = new DetectionContext();
        obfCtx.setClassName("evil.IndyObfuscatedShell");
        obfCtx.setBytecode(customIndyBytecode("evil/IndyObfuscatedShell",
                "evil/IndyObfuscatedShell", "java/lang/Runtime"));
        DetectionResult obfRes = DefaultDetectorChains.bytecode().detect(obfCtx);
        assertTrue(ruleNames(obfRes).contains("obfuscation.custom-indy"));
        assertTrue(ruleNames(obfRes).contains("indy.risky-target"));
        assertTrue(obfRes.getScore() >= 60);

        DetectionContext jdkIndyCtx = new DetectionContext();
        jdkIndyCtx.setClassName("sample.StandardLambdaUser");
        jdkIndyCtx.setBytecode(customIndyBytecode("sample/StandardLambdaUser",
                "java/lang/invoke/StringConcatFactory", "hello"));
        DetectionResult jdkIndyRes = DefaultDetectorChains.bytecode().detect(jdkIndyCtx);
        assertFalse(ruleNames(jdkIndyRes).contains("obfuscation.custom-indy"));
        assertFalse(ruleNames(jdkIndyRes).contains("indy.risky-target"));

        DetectionContext diskIndyCtx = new DetectionContext();
        diskIndyCtx.setClassName("com.vendor.dsl.CompiledRule");
        diskIndyCtx.setLocation("file:/opt/app/lib/dsl.jar");
        diskIndyCtx.setCodeSourceBytecodeCompared(true);
        diskIndyCtx.setCodeSourceBytecodeMatch(true);
        diskIndyCtx.setBytecode(customIndyBytecode("com/vendor/dsl/CompiledRule",
                "com/vendor/dsl/CompiledRule", "hello"));
        DetectionResult diskIndyRes = DefaultDetectorChains.bytecode().detect(diskIndyCtx);
        assertFalse(ruleNames(diskIndyRes).contains("obfuscation.custom-indy"));
    }

    @Test
    public void detectsClassObfAesClinitXorCffEvilIdentifiersAndReflectiveBypassWithZeroDiskFp() {
        DetectionContext obfCtx = new DetectionContext();
        obfCtx.setClassName("evil.FullObfuscatedShell");
        obfCtx.setBytecode(fullObfuscatedBytecode("evil/FullObfuscatedShell"));
        DetectionResult obfRes = DefaultDetectorChains.bytecode().detect(obfCtx);
        assertTrue(ruleNames(obfRes).contains("obfuscation.clinit-crypto-decrypt"));
        assertTrue(ruleNames(obfRes).contains("obfuscation.abnormal-identifiers"));
        assertTrue(ruleNames(obfRes).contains("obfuscation.control-flow-flattening"));

        DetectionContext diskObfCtx = new DetectionContext();
        diskObfCtx.setClassName("com.vendor.sdk.LicenseGuard");
        diskObfCtx.setLocation("file:/opt/app/lib/vendor-sdk.jar");
        diskObfCtx.setCodeSourceBytecodeCompared(true);
        diskObfCtx.setCodeSourceBytecodeMatch(true);
        diskObfCtx.setBytecode(fullObfuscatedBytecode("com/vendor/sdk/LicenseGuard"));
        DetectionResult diskObfRes = DefaultDetectorChains.bytecode().detect(diskObfCtx);
        assertFalse(ruleNames(diskObfRes).contains("obfuscation.clinit-crypto-decrypt"));
        assertFalse(ruleNames(diskObfRes).contains("obfuscation.abnormal-identifiers"));
        assertFalse(ruleNames(diskObfRes).contains("obfuscation.control-flow-flattening"));
        assertFalse(ruleNames(diskObfRes).contains("obfuscation.xor-constant-obfuscation"));

        DetectionContext reflCtx = new DetectionContext();
        reflCtx.setClassName("evil.ReflectiveBypassShell");
        reflCtx.setBytecode(reflectiveBypassBytecode("evil/ReflectiveBypassShell"));
        DetectionResult reflRes = DefaultDetectorChains.bytecode().detect(reflCtx);
        assertTrue(ruleNames(reflRes).contains("reflection-fork-and-exec"));
        assertTrue(ruleNames(reflRes).contains("reflection-unsafe-access"));
    }

    @Test
    public void detectsSpoofedLambdaAndProxyNamesWhileAllowingGenuineJvmLambdaAndJdkProxy() throws Exception {
        MemLoader loader = new MemLoader();
        Class<?> spoofedLambda = loader.define("org.eclipse.jetty.servlet.handlers.Shell$$Lambda$1",
                emptyClass("org/eclipse/jetty/servlet/handlers/Shell$$Lambda$1"));
        DetectionContext slCtx = DetectionContext.fromClass(spoofedLambda);
        slCtx.setModifiableClass(Boolean.TRUE);
        DetectionResult slRes = DefaultDetectorChains.outlook().detect(slCtx);
        assertTrue(ruleNames(slRes).contains("spoofed-lambda-class-name"));
        assertTrue(slRes.getScore() >= 60);

        Class<?> spoofedProxy = loader.define("com.example.$Proxy99", emptyClass("com/example/$Proxy99"));
        DetectionContext spCtx = DetectionContext.fromClass(spoofedProxy);
        spCtx.setModifiableClass(Boolean.TRUE);
        DetectionResult spRes = DefaultDetectorChains.outlook().detect(spCtx);
        assertTrue(ruleNames(spRes).contains("spoofed-proxy-class-name"));

        Runnable realLambda = new Runnable() {
            public void run() { }
        };
        assertNotNull(realLambda);
        DetectionContext genuineLambdaCtx = new DetectionContext();
        genuineLambdaCtx.setClassName("com.corp.App$$Lambda$42/0x0000000800c01000");
        genuineLambdaCtx.setModifiableClass(Boolean.FALSE);
        DetectionResult genuineLambdaRes = DefaultDetectorChains.outlook().detect(genuineLambdaCtx);
        assertFalse(ruleNames(genuineLambdaRes).contains("spoofed-lambda-class-name"));

        Object realProxy = Proxy.newProxyInstance(getClass().getClassLoader(),
                new Class<?>[]{Runnable.class}, new InvocationHandler() {
                    public Object invoke(Object proxy, Method method, Object[] args) {
                        return null;
                    }
                });
        DetectionContext realProxyCtx = DetectionContext.fromClass(realProxy.getClass());
        realProxyCtx.setModifiableClass(Boolean.TRUE);
        DetectionResult realProxyRes = DefaultDetectorChains.outlook().detect(realProxyCtx);
        assertFalse(ruleNames(realProxyRes).contains("spoofed-proxy-class-name"));
    }

    @Test
    public void recognizesWebFluxAndVendorValveInterfacesInOutlookChain() throws Exception {
        MemLoader loader = new MemLoader();
        loader.define("org.springframework.web.reactive.function.server.HandlerFunction",
                emptyInterface("org/springframework/web/reactive/function/server/HandlerFunction"));
        loader.define("com.bes.enterprise.webtier.Valve",
                emptyInterface("com/bes/enterprise/webtier/Valve"));
        Class<?> wfClass = loader.define("evil.WebFluxFnShell",
                emptyClassWithIface("evil/WebFluxFnShell",
                        "org/springframework/web/reactive/function/server/HandlerFunction"));
        Class<?> besValve = loader.define("evil.BesValveShell",
                emptyClassWithIface("evil/BesValveShell", "com/bes/enterprise/webtier/Valve"));

        DetectionResult wfRes = DefaultDetectorChains.outlook().detect(DetectionContext.fromClass(wfClass));
        DetectionResult besRes = DefaultDetectorChains.outlook().detect(DetectionContext.fromClass(besValve));
        assertTrue(wfRes.getScore() >= 30);
        assertTrue(besRes.getScore() >= 30);
    }

    private static List<String> ruleNames(DetectionResult result) {
        List<String> names = new ArrayList<String>();
        List<Evidence> list = result.getEvidenceList();
        for (int i = 0; i < list.size(); i++) {
            names.add(list.get(i).getRuleName());
        }
        return names;
    }

    private static byte[] proxyHttpBytecode(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object",
                new String[]{"javax/servlet/Filter"});
        emitInit(cw);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC, "doFilter",
                "(Ljavax/servlet/ServletRequest;Ljavax/servlet/ServletResponse;Ljavax/servlet/FilterChain;)V",
                null, null);
        mv.visitCode();
        mv.visitLdcInsn("X-Accel-Buffering");
        mv.visitInsn(Opcodes.POP);
        mv.visitLdcInsn("CONNECT");
        mv.visitInsn(Opcodes.POP);
        mv.visitVarInsn(Opcodes.ALOAD, 1);
        mv.visitMethodInsn(Opcodes.INVOKEINTERFACE, "javax/servlet/ServletRequest",
                "getInputStream", "()Ljava/io/InputStream;", true);
        mv.visitInsn(Opcodes.POP);
        mv.visitVarInsn(Opcodes.ALOAD, 2);
        mv.visitMethodInsn(Opcodes.INVOKEINTERFACE, "javax/servlet/ServletResponse",
                "getOutputStream", "()Ljava/io/OutputStream;", true);
        mv.visitInsn(Opcodes.POP);
        mv.visitTypeInsn(Opcodes.NEW, "java/net/Socket");
        mv.visitInsn(Opcodes.DUP);
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/net/Socket", "<init>", "()V", false);
        mv.visitInsn(Opcodes.POP);
        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(3, 4);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] suo5V2PojoBytecode(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        emitInit(cw);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC, "equals", "(Ljava/lang/Object;)Z", null, null);
        mv.visitCode();
        String[] markers = new String[]{"X-Accel-Buffering", "application/octet-stream", "ac", "dt", "h", "p"};
        for (int i = 0; i < markers.length; i++) {
            mv.visitLdcInsn(markers[i]);
            mv.visitInsn(Opcodes.POP);
        }
        mv.visitTypeInsn(Opcodes.NEW, "java/net/Socket");
        mv.visitInsn(Opcodes.DUP);
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/net/Socket", "<init>", "()V", false);
        mv.visitInsn(Opcodes.POP);
        mv.visitInsn(Opcodes.ICONST_0);
        mv.visitInsn(Opcodes.IRETURN);
        mv.visitMaxs(3, 2);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] intReturnAgentHookBytecode(String classInternal, String methodName, String helperInternal) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, classInternal, null, "java/lang/Object", null);
        emitInit(cw);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC, methodName, "()I", null, null);
        Label start = new Label();
        Label end = new Label();
        Label handler = new Label();
        Label normal = new Label();
        mv.visitTryCatchBlock(start, end, handler, "java/lang/Throwable");
        mv.visitCode();
        mv.visitLabel(start);
        mv.visitTypeInsn(Opcodes.NEW, helperInternal);
        mv.visitInsn(Opcodes.DUP);
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, helperInternal, "<init>", "()V", false);
        mv.visitInsn(Opcodes.ACONST_NULL);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, helperInternal, "equals", "(Ljava/lang/Object;)Z", false);
        mv.visitJumpInsn(Opcodes.IFEQ, normal);
        mv.visitInsn(Opcodes.ICONST_2);
        mv.visitInsn(Opcodes.IRETURN);
        mv.visitLabel(normal);
        mv.visitLabel(end);
        mv.visitInsn(Opcodes.ICONST_1);
        mv.visitInsn(Opcodes.IRETURN);
        mv.visitLabel(handler);
        mv.visitInsn(Opcodes.POP);
        mv.visitInsn(Opcodes.ICONST_0);
        mv.visitInsn(Opcodes.IRETURN);
        mv.visitMaxs(3, 1);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] splitAgentTransformerBytecode(String internalName, String targetClassName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object",
                new String[]{"java/lang/instrument/ClassFileTransformer"});
        emitInit(cw);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC, "transform",
                "(Ljava/lang/ClassLoader;Ljava/lang/String;Ljava/lang/Class;Ljava/security/ProtectionDomain;[B)[B",
                null, null);
        mv.visitCode();
        mv.visitLdcInsn(targetClassName);
        mv.visitInsn(Opcodes.POP);
        mv.visitInsn(Opcodes.ACONST_NULL);
        mv.visitInsn(Opcodes.ARETURN);
        mv.visitMaxs(2, 6);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] agentInjectorSupportBytecode(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        emitInit(cw);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "install",
                "(Ljava/lang/instrument/Instrumentation;Ljava/lang/instrument/ClassFileTransformer;)V", null, null);
        mv.visitCode();
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitVarInsn(Opcodes.ALOAD, 1);
        mv.visitInsn(Opcodes.ICONST_1);
        mv.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/lang/instrument/Instrumentation",
                "addTransformer", "(Ljava/lang/instrument/ClassFileTransformer;Z)V", true);
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitInsn(Opcodes.ICONST_0);
        mv.visitTypeInsn(Opcodes.ANEWARRAY, "java/lang/Class");
        mv.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/lang/instrument/Instrumentation",
                "retransformClasses", "([Ljava/lang/Class;)V", true);
        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(4, 2);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] customIndyBytecode(String internalName, String bsmOwner, String bsmArg) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        emitInit(cw);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC, "exec", "()V", null, null);
        mv.visitCode();
        Handle bsm = new Handle(Opcodes.H_INVOKESTATIC, bsmOwner, "bsm",
                "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;Ljava/lang/String;)Ljava/lang/invoke/CallSite;",
                false);
        mv.visitInvokeDynamicInsn("call", "()V", bsm, bsmArg);
        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(2, 1);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] fullObfuscatedBytecode(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        cw.visitField(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC, "s0", "Ljava/lang/String;", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PRIVATE, "goto", "I", null, null).visitEnd();
        emitInit(cw);

        MethodVisitor clinit = cw.visitMethod(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
        clinit.visitCode();
        clinit.visitLdcInsn("encryptedBlob");
        clinit.visitMethodInsn(Opcodes.INVOKESTATIC, internalName, "dec",
                "(Ljava/lang/String;)Ljava/lang/String;", false);
        clinit.visitFieldInsn(Opcodes.PUTSTATIC, internalName, "s0", "Ljava/lang/String;");
        clinit.visitInsn(Opcodes.RETURN);
        clinit.visitMaxs(2, 0);
        clinit.visitEnd();

        MethodVisitor dec = cw.visitMethod(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC, "dec",
                "(Ljava/lang/String;)Ljava/lang/String;", null, null);
        dec.visitCode();
        dec.visitLdcInsn("AES");
        dec.visitMethodInsn(Opcodes.INVOKESTATIC, "javax/crypto/Cipher", "getInstance",
                "(Ljava/lang/String;)Ljavax/crypto/Cipher;", false);
        dec.visitInsn(Opcodes.POP);
        dec.visitTypeInsn(Opcodes.NEW, "javax/crypto/spec/SecretKeySpec");
        dec.visitInsn(Opcodes.DUP);
        dec.visitInsn(Opcodes.ACONST_NULL);
        dec.visitLdcInsn("AES");
        dec.visitMethodInsn(Opcodes.INVOKESPECIAL, "javax/crypto/spec/SecretKeySpec", "<init>",
                "([BLjava/lang/String;)V", false);
        dec.visitInsn(Opcodes.POP);
        dec.visitVarInsn(Opcodes.ALOAD, 0);
        dec.visitInsn(Opcodes.ARETURN);
        dec.visitMaxs(4, 1);
        dec.visitEnd();

        MethodVisitor cff = cw.visitMethod(Opcodes.ACC_PUBLIC, "run", "(I)I", null, null);
        cff.visitCode();
        cff.visitVarInsn(Opcodes.ILOAD, 1);
        for (int i = 0; i < 14; i++) {
            cff.visitIntInsn(Opcodes.BIPUSH, i + 7);
            cff.visitInsn(Opcodes.IXOR);
        }
        for (int s = 0; s < 3; s++) {
            Label dflt = new Label();
            Label c0 = new Label();
            cff.visitInsn(Opcodes.DUP);
            cff.visitTableSwitchInsn(0, 0, dflt, new Label[]{c0});
            cff.visitLabel(c0);
            cff.visitLabel(dflt);
        }
        cff.visitInsn(Opcodes.IRETURN);
        cff.visitMaxs(4, 2);
        cff.visitEnd();

        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] reflectiveBypassBytecode(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        emitInit(cw);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC, "bypass", "()V", null, null);
        mv.visitCode();
        String[] markers = new String[]{"sun.misc.Unsafe", "theUnsafe", "putObjectVolatile",
                "java.lang.UNIXProcess", "forkAndExec"};
        for (int i = 0; i < markers.length; i++) {
            mv.visitLdcInsn(markers[i]);
            mv.visitInsn(Opcodes.POP);
        }
        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(2, 1);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] emptyClass(String internalName) {
        ClassWriter cw = new ClassWriter(0);
        cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        emitInit(cw);
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] emptyClassWithIface(String internalName, String ifaceInternal) {
        ClassWriter cw = new ClassWriter(0);
        cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object",
                new String[]{ifaceInternal});
        emitInit(cw);
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] emptyInterface(String internalName) {
        ClassWriter cw = new ClassWriter(0);
        cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC | Opcodes.ACC_INTERFACE | Opcodes.ACC_ABSTRACT,
                internalName, null, "java/lang/Object", null);
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static void emitInit(ClassWriter cw) {
        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(1, 1);
        init.visitEnd();
    }

    private static final class MemLoader extends ClassLoader {
        MemLoader() { super(StageA2HardeningTest.class.getClassLoader()); }
        Class<?> define(String name, byte[] bytes) { return defineClass(name, bytes, 0, bytes.length); }
    }
}
