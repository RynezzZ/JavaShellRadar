package com.rynez.javashellradar.agent.common;

import org.junit.jupiter.api.Test;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.FieldVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

class RuntimeComponentScannerTest {

    @Test
    void readThreadRunnableWorksWithoutAddOpensOnCurrentJdk() throws Exception {
        final CountDownLatch started = new CountDownLatch(1);
        final CountDownLatch stop = new CountDownLatch(1);
        Runnable target = new Runnable() {
            @Override
            public void run() {
                started.countDown();
                try {
                    stop.await(5, TimeUnit.SECONDS);
                } catch (InterruptedException ignored) {
                }
            }
        };
        Thread worker = new Thread(target, "radar-test-runnable-worker");
        worker.setDaemon(true);
        worker.start();
        try {
            assertTrue(started.await(5, TimeUnit.SECONDS));
            Object observed = RuntimeComponentScanner.readThreadRunnable(worker);
            assertSame(target, observed,
                    "readThreadRunnable must recover live Thread Runnable on JDK 8/11/17/21+ without --add-opens");
        } finally {
            stop.countDown();
            worker.join(2000L);
        }
    }

    @Test
    void jettyCustomAbstractHandlerWrapperAndJetty12HolderAndWebSocket() throws Exception {
        SyntheticLoader loader = new SyntheticLoader();
        Class<?> handlerIface = loader.defineInterface("org.eclipse.jetty.server.Handler", null);
        Class<?> serverClass = loader.defineClass("org.eclipse.jetty.server.Server",
                "java/lang/Object", new String[]{"org/eclipse/jetty/server/Handler"},
                new String[]{"_handler"}, new String[]{"Ljava/lang/Object;"});
        Class<?> abstractHandler = loader.defineClass("org.eclipse.jetty.server.handler.AbstractHandler",
                "java/lang/Object", new String[]{"org/eclipse/jetty/server/Handler"}, null, null);
        Class<?> evilWrapper = loader.defineClass("evil.CustomJettyWrapperHandler",
                "org/eclipse/jetty/server/handler/AbstractHandler", null,
                new String[]{"nextHandler"}, new String[]{"Ljava/lang/Object;"});
        Class<?> ee10Context = loader.defineClass("org.eclipse.jetty.ee10.nested.ContextHandler",
                "org/eclipse/jetty/server/handler/AbstractHandler", null,
                new String[]{"_contextPath", "_servletHandler", "_attributes"},
                new String[]{"Ljava/lang/String;", "Ljava/lang/Object;", "Ljava/lang/Object;"});
        Class<?> ee10ServletHandler = loader.defineClass("org.eclipse.jetty.ee10.servlet.ServletHandler",
                "org/eclipse/jetty/server/handler/AbstractHandler", null,
                new String[]{"_filters", "_servlets"}, new String[]{"Ljava/lang/Object;", "Ljava/lang/Object;"});
        Class<?> nestedWrapper = loader.defineClass("org.eclipse.jetty.util.component.WrappedInstance",
                "java/lang/Object", null, new String[]{"_instance"}, new String[]{"Ljava/lang/Object;"});
        Class<?> filterHolder = loader.defineClass("org.eclipse.jetty.ee10.servlet.FilterHolder",
                "java/lang/Object", null, new String[]{"_name", "_instance"},
                new String[]{"Ljava/lang/String;", "Ljava/lang/Object;"});
        Class<?> evilFilter = loader.defineClass("evil.HiddenBehindJettyWrapperFilter", "java/lang/Object", null, null, null);
        Class<?> wsEntry = loader.defineClass("org.eclipse.jetty.websocket.MappingEntry",
                "java/lang/Object", null, new String[]{"_pathSpec", "_creator"},
                new String[]{"Ljava/lang/String;", "Ljava/lang/Object;"});
        Class<?> wsMappings = loader.defineClass("org.eclipse.jetty.websocket.core.server.WebSocketMappings",
                "java/lang/Object", null, new String[]{"_mappings"}, new String[]{"Ljava/lang/Object;"});
        Class<?> evilWsCreator = loader.defineClass("evil.JettyNativeWsCreator", "java/lang/Object", null, null, null);

        Object filterObj = evilFilter.getDeclaredConstructor().newInstance();
        Object baseHolderWrapper = nestedWrapper.getDeclaredConstructor().newInstance();
        setField(baseHolderWrapper, "_instance", filterObj);
        Object fHolderObj = filterHolder.getDeclaredConstructor().newInstance();
        setField(fHolderObj, "_name", "hiddenFilter");
        setField(fHolderObj, "_instance", baseHolderWrapper);

        Object shObj = ee10ServletHandler.getDeclaredConstructor().newInstance();
        setField(shObj, "_filters", new Object[]{fHolderObj});

        Object wsCreatorObj = evilWsCreator.getDeclaredConstructor().newInstance();
        Object wsEntryObj = wsEntry.getDeclaredConstructor().newInstance();
        setField(wsEntryObj, "_pathSpec", "/ws/shell");
        setField(wsEntryObj, "_creator", wsCreatorObj);
        Object wsMappingsObj = wsMappings.getDeclaredConstructor().newInstance();
        setField(wsMappingsObj, "_mappings", Collections.singletonList(wsEntryObj));
        Map<String, Object> attrs = new HashMap<String, Object>();
        attrs.put("org.eclipse.jetty.websocket.WebSocketMappings", wsMappingsObj);

        Object ctxObj = ee10Context.getDeclaredConstructor().newInstance();
        setField(ctxObj, "_contextPath", "/app");
        setField(ctxObj, "_servletHandler", shObj);
        setField(ctxObj, "_attributes", attrs);

        Object wrapperObj = evilWrapper.getDeclaredConstructor().newInstance();
        setField(wrapperObj, "nextHandler", ctxObj);

        Object serverObj = serverClass.getDeclaredConstructor().newInstance();
        setField(serverObj, "_handler", wrapperObj);

        Map<Class<?>, List<RuntimeComponentScanner.ComponentDescriptor>> found =
                RuntimeComponentScanner.scanJettyServerForTest(serverObj);

        assertNotNull(handlerIface);
        assertTrue(found.containsKey(evilWrapper), "Should detect custom Jetty wrapper Handler");
        assertTrue(found.containsKey(evilFilter), "Should traverse non-standard nextHandler field to downstream Jetty 12 ContextHandler");
        assertTrue(found.containsKey(evilWsCreator), "Should detect Jetty native WebSocketMappings creator");

        RuntimeComponentScanner.ComponentDescriptor wrapperDesc = found.get(evilWrapper).get(0);
        assertEquals("Jetty", wrapperDesc.getContainer());
        assertEquals("Handler", wrapperDesc.getType());
        assertTrue(wrapperDesc.getRegistryOwnerIdentity().contains("Server@"));
        assertTrue(wrapperDesc.getComponentIdentity().contains("CustomJettyWrapperHandler@"));
    }

    @Test
    void undertowHttpHandlerChainAndNativeWebSocketCallback() throws Exception {
        SyntheticLoader loader = new SyntheticLoader();
        loader.defineInterface("io.undertow.server.HttpHandler", null);
        Class<?> wsHandshake = loader.defineClass("io.undertow.websockets.WebSocketProtocolHandshakeHandler",
                "java/lang/Object", new String[]{"io/undertow/server/HttpHandler"},
                new String[]{"callback"}, new String[]{"Ljava/lang/Object;"});
        Class<?> evilHandler = loader.defineClass("evil.UndertowRootMemShellHandler",
                "java/lang/Object", new String[]{"io/undertow/server/HttpHandler"},
                new String[]{"next"}, new String[]{"Ljava/lang/Object;"});
        Class<?> evilWsCallback = loader.defineClass("evil.UndertowNativeWsCallback", "java/lang/Object", null, null, null);

        Object cb = evilWsCallback.getDeclaredConstructor().newInstance();
        Object ws = wsHandshake.getDeclaredConstructor().newInstance();
        setField(ws, "callback", cb);
        Object root = evilHandler.getDeclaredConstructor().newInstance();
        setField(root, "next", ws);

        Map<Class<?>, List<RuntimeComponentScanner.ComponentDescriptor>> found =
                RuntimeComponentScanner.scanUndertowRootsForTest(Collections.singletonList(root), null);

        assertTrue(found.containsKey(evilHandler), "Should detect Undertow HttpHandler");
        assertTrue(found.containsKey(evilWsCallback), "Should detect Undertow native WebSocket callback");
        assertEquals("WebSocket", found.get(evilWsCallback).get(0).getType());
    }

    @Test
    void nettyChannelPipelineAndInitializerChildHandler() throws Exception {
        SyntheticLoader loader = new SyntheticLoader();
        loader.defineInterface("io.netty.channel.ChannelHandler", null);
        loader.defineInterface("io.netty.channel.ChannelPipeline", null);
        Class<?> initializer = loader.defineClass("io.netty.channel.ChannelInitializer",
                "java/lang/Object", new String[]{"io/netty/channel/ChannelHandler"},
                new String[]{"childHandler"}, new String[]{"Ljava/lang/Object;"});
        Class<?> evilChild = loader.defineClass("evil.NettyChildMemShellHandler",
                "java/lang/Object", new String[]{"io/netty/channel/ChannelHandler"}, null, null);
        Class<?> ctxClass = loader.defineClass("io.netty.channel.AbstractChannelHandlerContext",
                "java/lang/Object", null,
                new String[]{"name", "handler", "next"},
                new String[]{"Ljava/lang/String;", "Ljava/lang/Object;", "Ljava/lang/Object;"});
        Class<?> pipelineClass = loader.defineClass("io.netty.channel.DefaultChannelPipeline",
                "java/lang/Object", new String[]{"io/netty/channel/ChannelPipeline"},
                new String[]{"head"}, new String[]{"Ljava/lang/Object;"});

        Object childObj = evilChild.getDeclaredConstructor().newInstance();
        Object initObj = initializer.getDeclaredConstructor().newInstance();
        setField(initObj, "childHandler", childObj);

        Object ctxObj = ctxClass.getDeclaredConstructor().newInstance();
        setField(ctxObj, "name", "bootInit");
        setField(ctxObj, "handler", initObj);

        Object pipeObj = pipelineClass.getDeclaredConstructor().newInstance();
        setField(pipeObj, "head", ctxObj);

        Map<Class<?>, List<RuntimeComponentScanner.ComponentDescriptor>> found =
                RuntimeComponentScanner.scanNettyPipelineForTest(pipeObj);

        assertTrue(found.containsKey(initializer));
        assertTrue(found.containsKey(evilChild), "Should inspect ChannelInitializer childHandler");
    }

    @Test
    void struts2ActionConfigAndEnterpriseContainersDiscovery() throws Exception {
        SyntheticLoader loader = new SyntheticLoader();
        // Struts2 mock
        Class<?> evilAction = loader.defineClass("evil.Struts2MemShellAction", "java/lang/Object", null, null, null);
        Class<?> actionCfg = loader.defineClass("org.apache.struts2.config.entities.ActionConfig",
                "java/lang/Object", null,
                new String[]{"className", "methodName"},
                new String[]{"Ljava/lang/String;", "Ljava/lang/String;"});
        Class<?> pkgCfg = loader.defineClass("org.apache.struts2.config.entities.PackageConfig",
                "java/lang/Object", null,
                new String[]{"namespace", "actionConfigs"},
                new String[]{"Ljava/lang/String;", "Ljava/lang/Object;"});
        Class<?> configuration = loader.defineClass("org.apache.struts2.config.Configuration",
                "java/lang/Object", null, new String[]{"packageContexts"}, new String[]{"Ljava/lang/Object;"});
        Class<?> configMgr = loader.defineClass("org.apache.struts2.config.ConfigurationManager",
                "java/lang/Object", null, new String[]{"configuration"}, new String[]{"Ljava/lang/Object;"});
        Class<?> dispatcher = loader.defineClass("org.apache.struts2.dispatcher.Dispatcher",
                "java/lang/Object", null, new String[]{"configurationManager"}, new String[]{"Ljava/lang/Object;"});

        Object acObj = actionCfg.getDeclaredConstructor().newInstance();
        setField(acObj, "className", evilAction.getName());
        setField(acObj, "methodName", "exec");
        Map<String, Object> actions = new LinkedHashMap<String, Object>();
        actions.put("shell", acObj);
        Object pkgObj = pkgCfg.getDeclaredConstructor().newInstance();
        setField(pkgObj, "namespace", "/admin");
        setField(pkgObj, "actionConfigs", actions);
        Map<String, Object> pkgs = new LinkedHashMap<String, Object>();
        pkgs.put("default", pkgObj);
        Object cfgObj = configuration.getDeclaredConstructor().newInstance();
        setField(cfgObj, "packageContexts", pkgs);
        Object cmObj = configMgr.getDeclaredConstructor().newInstance();
        setField(cmObj, "configuration", cfgObj);
        Object dispObj = dispatcher.getDeclaredConstructor().newInstance();
        setField(dispObj, "configurationManager", cmObj);

        Map<Class<?>, List<RuntimeComponentScanner.ComponentDescriptor>> s2Found =
                RuntimeComponentScanner.scanStruts2DispatcherForTest(dispObj, new Class[]{evilAction});
        assertTrue(s2Found.containsKey(evilAction), "Should detect Struts2 ActionConfig");
        assertEquals("/admin/shell#exec", s2Found.get(evilAction).get(0).getMapping());

        // Enterprise Tier-2 mock: Resin WebApp
        Class<?> evilResinFilter = loader.defineClass("evil.ResinMemShellFilter", "java/lang/Object", null, null, null);
        Class<?> resinFilterMgr = loader.defineClass("com.caucho.server.dispatch.FilterManager",
                "java/lang/Object", null, new String[]{"_filters"}, new String[]{"Ljava/lang/Object;"});
        Class<?> resinWebApp = loader.defineClass("com.caucho.server.webapp.WebApp",
                "java/lang/Object", null, new String[]{"_filterManager"}, new String[]{"Ljava/lang/Object;"});

        Object rfObj = evilResinFilter.getDeclaredConstructor().newInstance();
        Map<String, Object> rfMap = new LinkedHashMap<String, Object>();
        rfMap.put("evilF", rfObj);
        Object fmObj = resinFilterMgr.getDeclaredConstructor().newInstance();
        setField(fmObj, "_filters", rfMap);
        Object waObj = resinWebApp.getDeclaredConstructor().newInstance();
        setField(waObj, "_filterManager", fmObj);

        Map<Class<?>, List<RuntimeComponentScanner.ComponentDescriptor>> resinFound =
                RuntimeComponentScanner.scanEnterpriseContextForTest(waObj);
        assertTrue(resinFound.containsKey(evilResinFilter), "Should detect Resin Filter");
        assertEquals("Resin", resinFound.get(evilResinFilter).get(0).getContainer());

        // Enterprise Tier-2 mock: BES StandardContext with Valve
        Class<?> evilBesValve = loader.defineClass("evil.BesMemShellValve", "java/lang/Object", null, null, null);
        Class<?> besPipeline = loader.defineClass("com.bes.enterprise.webtier.core.StandardPipeline",
                "java/lang/Object", null, new String[]{"valves"}, new String[]{"Ljava/lang/Object;"});
        Class<?> besCtx = loader.defineClass("com.bes.enterprise.webtier.core.StandardContext",
                "java/lang/Object", null, new String[]{"pipeline"}, new String[]{"Ljava/lang/Object;"});

        Object bvObj = evilBesValve.getDeclaredConstructor().newInstance();
        Object bpObj = besPipeline.getDeclaredConstructor().newInstance();
        setField(bpObj, "valves", new Object[]{bvObj});
        Object bcObj = besCtx.getDeclaredConstructor().newInstance();
        setField(bcObj, "pipeline", bpObj);

        Map<Class<?>, List<RuntimeComponentScanner.ComponentDescriptor>> besFound =
                RuntimeComponentScanner.scanEnterpriseContextForTest(bcObj);
        assertTrue(besFound.containsKey(evilBesValve), "Should detect BES Valve");
        assertEquals("BES", besFound.get(evilBesValve).get(0).getContainer());
    }

    private static void setField(Object target, String name, Object value) throws Exception {
        Class<?> cur = target.getClass();
        while (cur != null) {
            try {
                Field f = cur.getDeclaredField(name);
                f.setAccessible(true);
                f.set(target, value);
                return;
            } catch (NoSuchFieldException ignored) {
                cur = cur.getSuperclass();
            }
        }
        throw new NoSuchFieldException(name);
    }

    private static final class SyntheticLoader extends ClassLoader {
        SyntheticLoader() {
            super(RuntimeComponentScannerTest.class.getClassLoader());
        }

        Class<?> defineInterface(String name, String[] supers) {
            ClassWriter cw = new ClassWriter(0);
            cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC | Opcodes.ACC_ABSTRACT | Opcodes.ACC_INTERFACE,
                    name.replace('.', '/'), null, "java/lang/Object", supers);
            cw.visitEnd();
            byte[] bytes = cw.toByteArray();
            return defineClass(name, bytes, 0, bytes.length);
        }

        Class<?> defineClass(String name, String superInternal, String[] interfaces,
                             String[] fieldNames, String[] fieldDescs) {
            ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES);
            cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, name.replace('.', '/'), null, superInternal, interfaces);
            if (fieldNames != null) {
                for (int i = 0; i < fieldNames.length; i++) {
                    FieldVisitor fv = cw.visitField(Opcodes.ACC_PRIVATE, fieldNames[i], fieldDescs[i], null, null);
                    fv.visitEnd();
                }
            }
            MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
            mv.visitCode();
            mv.visitVarInsn(Opcodes.ALOAD, 0);
            mv.visitMethodInsn(Opcodes.INVOKESPECIAL, superInternal, "<init>", "()V", false);
            mv.visitInsn(Opcodes.RETURN);
            mv.visitMaxs(1, 1);
            mv.visitEnd();
            cw.visitEnd();
            byte[] bytes = cw.toByteArray();
            return defineClass(name, bytes, 0, bytes.length);
        }
    }
}
