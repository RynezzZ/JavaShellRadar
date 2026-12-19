package com.rynez.javashellradar.agent.common;

import com.rynez.javashellkiller.arthas.agent.JvmtiNativeBridge;
import com.rynez.javashellradar.detector.DetectionContext;
import com.rynez.javashellradar.agent.utils.LogUtils;

import java.lang.reflect.Array;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.lang.reflect.Proxy;
import java.lang.management.ManagementFactory;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import javax.management.MBeanServer;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

public class RuntimeComponentScanner {
    private static final int MAX_CONTEXT_GRAPH_DEPTH = 8;
    private static final int MAX_DIAGNOSTICS = 200;
    private static final int MAX_TOMCAT_GRAPH_NODES = 20000;
    private static final long MAX_TOMCAT_GRAPH_SCAN_MS = 30000L;
    private static final int MAX_BFS_THREADS = 512;
    private static final int MAX_BFS_NODES = 1024;
    private static final int MAX_PIPELINE_HANDLERS = 128;
    private static final List<String> diagnostics = new ArrayList<String>();
    private static long tomcatGraphScanStarted;
    private static int tomcatGraphNodes;
    private static boolean tomcatGraphLimitLogged;

    public static Map<Class<?>, List<ComponentDescriptor>> scan() {
        return scan(null, true);
    }

    public static Map<Class<?>, List<ComponentDescriptor>> scan(Class[] loadedClasses) {
        return scan(loadedClasses, true);
    }

    public static Map<Class<?>, List<ComponentDescriptor>> scan(Class[] loadedClasses, boolean allowInstanceWalk) {
        ScanControl.checkpoint();
        diagnostics.clear();
        Map<Class<?>, List<ComponentDescriptor>> components = new LinkedHashMap<Class<?>, List<ComponentDescriptor>>();
        List<Object> discoveredFilters = new ArrayList<Object>();
        boolean tomcat = loadedClasses == null || hasLoadedClassPrefix(loadedClasses,
                "org.apache.catalina.", "org.apache.tomcat.", "com.tongweb.");
        boolean jetty = loadedClasses == null || hasLoadedClassPrefix(loadedClasses,
                "org.eclipse.jetty.");
        boolean undertow = loadedClasses == null || hasLoadedClassPrefix(loadedClasses,
                "io.undertow.");
        boolean netty = loadedClasses == null || hasLoadedClassPrefix(loadedClasses,
                "io.netty.", "reactor.netty.")
                || hasLoadedClassName(loadedClasses,
                "org.springframework.web.reactive.DispatcherHandler",
                "org.springframework.web.server.adapter.WebHttpHandlerBuilder");
        boolean weblogic = loadedClasses == null || hasLoadedClassPrefix(loadedClasses, "weblogic.");
        boolean enterprise = loadedClasses == null || hasLoadedClassPrefix(loadedClasses,
                "com.bes.enterprise.webtier.",
                "com.sun.enterprise.web.",
                "org.glassfish.web.",
                "com.caucho.server.webapp.",
                "com.apusic.web.container.",
                "com.ibm.ws.webcontainer.");
        boolean struts2 = loadedClasses == null || hasLoadedClassPrefix(loadedClasses,
                "org.apache.struts2.", "com.opensymphony.xwork2.");
        List<String> active = new ArrayList<String>();
        List<String> skipped = new ArrayList<String>();
        addStageStatus(active, skipped, "Tomcat/TongWeb", tomcat);
        addStageStatus(active, skipped, "Jetty", jetty);
        addStageStatus(active, skipped, "Undertow", undertow);
        addStageStatus(active, skipped, "Netty/WebFlux", netty);
        addStageStatus(active, skipped, "WebLogic", weblogic);
        addStageStatus(active, skipped, "Enterprise(BES/GlassFish/Resin/Apusic/WebSphere)", enterprise);
        addStageStatus(active, skipped, "Struts2", struts2);
        LogUtils.progress("Runtime scanners: active=" + joinStageNames(active) + "; skipped=" + joinStageNames(skipped));
        if (tomcat) {
            LogUtils.progress("Runtime scan stage started: Tomcat/TongWeb");
            scanTomcat(loadedClasses, components, discoveredFilters);
            ScanControl.checkpoint();
            LogUtils.progress("Runtime scan stage completed: Tomcat/TongWeb");
        }
        if (jetty) {
            LogUtils.progress("Runtime scan stage started: Jetty");
            scanJetty(loadedClasses, components, discoveredFilters, allowInstanceWalk);
            ScanControl.checkpoint();
            LogUtils.progress("Runtime scan stage completed: Jetty");
        }
        if (undertow) {
            LogUtils.progress("Runtime scan stage started: Undertow");
            scanUndertow(loadedClasses, components, discoveredFilters, allowInstanceWalk);
            ScanControl.checkpoint();
            LogUtils.progress("Runtime scan stage completed: Undertow");
        }
        if (netty) {
            LogUtils.progress("Runtime scan stage started: Netty/WebFlux");
            scanNetty(loadedClasses, components, allowInstanceWalk);
            ScanControl.checkpoint();
            LogUtils.progress("Runtime scan stage completed: Netty/WebFlux");
        }
        if (weblogic) {
            LogUtils.progress("Runtime scan stage started: WebLogic");
            scanWebLogic(loadedClasses, components, discoveredFilters);
            ScanControl.checkpoint();
            LogUtils.progress("Runtime scan stage completed: WebLogic");
        }
        if (enterprise) {
            LogUtils.progress("Runtime scan stage started: Enterprise");
            scanEnterpriseContainers(loadedClasses, components, discoveredFilters);
            ScanControl.checkpoint();
            LogUtils.progress("Runtime scan stage completed: Enterprise");
        }
        if (struts2) {
            LogUtils.progress("Runtime scan stage started: Struts2");
            scanStruts2(loadedClasses, discoveredFilters, components);
            ScanControl.checkpoint();
            LogUtils.progress("Runtime scan stage completed: Struts2");
        }
        diag("runtime.component.class.count=" + components.size());
        return components;
    }

    /**
     * Reads a live Thread's underlying Runnable target with zero STW across JDK 8-25+:
     * tries standard reflection first (JDK 8/11), then falls back to JNI GetObjectField via
     * JvmtiNativeBridge for JDK 17 (Thread.target) and JDK 21+ (Thread.holder -> FieldHolder.task).
     */
    static Object readThreadRunnable(Thread thread) {
        if (thread == null) {
            return null;
        }
        try {
            Field targetField = Thread.class.getDeclaredField("target");
            targetField.setAccessible(true);
            Object runnable = targetField.get(thread);
            if (runnable != null) {
                return runnable;
            }
        } catch (Throwable ignored) {
            // JDK 17+ InaccessibleObjectException or JDK 21+ moved field to Thread$FieldHolder
        }
        try {
            if (JvmtiNativeBridge.isInstanceProbeAvailable()) {
                Object runnable = JvmtiNativeBridge.readObjectField(thread, "target", "Ljava/lang/Runnable;");
                if (runnable != null) {
                    return runnable;
                }
                Object holder = JvmtiNativeBridge.readObjectField(
                        thread, "holder", "Ljava/lang/Thread$FieldHolder;");
                if (holder != null) {
                    Object task = JvmtiNativeBridge.readObjectField(holder, "task", "Ljava/lang/Runnable;");
                    if (task != null) {
                        return task;
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static boolean hasLoadedClassPrefix(Class[] loadedClasses, String... prefixes) {
        if (loadedClasses == null || prefixes == null) {
            return false;
        }
        for (int i = 0; i < loadedClasses.length; i++) {
            Class clazz = loadedClasses[i];
            if (clazz == null) {
                continue;
            }
            String name;
            try {
                name = clazz.getName();
            } catch (Throwable ignored) {
                continue;
            }
            for (int j = 0; j < prefixes.length; j++) {
                if (name.startsWith(prefixes[j])) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean hasLoadedClassName(Class[] loadedClasses, String... names) {
        if (loadedClasses == null || names == null) {
            return false;
        }
        for (int i = 0; i < loadedClasses.length; i++) {
            Class clazz = loadedClasses[i];
            if (clazz == null) {
                continue;
            }
            String className;
            try {
                className = clazz.getName();
            } catch (Throwable ignored) {
                continue;
            }
            for (int j = 0; j < names.length; j++) {
                if (className.equals(names[j])) {
                    return true;
                }
            }
        }
        return false;
    }

    private static void addStageStatus(List<String> active, List<String> skipped, String name, boolean enabled) {
        (enabled ? active : skipped).add(name);
    }

    private static String joinStageNames(List<String> values) {
        if (values == null || values.isEmpty()) {
            return "none";
        }
        StringBuilder result = new StringBuilder();
        for (int i = 0; i < values.size(); i++) {
            if (i > 0) {
                result.append(',');
            }
            result.append(values.get(i));
        }
        return result.toString();
    }

    public static List<String> diagnostics() {
        return new ArrayList<String>(diagnostics);
    }

    private static void scanTomcat(Class[] loadedClasses, Map<Class<?>, List<ComponentDescriptor>> components,
                                   List<Object> discoveredFilters) {
        tomcatGraphScanStarted = System.currentTimeMillis();
        tomcatGraphNodes = 0;
        tomcatGraphLimitLogged = false;
        LogUtils.progress("Runtime scan: locating Tomcat/TongWeb contexts");
        Set<Object> contexts = findTomcatContexts(loadedClasses);
        LogUtils.progress("Runtime scan: Tomcat/TongWeb contexts found: " + contexts.size());
        for (Object context : contexts) {
            ScanControl.checkpoint();
            if (tomcatGraphScanLimitReached()) {
                break;
            }
            String contextName = contextName(context);
            scanTomcatFilters(context, contextName, components, discoveredFilters);
            scanTomcatServlets(context, contextName, components);
            scanTomcatListeners(context, contextName, components);
            scanTomcatValves(context, contextName, components);
            scanTomcatWebSockets(context, contextName, components);
            scanTomcatUpgradeProtocols(context, contextName, components);
        }
        scanTomcatConnectorProtocols(components);
    }

    private static Set<Object> findTomcatContexts(Class[] loadedClasses) {
        Set<Object> contexts = new LinkedHashSet<Object>();
        LogUtils.progress("Runtime scan: inspecting webapp classloaders");
        addContextsFromLoadedClassLoaders(loadedClasses, contexts);
        LogUtils.progress("Runtime scan: webapp classloaders inspected");
        LogUtils.progress("Runtime scan: enumerating container threads");
        Set<Thread> threads = Thread.getAllStackTraces().keySet();
        LogUtils.progress("Runtime scan: container threads enumerated: " + threads.size());
        for (Thread thread : threads) {
            ScanControl.checkpoint();
            if (thread == null) {
                continue;
            }
            String threadName = thread.getName();
            if (threadName != null && threadName.indexOf("ContainerBackgroundProcessor") >= 0) {
                try {
                    Object target = readThreadRunnable(thread);
                    Object outer = getFieldValue(target, "this$0");
                    Object childrenMap = getFieldValue(outer, "children");
                    addContextsFromChildren(childrenMap, contexts);
                } catch (Throwable ignored) {
                }
            }
            if (threadName != null && (threadName.indexOf("Poller") >= 0 || threadName.indexOf("Acceptor") >= 0)
                    && threadName.indexOf("ajp") < 0) {
                try {
                    Object target = readThreadRunnable(thread);
                    Object endpoint = readEndpointFromRunnable(target);
                    Object handler = getFieldValue(endpoint, "handler");
                    Object proto = getFieldValue(handler, "proto");
                    Object adapter = getFieldValue(proto, "adapter");
                    Object connector = getFieldValue(adapter, "connector");
                    Object service = firstAvailable(connector, new String[]{"getService"}, new String[]{"service"});
                    Object engine = firstAvailable(service, new String[]{"getContainer"}, new String[]{"engine", "container"});
                    Object childrenMap = getFieldValue(engine, "children");
                    addContextsFromChildren(childrenMap, contexts);
                } catch (Throwable ignored) {
                }
            }
            try {
                ClassLoader loader = thread.getContextClassLoader();
                if (loader != null && isWebappClassLoader(loader)) {
                    addContextFromWebappClassLoader(loader, contexts);
                }
            } catch (Throwable ignored) {
            }
        }
        return contexts;
    }

    private static Object readEndpointFromRunnable(Object runnable) {
        if (runnable == null) {
            return null;
        }
        Object endpoint = getFieldValueQuietly(runnable, "this$0");
        if (endpoint != null) {
            return endpoint;
        }
        return getFieldValueQuietly(runnable, "endpoint");
    }

    private static void addContextsFromLoadedClassLoaders(Class[] loadedClasses, Set<Object> contexts) {
        if (loadedClasses == null || loadedClasses.length == 0) {
            return;
        }
        Set<Object> loaders = identitySet();
        for (int i = 0; i < loadedClasses.length; i++) {
            ScanControl.checkpoint();
            Class clazz = loadedClasses[i];
            if (clazz == null) {
                continue;
            }
            ClassLoader loader = null;
            try {
                loader = clazz.getClassLoader();
            } catch (Throwable ignored) {
            }
            if (loader == null || loaders.contains(loader) || !isWebappClassLoader(loader)) {
                continue;
            }
            loaders.add(loader);
            diag("webapp.loader class=" + loader.getClass().getName() + " hash=" + Integer.toHexString(System.identityHashCode(loader)));
            addContextFromWebappClassLoader(loader, contexts);
        }
        diag("webapp.loader.count=" + loaders.size());
    }

    private static void addContextFromWebappClassLoader(ClassLoader loader, Set<Object> contexts) {
        if (loader == null) {
            return;
        }
        Object resources = null;
        try {
            resources = getFieldValue(loader, "resources");
            diag("loader.resources field type=" + typeName(resources));
        } catch (Throwable ignored) {
            diag("loader.resources field failed=" + ignored.getClass().getName());
        }
        if (resources == null) {
            try {
                resources = invoke(loader, "getResources", null, null);
                diag("loader.getResources type=" + typeName(resources));
            } catch (Throwable ignored) {
                diag("loader.getResources failed=" + ignored.getClass().getName());
            }
        }
        if (resources == null) {
            diag("loader.resources empty");
            return;
        }
        Object context = null;
        try {
            context = getFieldValue(resources, "context");
            diag("resources.context field type=" + typeName(context));
        } catch (Throwable ignored) {
            diag("resources.context field failed=" + ignored.getClass().getName());
        }
        if (context == null) {
            try {
                context = invoke(resources, "getContext", null, null);
                diag("resources.getContext type=" + typeName(context));
            } catch (Throwable ignored) {
                diag("resources.getContext failed=" + ignored.getClass().getName());
            }
        }
        if (isTomcatContext(context)) {
            contexts.add(context);
            diag("context.added class=" + context.getClass().getName() + " hash=" + Integer.toHexString(System.identityHashCode(context)));
        } else if (!isTongWebObject(resources)) {
            collectTomcatContexts(resources, contexts, identitySet(), 0);
        } else {
            diag("context.not-tomcat type=" + typeName(context));
        }
    }

    private static void addContextsFromChildren(Object childrenMap, Set<Object> contexts) {
        if (childrenMap == null || tomcatGraphScanLimitReached()) {
            return;
        }
        if (isTomcatContext(childrenMap)) {
            contexts.add(childrenMap);
            return;
        }
        if (childrenMap instanceof Map) {
            Map map = (Map) childrenMap;
            for (Object child : map.values()) {
                if (tomcatGraphScanLimitReached()) {
                    break;
                }
                addContextsFromChildren(child, contexts);
            }
            return;
        }
        try {
            addContextsFromChildren(getFieldValue(childrenMap, "children"), contexts);
        } catch (Throwable ignored) {
        }
    }

    private static void collectTomcatContexts(Object object, Set<Object> contexts, Set<Object> visited, int depth) {
        if (object == null || depth > MAX_CONTEXT_GRAPH_DEPTH || visited.contains(object) || tomcatGraphScanLimitReached()) {
            return;
        }
        visited.add(object);
        tomcatGraphNodes += 1;
        if (isTomcatContext(object)) {
            contexts.add(object);
        }
        if (object instanceof Class || object instanceof String || object instanceof Number || object instanceof Boolean || object instanceof Character) {
            return;
        }
        Class objectClass = object.getClass();
        if (objectClass.isArray()) {
            int length = Array.getLength(object);
            for (int i = 0; i < length; i++) {
                collectTomcatContexts(Array.get(object, i), contexts, visited, depth + 1);
            }
            return;
        }
        if (object instanceof Map) {
            Map map = (Map) object;
            for (Object value : map.values()) {
                if (tomcatGraphScanLimitReached()) {
                    break;
                }
                collectTomcatContexts(value, contexts, visited, depth + 1);
            }
            return;
        }
        if (object instanceof Iterable) {
            for (Object value : (Iterable) object) {
                if (tomcatGraphScanLimitReached()) {
                    break;
                }
                collectTomcatContexts(value, contexts, visited, depth + 1);
            }
            return;
        }
        if (object instanceof ClassLoader && isWebappClassLoader((ClassLoader) object)) {
            addContextFromWebappClassLoader((ClassLoader) object, contexts);
        }
        if (!isTomcatGraphObject(object)) {
            return;
        }
        Class clazz = objectClass;
        while (clazz != null && clazz != Object.class) {
            Field[] fields = clazz.getDeclaredFields();
            for (int i = 0; i < fields.length; i++) {
                Field field = fields[i];
                if (Modifier.isStatic(field.getModifiers())) {
                    continue;
                }
                try {
                    field.setAccessible(true);
                    collectTomcatContexts(field.get(object), contexts, visited, depth + 1);
                } catch (Throwable ignored) {
                }
            }
            clazz = clazz.getSuperclass();
        }
    }

    private static boolean tomcatGraphScanLimitReached() {
        ScanControl.checkpoint();
        if (tomcatGraphScanStarted == 0L) {
            return false;
        }
        boolean reached = tomcatGraphNodes >= MAX_TOMCAT_GRAPH_NODES
                || System.currentTimeMillis() - tomcatGraphScanStarted > MAX_TOMCAT_GRAPH_SCAN_MS;
        if (reached && !tomcatGraphLimitLogged) {
            tomcatGraphLimitLogged = true;
            diag("tomcat.graph.scan.limit reached, nodes=" + tomcatGraphNodes
                    + ", elapsedMs=" + (System.currentTimeMillis() - tomcatGraphScanStarted));
            LogUtils.progress("Runtime scan: Tomcat/TongWeb graph limit reached; continuing with partial runtime discovery");
        }
        return reached;
    }

    private static Set<Object> identitySet() {
        return Collections.newSetFromMap(new IdentityHashMap<Object, Boolean>());
    }

    private static boolean isTomcatGraphObject(Object object) {
        if (object == null) {
            return false;
        }
        String name = object.getClass().getName();
        return name.startsWith("org.apache.catalina.")
                || name.startsWith("org.apache.coyote.")
                || name.startsWith("org.apache.tomcat.")
                || name.startsWith("com.tongweb.")
                || name.startsWith("org.springframework.boot.web.embedded.tomcat.");
    }

    private static boolean isTongWebObject(Object object) {
        return object != null && object.getClass().getName().startsWith("com.tongweb.");
    }

    private static boolean isWebappClassLoader(ClassLoader loader) {
        String name = loader.getClass().getName();
        return name.indexOf("WebappClassLoader") >= 0
                || name.indexOf("ParallelWebappClassLoader") >= 0
                || name.indexOf("TongWeb") >= 0
                || name.indexOf("LaunchedURLClassLoader") >= 0
                || name.indexOf("org.eclipse.jetty.webapp.WebAppClassLoader") >= 0;
    }

    private static boolean isTomcatContext(Object context) {
        if (context == null) {
            return false;
        }
        Class clazz = context.getClass();
        while (clazz != null && clazz != Object.class) {
            String name = clazz.getName();
            if (name.indexOf("StandardContext") >= 0
                    || name.indexOf("ThorStandardContext") >= 0
                    || "com.tongweb.catalina.core.ApplicationContext".equals(name)
                    || name.indexOf("TomcatEmbeddedContext") >= 0
                    || name.indexOf("TongWebEmbedContext") >= 0
                    || name.indexOf("TongWebEmbeddedContext") >= 0
                    || "org.apache.catalina.core.ContainerBase".equals(name)) {
                return true;
            }
            Class[] interfaces = clazz.getInterfaces();
            for (int i = 0; i < interfaces.length; i++) {
                String interfaceName = interfaces[i].getName();
                if ("org.apache.catalina.Context".equals(interfaceName)
                        || "com.tongweb.catalina.Context".equals(interfaceName)
                        || "com.tongweb.container.Context".equals(interfaceName)
                        || "com.tongweb.web.thor.Context".equals(interfaceName)
                        || "com.tongweb.server.Context".equals(interfaceName)) {
                    return true;
                }
            }
            clazz = clazz.getSuperclass();
        }
        return false;
    }

    private static void scanTomcatFilters(Object context, String contextName,
                                          Map<Class<?>, List<ComponentDescriptor>> components,
                                          List<Object> discoveredFilters) {
        try {
            Object filterConfigs = getFieldValue(context, "filterConfigs");
            if (!(filterConfigs instanceof Map)) {
                return;
            }
            Map configs = (Map) filterConfigs;
            for (Object entryObject : configs.entrySet()) {
                Map.Entry entry = (Map.Entry) entryObject;
                Object config = entry.getValue();
                Object filter = null;
                try {
                    filter = getFieldValue(config, "filter");
                } catch (Throwable ignored) {
                }
                if (filter == null) {
                    try {
                        filter = invoke(config, "getFilter", null, null);
                    } catch (Throwable ignored) {
                    }
                }
                if (filter != null) {
                    if (discoveredFilters != null) {
                        discoveredFilters.add(filter);
                    }
                    String filterName = String.valueOf(entry.getKey());
                    String container = servletContainerName(context);
                    add(components, filter.getClass(), new ComponentDescriptor(container, "Filter", "filterConfigs/filterMaps",
                            contextName, filterName, findFilterPatterns(context, filterName), "Filter instance is registered in StandardContext")
                            .withIdentities(context, filter));
                    addProxyInvocationHandler(components, filter, container, "Filter", "filterConfigs/filterMaps",
                            contextName, filterName, findFilterPatterns(context, filterName), context);
                }
            }
        } catch (Throwable ignored) {
        }
    }

    private static String findFilterPatterns(Object context, String filterName) {
        List<String> patterns = new ArrayList<String>();
        try {
            Object maps = invoke(context, "findFilterMaps", null, null);
            int length = maps == null || !maps.getClass().isArray() ? 0 : Array.getLength(maps);
            for (int i = 0; i < length; i++) {
                Object filterMap = Array.get(maps, i);
                String currentName = safeString(invoke(filterMap, "getFilterName", null, null));
                if (!filterName.equals(currentName)) {
                    continue;
                }
                Object urls = invoke(filterMap, "getURLPatterns", null, null);
                appendArrayValues(patterns, urls);
                if (patterns.isEmpty()) {
                    Object pattern = invoke(filterMap, "getURLPattern", null, null);
                    if (pattern != null) {
                        patterns.add(String.valueOf(pattern));
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return join(patterns);
    }

    private static void scanTomcatServlets(Object context, String contextName, Map<Class<?>, List<ComponentDescriptor>> components) {
        try {
            Object children = invoke(context, "findChildren", null, null);
            int length = children == null || !children.getClass().isArray() ? 0 : Array.getLength(children);
            for (int i = 0; i < length; i++) {
                Object wrapper = Array.get(children, i);
                if (wrapper == null) {
                    continue;
                }
                String servletName = safeString(invoke(wrapper, "getName", null, null));
                Object instance = null;
                try {
                    instance = getFieldValue(wrapper, "instance");
                } catch (Throwable ignored) {
                }
                Class servletClass = instance == null ? resolveServletClass(context, wrapper) : instance.getClass();
                if (servletClass != null) {
                    String container = servletContainerName(context);
                    add(components, servletClass, new ComponentDescriptor(container, "Servlet", "children/servletMappings",
                            contextName, servletName, findServletMappings(context, servletName), "Servlet wrapper is registered in StandardContext")
                            .withIdentities(context, instance));
                    addProxyInvocationHandler(components, instance, container, "Servlet", "children/servletMappings",
                            contextName, servletName, findServletMappings(context, servletName), context);
                }
                scanSpringMvcFromServlet(instance, contextName, components);
                scanSpringWebFluxFromServlet(instance, contextName, components);
            }
        } catch (Throwable ignored) {
        }
    }

    private static void scanSpringMvcFromServlet(Object servlet, String contextName, Map<Class<?>, List<ComponentDescriptor>> components) {
        if (servlet == null || servlet.getClass().getName().indexOf("DispatcherServlet") < 0) {
            return;
        }
        Object handlerMappings = null;
        try {
            handlerMappings = invoke(servlet, "getHandlerMappings", null, null);
        } catch (Throwable ignored) {
        }
        if (handlerMappings == null) {
            try {
                handlerMappings = getFieldValue(servlet, "handlerMappings");
            } catch (Throwable ignored) {
            }
        }
        Object applicationContext = invokeQuietly(servlet, "getWebApplicationContext");
        if (applicationContext == null) {
            applicationContext = getFieldValueQuietly(servlet, "webApplicationContext");
        }
        scanSpringHandlerMappings(handlerMappings, applicationContext, contextName, components);
    }

    private static void scanSpringWebFluxFromServlet(Object servlet, String contextName, Map<Class<?>, List<ComponentDescriptor>> components) {
        if (servlet == null) {
            return;
        }
        String className = servlet.getClass().getName();
        if (className.indexOf("ServletHttpHandlerAdapter") < 0 && className.indexOf("HttpHandler") < 0) {
            return;
        }
        Object httpHandler = firstFieldValue(servlet, new String[]{"httpHandler", "handler", "delegate"});
        if (httpHandler == null) {
            httpHandler = servlet;
        }
        scanSpringWebFluxObject(httpHandler, contextName, components, "ServletHttpHandlerAdapter", identitySet(), 0);
    }

    private static void scanSpringWebFluxObject(Object object, String contextName, Map<Class<?>, List<ComponentDescriptor>> components, String registry, Set<Object> visited, int depth) {
        if (object == null || depth > 8 || visited.contains(object)) {
            return;
        }
        visited.add(object);
        if (object instanceof Class || object instanceof String || object instanceof Number || object instanceof Boolean || object instanceof Character) {
            return;
        }
        Class clazz = object.getClass();
        String className = clazz.getName();
        if (implementsInterface(clazz, "org.springframework.web.server.WebFilter")) {
            add(components, clazz, new ComponentDescriptor("SpringWebFlux", "WebFilter", registry,
                    contextName, clazz.getName(), "", "Spring WebFlux WebFilter is present in HttpHandler chain")
                    .withIdentities(null, object));
        }
        if (implementsInterface(clazz, "org.springframework.web.server.WebHandler")) {
            add(components, clazz, new ComponentDescriptor("SpringWebFlux", "WebHandler", registry,
                    contextName, clazz.getName(), "", "Spring WebFlux WebHandler is present in HttpHandler chain")
                    .withIdentities(null, object));
        }
        if (implementsInterface(clazz, "org.springframework.web.server.WebExceptionHandler")) {
            add(components, clazz, new ComponentDescriptor("SpringWebFlux", "WebExceptionHandler", registry,
                    contextName, clazz.getName(), "", "Spring WebFlux WebExceptionHandler is present in HttpHandler chain")
                    .withIdentities(null, object));
        }
        if (implementsInterface(clazz, "org.springframework.web.reactive.function.server.HandlerFunction")) {
            add(components, clazz, new ComponentDescriptor("SpringWebFlux", "HandlerFunction", registry,
                    contextName, clazz.getName(), "", "Spring WebFlux HandlerFunction is registered in RouterFunction")
                    .withIdentities(null, object));
        }
        if (implementsInterface(clazz, "org.springframework.web.reactive.function.server.HandlerFilterFunction")) {
            add(components, clazz, new ComponentDescriptor("SpringWebFlux", "HandlerFilterFunction", registry,
                    contextName, clazz.getName(), "", "Spring WebFlux HandlerFilterFunction is registered in RouterFunction")
                    .withIdentities(null, object));
        }
        if (implementsInterface(clazz, "org.springframework.web.reactive.socket.WebSocketHandler")) {
            add(components, clazz, new ComponentDescriptor("SpringWebFlux", "WebSocket", registry,
                    contextName, clazz.getName(), "", "Spring WebFlux Reactive WebSocketHandler is registered")
                    .withIdentities(null, object));
        }
        if (className.indexOf("DispatcherHandler") >= 0) {
            scanSpringWebFluxHandlerMappings(firstFieldValue(object, new String[]{"handlerMappings", "handlerMappingsSupplier"}), contextName, components, registry + ".DispatcherHandler");
        }
        if (className.indexOf("HandlerMapping") >= 0) {
            scanSpringWebFluxHandlerMapping(object, contextName, components, registry);
        }
        if (!isSpringWebFluxGraphObject(object)) {
            return;
        }
        if (clazz.isArray()) {
            int length = Array.getLength(object);
            for (int i = 0; i < length; i++) {
                scanSpringWebFluxObject(Array.get(object, i), contextName, components, registry, visited, depth + 1);
            }
            return;
        }
        if (object instanceof Map) {
            Map map = (Map) object;
            for (Object value : map.values()) {
                scanSpringWebFluxObject(value, contextName, components, registry, visited, depth + 1);
            }
            return;
        }
        if (object instanceof Iterable) {
            for (Object value : (Iterable) object) {
                scanSpringWebFluxObject(value, contextName, components, registry, visited, depth + 1);
            }
            return;
        }
        Class current = clazz;
        while (current != null && current != Object.class) {
            Field[] fields = current.getDeclaredFields();
            for (int i = 0; i < fields.length; i++) {
                Field field = fields[i];
                if (Modifier.isStatic(field.getModifiers())) {
                    continue;
                }
                try {
                    field.setAccessible(true);
                    scanSpringWebFluxObject(field.get(object), contextName, components, registry + "." + field.getName(), visited, depth + 1);
                } catch (Throwable ignored) {
                }
            }
            current = current.getSuperclass();
        }
    }

    private static boolean isSpringWebFluxGraphObject(Object object) {
        if (object == null) {
            return false;
        }
        String name = object.getClass().getName();
        return name.startsWith("org.springframework.http.server.reactive.")
                || name.startsWith("org.springframework.web.server.")
                || name.startsWith("org.springframework.web.reactive.")
                || name.startsWith("org.springframework.web.socket.server.")
                || name.startsWith("org.springframework.boot.web.embedded.netty.");
    }

    private static void scanSpringWebFluxHandlerMappings(Object handlerMappings, String contextName, Map<Class<?>, List<ComponentDescriptor>> components, String registry) {
        if (handlerMappings == null) {
            return;
        }
        Object value = handlerMappings;
        if (value.getClass().getName().indexOf("Supplier") >= 0) {
            Object supplied = invokeQuietly(value, "get");
            if (supplied != null) {
                value = supplied;
            }
        }
        if (value == null) {
            return;
        }
        if (value.getClass().isArray()) {
            int length = Array.getLength(value);
            for (int i = 0; i < length; i++) {
                scanSpringWebFluxHandlerMapping(Array.get(value, i), contextName, components, registry);
            }
            return;
        }
        if (value instanceof Iterable) {
            for (Object handlerMapping : (Iterable) value) {
                scanSpringWebFluxHandlerMapping(handlerMapping, contextName, components, registry);
            }
            return;
        }
        scanSpringWebFluxHandlerMapping(value, contextName, components, registry);
    }

    private static void scanSpringWebFluxHandlerMapping(Object handlerMapping, String contextName, Map<Class<?>, List<ComponentDescriptor>> components, String registry) {
        if (handlerMapping == null) {
            return;
        }
        String mappingRegistry = registry + "." + handlerMapping.getClass().getName();
        Object handlerMethods = invokeQuietly(handlerMapping, "getHandlerMethods");
        if (handlerMethods instanceof Map) {
            Map map = (Map) handlerMethods;
            for (Object entryObject : map.entrySet()) {
                Map.Entry entry = (Map.Entry) entryObject;
                Object handlerMethod = entry.getValue();
                Class handlerClass = springHandlerMethodClass(handlerMethod);
                if (handlerClass != null) {
                    add(components, handlerClass, new ComponentDescriptor("SpringWebFlux", "Controller", mappingRegistry + ".handlerMethods",
                            contextName, springHandlerMethodName(handlerMethod, handlerClass), String.valueOf(entry.getKey()),
                            "Spring WebFlux handler method is registered in HandlerMapping"));
                }
            }
        }
        scanSpringWebFluxHandlerMap(handlerMapping, "handlerMap", contextName, components, mappingRegistry);
        scanSpringWebFluxHandlerMap(handlerMapping, "urlMap", contextName, components, mappingRegistry);
    }

    private static void scanSpringWebFluxHandlerMap(Object handlerMapping, String fieldName, String contextName, Map<Class<?>, List<ComponentDescriptor>> components, String registry) {
        Object handlerMap = getFieldValueQuietly(handlerMapping, fieldName);
        if (!(handlerMap instanceof Map)) {
            return;
        }
        Map map = (Map) handlerMap;
        for (Object entryObject : map.entrySet()) {
            Map.Entry entry = (Map.Entry) entryObject;
            Object handler = entry.getValue();
            if (handler instanceof Class) {
                add(components, (Class) handler, new ComponentDescriptor("SpringWebFlux", "Handler", registry + "." + fieldName,
                        contextName, ((Class) handler).getName(), String.valueOf(entry.getKey()), "Spring WebFlux handler class is registered in HandlerMapping"));
            } else if (handler != null) {
                add(components, handler.getClass(), new ComponentDescriptor("SpringWebFlux", "Handler", registry + "." + fieldName,
                        contextName, handler.getClass().getName(), String.valueOf(entry.getKey()), "Spring WebFlux handler object is registered in HandlerMapping"));
            }
        }
    }

    private static void scanSpringHandlerMappings(Object handlerMappings, Object applicationContext, String contextName, Map<Class<?>, List<ComponentDescriptor>> components) {
        if (handlerMappings == null) {
            return;
        }
        if (handlerMappings.getClass().isArray()) {
            int length = Array.getLength(handlerMappings);
            for (int i = 0; i < length; i++) {
                scanSpringHandlerMapping(Array.get(handlerMappings, i), applicationContext, contextName, components);
            }
            return;
        }
        if (handlerMappings instanceof Iterable) {
            for (Object handlerMapping : (Iterable) handlerMappings) {
                scanSpringHandlerMapping(handlerMapping, applicationContext, contextName, components);
            }
            return;
        }
        scanSpringHandlerMapping(handlerMappings, applicationContext, contextName, components);
    }

    private static void scanSpringHandlerMapping(Object handlerMapping, Object applicationContext, String contextName, Map<Class<?>, List<ComponentDescriptor>> components) {
        if (handlerMapping == null) {
            return;
        }
        String registry = handlerMapping.getClass().getName();
        scanSpringInterceptors(handlerMapping, contextName, components, registry);
        scanSpringHandlerMethods(handlerMapping, contextName, components, registry);
        scanSpringHandlerMap(handlerMapping, "handlerMap", applicationContext, contextName, components, registry);
        scanSpringHandlerMap(handlerMapping, "urlMap", applicationContext, contextName, components, registry);
    }

    private static void scanSpringInterceptors(Object handlerMapping, String contextName, Map<Class<?>, List<ComponentDescriptor>> components, String registry) {
        addSpringInterceptorValues(getFieldValueQuietly(handlerMapping, "adaptedInterceptors"), contextName, components, registry + ".adaptedInterceptors");
        addSpringInterceptorValues(getFieldValueQuietly(handlerMapping, "mappedInterceptors"), contextName, components, registry + ".mappedInterceptors");
    }

    private static void addSpringInterceptorValues(Object interceptors, String contextName, Map<Class<?>, List<ComponentDescriptor>> components, String registry) {
        if (interceptors == null) {
            return;
        }
        if (interceptors.getClass().isArray()) {
            int length = Array.getLength(interceptors);
            for (int i = 0; i < length; i++) {
                addSpringInterceptor(Array.get(interceptors, i), contextName, components, registry, "#" + i);
            }
            return;
        }
        if (interceptors instanceof Iterable) {
            int index = 0;
            for (Object interceptor : (Iterable) interceptors) {
                addSpringInterceptor(interceptor, contextName, components, registry, "#" + index++);
            }
        }
    }

    private static void addSpringInterceptor(Object interceptor, String contextName, Map<Class<?>, List<ComponentDescriptor>> components, String registry, String position) {
        if (interceptor == null) {
            return;
        }
        String mapping = position;
        Object target = interceptor;
        String className = interceptor.getClass().getName();
        if (className.indexOf("MappedInterceptor") >= 0) {
            Object nested = getFieldValueQuietly(interceptor, "interceptor");
            if (nested != null) {
                target = nested;
            }
            String patterns = springPathPatterns(interceptor);
            if (patterns.length() > 0) {
                mapping = patterns;
            }
        }
        add(components, target.getClass(), new ComponentDescriptor("SpringMVC", "Interceptor", registry,
                contextName, target.getClass().getName(), mapping, "Spring MVC interceptor is registered in HandlerMapping"));
    }

    private static void scanSpringHandlerMethods(Object handlerMapping, String contextName, Map<Class<?>, List<ComponentDescriptor>> components, String registry) {
        Object handlerMethods = null;
        try {
            handlerMethods = invoke(handlerMapping, "getHandlerMethods", null, null);
        } catch (Throwable ignored) {
        }
        if (!(handlerMethods instanceof Map)) {
            return;
        }
        Map map = (Map) handlerMethods;
        for (Object entryObject : map.entrySet()) {
            Map.Entry entry = (Map.Entry) entryObject;
            Object handlerMethod = entry.getValue();
            Class handlerClass = springHandlerMethodClass(handlerMethod);
            if (handlerClass != null) {
                add(components, handlerClass, new ComponentDescriptor("SpringMVC", "Controller", registry + ".handlerMethods",
                        contextName, springHandlerMethodName(handlerMethod, handlerClass), String.valueOf(entry.getKey()),
                        "Spring MVC handler method is registered in HandlerMapping"));
            }
        }
    }

    private static Class springHandlerMethodClass(Object handlerMethod) {
        if (handlerMethod == null) {
            return null;
        }
        try {
            Object beanType = invoke(handlerMethod, "getBeanType", null, null);
            if (beanType instanceof Class) {
                return (Class) beanType;
            }
        } catch (Throwable ignored) {
        }
        Object bean = getFieldValueQuietly(handlerMethod, "bean");
        if (bean instanceof Class) {
            return (Class) bean;
        }
        if (bean != null && !(bean instanceof String)) {
            return bean.getClass();
        }
        return null;
    }

    private static String springHandlerMethodName(Object handlerMethod, Class handlerClass) {
        Object bean = getFieldValueQuietly(handlerMethod, "bean");
        if (bean instanceof String) {
            return String.valueOf(bean);
        }
        return handlerClass == null ? "" : handlerClass.getName();
    }

    private static void scanSpringHandlerMap(Object handlerMapping, String fieldName, Object applicationContext, String contextName, Map<Class<?>, List<ComponentDescriptor>> components, String registry) {
        Object handlerMap = getFieldValueQuietly(handlerMapping, fieldName);
        if (!(handlerMap instanceof Map)) {
            return;
        }
        Map map = (Map) handlerMap;
        for (Object entryObject : map.entrySet()) {
            Map.Entry entry = (Map.Entry) entryObject;
            addSpringHandlerObject(entry.getValue(), String.valueOf(entry.getKey()), applicationContext, contextName, components, registry + "." + fieldName, identitySet(), 0);
        }
    }

    private static void addSpringHandlerObject(Object handler, String mapping, Object applicationContext, String contextName, Map<Class<?>, List<ComponentDescriptor>> components, String registry, Set<Object> visited, int depth) {
        if (handler == null || depth > 5 || visited.contains(handler)) {
            return;
        }
        visited.add(handler);
        if (handler instanceof Class) {
            Class clazz = (Class) handler;
            add(components, clazz, new ComponentDescriptor("SpringMVC", "Handler", registry,
                    contextName, clazz.getName(), mapping, "Spring MVC handler class is registered in HandlerMapping"));
            return;
        }
        if (handler instanceof String) {
            Object bean = springBeanReference(applicationContext, (String) handler);
            if (bean != null) {
                addSpringHandlerObject(bean, mapping, applicationContext, contextName, components, registry, visited, depth + 1);
            }
            return;
        }
        Class clazz = handler.getClass();
        String className = clazz.getName();
        if (className.indexOf("HandlerExecutionChain") >= 0) {
            addSpringHandlerObject(getFieldValueQuietly(handler, "handler"), mapping, applicationContext, contextName, components, registry, visited, depth + 1);
            return;
        }
        if (className.indexOf("WebSocketHttpRequestHandler") >= 0) {
            Object wsHandler = firstFieldValue(handler, new String[]{"wsHandler", "webSocketHandler", "handler"});
            addSpringHandlerObject(wsHandler, mapping, applicationContext, contextName, components, registry + ".WebSocketHttpRequestHandler", visited, depth + 1);
            return;
        }
        if (className.indexOf("WebSocketHandlerDecorator") >= 0) {
            Object nested = firstFieldValue(handler, new String[]{"delegate", "decorated", "decoratedHandler", "handler", "target"});
            if (nested != null) {
                addSpringHandlerObject(nested, mapping, applicationContext, contextName, components, registry, visited, depth + 1);
                return;
            }
        }
        if (className.indexOf("PerConnectionWebSocketHandler") >= 0) {
            Object handlerType = getFieldValueQuietly(handler, "handlerType");
            if (handlerType instanceof Class) {
                Class wsClass = (Class) handlerType;
                add(components, wsClass, new ComponentDescriptor("SpringMVC", "WebSocket", registry,
                        contextName, wsClass.getName(), mapping, "Spring WebSocket handler type is registered in HandlerMapping"));
            }
            return;
        }
        if (implementsInterface(clazz, "org.springframework.web.socket.WebSocketHandler")) {
            add(components, clazz, new ComponentDescriptor("SpringMVC", "WebSocket", registry,
                    contextName, clazz.getName(), mapping, "Spring WebSocket handler is registered in HandlerMapping"));
            return;
        }
        if (implementsInterface(clazz, "org.springframework.web.servlet.mvc.Controller")) {
            add(components, clazz, new ComponentDescriptor("SpringMVC", "Controller", registry,
                    contextName, clazz.getName(), mapping, "Spring MVC Controller is registered in HandlerMapping"));
            return;
        }
        Object nested = firstFieldValue(handler, new String[]{"delegate", "decorated", "decoratedHandler", "handler", "target"});
        addSpringHandlerObject(nested, mapping, applicationContext, contextName, components, registry, visited, depth + 1);
    }

    private static Class resolveServletClass(Object context, Object wrapper) {
        try {
            String servletClassName = safeString(invoke(wrapper, "getServletClass", null, null));
            if (servletClassName.length() == 0) {
                return null;
            }
            ClassLoader loader = contextClassLoader(context);
            Class servletClass = loadWith(loader, servletClassName);
            if (servletClass != null) {
                return servletClass;
            }
            return Class.forName(servletClassName, false, wrapper.getClass().getClassLoader());
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static ClassLoader contextClassLoader(Object context) {
        try {
            Object loader = invoke(context, "getLoader", null, null);
            Object classLoader = invoke(loader, "getClassLoader", null, null);
            if (classLoader instanceof ClassLoader) {
                return (ClassLoader) classLoader;
            }
        } catch (Throwable ignored) {
        }
        try {
            Object loader = getFieldValue(context, "loader");
            Object classLoader = invoke(loader, "getClassLoader", null, null);
            if (classLoader instanceof ClassLoader) {
                return (ClassLoader) classLoader;
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static String findServletMappings(Object context, String servletName) {
        List<String> mappings = new ArrayList<String>();
        try {
            Object servletMappings = getFieldValue(context, "servletMappings");
            if (servletMappings instanceof Map) {
                for (Object entryObject : ((Map) servletMappings).entrySet()) {
                    Map.Entry entry = (Map.Entry) entryObject;
                    if (servletName.equals(String.valueOf(entry.getValue()))) {
                        mappings.add(String.valueOf(entry.getKey()));
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return join(mappings);
    }

    private static void scanTomcatListeners(Object context, String contextName, Map<Class<?>, List<ComponentDescriptor>> components) {
        Object listeners = null;
        try {
            listeners = invoke(context, "getApplicationEventListeners", null, null);
        } catch (Throwable ignored) {
        }
        if (listeners == null) {
            try {
                listeners = getFieldValue(context, "applicationEventListeners");
            } catch (Throwable ignored) {
            }
        }
        addListenerValues(listeners, contextName, components, "applicationEventListeners");
        try {
            addListenerValues(getFieldValue(context, "applicationLifecycleListeners"), contextName, components, "applicationLifecycleListeners");
        } catch (Throwable ignored) {
        }
    }

    private static void addListenerValues(Object listeners, String contextName, Map<Class<?>, List<ComponentDescriptor>> components, String registry) {
        if (listeners == null) {
            return;
        }
        if (listeners instanceof List) {
            List list = (List) listeners;
            for (int i = 0; i < list.size(); i++) {
                Object listener = list.get(i);
                if (listener != null) {
                    add(components, listener.getClass(), new ComponentDescriptor(containerNameFromContext(contextName), "Listener", registry,
                            contextName, listener.getClass().getName(), "#" + i, "Listener instance is registered in StandardContext"));
                }
            }
            return;
        }
        if (listeners.getClass().isArray()) {
            int length = Array.getLength(listeners);
            for (int i = 0; i < length; i++) {
                Object listener = Array.get(listeners, i);
                if (listener != null) {
                    add(components, listener.getClass(), new ComponentDescriptor(containerNameFromContext(contextName), "Listener", registry,
                            contextName, listener.getClass().getName(), "#" + i, "Listener instance is registered in StandardContext"));
                }
            }
        }
    }

    private static void scanTomcatValves(Object context, String contextName, Map<Class<?>, List<ComponentDescriptor>> components) {
        try {
            Object pipeline = invoke(context, "getPipeline", null, null);
            Object valves = invoke(pipeline, "getValves", null, null);
            int length = valves == null || !valves.getClass().isArray() ? 0 : Array.getLength(valves);
            for (int i = 0; i < length; i++) {
                Object valve = Array.get(valves, i);
                addValve(components, valve, contextName, "pipeline.getValves", "#" + i);
            }
            addPipelineFieldValve(components, pipeline, contextName, "first");
            addPipelineFieldValve(components, pipeline, contextName, "basic");
        } catch (Throwable ignored) {
        }
    }

    private static void addPipelineFieldValve(Map<Class<?>, List<ComponentDescriptor>> components, Object pipeline, String contextName, String fieldName) {
        try {
            Object valve = getFieldValue(pipeline, fieldName);
            addValve(components, valve, contextName, "pipeline." + fieldName, "");
        } catch (Throwable ignored) {
        }
    }

    private static void addValve(Map<Class<?>, List<ComponentDescriptor>> components, Object valve, String contextName, String registry, String mapping) {
        if (valve == null) {
            return;
        }
        String container = containerNameFromContext(contextName);
        add(components, valve.getClass(), new ComponentDescriptor(container, "Valve", registry,
                contextName, valve.getClass().getName(), mapping, "Valve instance is registered in Pipeline")
                .withIdentities(null, valve));
        if (Proxy.isProxyClass(valve.getClass())) {
            try {
                InvocationHandler handler = Proxy.getInvocationHandler(valve);
                if (handler != null) {
                    ComponentDescriptor descriptor = new ComponentDescriptor(container, "ProxyValve", registry,
                            contextName, handler.getClass().getName(), mapping, "JDK proxy Valve invocation handler is registered in Pipeline")
                            .withIdentities(valve, handler);
                    descriptor.strong = true;
                    add(components, handler.getClass(), descriptor);
                    addObjectField(components, handler, "proxyValve", contextName, "proxyValve-handler.proxyValve", "ProxyValve delegates to this object");
                    addObjectField(components, handler, "rawValve", contextName, "proxyValve-handler.rawValve", "ProxyValve wraps this raw Valve");
                    addProxyHandlerDelegateFields(components, handler, container, "ProxyValve", registry, contextName, mapping);
                }
            } catch (Throwable ignored) {
            }
        }
    }

    private static void addProxyHandlerDelegateFields(Map<Class<?>, List<ComponentDescriptor>> components,
                                                      Object handler, String container, String componentType,
                                                      String registry, String contextName, String mapping) {
        if (handler == null) {
            return;
        }
        Class current = handler.getClass();
        while (current != null && current != Object.class) {
            if (current.getName().startsWith("java.")) {
                break;
            }
            Field[] fields;
            try {
                fields = current.getDeclaredFields();
            } catch (Throwable ignored) {
                break;
            }
            for (int i = 0; i < fields.length; i++) {
                Field f = fields[i];
                if (Modifier.isStatic(f.getModifiers()) || f.getType().isPrimitive()) {
                    continue;
                }
                try {
                    if (!f.isAccessible()) {
                        f.setAccessible(true);
                    }
                    Object val = f.get(handler);
                    if (val == null || val == handler || val instanceof String || val instanceof Number
                            || val instanceof Boolean || val instanceof Character || val instanceof Class) {
                        continue;
                    }
                    String valName = val.getClass().getName();
                    if (valName.startsWith("java.") || valName.startsWith("javax.")
                            || valName.startsWith("sun.") || valName.startsWith("jdk.")) {
                        continue;
                    }
                    ComponentDescriptor desc = new ComponentDescriptor(container, componentType,
                            registry + "." + f.getName(), contextName, valName, mapping,
                            "Proxy handler delegates to non-JDK target object")
                            .withIdentities(handler, val);
                    desc.strong = noCodeSource(val.getClass());
                    add(components, val.getClass(), desc);
                } catch (Throwable ignored) {
                }
            }
            current = current.getSuperclass();
        }
    }

    private static void addObjectField(Map<Class<?>, List<ComponentDescriptor>> components, Object owner, String fieldName, String contextName, String registry, String detail) {
        try {
            Object value = getFieldValue(owner, fieldName);
            if (value != null) {
                add(components, value.getClass(), new ComponentDescriptor(containerNameFromContext(contextName), "ProxyValve", registry,
                        contextName, fieldName, "", detail));
            }
        } catch (Throwable ignored) {
        }
    }

    private static void scanTomcatWebSockets(Object context, String contextName, Map<Class<?>, List<ComponentDescriptor>> components) {
        Object servletContext = null;
        try {
            servletContext = invoke(context, "getServletContext", null, null);
        } catch (Throwable ignored) {
        }
        if (servletContext == null) {
            return;
        }
        Object container = getServletContextAttribute(servletContext, "javax.websocket.server.ServerContainer");
        if (container == null) {
            container = getServletContextAttribute(servletContext, "jakarta.websocket.server.ServerContainer");
        }
        if (container == null) {
            container = getServletContextAttribute(servletContext, "org.apache.tomcat.websocket.server.WsServerContainer");
        }
        if (container == null) {
            return;
        }
        scanTomcatWsServerContainer(container, contextName, components);
        scanEndpointMap(container, "endpointConfigs", contextName, components);
        scanEndpointMap(container, "scannedClassMap", contextName, components);
        scanEndpointMap(container, "endpoints", contextName, components);
    }

    private static void scanTomcatWsServerContainer(Object container, String contextName, Map<Class<?>, List<ComponentDescriptor>> components) {
        scanWsPathMatchMap(container, "configExactMatchMap", contextName, components);
        Object templateMaps = getFieldValueQuietly(container, "configTemplateMatchMap");
        if (templateMaps instanceof Map) {
            Map map = (Map) templateMaps;
            for (Object value : map.values()) {
                scanWsPathMatchValues(value, "WsServerContainer.configTemplateMatchMap", contextName, components);
            }
        }
    }

    private static void scanWsPathMatchMap(Object container, String fieldName, String contextName, Map<Class<?>, List<ComponentDescriptor>> components) {
        Object value = getFieldValueQuietly(container, fieldName);
        scanWsPathMatchValues(value, "WsServerContainer." + fieldName, contextName, components);
    }

    private static void scanWsPathMatchValues(Object value, String registry, String contextName, Map<Class<?>, List<ComponentDescriptor>> components) {
        if (value instanceof Map) {
            Map map = (Map) value;
            for (Object entryObject : map.entrySet()) {
                Map.Entry entry = (Map.Entry) entryObject;
                addWsPathMatch(entry.getValue(), String.valueOf(entry.getKey()), registry, contextName, components);
            }
            return;
        }
        if (value instanceof Iterable) {
            for (Object item : (Iterable) value) {
                addWsPathMatch(item, "", registry, contextName, components);
            }
        }
    }

    private static void addWsPathMatch(Object match, String fallbackPath, String registry, String contextName, Map<Class<?>, List<ComponentDescriptor>> components) {
        if (match == null) {
            return;
        }
        Object config = match;
        Object value = invokeQuietly(match, "getConfig");
        if (value != null) {
            config = value;
        } else {
            value = getFieldValueQuietly(match, "config");
            if (value != null) {
                config = value;
            }
        }
        Class endpointClass = endpointClass(config);
        if (endpointClass == null) {
            return;
        }
        String path = endpointPath(config);
        if (path.length() == 0) {
            path = fallbackPath == null ? "" : fallbackPath;
        }
        add(components, endpointClass, new ComponentDescriptor("Tomcat", "WebSocket", registry,
                contextName, endpointClass.getName(), path, "JSR356 WebSocket endpoint is registered in WsServerContainer"));
    }

    private static Object getServletContextAttribute(Object servletContext, String name) {
        try {
            return invoke(servletContext, "getAttribute", new Class[]{String.class}, new Object[]{name});
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static void scanEndpointMap(Object container, String fieldName, String contextName, Map<Class<?>, List<ComponentDescriptor>> components) {
        Object value;
        try {
            value = getFieldValue(container, fieldName);
        } catch (Throwable ignored) {
            return;
        }
        if (value instanceof Map) {
            Map map = (Map) value;
            for (Object entryObject : map.entrySet()) {
                Map.Entry entry = (Map.Entry) entryObject;
                Class endpointClass = endpointClass(entry.getValue());
                if (endpointClass == null && entry.getKey() instanceof String) {
                    endpointClass = loadWith(container.getClass().getClassLoader(), (String) entry.getKey());
                }
                if (endpointClass != null) {
                    add(components, endpointClass, new ComponentDescriptor("Tomcat", "WebSocket", "WsServerContainer." + fieldName,
                            contextName, "", String.valueOf(entry.getKey()), "WebSocket endpoint is registered in ServerContainer"));
                }
            }
        } else if (value instanceof Set) {
            for (Object endpoint : (Set) value) {
                Class endpointClass = endpointClass(endpoint);
                if (endpointClass != null) {
                    add(components, endpointClass, new ComponentDescriptor("Tomcat", "WebSocket", "WsServerContainer." + fieldName,
                            contextName, "", "", "WebSocket endpoint is registered in ServerContainer"));
                }
            }
        }
    }

    private static Class endpointClass(Object config) {
        if (config == null) {
            return null;
        }
        if (config instanceof Class) {
            return (Class) config;
        }
        try {
            Object value = invoke(config, "getEndpointClass", null, null);
            if (value instanceof Class) {
                return (Class) value;
            }
        } catch (Throwable ignored) {
        }
        try {
            Object value = getFieldValue(config, "endpointClass");
            if (value instanceof Class) {
                return (Class) value;
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static String endpointPath(Object config) {
        if (config == null) {
            return "";
        }
        Object value = invokeQuietly(config, "getPath");
        if (value != null) {
            return String.valueOf(value);
        }
        value = getFieldValueQuietly(config, "path");
        return value == null ? "" : String.valueOf(value);
    }

    private static void scanTomcatUpgradeProtocols(Object context, String contextName, Map<Class<?>, List<ComponentDescriptor>> components) {
        try {
            Object current = context;
            Object service = null;
            for (int depth = 0; depth < 6 && current != null; depth++) {
                Object svc = firstAvailable(current, new String[]{"getService"}, new String[]{"service"});
                if (svc != null) {
                    service = svc;
                    break;
                }
                current = firstAvailable(current, new String[]{"getParent"}, new String[]{"parent"});
            }
            if (service == null) {
                return;
            }
            Object connectors = firstAvailable(service, new String[]{"findConnectors"}, new String[]{"connectors"});
            for (Object connector : valuesOf(connectors)) {
                if (connector == null) {
                    continue;
                }
                Object protocolHandler = firstAvailable(connector, new String[]{"getProtocolHandler"}, new String[]{"protocolHandler"});
                scanTomcatProtocolHandlerUpgrades(protocolHandler, contextName, components);
            }
        } catch (Throwable ignored) {
        }
    }

    private static void scanTomcatConnectorProtocols(Map<Class<?>, List<ComponentDescriptor>> components) {
        Set<Object> seenProtocols = identitySet();
        try {
            Set<Thread> threads = Thread.getAllStackTraces().keySet();
            for (Thread thread : threads) {
                ScanControl.checkpoint();
                if (thread == null || thread.getName() == null) {
                    continue;
                }
                String threadName = thread.getName();
                if (threadName.indexOf("Poller") < 0 && threadName.indexOf("Acceptor") < 0) {
                    continue;
                }
                try {
                    Object runnable = readThreadRunnable(thread);
                    Object endpoint = readEndpointFromRunnable(runnable);
                    Object handler = getFieldValueQuietly(endpoint, "handler");
                    Object protocol = getFieldValueQuietly(handler, "proto");
                    if (protocol != null && seenProtocols.add(protocol)) {
                        scanTomcatProtocolHandlerUpgrades(protocol, "connector(" + threadName + ")", components);
                    }
                } catch (Throwable ignored) {
                }
            }
        } catch (Throwable ignored) {
        }
    }

    private static void scanTomcatProtocolHandlerUpgrades(Object protocolHandler, String contextName,
                                                          Map<Class<?>, List<ComponentDescriptor>> components) {
        if (protocolHandler == null) {
            return;
        }
        String container = protocolHandler.getClass().getName().startsWith("com.tongweb.") ? "TongWeb" : "Tomcat";
        Object protocols = getFieldValueQuietly(protocolHandler, "httpUpgradeProtocols");
        if (protocols instanceof Map) {
            for (Object entryObject : ((Map) protocols).entrySet()) {
                Map.Entry entry = (Map.Entry) entryObject;
                Object protocol = entry.getValue();
                if (protocol != null) {
                    ComponentDescriptor desc = new ComponentDescriptor(container, "UpgradeProtocol",
                            "protocolHandler.httpUpgradeProtocols", contextName,
                            String.valueOf(entry.getKey()), "", "HTTP upgrade protocol is registered in Connector")
                            .withIdentities(protocolHandler, protocol);
                    desc.strong = noCodeSource(protocol.getClass());
                    add(components, protocol.getClass(), desc);
                }
            }
        }
        Object upgradeList = firstAvailable(protocolHandler, new String[]{"findUpgradeProtocols"},
                new String[]{"upgradeProtocols"});
        int idx = 0;
        for (Object protocol : valuesOf(upgradeList)) {
            if (protocol != null) {
                String protoName = safeString(invokeQuietly(protocol, "getHttpUpgradeName"));
                if (protoName.length() == 0) {
                    protoName = protocol.getClass().getName();
                }
                ComponentDescriptor desc = new ComponentDescriptor(container, "UpgradeProtocol",
                        "protocolHandler.upgradeProtocols", contextName,
                        protoName, "#" + idx, "HTTP upgrade protocol is registered in Connector")
                        .withIdentities(protocolHandler, protocol);
                desc.strong = noCodeSource(protocol.getClass());
                add(components, protocol.getClass(), desc);
            }
            idx += 1;
        }
    }

    private static List<Object> findLiveInstancesViaJvmti(Class[] loadedClasses, String[] exactClassNames, int limitPerClass) {
        List<Object> out = new ArrayList<Object>();
        if (loadedClasses == null || exactClassNames == null || exactClassNames.length == 0
                || limitPerClass <= 0 || !JvmtiNativeBridge.isInstanceProbeAvailable()) {
            return out;
        }
        Set<Object> seen = identitySet();
        for (int i = 0; i < loadedClasses.length; i++) {
            Class c = loadedClasses[i];
            if (c == null) {
                continue;
            }
            String name;
            try {
                name = c.getName();
            } catch (Throwable ignored) {
                continue;
            }
            boolean match = false;
            for (int j = 0; j < exactClassNames.length; j++) {
                if (exactClassNames[j].equals(name)) {
                    match = true;
                    break;
                }
            }
            if (!match) {
                continue;
            }
            try {
                Object[] instances = JvmtiNativeBridge.getInstancesSafe(c, limitPerClass);
                if (instances != null) {
                    for (int k = 0; k < instances.length; k++) {
                        if (instances[k] != null && seen.add(instances[k])) {
                            out.add(instances[k]);
                        }
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        return out;
    }

    private static void scanJetty(Class[] loadedClasses, Map<Class<?>, List<ComponentDescriptor>> components,
                                  List<Object> discoveredFilters, boolean allowInstanceWalk) {
        Set<Object> servers = new LinkedHashSet<Object>();
        Set<Object> contexts = new LinkedHashSet<Object>();
        findJettyRoots(loadedClasses, servers, contexts);
        if (servers.isEmpty() && contexts.isEmpty() && allowInstanceWalk) {
            List<Object> roots = findLiveInstancesViaJvmti(loadedClasses, new String[]{
                    "org.eclipse.jetty.server.Server",
                    "org.eclipse.jetty.server.handler.ContextHandler",
                    "org.eclipse.jetty.ee8.nested.ContextHandler",
                    "org.eclipse.jetty.ee9.nested.ContextHandler",
                    "org.eclipse.jetty.ee10.nested.ContextHandler",
                    "org.eclipse.jetty.ee11.nested.ContextHandler"
            }, 16);
            for (int i = 0; i < roots.size(); i++) {
                Object r = roots.get(i);
                if (isJettyServer(r)) {
                    servers.add(r);
                } else if (isJettyContext(r)) {
                    contexts.add(r);
                }
            }
        }
        Set<Object> visitedHandlers = identitySet();
        for (Object server : servers) {
            ScanControl.checkpoint();
            scanJettyServerObjectCustomizers(server, server.getClass().getName() + "(/)", components);
            walkJettyHandlerTree(server, server, "/", visitedHandlers, components, discoveredFilters);
        }
        for (Object context : contexts) {
            ScanControl.checkpoint();
            if (!visitedHandlers.contains(context)) {
                String contextName = jettyContextName(context);
                scanJettyServerCustomizers(context, contextName, components);
                walkJettyHandlerTree(context, context, contextName, visitedHandlers, components, discoveredFilters);
            }
        }
        diag("jetty.server.count=" + servers.size());
        diag("jetty.context.count=" + contexts.size());
    }

    /** Deterministic package-private test hook for Jetty Server / Handler tree scanning. */
    static Map<Class<?>, List<ComponentDescriptor>> scanJettyServerForTest(Object server) {
        Map<Class<?>, List<ComponentDescriptor>> components = new LinkedHashMap<Class<?>, List<ComponentDescriptor>>();
        if (server != null) {
            Set<Object> visited = identitySet();
            scanJettyServerObjectCustomizers(server, server.getClass().getName() + "(/)", components);
            walkJettyHandlerTree(server, server, "/", visited, components, null);
        }
        return components;
    }

    private static void findJettyRoots(Class[] loadedClasses, Set<Object> servers, Set<Object> contexts) {
        Set<Object> visited = identitySet();
        if (loadedClasses != null) {
            Set<Object> loaders = identitySet();
            for (int i = 0; i < loadedClasses.length; i++) {
                Class clazz = loadedClasses[i];
                if (clazz == null) {
                    continue;
                }
                ClassLoader loader = null;
                try {
                    loader = clazz.getClassLoader();
                } catch (Throwable ignored) {
                }
                if (loader == null || loaders.contains(loader) || loader.getClass().getName().indexOf("jetty") < 0) {
                    continue;
                }
                loaders.add(loader);
                collectJettyFromClassLoader(loader, servers, contexts);
                bfsJettyRoots(loader, visited, servers, contexts);
            }
        }
        Set<Thread> threads = Thread.getAllStackTraces().keySet();
        int inspected = 0;
        for (Thread thread : threads) {
            if (thread == null || inspected >= MAX_BFS_THREADS) {
                continue;
            }
            inspected += 1;
            try {
                ClassLoader tcl = thread.getContextClassLoader();
                collectJettyFromClassLoader(tcl, servers, contexts);
                if (isJettyGraphObject(tcl)) {
                    bfsJettyRoots(tcl, visited, servers, contexts);
                }
            } catch (Throwable ignored) {
            }
            try {
                Object runnable = readThreadRunnable(thread);
                if (isJettyGraphObject(thread) || isJettyGraphObject(runnable)) {
                    bfsJettyRoots(thread, visited, servers, contexts);
                    if (runnable != null) {
                        bfsJettyRoots(runnable, visited, servers, contexts);
                    }
                }
            } catch (Throwable ignored) {
            }
        }
    }

    private static void collectJettyFromClassLoader(ClassLoader loader, Set<Object> servers, Set<Object> contexts) {
        for (ClassLoader cur = loader; cur != null; cur = cur.getParent()) {
            Object ctx = getFieldValueQuietly(cur, "_context");
            if (isJettyContext(ctx)) {
                contexts.add(ctx);
                Object srv = firstAvailable(ctx, new String[]{"getServer"}, new String[]{"_server", "server"});
                if (isJettyServer(srv)) {
                    servers.add(srv);
                }
            }
        }
    }

    private static void bfsJettyRoots(Object seed, Set<Object> visited, Set<Object> servers, Set<Object> contexts) {
        if (seed == null) {
            return;
        }
        ArrayDeque<Object[]> queue = new ArrayDeque<Object[]>();
        queue.add(new Object[]{seed, Integer.valueOf(0)});
        while (!queue.isEmpty() && visited.size() < MAX_BFS_NODES) {
            ScanControl.checkpoint();
            Object[] cur = queue.removeFirst();
            Object obj = cur[0];
            int depth = ((Integer) cur[1]).intValue();
            if (obj == null || !visited.add(obj)) {
                continue;
            }
            if (isJettyServer(obj)) {
                servers.add(obj);
                continue;
            }
            if (isJettyContext(obj)) {
                contexts.add(obj);
                Object srv = firstAvailable(obj, new String[]{"getServer"}, new String[]{"_server", "server"});
                if (isJettyServer(srv)) {
                    servers.add(srv);
                }
            }
            if (depth >= MAX_CONTEXT_GRAPH_DEPTH) {
                continue;
            }
            if (obj instanceof Selector) {
                try {
                    for (SelectionKey key : ((Selector) obj).keys()) {
                        Object att = key == null ? null : key.attachment();
                        if (att != null && isJettyGraphObject(att)) {
                            queue.addLast(new Object[]{att, Integer.valueOf(depth + 1)});
                        }
                    }
                } catch (Throwable ignored) {
                }
                continue;
            }
            if (!isJettyGraphObject(obj) && !(obj instanceof Thread)) {
                continue;
            }
            for (Class current = obj.getClass(); current != null && current != Object.class; current = current.getSuperclass()) {
                if (current.getName().startsWith("java.") && current != Thread.class) {
                    continue;
                }
                Field[] fields;
                try {
                    fields = current.getDeclaredFields();
                } catch (Throwable ignored) {
                    continue;
                }
                for (int i = 0; i < fields.length; i++) {
                    Field field = fields[i];
                    if (Modifier.isStatic(field.getModifiers()) || field.getType().isPrimitive()) {
                        continue;
                    }
                    try {
                        field.setAccessible(true);
                        Object val = field.get(obj);
                        if (val == null) {
                            continue;
                        }
                        if (val instanceof Selector || isJettyGraphObject(val)) {
                            queue.addLast(new Object[]{val, Integer.valueOf(depth + 1)});
                        } else if (val.getClass().isArray() && !val.getClass().getComponentType().isPrimitive()) {
                            int len = Math.min(Array.getLength(val), 32);
                            for (int j = 0; j < len; j++) {
                                Object elem = Array.get(val, j);
                                if (elem instanceof Selector || isJettyGraphObject(elem)) {
                                    queue.addLast(new Object[]{elem, Integer.valueOf(depth + 1)});
                                }
                            }
                        } else if (val instanceof Collection) {
                            int count = 0;
                            for (Object elem : (Collection) val) {
                                if (++count > 32) {
                                    break;
                                }
                                if (elem instanceof Selector || isJettyGraphObject(elem)) {
                                    queue.addLast(new Object[]{elem, Integer.valueOf(depth + 1)});
                                }
                            }
                        }
                    } catch (Throwable ignored) {
                    }
                }
            }
        }
    }

    private static void walkJettyHandlerTree(Object node, Object owner, String inheritedContextName,
                                             Set<Object> visited,
                                             Map<Class<?>, List<ComponentDescriptor>> components,
                                             List<Object> discoveredFilters) {
        if (node == null || !visited.add(node) || visited.size() > 2048) {
            return;
        }
        ScanControl.checkpoint();
        String contextName = isJettyContext(node) ? jettyContextName(node) : inheritedContextName;
        if (isJettyHandler(node) && !isJettyServer(node)) {
            ComponentDescriptor desc = new ComponentDescriptor("Jetty", "Handler", "Server.handler-tree",
                    contextName, node.getClass().getName(), contextName, "Jetty Handler is mounted in Server handler tree")
                    .withIdentities(owner, node);
            desc.strong = noCodeSource(node.getClass());
            add(components, node.getClass(), desc);
        }
        if (isJettyContext(node)) {
            scanJettyContextListeners(node, contextName, components);
            scanJettyWebSocketMappings(node, contextName, components);
            scanGenericJsr356WebSockets(node, "Jetty", contextName, components);
            Object servletHandler = firstAvailable(node, new String[]{"getServletHandler"}, new String[]{"_servletHandler", "servletHandler"});
            if (servletHandler != null && visited.add(servletHandler)) {
                scanJettyServletHandler(servletHandler, contextName, components, discoveredFilters);
            }
        } else if (isJettyServletHandler(node)) {
            scanJettyServletHandler(node, contextName, components, discoveredFilters);
        }
        for (Object child : jettyChildHandlers(node)) {
            walkJettyHandlerTree(child, node, contextName, visited, components, discoveredFilters);
        }
    }

    private static List<Object> jettyChildHandlers(Object node) {
        List<Object> children = new ArrayList<Object>();
        Set<Object> seen = identitySet();
        addJettyHandlerChildren(children, seen, node, invokeQuietly(node, "getHandlers"));
        addJettyHandlerChildren(children, seen, node, invokeQuietly(node, "getHandler"));
        addJettyHandlerChildren(children, seen, node, getFieldValueQuietly(node, "_handlers"));
        addJettyHandlerChildren(children, seen, node, getFieldValueQuietly(node, "_handler"));
        // Traverse non-standard delegate Handler fields (e.g. AbstractHandler.nextHandler)
        // so custom/memshell Handler wrappers mounted on Server._handler do not hide downstream contexts.
        if (isJettyHandler(node) && !isJettyServer(node) && !isJettyContext(node) && !isJettyServletHandler(node)) {
            collectCustomJettyHandlerFields(node, children, seen);
        }
        return children;
    }

    private static void collectCustomJettyHandlerFields(Object node, List<Object> children, Set<Object> seen) {
        for (Class type = node.getClass(); type != null && type != Object.class; type = type.getSuperclass()) {
            String typeName = type.getName();
            if (typeName.startsWith("java.")
                    || "org.eclipse.jetty.server.handler.AbstractHandler".equals(typeName)
                    || "org.eclipse.jetty.server.Handler$Abstract".equals(typeName)
                    || typeName.startsWith("org.eclipse.jetty.util.component.")) {
                continue;
            }
            Field[] fields;
            try {
                fields = type.getDeclaredFields();
            } catch (Throwable ignored) {
                continue;
            }
            for (int i = 0; i < fields.length; i++) {
                Field f = fields[i];
                if (Modifier.isStatic(f.getModifiers()) || f.getType().isPrimitive()) {
                    continue;
                }
                String fname = f.getName();
                if ("_server".equals(fname) || "server".equals(fname)
                        || "_parent".equals(fname) || "parent".equals(fname)
                        || hasSuperType(f.getType(), "org.eclipse.jetty.server.Server")) {
                    continue;
                }
                try {
                    f.setAccessible(true);
                    addJettyHandlerChildren(children, seen, node, f.get(node));
                } catch (Throwable ignored) {
                }
            }
        }
    }

    private static void addJettyHandlerChildren(List<Object> out, Set<Object> seen, Object self, Object value) {
        if (value == null) {
            return;
        }
        for (Object item : valuesOf(value)) {
            if (item != null && item != self && isJettyHandler(item) && !isJettyServer(item) && seen.add(item)) {
                out.add(item);
            }
        }
    }

    private static boolean isJettyGraphObject(Object object) {
        if (object == null) {
            return false;
        }
        String name = object.getClass().getName();
        return name.startsWith("org.eclipse.jetty.")
                || name.startsWith("org.springframework.boot.web.embedded.jetty.")
                || isJettyHandler(object)
                || isJettyServer(object);
    }

    private static boolean isJettyServer(Object object) {
        return object != null && hasSuperType(object.getClass(), "org.eclipse.jetty.server.Server");
    }

    private static boolean isJettyHandler(Object object) {
        return object != null && hasSuperType(object.getClass(), "org.eclipse.jetty.server.Handler");
    }

    private static boolean isJettyContext(Object object) {
        if (object == null) {
            return false;
        }
        Class clazz = object.getClass();
        return hasSuperType(clazz, "org.eclipse.jetty.webapp.WebAppContext")
                || hasSuperType(clazz, "org.eclipse.jetty.servlet.ServletContextHandler")
                || hasSuperType(clazz, "org.eclipse.jetty.server.handler.ContextHandler")
                || hasSuperType(clazz, "org.eclipse.jetty.ee8.nested.ContextHandler")
                || hasSuperType(clazz, "org.eclipse.jetty.ee9.nested.ContextHandler")
                || hasSuperType(clazz, "org.eclipse.jetty.ee10.nested.ContextHandler")
                || hasSuperType(clazz, "org.eclipse.jetty.ee11.nested.ContextHandler");
    }

    private static boolean isJettyServletHandler(Object object) {
        if (object == null) {
            return false;
        }
        Class clazz = object.getClass();
        return hasSuperType(clazz, "org.eclipse.jetty.servlet.ServletHandler")
                || hasSuperType(clazz, "org.eclipse.jetty.ee8.servlet.ServletHandler")
                || hasSuperType(clazz, "org.eclipse.jetty.ee9.servlet.ServletHandler")
                || hasSuperType(clazz, "org.eclipse.jetty.ee10.servlet.ServletHandler")
                || hasSuperType(clazz, "org.eclipse.jetty.ee11.servlet.ServletHandler");
    }

    private static void scanJettyServletHandler(Object servletHandler, String contextName,
                                                Map<Class<?>, List<ComponentDescriptor>> components,
                                                List<Object> discoveredFilters) {
        if (servletHandler == null) {
            return;
        }
        Object filters = firstAvailable(servletHandler, new String[]{"getFilters"}, new String[]{"_filters", "filters"});
        for (Object holder : valuesOf(filters)) {
            if (holder == null) {
                continue;
            }
            Object filterInstance = readJettyHolderInstance(holder, new String[]{"_filter", "filter", "_instance"});
            if (filterInstance != null && discoveredFilters != null) {
                discoveredFilters.add(filterInstance);
            }
            Class filterClass = filterInstance != null ? filterInstance.getClass()
                    : holderClass(holder, null, new String[]{"_filter", "filter", "_instance"},
                    new String[]{"getHeldClass"}, new String[]{"_heldClass", "_class", "heldClass"});
            if (filterClass != null) {
                String name = holderName(holder);
                add(components, filterClass, new ComponentDescriptor("Jetty", "Filter", "ServletHandler.filters",
                        contextName, name, jettyFilterMappings(servletHandler, name), "Jetty FilterHolder is registered in ServletHandler")
                        .withIdentities(servletHandler, filterInstance));
            }
        }
        Object servlets = firstAvailable(servletHandler, new String[]{"getServlets"}, new String[]{"_servlets", "servlets"});
        for (Object holder : valuesOf(servlets)) {
            if (holder == null) {
                continue;
            }
            Object servletInstance = readJettyHolderInstance(holder, new String[]{"_servlet", "servlet", "_instance"});
            Class servletClass = servletInstance != null ? servletInstance.getClass()
                    : holderClass(holder, null, new String[]{"_servlet", "servlet", "_instance"},
                    new String[]{"getHeldClass"}, new String[]{"_heldClass", "_class", "heldClass"});
            if (servletClass != null) {
                String name = holderName(holder);
                add(components, servletClass, new ComponentDescriptor("Jetty", "Servlet", "ServletHandler.servlets",
                        contextName, name, jettyServletMappings(servletHandler, name), "Jetty ServletHolder is registered in ServletHandler")
                        .withIdentities(servletHandler, servletInstance));
                if (servletInstance != null) {
                    scanSpringMvcFromServlet(servletInstance, contextName, components);
                    scanSpringWebFluxFromServlet(servletInstance, contextName, components);
                }
            }
        }
        Object listeners = firstAvailable(servletHandler, new String[]{"getListeners"}, new String[]{"_listeners", "listeners", "_eventListeners"});
        addJettyListeners(listeners, contextName, components, "ServletHandler.listeners");
    }

    /** Reads an already-instantiated Jetty Holder instance without triggering lazy instantiation (supports Jetty 9-12 BaseHolder). */
    private static Object readJettyHolderInstance(Object holder, String[] directFields) {
        if (holder == null) {
            return null;
        }
        if (directFields != null) {
            for (int i = 0; i < directFields.length; i++) {
                Object val = getFieldValueQuietly(holder, directFields[i]);
                if (val != null) {
                    if ("_instance".equals(directFields[i])) {
                        Object unwrapped = getFieldValueQuietly(val, "_instance");
                        return unwrapped != null ? unwrapped : val;
                    }
                    return val;
                }
            }
        }
        return null;
    }

    private static void scanJettyWebSocketMappings(Object context, String contextName,
                                                   Map<Class<?>, List<ComponentDescriptor>> components) {
        List<Object> containers = new ArrayList<Object>();
        Set<Object> seenContainers = identitySet();
        Object attrs = firstAvailable(context, new String[]{"getAttributes"}, new String[]{"_attributes", "attributes"});
        if (attrs != null) {
            Object map = attrs instanceof Map ? attrs : firstFieldValue(attrs, new String[]{"_map", "map"});
            if (map instanceof Map) {
                for (Object entryObj : ((Map) map).entrySet()) {
                    Map.Entry entry = (Map.Entry) entryObj;
                    String k = String.valueOf(entry.getKey());
                    Object v = entry.getValue();
                    if (v != null && (k.indexOf("websocket") >= 0 || k.indexOf("WebSocket") >= 0
                            || k.indexOf("ServerContainer") >= 0) && seenContainers.add(v)) {
                        containers.add(v);
                    }
                }
            }
        }
        Object beans = firstAvailable(context, new String[]{"getBeans"}, new String[]{"_beans", "beans"});
        for (Object bean : valuesOf(beans)) {
            if (bean == null) {
                continue;
            }
            Object unwrapped = getFieldValueQuietly(bean, "_bean");
            Object candidate = unwrapped != null ? unwrapped : bean;
            String name = candidate.getClass().getName();
            if ((name.indexOf("WebSocketMappings") >= 0 || name.indexOf("WebSocketServerContainer") >= 0)
                    && seenContainers.add(candidate)) {
                containers.add(candidate);
            }
        }
        Set<Object> seenEntries = identitySet();
        for (int ci = 0; ci < containers.size(); ci++) {
            Object container = containers.get(ci);
            List<Object> entries = extractJettyWebSocketEntries(container);
            for (int ei = 0; ei < entries.size(); ei++) {
                Object entry = entries.get(ei);
                if (entry == null || !seenEntries.add(entry)) {
                    continue;
                }
                Object pathSpecObj = firstAvailable(entry, new String[]{"getPathSpec"}, new String[]{"_pathSpec", "pathSpec"});
                String pathSpec = pathSpecObj == null ? "ws#" + ei : String.valueOf(pathSpecObj);
                Object creator = firstAvailable(entry, new String[]{"getCreator", "getResource"},
                        new String[]{"_creator", "creator", "_resource", "resource"});
                if (creator == null) {
                    continue;
                }
                add(components, creator.getClass(), new ComponentDescriptor("Jetty", "WebSocket", "WebSocketMappings",
                        contextName, creator.getClass().getName(), pathSpec, "Jetty native WebSocket creator is registered")
                        .withIdentities(container, creator));
                Object epClassObj = firstFieldValue(creator, new String[]{"endpointClass", "_endpointClass"});
                if (epClassObj instanceof Class) {
                    Class epClass = (Class) epClassObj;
                    add(components, epClass, new ComponentDescriptor("Jetty", "WebSocket", "WebSocketMappings",
                            contextName, epClass.getName(), pathSpec, "Jetty native WebSocket endpoint class is registered")
                            .withIdentities(container, entry));
                }
            }
        }
    }

    private static List<Object> extractJettyWebSocketEntries(Object container) {
        Object cur = container;
        for (int depth = 0; depth < 3 && cur != null; depth++) {
            Object next = firstAvailable(cur, new String[]{"getMappings"},
                    new String[]{"_mappings", "mappings", "webSocketMappings"});
            if (next == null) {
                break;
            }
            if (next instanceof Collection || next instanceof Map || next.getClass().isArray()) {
                return valuesOf(next);
            }
            cur = next;
        }
        return Collections.emptyList();
    }

    private static void scanJettyContextListeners(Object context, String contextName, Map<Class<?>, List<ComponentDescriptor>> components) {
        Object listeners = firstAvailable(context, new String[]{"getEventListeners"}, new String[]{"_eventListeners", "eventListeners", "_listeners", "listeners"});
        addJettyListeners(listeners, contextName, components, "ContextHandler.eventListeners");
        Object servletContext = firstAvailable(context, new String[]{"getServletContext"}, new String[]{"_scontext", "servletContext"});
        Object contextListeners = firstAvailable(servletContext, new String[]{"getEventListeners"}, new String[]{"_eventListeners", "eventListeners", "_listeners", "listeners"});
        addJettyListeners(contextListeners, contextName, components, "ServletContextHandler.context.eventListeners");
    }

    private static void addJettyListeners(Object listeners, String contextName, Map<Class<?>, List<ComponentDescriptor>> components, String registry) {
        int index = 0;
        for (Object listener : valuesOf(listeners)) {
            if (listener == null) {
                index += 1;
                continue;
            }
            Class listenerClass = holderClass(listener, "getListener", new String[]{"_listener", "listener"}, new String[]{"getHeldClass"}, new String[]{"_class", "heldClass"});
            if (listenerClass == null && listener.getClass().getName().indexOf("ListenerHolder") < 0) {
                listenerClass = listener.getClass();
            }
            if (listenerClass != null) {
                add(components, listenerClass, new ComponentDescriptor("Jetty", "Listener", registry,
                        contextName, holderName(listener), "#" + index, "Jetty Listener is registered in ServletHandler"));
            }
            index += 1;
        }
    }

    private static void scanJettyServerCustomizers(Object context, String contextName, Map<Class<?>, List<ComponentDescriptor>> components) {
        Object server = firstAvailable(context, new String[]{"getServer"}, new String[]{"_server", "server"});
        scanJettyServerObjectCustomizers(server, contextName, components);
    }

    private static void scanJettyServerObjectCustomizers(Object server, String contextName, Map<Class<?>, List<ComponentDescriptor>> components) {
        if (server == null) {
            return;
        }
        Object connectors = firstAvailable(server, new String[]{"getConnectors"}, new String[]{"_connectors", "connectors"});
        int connectorIndex = 0;
        for (Object connector : valuesOf(connectors)) {
            scanJettyConnectorCustomizers(connector, contextName, components, "server.connectors#" + connectorIndex);
            connectorIndex += 1;
        }
    }

    private static void scanJettyConnectorCustomizers(Object connector, String contextName, Map<Class<?>, List<ComponentDescriptor>> components, String registry) {
        if (connector == null) {
            return;
        }
        Object factories = firstAvailable(connector, new String[]{"getConnectionFactories"}, new String[]{"_factories", "factories", "_connectionFactories", "connectionFactories"});
        int factoryIndex = 0;
        for (Object factory : valuesOf(factories)) {
            Object configuration = firstAvailable(factory, new String[]{"getHttpConfiguration"}, new String[]{"_config", "config", "_httpConfiguration", "httpConfiguration"});
            scanJettyHttpConfigurationCustomizers(configuration, contextName, components, registry + ".connectionFactories#" + factoryIndex);
            factoryIndex += 1;
        }
        Object configuration = firstAvailable(connector, new String[]{"getHttpConfiguration"}, new String[]{"_config", "config", "_httpConfiguration", "httpConfiguration"});
        scanJettyHttpConfigurationCustomizers(configuration, contextName, components, registry);
    }

    private static void scanJettyHttpConfigurationCustomizers(Object configuration, String contextName, Map<Class<?>, List<ComponentDescriptor>> components, String registry) {
        if (configuration == null || configuration.getClass().getName().indexOf("HttpConfiguration") < 0) {
            return;
        }
        Object customizers = firstAvailable(configuration, new String[]{"getCustomizers"}, new String[]{"_customizers", "customizers"});
        int index = 0;
        for (Object customizer : valuesOf(customizers)) {
            if (customizer != null) {
                ComponentDescriptor descriptor = new ComponentDescriptor("Jetty", "Customizer", registry + ".HttpConfiguration.customizers",
                        contextName, customizer.getClass().getName(), "#" + index, "Jetty HttpConfiguration customizer is registered in Connector");
                descriptor.strong = true;
                add(components, customizer.getClass(), descriptor);
            }
            index += 1;
        }
    }

    private static String jettyFilterMappings(Object servletHandler, String name) {
        return jettyMappings(servletHandler, name, new String[]{"getFilterMappings"}, new String[]{"_filterMappings", "filterMappings"});
    }

    private static String jettyServletMappings(Object servletHandler, String name) {
        return jettyMappings(servletHandler, name, new String[]{"getServletMappings"}, new String[]{"_servletMappings", "servletMappings"});
    }

    private static String jettyMappings(Object servletHandler, String name, String[] methods, String[] fields) {
        List<String> values = new ArrayList<String>();
        Object mappings = firstAvailable(servletHandler, methods, fields);
        for (Object mapping : valuesOf(mappings)) {
            String currentName = safeString(firstAvailable(mapping, new String[]{"getFilterName", "getServletName"}, new String[]{"_filterName", "_servletName", "filterName", "servletName"}));
            if (name != null && name.length() > 0 && !name.equals(currentName)) {
                continue;
            }
            appendArrayValues(values, firstAvailable(mapping, new String[]{"getPathSpecs", "getPathSpec"}, new String[]{"_pathSpecs", "_pathSpec", "pathSpecs", "pathSpec"}));
            Object path = firstAvailable(mapping, new String[]{"getPathSpec"}, new String[]{"_pathSpec", "pathSpec"});
            if (path != null && !path.getClass().isArray()) {
                values.add(String.valueOf(path));
            }
        }
        return join(values);
    }

    private static String jettyContextName(Object context) {
        Object path = firstAvailable(context, new String[]{"getContextPath"}, new String[]{"_contextPath", "contextPath"});
        String className = context == null ? "" : context.getClass().getName();
        String value = safeString(path);
        return value.length() == 0 ? className + "(/)" : className + "(" + value + ")";
    }

    private static void scanUndertow(Class[] loadedClasses, Map<Class<?>, List<ComponentDescriptor>> components,
                                     List<Object> discoveredFilters, boolean allowInstanceWalk) {
        Set<Object> rootHandlers = new LinkedHashSet<Object>();
        Set<Object> deployments = new LinkedHashSet<Object>();
        findUndertowRoots(loadedClasses, rootHandlers, deployments);
        if (rootHandlers.isEmpty() && deployments.isEmpty() && allowInstanceWalk) {
            List<Object> roots = findLiveInstancesViaJvmti(loadedClasses, new String[]{
                    "io.undertow.Undertow",
                    "io.undertow.servlet.core.DeploymentImpl",
                    "io.undertow.servlet.core.DeploymentManagerImpl",
                    "io.undertow.server.handlers.PathHandler"
            }, 16);
            Set<Object> visited = identitySet();
            for (int i = 0; i < roots.size(); i++) {
                bfsUndertowRoots(roots.get(i), visited, rootHandlers, deployments);
            }
        }
        Set<Object> visitedHandlers = identitySet();
        for (Object handler : rootHandlers) {
            ScanControl.checkpoint();
            walkUndertowHttpHandlers(handler, handler, visitedHandlers, deployments, components);
        }
        for (Object deployment : deployments) {
            ScanControl.checkpoint();
            scanUndertowDeployment(deployment, components, discoveredFilters);
        }
        diag("undertow.handler.count=" + rootHandlers.size());
        diag("undertow.deployment.count=" + deployments.size());
    }

    /** Deterministic package-private test hook for Undertow HttpHandler / Deployment scanning. */
    static Map<Class<?>, List<ComponentDescriptor>> scanUndertowRootsForTest(List<Object> rootHandlers, List<Object> deployments) {
        Map<Class<?>, List<ComponentDescriptor>> components = new LinkedHashMap<Class<?>, List<ComponentDescriptor>>();
        Set<Object> allDeployments = new LinkedHashSet<Object>();
        if (deployments != null) {
            allDeployments.addAll(deployments);
        }
        Set<Object> visited = identitySet();
        if (rootHandlers != null) {
            for (int i = 0; i < rootHandlers.size(); i++) {
                walkUndertowHttpHandlers(rootHandlers.get(i), rootHandlers.get(i), visited, allDeployments, components);
            }
        }
        for (Object dep : allDeployments) {
            scanUndertowDeployment(dep, components, null);
        }
        return components;
    }

    private static void findUndertowRoots(Class[] loadedClasses, Set<Object> rootHandlers, Set<Object> deployments) {
        Set<Object> visited = identitySet();
        Set<Thread> threads = Thread.getAllStackTraces().keySet();
        int inspected = 0;
        for (Thread thread : threads) {
            if (thread == null || inspected >= MAX_BFS_THREADS) {
                continue;
            }
            inspected += 1;
            try {
                ClassLoader tcl = thread.getContextClassLoader();
                if (isUndertowGraphObject(tcl)) {
                    bfsUndertowRoots(tcl, visited, rootHandlers, deployments);
                }
            } catch (Throwable ignored) {
            }
            try {
                Object runnable = readThreadRunnable(thread);
                if (isUndertowGraphObject(thread) || isUndertowGraphObject(runnable)) {
                    bfsUndertowRoots(thread, visited, rootHandlers, deployments);
                    if (runnable != null) {
                        bfsUndertowRoots(runnable, visited, rootHandlers, deployments);
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        if (loadedClasses != null) {
            Set<Object> loaders = identitySet();
            for (int i = 0; i < loadedClasses.length; i++) {
                Class clazz = loadedClasses[i];
                if (clazz == null) {
                    continue;
                }
                ClassLoader loader = null;
                try {
                    loader = clazz.getClassLoader();
                } catch (Throwable ignored) {
                }
                if (loader == null || !loaders.add(loader)) {
                    continue;
                }
                if (isUndertowGraphObject(loader)) {
                    bfsUndertowRoots(loader, visited, rootHandlers, deployments);
                }
            }
        }
    }

    private static void bfsUndertowRoots(Object seed, Set<Object> visited, Set<Object> rootHandlers, Set<Object> deployments) {
        if (seed == null) {
            return;
        }
        ArrayDeque<Object[]> queue = new ArrayDeque<Object[]>();
        queue.add(new Object[]{seed, Integer.valueOf(0)});
        while (!queue.isEmpty() && visited.size() < MAX_BFS_NODES) {
            ScanControl.checkpoint();
            Object[] cur = queue.removeFirst();
            Object obj = cur[0];
            int depth = ((Integer) cur[1]).intValue();
            if (obj == null || !visited.add(obj)) {
                continue;
            }
            if (isUndertowDeploymentObject(obj)) {
                deployments.add(obj);
            } else if (isUndertowDeploymentManager(obj)) {
                Object dep = firstAvailable(obj, new String[]{"getDeployment"}, new String[]{"deployment"});
                if (isUndertowDeploymentObject(dep)) {
                    deployments.add(dep);
                }
            }
            if (isUndertowHttpHandler(obj)) {
                rootHandlers.add(obj);
            }
            if (depth >= MAX_CONTEXT_GRAPH_DEPTH) {
                continue;
            }
            if (obj instanceof Selector) {
                try {
                    for (SelectionKey key : ((Selector) obj).keys()) {
                        Object att = key == null ? null : key.attachment();
                        if (att != null && isUndertowGraphObject(att)) {
                            queue.addLast(new Object[]{att, Integer.valueOf(depth + 1)});
                        }
                    }
                } catch (Throwable ignored) {
                }
                continue;
            }
            if (!isUndertowGraphObject(obj) && !(obj instanceof Thread)) {
                continue;
            }
            for (Class current = obj.getClass(); current != null && current != Object.class; current = current.getSuperclass()) {
                if (current.getName().startsWith("java.") && current != Thread.class) {
                    continue;
                }
                Field[] fields;
                try {
                    fields = current.getDeclaredFields();
                } catch (Throwable ignored) {
                    continue;
                }
                for (int i = 0; i < fields.length; i++) {
                    Field field = fields[i];
                    if (Modifier.isStatic(field.getModifiers()) || field.getType().isPrimitive()) {
                        continue;
                    }
                    try {
                        field.setAccessible(true);
                        Object val = field.get(obj);
                        if (val == null) {
                            continue;
                        }
                        if (val instanceof Selector || isUndertowGraphObject(val)) {
                            queue.addLast(new Object[]{val, Integer.valueOf(depth + 1)});
                        } else if (val.getClass().isArray() && !val.getClass().getComponentType().isPrimitive()) {
                            int len = Math.min(Array.getLength(val), 32);
                            for (int j = 0; j < len; j++) {
                                Object elem = Array.get(val, j);
                                if (elem instanceof Selector || isUndertowGraphObject(elem)) {
                                    queue.addLast(new Object[]{elem, Integer.valueOf(depth + 1)});
                                }
                            }
                        } else if (val instanceof Collection) {
                            int count = 0;
                            for (Object elem : (Collection) val) {
                                if (++count > 32) {
                                    break;
                                }
                                if (elem instanceof Selector || isUndertowGraphObject(elem)) {
                                    queue.addLast(new Object[]{elem, Integer.valueOf(depth + 1)});
                                }
                            }
                        }
                    } catch (Throwable ignored) {
                    }
                }
            }
        }
    }

    private static void walkUndertowHttpHandlers(Object handler, Object owner, Set<Object> visited,
                                                 Set<Object> deployments,
                                                 Map<Class<?>, List<ComponentDescriptor>> components) {
        if (handler == null || !visited.add(handler) || visited.size() > 2048) {
            return;
        }
        ScanControl.checkpoint();
        if (isUndertowHttpHandler(handler)) {
            ComponentDescriptor desc = new ComponentDescriptor("Undertow", "HttpHandler", "http-handler-chain",
                    "/", handler.getClass().getName(), "http-handler", "Undertow HttpHandler is mounted in handler chain")
                    .withIdentities(owner, handler);
            desc.strong = noCodeSource(handler.getClass());
            add(components, handler.getClass(), desc);
        }
        if (isUndertowWebSocketHandshakeHandler(handler)) {
            Object callback = getFieldValueQuietly(handler, "callback");
            if (callback != null) {
                ComponentDescriptor wsDesc = new ComponentDescriptor("Undertow", "WebSocket", "websocket-handshake-callback",
                        "/", callback.getClass().getName(), "websocket-callback",
                        "Undertow native WebSocketProtocolHandshakeHandler callback is registered")
                        .withIdentities(handler, callback);
                wsDesc.strong = noCodeSource(callback.getClass());
                add(components, callback.getClass(), wsDesc);
            }
        }
        for (Class type = handler.getClass(); type != null && type != Object.class; type = type.getSuperclass()) {
            if (type.getName().startsWith("java.")) {
                continue;
            }
            Field[] fields;
            try {
                fields = type.getDeclaredFields();
            } catch (Throwable ignored) {
                continue;
            }
            for (int i = 0; i < fields.length; i++) {
                Field f = fields[i];
                if (Modifier.isStatic(f.getModifiers()) || f.getType().isPrimitive()) {
                    continue;
                }
                try {
                    f.setAccessible(true);
                    Object val = f.get(handler);
                    if (val != null) {
                        walkUndertowHandlerChild(val, handler, 0, visited, deployments, components);
                    }
                } catch (Throwable ignored) {
                }
            }
        }
    }

    private static void walkUndertowHandlerChild(Object val, Object owner, int structDepth, Set<Object> visited,
                                                 Set<Object> deployments,
                                                 Map<Class<?>, List<ComponentDescriptor>> components) {
        if (val == null || structDepth > 4 || visited.size() > 2048) {
            return;
        }
        if (isUndertowDeploymentObject(val)) {
            deployments.add(val);
            return;
        }
        if (isUndertowDeploymentManager(val)) {
            Object dep = firstAvailable(val, new String[]{"getDeployment"}, new String[]{"deployment"});
            if (isUndertowDeploymentObject(dep)) {
                deployments.add(dep);
            }
            return;
        }
        if (isUndertowHttpHandler(val)) {
            walkUndertowHttpHandlers(val, owner, visited, deployments, components);
            return;
        }
        if (val instanceof Map) {
            if (!visited.add(val)) {
                return;
            }
            int count = 0;
            for (Object entryVal : ((Map) val).values()) {
                if (++count > 128) {
                    break;
                }
                walkUndertowHandlerChild(entryVal, owner, structDepth + 1, visited, deployments, components);
            }
        } else if (val instanceof Collection) {
            if (!visited.add(val)) {
                return;
            }
            int count = 0;
            for (Object elem : (Collection) val) {
                if (++count > 128) {
                    break;
                }
                walkUndertowHandlerChild(elem, owner, structDepth + 1, visited, deployments, components);
            }
        } else if (val.getClass().isArray() && !val.getClass().getComponentType().isPrimitive()) {
            if (!visited.add(val)) {
                return;
            }
            int len = Math.min(Array.getLength(val), 128);
            for (int i = 0; i < len; i++) {
                walkUndertowHandlerChild(Array.get(val, i), owner, structDepth + 1, visited, deployments, components);
            }
        } else if (val.getClass().getName().startsWith("io.undertow.")
                && !(val instanceof CharSequence) && !(val instanceof Enum)) {
            if (!visited.add(val)) {
                return;
            }
            for (Class type = val.getClass(); type != null && type != Object.class; type = type.getSuperclass()) {
                if (type.getName().startsWith("java.")) {
                    continue;
                }
                Field[] fields;
                try {
                    fields = type.getDeclaredFields();
                } catch (Throwable ignored) {
                    continue;
                }
                for (int i = 0; i < fields.length; i++) {
                    Field f = fields[i];
                    if (Modifier.isStatic(f.getModifiers()) || f.getType().isPrimitive()) {
                        continue;
                    }
                    try {
                        f.setAccessible(true);
                        Object child = f.get(val);
                        if (child != null) {
                            walkUndertowHandlerChild(child, owner, structDepth + 1, visited, deployments, components);
                        }
                    } catch (Throwable ignored) {
                    }
                }
            }
        }
    }

    private static boolean isUndertowGraphObject(Object object) {
        if (object == null) {
            return false;
        }
        String name = object.getClass().getName();
        return name.startsWith("io.undertow.")
                || name.startsWith("org.xnio.")
                || name.startsWith("org.jboss.threads.")
                || name.startsWith("org.springframework.boot.web.embedded.undertow.")
                || isUndertowHttpHandler(object);
    }

    private static boolean isUndertowHttpHandler(Object object) {
        return object != null && hasSuperType(object.getClass(), "io.undertow.server.HttpHandler");
    }

    private static boolean isUndertowWebSocketHandshakeHandler(Object object) {
        return object != null && hasSuperType(object.getClass(), "io.undertow.websockets.WebSocketProtocolHandshakeHandler");
    }

    private static boolean isUndertowDeploymentManager(Object object) {
        return object != null && hasSuperType(object.getClass(), "io.undertow.servlet.api.DeploymentManager");
    }

    private static boolean isUndertowDeploymentObject(Object object) {
        if (object == null) {
            return false;
        }
        String name = object.getClass().getName();
        return "io.undertow.servlet.core.DeploymentImpl".equals(name)
                || "io.undertow.servlet.spec.ServletContextImpl".equals(name)
                || "io.undertow.servlet.api.DeploymentInfo".equals(name)
                || hasSuperType(object.getClass(), "io.undertow.servlet.api.Deployment");
    }

    private static void scanUndertowDeployment(Object deployment, Map<Class<?>, List<ComponentDescriptor>> components,
                                               List<Object> discoveredFilters) {
        Object deploymentInfo = deployment;
        Object value = firstAvailable(deployment, new String[]{"getDeploymentInfo"}, new String[]{"deploymentInfo"});
        if (value != null) {
            deploymentInfo = value;
        }
        String contextName = undertowContextName(deployment, deploymentInfo);
        scanUndertowInfoMap(deploymentInfo, "filters", "Filter", contextName, components);
        scanUndertowInfoMap(deploymentInfo, "servlets", "Servlet", contextName, components);
        scanUndertowInfoList(deploymentInfo, "listeners", "Listener", contextName, components);
        scanUndertowManagedObjects(deployment, contextName, components, discoveredFilters);
    }

    private static void scanUndertowInfoMap(Object deploymentInfo, String fieldName, String type, String contextName, Map<Class<?>, List<ComponentDescriptor>> components) {
        Object infos = firstAvailable(deploymentInfo, new String[]{"get" + capitalize(fieldName)}, new String[]{fieldName});
        if (infos instanceof Map) {
            Map map = (Map) infos;
            for (Object entryObject : map.entrySet()) {
                Map.Entry entry = (Map.Entry) entryObject;
                addUndertowInfo(entry.getValue(), type, contextName, String.valueOf(entry.getKey()), components);
            }
            return;
        }
        for (Object info : valuesOf(infos)) {
            addUndertowInfo(info, type, contextName, "", components);
        }
    }

    private static void scanUndertowInfoList(Object deploymentInfo, String fieldName, String type, String contextName, Map<Class<?>, List<ComponentDescriptor>> components) {
        Object infos = firstAvailable(deploymentInfo, new String[]{"get" + capitalize(fieldName)}, new String[]{fieldName});
        for (Object info : valuesOf(infos)) {
            addUndertowInfo(info, type, contextName, "", components);
        }
    }

    private static void addUndertowInfo(Object info, String type, String contextName, String fallbackName, Map<Class<?>, List<ComponentDescriptor>> components) {
        if (info == null) {
            return;
        }
        Class clazz = infoClass(info, type);
        if (clazz == null) {
            return;
        }
        String name = infoName(info, fallbackName);
        String mapping = infoMappings(info);
        add(components, clazz, new ComponentDescriptor("Undertow", type, "DeploymentInfo." + type.toLowerCase() + "s",
                contextName, name, mapping, "Undertow " + type + " is registered in DeploymentInfo"));
    }

    private static void scanUndertowManagedObjects(Object deployment, String contextName,
                                                   Map<Class<?>, List<ComponentDescriptor>> components,
                                                   List<Object> discoveredFilters) {
        Object managedServlets = firstAvailable(deployment, new String[]{"getServlets"}, new String[]{"servlets"});
        Object servletMapObj = managedServlets instanceof Map ? managedServlets
                : firstAvailable(managedServlets, new String[]{"getServletHandlers"}, new String[]{"managedServletMap"});
        if (servletMapObj instanceof Map) {
            Map map = (Map) servletMapObj;
            for (Object entryObject : map.entrySet()) {
                Map.Entry entry = (Map.Entry) entryObject;
                Object holder = entry.getValue();
                if (holder == null) {
                    continue;
                }
                Object ms = "io.undertow.servlet.core.ManagedServlet".equals(holder.getClass().getName())
                        ? holder : firstAvailable(holder, new String[]{"getManagedServlet"}, new String[]{"managedServlet"});
                Object servlet = ms != null ? extractUndertowServletInstance(ms)
                        : extractUndertowManagedInstance(holder, "servlet");
                if (servlet != null) {
                    add(components, servlet.getClass(), new ComponentDescriptor("Undertow", "Servlet", "Deployment.servlets",
                            contextName, String.valueOf(entry.getKey()), "", "Undertow managed Servlet instance is registered in Deployment")
                            .withIdentities(deployment, servlet));
                    scanSpringMvcFromServlet(servlet, contextName, components);
                    scanSpringWebFluxFromServlet(servlet, contextName, components);
                }
            }
        }
        Object managedFilters = firstAvailable(deployment, new String[]{"getFilters"}, new String[]{"filters"});
        Object filterMapObj = managedFilters instanceof Map ? managedFilters
                : firstAvailable(managedFilters, new String[]{"getFilters"}, new String[]{"managedFilterMap"});
        if (filterMapObj instanceof Map) {
            Map map = (Map) filterMapObj;
            for (Object entryObject : map.entrySet()) {
                Map.Entry entry = (Map.Entry) entryObject;
                Object filter = extractUndertowManagedInstance(entry.getValue(), "filter");
                if (filter != null) {
                    if (discoveredFilters != null) {
                        discoveredFilters.add(filter);
                    }
                    add(components, filter.getClass(), new ComponentDescriptor("Undertow", "Filter", "Deployment.filters",
                            contextName, String.valueOf(entry.getKey()), "", "Undertow managed Filter instance is registered in Deployment")
                            .withIdentities(deployment, filter));
                }
            }
        }
        Object appListeners = firstAvailable(deployment, new String[]{"getApplicationListeners"}, new String[]{"applicationListeners"});
        Object allListenersObj = appListeners == null ? null : getFieldValueQuietly(appListeners, "allListeners");
        if (allListenersObj instanceof Collection) {
            int index = 0;
            for (Object managedListener : (Collection) allListenersObj) {
                Object listenerInstance = extractUndertowManagedInstance(managedListener, "listener");
                if (listenerInstance != null) {
                    add(components, listenerInstance.getClass(), new ComponentDescriptor("Undertow", "Listener",
                            "Deployment.applicationListeners", contextName, listenerInstance.getClass().getName(),
                            "#" + index, "Undertow managed Listener instance is registered in Deployment")
                            .withIdentities(deployment, listenerInstance));
                }
                index += 1;
            }
        }
    }

    private static Object extractUndertowServletInstance(Object managedServlet) {
        Object direct = extractUndertowManagedInstance(managedServlet, "servlet");
        if (direct != null) {
            return direct;
        }
        Object strategy = getFieldValueQuietly(managedServlet, "instanceStrategy");
        if (strategy != null) {
            return extractUndertowManagedInstance(strategy, "instance");
        }
        return null;
    }

    private static Object extractUndertowManagedInstance(Object holder, String directFieldName) {
        if (holder == null) {
            return null;
        }
        Object direct = getFieldValueQuietly(holder, directFieldName);
        if (direct != null && !direct.getClass().getName().startsWith("io.undertow.servlet.api.")) {
            return direct;
        }
        Object handle = getFieldValueQuietly(holder, "handle");
        if (handle != null) {
            Object instance = getFieldValueQuietly(handle, "instance");
            if (instance != null) {
                return instance;
            }
        }
        Object factory = getFieldValueQuietly(holder, "factory");
        if (factory != null) {
            Object instance = getFieldValueQuietly(factory, "instance");
            if (instance != null) {
                return instance;
            }
        }
        return null;
    }

    private static Class infoClass(Object info, String type) {
        if (info == null) {
            return null;
        }
        Object value = null;
        if ("Filter".equals(type)) {
            value = firstAvailable(info, new String[]{"getFilterClass"}, new String[]{"filterClass", "clazz"});
        } else if ("Servlet".equals(type)) {
            value = firstAvailable(info, new String[]{"getServletClass"}, new String[]{"servletClass", "clazz"});
        } else if ("Listener".equals(type)) {
            value = firstAvailable(info, new String[]{"getListenerClass"}, new String[]{"listenerClass", "clazz"});
        }
        return value instanceof Class ? (Class) value : null;
    }

    private static String infoName(Object info, String fallback) {
        Object value = firstAvailable(info, new String[]{"getName"}, new String[]{"name"});
        String name = safeString(value);
        return name.length() == 0 ? safeString(fallback) : name;
    }

    private static String infoMappings(Object info) {
        List<String> values = new ArrayList<String>();
        Object mappings = firstAvailable(info, new String[]{"getMappings", "getUrlMappings"}, new String[]{"mappings", "urlMappings"});
        appendValues(values, mappings);
        return join(values);
    }

    private static String undertowContextName(Object deployment, Object deploymentInfo) {
        Object path = firstAvailable(deploymentInfo, new String[]{"getContextPath"}, new String[]{"contextPath"});
        if (path == null) {
            path = firstAvailable(deployment, new String[]{"getContextPath"}, new String[]{"contextPath"});
        }
        String className = deployment == null ? "" : deployment.getClass().getName();
        String value = safeString(path);
        return value.length() == 0 ? className + "(/)" : className + "(" + value + ")";
    }

    private static void scanNetty(Class[] loadedClasses, Map<Class<?>, List<ComponentDescriptor>> components,
                                  boolean allowInstanceWalk) {
        int beforeCount = components.size();
        Set<Object> visited = identitySet();
        Set<Thread> threads = Thread.getAllStackTraces().keySet();
        for (Thread thread : threads) {
            if (thread == null) {
                continue;
            }
            String threadClassName = thread.getClass().getName();
            String threadName = thread.getName();
            Object runnable = readThreadRunnable(thread);
            if (isNettyName(threadClassName) || isNettyThreadName(threadName)
                    || isNettyGraphObject(runnable)) {
                collectNettyRuntimeObjects(thread, components, visited, 0);
                collectNettyRuntimeObjects(runnable, components, visited, 0);
            }
            try {
                Object loader = thread.getContextClassLoader();
                collectNettyRuntimeObjects(loader, components, visited, 0);
            } catch (Throwable ignored) {
            }
        }
        if (loadedClasses != null) {
            Set<Object> loaders = identitySet();
            for (int i = 0; i < loadedClasses.length; i++) {
                Class clazz = loadedClasses[i];
                if (clazz == null) {
                    continue;
                }
                ClassLoader loader = null;
                try {
                    loader = clazz.getClassLoader();
                } catch (Throwable ignored) {
                }
                if (loader != null && !loaders.contains(loader)) {
                    loaders.add(loader);
                    collectNettyRuntimeObjects(loader, components, visited, 0);
                }
            }
        }
        if (allowInstanceWalk && loadedClasses != null) {
            if (components.size() == beforeCount) {
                List<Object> pipelines = findLiveInstancesViaJvmti(loadedClasses, new String[]{
                        "io.netty.channel.DefaultChannelPipeline"
                }, 32);
                for (int i = 0; i < pipelines.size(); i++) {
                    scanNettyPipeline(pipelines.get(i), components);
                }
            }
            List<Object> webFluxRoots = findLiveInstancesViaJvmti(loadedClasses, new String[]{
                    "org.springframework.web.server.adapter.HttpWebHandlerAdapter",
                    "org.springframework.web.server.handler.FilteringWebHandler",
                    "org.springframework.web.reactive.DispatcherHandler"
            }, 16);
            Set<Object> wfVisited = identitySet();
            for (int i = 0; i < webFluxRoots.size(); i++) {
                scanSpringWebFluxObject(webFluxRoots.get(i), "SpringWebFlux(/)", components,
                        "SpringWebFlux", wfVisited, 0);
            }
        }
    }

    /** Deterministic package-private test hook for Netty ChannelPipeline scanning. */
    static Map<Class<?>, List<ComponentDescriptor>> scanNettyPipelineForTest(Object pipeline) {
        Map<Class<?>, List<ComponentDescriptor>> components = new LinkedHashMap<Class<?>, List<ComponentDescriptor>>();
        if (pipeline != null) {
            scanNettyPipeline(pipeline, components);
        }
        return components;
    }

    private static void collectNettyRuntimeObjects(Object object, Map<Class<?>, List<ComponentDescriptor>> components, Set<Object> visited, int depth) {
        if (object == null || depth > MAX_CONTEXT_GRAPH_DEPTH || visited.contains(object)) {
            return;
        }
        visited.add(object);
        if (object instanceof Class || object instanceof String || object instanceof Number || object instanceof Boolean || object instanceof Character) {
            return;
        }
        if (object instanceof Selector) {
            try {
                Object delegate = getFieldValueQuietly(object, "delegate");
                Selector actual = delegate instanceof Selector ? (Selector) delegate : (Selector) object;
                for (SelectionKey key : actual.keys()) {
                    Object att = key == null ? null : key.attachment();
                    if (att != null && isNettyGraphObject(att)) {
                        collectNettyRuntimeObjects(att, components, visited, depth + 1);
                    }
                }
            } catch (Throwable ignored) {
            }
            return;
        }
        Class clazz = object.getClass();
        if (implementsInterface(clazz, "reactor.netty.ChannelPipelineConfigurer")) {
            scanNettyPipelineConfigurer(object, components, "ReactorNetty.doOnChannelInit");
        }
        if (implementsInterface(clazz, "io.netty.channel.ChannelPipeline") || clazz.getName().indexOf("DefaultChannelPipeline") >= 0) {
            scanNettyPipeline(object, components);
        }
        if (implementsInterface(clazz, "io.netty.channel.Channel")) {
            Object pipe = firstAvailable(object, new String[]{"pipeline"}, new String[]{"pipeline"});
            if (pipe != null) {
                scanNettyPipeline(pipe, components);
            }
        }
        if (clazz.isArray()) {
            int length = Array.getLength(object);
            for (int i = 0; i < length; i++) {
                collectNettyRuntimeObjects(Array.get(object, i), components, visited, depth + 1);
            }
            return;
        }
        if (object instanceof Map) {
            Map map = (Map) object;
            for (Object value : map.values()) {
                collectNettyRuntimeObjects(value, components, visited, depth + 1);
            }
            return;
        }
        if (object instanceof Iterable) {
            for (Object value : (Iterable) object) {
                collectNettyRuntimeObjects(value, components, visited, depth + 1);
            }
            return;
        }
        if (!isNettyGraphObject(object) && !(object instanceof Thread)) {
            return;
        }
        Class current = clazz;
        while (current != null && current != Object.class) {
            if (current.getName().startsWith("java.") && current != Thread.class) {
                current = current.getSuperclass();
                continue;
            }
            Field[] fields;
            try {
                fields = current.getDeclaredFields();
            } catch (Throwable ignored) {
                current = current.getSuperclass();
                continue;
            }
            for (int i = 0; i < fields.length; i++) {
                Field field = fields[i];
                if (Modifier.isStatic(field.getModifiers()) || field.getType().isPrimitive()) {
                    continue;
                }
                try {
                    field.setAccessible(true);
                    Object value = field.get(object);
                    if ("doOnChannelInit".equals(field.getName())) {
                        scanNettyPipelineConfigurer(value, components, objectId(object) + "." + field.getName());
                    }
                    collectNettyRuntimeObjects(value, components, visited, depth + 1);
                } catch (Throwable ignored) {
                }
            }
            current = current.getSuperclass();
        }
    }

    private static void scanNettyPipelineConfigurer(Object configurer, Map<Class<?>, List<ComponentDescriptor>> components, String registry) {
        if (configurer == null) {
            return;
        }
        Class clazz = configurer.getClass();
        if (!implementsInterface(clazz, "reactor.netty.ChannelPipelineConfigurer")) {
            return;
        }
        ComponentDescriptor descriptor = new ComponentDescriptor("ReactorNetty", "PipelineConfigurer", registry,
                objectId(configurer), clazz.getName(), "", "Reactor Netty ChannelPipelineConfigurer is registered");
        descriptor.strong = noCodeSource(clazz);
        add(components, clazz, descriptor);
        scanNettyConfigurerHandlerClasses(configurer, components, registry + ".handlerClass", identitySet(), 0);
    }

    private static void scanNettyConfigurerHandlerClasses(Object object, Map<Class<?>, List<ComponentDescriptor>> components, String registry, Set<Object> visited, int depth) {
        if (object == null || depth > 4 || visited.contains(object)) {
            return;
        }
        visited.add(object);
        if (object instanceof Class) {
            Class clazz = (Class) object;
            if (implementsInterface(clazz, "io.netty.channel.ChannelHandler")) {
                ComponentDescriptor descriptor = new ComponentDescriptor("Netty", "ChannelHandler", registry,
                        "PipelineConfigurer", clazz.getName(), "", "Netty ChannelHandler class is referenced by PipelineConfigurer");
                descriptor.strong = noCodeSource(clazz);
                add(components, clazz, descriptor);
            }
            return;
        }
        if (object instanceof String || object instanceof Number || object instanceof Boolean || object instanceof Character) {
            return;
        }
        Class clazz = object.getClass();
        if (implementsInterface(clazz, "io.netty.channel.ChannelHandler")) {
            ComponentDescriptor descriptor = new ComponentDescriptor("Netty", "ChannelHandler", registry,
                    "PipelineConfigurer", clazz.getName(), "", "Netty ChannelHandler instance is referenced by PipelineConfigurer");
            descriptor.strong = noCodeSource(clazz);
            add(components, clazz, descriptor);
            return;
        }
        if (clazz.isArray()) {
            int length = Array.getLength(object);
            for (int i = 0; i < length; i++) {
                scanNettyConfigurerHandlerClasses(Array.get(object, i), components, registry, visited, depth + 1);
            }
            return;
        }
        if (object instanceof Map) {
            Map map = (Map) object;
            for (Object value : map.values()) {
                scanNettyConfigurerHandlerClasses(value, components, registry, visited, depth + 1);
            }
            return;
        }
        if (object instanceof Iterable) {
            for (Object value : (Iterable) object) {
                scanNettyConfigurerHandlerClasses(value, components, registry, visited, depth + 1);
            }
            return;
        }
        if (!isNettyGraphObject(object) && !implementsInterface(clazz, "reactor.netty.ChannelPipelineConfigurer")) {
            return;
        }
        Class current = clazz;
        while (current != null && current != Object.class) {
            Field[] fields = current.getDeclaredFields();
            for (int i = 0; i < fields.length; i++) {
                Field field = fields[i];
                if (Modifier.isStatic(field.getModifiers())) {
                    continue;
                }
                try {
                    field.setAccessible(true);
                    scanNettyConfigurerHandlerClasses(field.get(object), components, registry + "." + field.getName(), visited, depth + 1);
                } catch (Throwable ignored) {
                }
            }
            current = current.getSuperclass();
        }
    }

    private static void scanNettyPipeline(Object pipeline, Map<Class<?>, List<ComponentDescriptor>> components) {
        if (pipeline == null) {
            return;
        }
        Object head = getFieldValueQuietly(pipeline, "head");
        if (head != null) {
            Set<Object> visitedCtx = identitySet();
            Object ctx = head;
            int idx = 0;
            while (ctx != null && visitedCtx.add(ctx) && idx < MAX_PIPELINE_HANDLERS) {
                Object handler = firstAvailable(ctx, new String[]{"handler"}, new String[]{"handler"});
                Object nameObj = firstAvailable(ctx, new String[]{"name"}, new String[]{"name"});
                String handlerName = nameObj == null ? "handler#" + idx : String.valueOf(nameObj);
                if (handler != null) {
                    addNettyPipelineHandler(handler, handlerName, pipeline, components);
                    scanNettyChildHandlers(handler, handlerName, pipeline, 0, identitySet(), components);
                }
                ctx = getFieldValueQuietly(ctx, "next");
                idx += 1;
            }
            return;
        }
        Object handlerMap = invokeQuietly(pipeline, "toMap");
        if (handlerMap instanceof Map) {
            Map map = (Map) handlerMap;
            for (Object entryObject : map.entrySet()) {
                Map.Entry entry = (Map.Entry) entryObject;
                Object handler = entry.getValue();
                String handlerName = safeString(entry.getKey());
                addNettyPipelineHandler(handler, handlerName, pipeline, components);
                scanNettyChildHandlers(handler, handlerName, pipeline, 0, identitySet(), components);
            }
            return;
        }
        Object names = invokeQuietly(pipeline, "names");
        for (Object name : valuesOf(names)) {
            Object handler = null;
            try {
                handler = invoke(pipeline, "get", new Class[]{String.class}, new Object[]{String.valueOf(name)});
            } catch (Throwable ignored) {
            }
            String handlerName = safeString(name);
            addNettyPipelineHandler(handler, handlerName, pipeline, components);
            scanNettyChildHandlers(handler, handlerName, pipeline, 0, identitySet(), components);
        }
    }

    private static void scanNettyChildHandlers(Object parentHandler, String parentName, Object pipeline,
                                               int depth, Set<Object> seen,
                                               Map<Class<?>, List<ComponentDescriptor>> components) {
        if (parentHandler == null || depth > 2 || !seen.add(parentHandler)) {
            return;
        }
        String className = parentHandler.getClass().getName();
        boolean containerLike = className.indexOf("ServerBootstrapAcceptor") >= 0
                || hasSuperType(parentHandler.getClass(), "io.netty.channel.ChannelInitializer")
                || implementsInterface(parentHandler.getClass(), "reactor.netty.ChannelPipelineConfigurer");
        if (!containerLike) {
            return;
        }
        String[] fields = new String[]{"childHandler", "handler", "configurer", "delegate", "first", "second"};
        for (int i = 0; i < fields.length; i++) {
            Object child = getFieldValueQuietly(parentHandler, fields[i]);
            if (child == null) {
                continue;
            }
            if (implementsInterface(child.getClass(), "io.netty.channel.ChannelHandler")
                    || implementsInterface(child.getClass(), "reactor.netty.ChannelPipelineConfigurer")) {
                ComponentDescriptor desc = new ComponentDescriptor("Netty", "ChannelHandler", "ChannelPipeline.childHandler",
                        objectId(pipeline), child.getClass().getName(), parentName + "." + fields[i],
                        "Netty child ChannelHandler is referenced by pipeline container handler")
                        .withIdentities(pipeline, child);
                desc.strong = noCodeSource(child.getClass());
                add(components, child.getClass(), desc);
                scanNettyChildHandlers(child, parentName + "." + fields[i], pipeline, depth + 1, seen, components);
            }
        }
    }

    private static void addNettyPipelineHandler(Object handler, String name, Object pipeline, Map<Class<?>, List<ComponentDescriptor>> components) {
        if (handler == null) {
            return;
        }
        if (!implementsInterface(handler.getClass(), "io.netty.channel.ChannelHandler")
                && !implementsInterface(handler.getClass(), "reactor.netty.ChannelPipelineConfigurer")) {
            return;
        }
        ComponentDescriptor descriptor = new ComponentDescriptor("Netty", "ChannelHandler", "ChannelPipeline",
                objectId(pipeline), handler.getClass().getName(), name, "Netty ChannelHandler is registered in ChannelPipeline")
                .withIdentities(pipeline, handler);
        descriptor.strong = noCodeSource(handler.getClass());
        add(components, handler.getClass(), descriptor);
    }

    private static boolean isNettyGraphObject(Object object) {
        if (object == null) {
            return false;
        }
        String name = object.getClass().getName();
        return isNettyName(name)
                || name.startsWith("org.springframework.boot.web.embedded.netty.")
                || implementsInterface(object.getClass(), "io.netty.channel.ChannelPipeline")
                || implementsInterface(object.getClass(), "io.netty.channel.Channel")
                || implementsInterface(object.getClass(), "io.netty.channel.ChannelHandler")
                || implementsInterface(object.getClass(), "reactor.netty.ChannelPipelineConfigurer");
    }

    private static boolean isNettyName(String name) {
        return name != null && (name.startsWith("io.netty.") || name.startsWith("reactor.netty."));
    }

    private static boolean isNettyThreadName(String name) {
        return name != null && (name.indexOf("EventLoop") >= 0
                || name.indexOf("eventLoop") >= 0
                || name.indexOf("reactor-http") >= 0
                || name.indexOf("reactor-tcp") >= 0
                || name.indexOf("Netty") >= 0
                || name.indexOf("netty") >= 0
                || name.indexOf("xxl-job") >= 0);
    }

    private static void scanWebLogic(Class[] loadedClasses, Map<Class<?>, List<ComponentDescriptor>> components,
                                     List<Object> discoveredFilters) {
        Set<Object> contexts = findWebLogicContexts(loadedClasses);
        for (Object context : contexts) {
            String contextName = webLogicContextName(context);
            scanWebLogicFilters(context, contextName, components, discoveredFilters);
            scanWebLogicServlets(context, contextName, components);
            scanWebLogicListeners(context, contextName, components);
        }
        if (!contexts.isEmpty()) {
            diag("weblogic.context.count=" + contexts.size());
        }
    }

    private static Set<Object> findWebLogicContexts(Class[] loadedClasses) {
        Set<Object> contexts = new LinkedHashSet<Object>();
        Set<Object> seen = identitySet();
        try {
            MBeanServer server = ManagementFactory.getPlatformMBeanServer();
            Object objects = getFieldValue(server, "objectsByObjectName");
            if (objects instanceof Map) {
                Map map = (Map) objects;
                for (Object entryObject : map.entrySet()) {
                    Map.Entry entry = (Map.Entry) entryObject;
                    String key = String.valueOf(entry.getKey());
                    if (key.indexOf("Type=WebAppComponentRuntime") < 0) {
                        continue;
                    }
                    Object managedResource = getFieldValueQuietly(entry.getValue(), "managedResource");
                    Object context = getFieldValueQuietly(managedResource, "context");
                    if (isWebLogicContext(context) && seen.add(context)) {
                        contexts.add(context);
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        Set<Thread> threads = Thread.getAllStackTraces().keySet();
        for (Thread thread : threads) {
            if (thread == null) {
                continue;
            }
            try {
                inspectEnterpriseClassLoaderChain(thread.getContextClassLoader(), seen, contexts, true);
            } catch (Throwable ignored) {
            }
            try {
                Object workEntry = getFieldValue(thread, "workEntry");
                Object request = getFieldValueQuietly(getFieldValueQuietly(workEntry, "connectionHandler"), "request");
                if (request == null) {
                    request = workEntry;
                }
                Object context = getFieldValueQuietly(request, "context");
                if (isWebLogicContext(context) && seen.add(context)) {
                    contexts.add(context);
                }
            } catch (Throwable ignored) {
            }
        }
        if (loadedClasses != null) {
            Set<Object> seenLoaders = identitySet();
            for (int i = 0; i < loadedClasses.length && seenLoaders.size() < 256; i++) {
                Class c = loadedClasses[i];
                if (c == null) {
                    continue;
                }
                ClassLoader cl = null;
                try {
                    cl = c.getClassLoader();
                } catch (Throwable ignored) {
                }
                if (cl != null && seenLoaders.add(cl)) {
                    inspectEnterpriseClassLoaderChain(cl, seen, contexts, true);
                }
            }
        }
        return contexts;
    }

    private static boolean isWebLogicContext(Object context) {
        if (context == null) {
            return false;
        }
        return hasSuperType(context.getClass(), "weblogic.servlet.internal.WebAppServletContext");
    }

    private static void scanWebLogicFilters(Object context, String contextName,
                                            Map<Class<?>, List<ComponentDescriptor>> components,
                                            List<Object> discoveredFilters) {
        Object filterManager = invokeQuietly(context, "getFilterManager");
        if (filterManager == null) {
            filterManager = getFieldValueQuietly(context, "filterManager");
        }
        Object filters = getFieldValueQuietly(filterManager, "filters");
        if (filters instanceof Map) {
            Map map = (Map) filters;
            for (Object entryObject : map.entrySet()) {
                Map.Entry entry = (Map.Entry) entryObject;
                String filterName = safeString(entry.getKey());
                Object filterInfo = entry.getValue();
                Object filterInstance = firstAvailable(filterInfo, new String[]{"getFilter"},
                        new String[]{"filter", "filterInstance", "instance"});
                if (filterInstance != null && discoveredFilters != null) {
                    discoveredFilters.add(filterInstance);
                }
                Class filterClass = filterInstance != null ? filterInstance.getClass()
                        : webLogicFilterClass(context, filterInfo);
                if (filterClass != null) {
                    ComponentDescriptor descriptor = new ComponentDescriptor("WebLogic", "Filter", "FilterManager.filters",
                            contextName, filterName, webLogicFilterPatterns(filterManager, filterName), "WebLogic Filter is registered in FilterManager")
                            .withIdentities(filterManager, filterInstance);
                    descriptor.strong = noCodeSource(filterClass);
                    add(components, filterClass, descriptor);
                }
            }
        }
    }

    private static Class webLogicFilterClass(Object context, Object filterInfo) {
        Object filter = firstAvailable(filterInfo, new String[]{"getFilter"}, new String[]{"filter", "filterInstance", "instance"});
        if (filter != null) {
            return filter.getClass();
        }
        Object className = firstAvailable(filterInfo, new String[]{"getFilterClassName", "getClassName"}, new String[]{"filterClassName", "className", "filterClass"});
        if (className instanceof Class) {
            return (Class) className;
        }
        return loadWith(webLogicClassLoader(context), safeString(className));
    }

    private static String webLogicFilterPatterns(Object filterManager, String filterName) {
        List<String> values = new ArrayList<String>();
        Object patterns = getFieldValueQuietly(filterManager, "filterPatternList");
        for (Object pattern : valuesOf(patterns)) {
            String currentName = safeString(firstAvailable(pattern, new String[]{"getFilterName", "getName"}, new String[]{"filterName", "name"}));
            if (filterName.length() > 0 && currentName.length() > 0 && !filterName.equals(currentName)) {
                continue;
            }
            Object mapping = firstAvailable(pattern, new String[]{"getPattern", "getUrlPattern", "getMapping"}, new String[]{"pattern", "urlPattern", "mapping"});
            if (mapping != null) {
                values.add(String.valueOf(mapping));
            }
        }
        return join(values);
    }

    private static void scanWebLogicServlets(Object context, String contextName, Map<Class<?>, List<ComponentDescriptor>> components) {
        Object mapping = invokeQuietly(context, "getServletMapping");
        if (mapping == null) {
            mapping = getFieldValueQuietly(context, "servletMapping");
        }
        if (mapping instanceof Map) {
            Map map = (Map) mapping;
            for (Object entryObject : map.entrySet()) {
                Map.Entry entry = (Map.Entry) entryObject;
                String url = safeString(entry.getKey());
                Object helper = entry.getValue();
                Object stub = firstAvailable(helper, new String[]{"getServletStub", "getStub"}, new String[]{"servletStub", "stub", "servletStubImpl"});
                if (stub == null && isWebLogicServletStub(helper)) {
                    stub = helper;
                }
                Object servletInst = firstAvailable(stub, new String[]{"getServlet"}, new String[]{"servlet", "servletInstance", "instance"});
                Class servletClass = servletInst != null ? servletInst.getClass() : webLogicServletClass(context, stub);
                if (servletClass != null) {
                    ComponentDescriptor descriptor = new ComponentDescriptor("WebLogic", "Servlet", "WebAppServletContext.servletMapping",
                            contextName, webLogicServletName(stub, servletClass), url, "WebLogic Servlet is registered in servletMapping")
                            .withIdentities(context, servletInst);
                    descriptor.strong = noCodeSource(servletClass);
                    add(components, servletClass, descriptor);
                }
            }
        }
        Object servletStubs = getFieldValueQuietly(context, "servletStubs");
        if (servletStubs instanceof Map) {
            for (Object entryObject : ((Map) servletStubs).entrySet()) {
                Map.Entry entry = (Map.Entry) entryObject;
                Object stub = entry.getValue();
                Object servletInst = firstAvailable(stub, new String[]{"getServlet"}, new String[]{"servlet", "servletInstance", "instance"});
                Class servletClass = servletInst != null ? servletInst.getClass() : webLogicServletClass(context, stub);
                if (servletClass != null) {
                    ComponentDescriptor descriptor = new ComponentDescriptor("WebLogic", "Servlet", "WebAppServletContext.servletStubs",
                            contextName, String.valueOf(entry.getKey()), String.valueOf(entry.getKey()), "WebLogic Servlet is registered in servletStubs")
                            .withIdentities(context, servletInst);
                    descriptor.strong = noCodeSource(servletClass);
                    add(components, servletClass, descriptor);
                }
            }
        }
    }

    private static boolean isWebLogicServletStub(Object value) {
        return value != null && value.getClass().getName().indexOf("ServletStub") >= 0;
    }

    private static Class webLogicServletClass(Object context, Object stub) {
        Object servlet = firstAvailable(stub, new String[]{"getServlet"}, new String[]{"servlet", "servletInstance", "instance"});
        if (servlet != null) {
            return servlet.getClass();
        }
        Object className = firstAvailable(stub, new String[]{"getServletClassName", "getClassName"}, new String[]{"servletClassName", "className", "servletClass"});
        if (className instanceof Class) {
            return (Class) className;
        }
        return loadWith(webLogicClassLoader(context), safeString(className));
    }

    private static String webLogicServletName(Object stub, Class servletClass) {
        Object name = firstAvailable(stub, new String[]{"getServletName", "getName"}, new String[]{"servletName", "name"});
        String value = safeString(name);
        return value.length() == 0 && servletClass != null ? servletClass.getName() : value;
    }

    private static void scanWebLogicListeners(Object context, String contextName, Map<Class<?>, List<ComponentDescriptor>> components) {
        Object eventsManager = firstAvailable(context, new String[]{"getEventsManager"}, new String[]{"eventsManager"});
        if (eventsManager == null) {
            return;
        }
        String[] fields = new String[]{"requestListeners", "requestAttributeListeners",
                "sessionListeners", "contextListeners", "listeners"};
        for (int f = 0; f < fields.length; f++) {
            Object listeners = getFieldValueQuietly(eventsManager, fields[f]);
            int index = 0;
            for (Object listener : valuesOf(listeners)) {
                if (listener != null) {
                    ComponentDescriptor descriptor = new ComponentDescriptor("WebLogic", "Listener",
                            "eventsManager." + fields[f], contextName, listener.getClass().getName(),
                            "#" + index, "WebLogic listener is registered in EventsManager")
                            .withIdentities(eventsManager, listener);
                    descriptor.strong = noCodeSource(listener.getClass());
                    add(components, listener.getClass(), descriptor);
                }
                index += 1;
            }
        }
    }

    // ---- Tier-2 Enterprise Containers (BES, GlassFish/Payara/InforSuite, Resin, Apusic, WebSphere/OpenLiberty) ----
    private static void scanEnterpriseContainers(Class[] loadedClasses, Map<Class<?>, List<ComponentDescriptor>> components,
                                                 List<Object> discoveredFilters) {
        Set<Object> contexts = new LinkedHashSet<Object>();
        Set<Object> seen = identitySet();
        if (loadedClasses != null) {
            Set<Object> seenLoaders = identitySet();
            for (int i = 0; i < loadedClasses.length && seenLoaders.size() < 256; i++) {
                Class c = loadedClasses[i];
                if (c == null) {
                    continue;
                }
                ClassLoader cl = null;
                try {
                    cl = c.getClassLoader();
                } catch (Throwable ignored) {
                }
                if (cl != null && seenLoaders.add(cl)) {
                    inspectEnterpriseClassLoaderChain(cl, seen, contexts, false);
                }
            }
        }
        try {
            for (Thread t : Thread.getAllStackTraces().keySet()) {
                if (t == null) {
                    continue;
                }
                inspectEnterpriseClassLoaderChain(t.getContextClassLoader(), seen, contexts, false);
            }
        } catch (Throwable ignored) {
        }
        for (Object ctx : contexts) {
            ScanControl.checkpoint();
            inspectEnterpriseContext(ctx, components, discoveredFilters);
        }
        if (!contexts.isEmpty()) {
            diag("enterprise.context.count=" + contexts.size());
        }
    }

    /** Deterministic package-private test hook for Tier-2 enterprise container scanning. */
    static Map<Class<?>, List<ComponentDescriptor>> scanEnterpriseContextForTest(Object context) {
        Map<Class<?>, List<ComponentDescriptor>> components = new LinkedHashMap<Class<?>, List<ComponentDescriptor>>();
        if (context != null) {
            inspectEnterpriseContext(context, components, null);
        }
        return components;
    }

    private static void inspectEnterpriseClassLoaderChain(ClassLoader loader, Set<Object> seen,
                                                          Set<Object> contexts, boolean weblogicOnly) {
        String[] fields = new String[]{"context", "_context", "webApp", "_webApp",
                "webModule", "webAppServletContext", "resources", "webapp"};
        for (ClassLoader cur = loader; cur != null; cur = cur.getParent()) {
            String clName = cur.getClass().getName();
            if (clName.startsWith("java.") || clName.startsWith("sun.") || clName.startsWith("jdk.")) {
                continue;
            }
            for (int i = 0; i < fields.length; i++) {
                Object val = getFieldValueQuietly(cur, fields[i]);
                if (val == null) {
                    continue;
                }
                if (matchesEnterpriseTarget(val, weblogicOnly)) {
                    if (seen.add(val)) {
                        contexts.add(val);
                    }
                } else {
                    Object nested = getFieldValueQuietly(val, "context");
                    if (nested != null && matchesEnterpriseTarget(nested, weblogicOnly) && seen.add(nested)) {
                        contexts.add(nested);
                    }
                }
            }
        }
    }

    private static boolean matchesEnterpriseTarget(Object candidate, boolean weblogicOnly) {
        if (weblogicOnly) {
            return isWebLogicContext(candidate);
        }
        String container = detectEnterpriseContainer(candidate);
        return container != null && !"WebLogic".equals(container);
    }

    private static String detectEnterpriseContainer(Object context) {
        if (context == null) {
            return null;
        }
        Class type = context.getClass();
        if (hasSuperType(type, "weblogic.servlet.internal.WebAppServletContext")) {
            return "WebLogic";
        }
        if (hasSuperType(type, "com.bes.enterprise.webtier.core.StandardContext")
                || hasSuperType(type, "com.bes.enterprise.webtier.Context")) {
            return "BES";
        }
        if (hasSuperType(type, "com.sun.enterprise.web.WebModule")
                || type.getName().startsWith("org.glassfish.web.")) {
            return "GlassFish";
        }
        if (hasSuperType(type, "com.caucho.server.webapp.WebApp")) {
            return "Resin";
        }
        if (hasSuperType(type, "com.apusic.web.container.WebModule")) {
            return "Apusic";
        }
        if (hasSuperType(type, "com.ibm.ws.webcontainer.webapp.WebApp")) {
            return "WebSphere";
        }
        return null;
    }

    private static void inspectEnterpriseContext(Object context, Map<Class<?>, List<ComponentDescriptor>> components,
                                                 List<Object> discoveredFilters) {
        String container = detectEnterpriseContainer(context);
        if (container == null) {
            return;
        }
        String contextName = enterpriseContextName(context);
        if ("WebLogic".equals(container)) {
            scanWebLogicFilters(context, contextName, components, discoveredFilters);
            scanWebLogicServlets(context, contextName, components);
            scanWebLogicListeners(context, contextName, components);
        } else if ("BES".equals(container) || "GlassFish".equals(container)) {
            inspectCatalinaLikeEnterprise(context, container, contextName, components, discoveredFilters);
        } else if ("Resin".equals(container)) {
            inspectResinEnterprise(context, contextName, components, discoveredFilters);
        } else if ("Apusic".equals(container)) {
            inspectApusicEnterprise(context, contextName, components, discoveredFilters);
        } else if ("WebSphere".equals(container)) {
            inspectWebSphereEnterprise(context, contextName, components, discoveredFilters);
        }
    }

    private static void inspectCatalinaLikeEnterprise(Object context, String container, String contextName,
                                                      Map<Class<?>, List<ComponentDescriptor>> components,
                                                      List<Object> discoveredFilters) {
        Object filterConfigs = getFieldValueQuietly(context, "filterConfigs");
        if (filterConfigs instanceof Map) {
            for (Object entryObj : ((Map) filterConfigs).entrySet()) {
                Map.Entry entry = (Map.Entry) entryObj;
                Object filter = extractEnterpriseComponent(entry.getValue(), new String[]{"filter", "instance"});
                if (filter != null) {
                    if (discoveredFilters != null) {
                        discoveredFilters.add(filter);
                    }
                    ComponentDescriptor desc = new ComponentDescriptor(container, "Filter", "filterConfigs",
                            contextName, String.valueOf(entry.getKey()), String.valueOf(entry.getKey()),
                            container + " Filter is registered in filterConfigs")
                            .withIdentities(context, filter);
                    desc.strong = noCodeSource(filter.getClass());
                    add(components, filter.getClass(), desc);
                }
            }
        }
        Object children = firstAvailable(context, new String[]{"findChildren"}, new String[]{"children"});
        int sIdx = 0;
        for (Object wrapper : valuesOf(children)) {
            Object servlet = extractEnterpriseComponent(wrapper, new String[]{"instance", "servlet"});
            if (servlet != null) {
                Object nameObj = firstAvailable(wrapper, new String[]{"getName"}, new String[]{"name"});
                String sName = nameObj == null ? "servlet#" + sIdx : String.valueOf(nameObj);
                ComponentDescriptor desc = new ComponentDescriptor(container, "Servlet", "children",
                        contextName, sName, sName, container + " Servlet is registered in children")
                        .withIdentities(context, servlet);
                desc.strong = noCodeSource(servlet.getClass());
                add(components, servlet.getClass(), desc);
            }
            sIdx += 1;
        }
        String[] listenerMethods = new String[]{"getApplicationEventListeners", "getApplicationLifecycleListeners"};
        for (int m = 0; m < listenerMethods.length; m++) {
            int idx = 0;
            for (Object listener : valuesOf(invokeQuietly(context, listenerMethods[m]))) {
                if (listener != null) {
                    ComponentDescriptor desc = new ComponentDescriptor(container, "Listener", listenerMethods[m],
                            contextName, listener.getClass().getName(), "#" + idx,
                            container + " Listener is registered")
                            .withIdentities(context, listener);
                    desc.strong = noCodeSource(listener.getClass());
                    add(components, listener.getClass(), desc);
                }
                idx += 1;
            }
        }
        Object pipeline = firstAvailable(context, new String[]{"getPipeline"}, new String[]{"pipeline"});
        if (pipeline != null) {
            int idx = 0;
            for (Object valve : valuesOf(firstAvailable(pipeline, new String[]{"getValves"}, new String[]{"valves"}))) {
                if (valve != null) {
                    ComponentDescriptor desc = new ComponentDescriptor(container, "Valve", "pipeline",
                            contextName, valve.getClass().getName(), "#" + idx,
                            container + " Valve is registered in pipeline")
                            .withIdentities(pipeline, valve);
                    desc.strong = noCodeSource(valve.getClass());
                    add(components, valve.getClass(), desc);
                    addProxyInvocationHandler(components, valve, container, "Valve", "pipeline-proxy",
                            contextName, valve.getClass().getName(), "#" + idx, pipeline);
                }
                idx += 1;
            }
        }
    }

    private static void inspectResinEnterprise(Object webApp, String contextName,
                                               Map<Class<?>, List<ComponentDescriptor>> components,
                                               List<Object> discoveredFilters) {
        Object filterMgr = firstAvailable(webApp, new String[]{"getFilterManager"}, new String[]{"_filterManager"});
        if (filterMgr != null) {
            Object filtersObj = firstFieldValue(filterMgr, new String[]{"_filters", "_filterMap"});
            if (filtersObj instanceof Map) {
                for (Object entryObj : ((Map) filtersObj).entrySet()) {
                    Map.Entry entry = (Map.Entry) entryObj;
                    Object filter = extractEnterpriseComponent(entry.getValue(), new String[]{"_filter", "_object", "filter"});
                    if (filter != null) {
                        if (discoveredFilters != null) {
                            discoveredFilters.add(filter);
                        }
                        ComponentDescriptor desc = new ComponentDescriptor("Resin", "Filter", "_filterManager._filters",
                                contextName, String.valueOf(entry.getKey()), String.valueOf(entry.getKey()),
                                "Resin Filter is registered in FilterManager")
                                .withIdentities(filterMgr, filter);
                        desc.strong = noCodeSource(filter.getClass());
                        add(components, filter.getClass(), desc);
                    }
                }
            }
        }
        Object servletMgr = firstAvailable(webApp, new String[]{"getServletManager"}, new String[]{"_servletManager"});
        if (servletMgr != null) {
            Object servletsObj = getFieldValueQuietly(servletMgr, "_servlets");
            if (servletsObj instanceof Map) {
                for (Object entryObj : ((Map) servletsObj).entrySet()) {
                    Map.Entry entry = (Map.Entry) entryObj;
                    Object servlet = extractEnterpriseComponent(entry.getValue(), new String[]{"_servlet", "_object", "servlet"});
                    if (servlet != null) {
                        ComponentDescriptor desc = new ComponentDescriptor("Resin", "Servlet", "_servletManager._servlets",
                                contextName, String.valueOf(entry.getKey()), String.valueOf(entry.getKey()),
                                "Resin Servlet is registered in ServletManager")
                                .withIdentities(servletMgr, servlet);
                        desc.strong = noCodeSource(servlet.getClass());
                        add(components, servlet.getClass(), desc);
                    }
                }
            }
        }
        String[] listenerFields = new String[]{"_requestListeners", "_requestAttributeListeners", "_listeners"};
        for (int f = 0; f < listenerFields.length; f++) {
            int idx = 0;
            for (Object listener : valuesOf(getFieldValueQuietly(webApp, listenerFields[f]))) {
                if (listener != null) {
                    ComponentDescriptor desc = new ComponentDescriptor("Resin", "Listener", listenerFields[f],
                            contextName, listener.getClass().getName(), "#" + idx,
                            "Resin Listener is registered in WebApp")
                            .withIdentities(webApp, listener);
                    desc.strong = noCodeSource(listener.getClass());
                    add(components, listener.getClass(), desc);
                }
                idx += 1;
            }
        }
    }

    private static void inspectApusicEnterprise(Object webModule, String contextName,
                                                Map<Class<?>, List<ComponentDescriptor>> components,
                                                List<Object> discoveredFilters) {
        Object filtersObj = getFieldValueQuietly(webModule, "filters");
        if (filtersObj == null) {
            Object mgr = getFieldValueQuietly(webModule, "filterManager");
            filtersObj = mgr == null ? null : getFieldValueQuietly(mgr, "filters");
        }
        if (filtersObj instanceof Map) {
            for (Object entryObj : ((Map) filtersObj).entrySet()) {
                Map.Entry entry = (Map.Entry) entryObj;
                Object filter = extractEnterpriseComponent(entry.getValue(), new String[]{"filter", "instance"});
                if (filter != null) {
                    if (discoveredFilters != null) {
                        discoveredFilters.add(filter);
                    }
                    ComponentDescriptor desc = new ComponentDescriptor("Apusic", "Filter", "filters",
                            contextName, String.valueOf(entry.getKey()), String.valueOf(entry.getKey()),
                            "Apusic Filter is registered in WebModule")
                            .withIdentities(webModule, filter);
                    desc.strong = noCodeSource(filter.getClass());
                    add(components, filter.getClass(), desc);
                }
            }
        }
        Object servletsObj = getFieldValueQuietly(webModule, "servlets");
        if (servletsObj instanceof Map) {
            for (Object entryObj : ((Map) servletsObj).entrySet()) {
                Map.Entry entry = (Map.Entry) entryObj;
                Object servlet = extractEnterpriseComponent(entry.getValue(), new String[]{"servlet", "instance"});
                if (servlet != null) {
                    ComponentDescriptor desc = new ComponentDescriptor("Apusic", "Servlet", "servlets",
                            contextName, String.valueOf(entry.getKey()), String.valueOf(entry.getKey()),
                            "Apusic Servlet is registered in WebModule")
                            .withIdentities(webModule, servlet);
                    desc.strong = noCodeSource(servlet.getClass());
                    add(components, servlet.getClass(), desc);
                }
            }
        }
        String[] listenerFields = new String[]{"requestListeners", "listeners"};
        for (int f = 0; f < listenerFields.length; f++) {
            int idx = 0;
            for (Object listener : valuesOf(getFieldValueQuietly(webModule, listenerFields[f]))) {
                if (listener != null) {
                    ComponentDescriptor desc = new ComponentDescriptor("Apusic", "Listener", listenerFields[f],
                            contextName, listener.getClass().getName(), "#" + idx,
                            "Apusic Listener is registered in WebModule")
                            .withIdentities(webModule, listener);
                    desc.strong = noCodeSource(listener.getClass());
                    add(components, listener.getClass(), desc);
                }
                idx += 1;
            }
        }
    }

    private static void inspectWebSphereEnterprise(Object webApp, String contextName,
                                                   Map<Class<?>, List<ComponentDescriptor>> components,
                                                   List<Object> discoveredFilters) {
        Object filterMgr = firstAvailable(webApp, new String[]{"getFilterManager"}, new String[]{"filterManager"});
        if (filterMgr != null) {
            Object filtersObj = firstFieldValue(filterMgr, new String[]{"_filters", "filterWrappers"});
            if (filtersObj instanceof Map) {
                for (Object entryObj : ((Map) filtersObj).entrySet()) {
                    Map.Entry entry = (Map.Entry) entryObj;
                    Object filter = extractEnterpriseComponent(entry.getValue(), new String[]{"_filterInstance", "filter", "target"});
                    if (filter != null) {
                        if (discoveredFilters != null) {
                            discoveredFilters.add(filter);
                        }
                        ComponentDescriptor desc = new ComponentDescriptor("WebSphere", "Filter", "filterManager._filters",
                                contextName, String.valueOf(entry.getKey()), String.valueOf(entry.getKey()),
                                "WebSphere Filter is registered in FilterManager")
                                .withIdentities(filterMgr, filter);
                        desc.strong = noCodeSource(filter.getClass());
                        add(components, filter.getClass(), desc);
                    }
                }
            }
        }
        Object servletMap = firstFieldValue(webApp, new String[]{"servletMappings", "targetMappings"});
        if (servletMap instanceof Map) {
            for (Object entryObj : ((Map) servletMap).entrySet()) {
                Map.Entry entry = (Map.Entry) entryObj;
                Object servlet = extractEnterpriseComponent(entry.getValue(), new String[]{"targetServlet", "target", "servlet"});
                if (servlet != null) {
                    ComponentDescriptor desc = new ComponentDescriptor("WebSphere", "Servlet", "servletMappings",
                            contextName, String.valueOf(entry.getKey()), String.valueOf(entry.getKey()),
                            "WebSphere Servlet is registered in servletMappings")
                            .withIdentities(webApp, servlet);
                    desc.strong = noCodeSource(servlet.getClass());
                    add(components, servlet.getClass(), desc);
                }
            }
        }
        String[] listenerFields = new String[]{"servletRequestListeners", "servletRequestAttributeListeners", "httpSessionListeners"};
        for (int f = 0; f < listenerFields.length; f++) {
            int idx = 0;
            for (Object listener : valuesOf(getFieldValueQuietly(webApp, listenerFields[f]))) {
                if (listener != null) {
                    ComponentDescriptor desc = new ComponentDescriptor("WebSphere", "Listener", listenerFields[f],
                            contextName, listener.getClass().getName(), "#" + idx,
                            "WebSphere Listener is registered in WebApp")
                            .withIdentities(webApp, listener);
                    desc.strong = noCodeSource(listener.getClass());
                    add(components, listener.getClass(), desc);
                }
                idx += 1;
            }
        }
    }

    private static Object extractEnterpriseComponent(Object owner, String[] fieldNames) {
        if (owner == null) {
            return null;
        }
        for (int i = 0; i < fieldNames.length; i++) {
            Object val = getFieldValueQuietly(owner, fieldNames[i]);
            if (val != null) {
                return val;
            }
        }
        Class c = owner.getClass();
        if (implementsInterface(c, "javax.servlet.Filter")
                || implementsInterface(c, "jakarta.servlet.Filter")
                || implementsInterface(c, "javax.servlet.Servlet")
                || implementsInterface(c, "jakarta.servlet.Servlet")) {
            return owner;
        }
        String name = c.getName();
        return name.endsWith("Wrapper") || name.endsWith("Config") || name.endsWith("StubImpl") ? null : owner;
    }

    private static String enterpriseContextName(Object context) {
        String[] methods = new String[]{"getContextPath", "getPath", "getContextRoot"};
        for (int i = 0; i < methods.length; i++) {
            Object val = invokeQuietly(context, methods[i]);
            if (val != null && String.valueOf(val).length() > 0) {
                return context.getClass().getName() + "(" + String.valueOf(val) + ")";
            }
        }
        return context == null ? "" : context.getClass().getName() + "(/)";
    }

    // ---- Struts2 ActionConfig discovery (zero-STW via already-discovered Servlet Filters) ----
    private static void scanStruts2(Class[] loadedClasses, List<Object> discoveredFilters,
                                    Map<Class<?>, List<ComponentDescriptor>> components) {
        if (discoveredFilters == null || discoveredFilters.isEmpty()) {
            return;
        }
        Map<String, Class> loadedByName = new HashMap<String, Class>();
        if (loadedClasses != null) {
            for (int i = 0; i < loadedClasses.length; i++) {
                Class c = loadedClasses[i];
                if (c != null) {
                    loadedByName.put(c.getName(), c);
                }
            }
        }
        Set<Object> seenDispatchers = identitySet();
        int actionCount = 0;
        for (int i = 0; i < discoveredFilters.size(); i++) {
            Object filter = discoveredFilters.get(i);
            Object dispatcher = extractStruts2Dispatcher(filter);
            if (dispatcher != null && seenDispatchers.add(dispatcher)) {
                actionCount += inspectStruts2Dispatcher(dispatcher, loadedByName, components);
            }
        }
        if (actionCount > 0) {
            diag("struts2.action.count=" + actionCount);
        }
    }

    /** Deterministic package-private test hook for Struts2 Dispatcher scanning. */
    static Map<Class<?>, List<ComponentDescriptor>> scanStruts2DispatcherForTest(Object dispatcher, Class[] loadedClasses) {
        Map<Class<?>, List<ComponentDescriptor>> components = new LinkedHashMap<Class<?>, List<ComponentDescriptor>>();
        Map<String, Class> loadedByName = new HashMap<String, Class>();
        if (loadedClasses != null) {
            for (int i = 0; i < loadedClasses.length; i++) {
                if (loadedClasses[i] != null) {
                    loadedByName.put(loadedClasses[i].getName(), loadedClasses[i]);
                }
            }
        }
        if (dispatcher != null) {
            inspectStruts2Dispatcher(dispatcher, loadedByName, components);
        }
        return components;
    }

    private static Object extractStruts2Dispatcher(Object filter) {
        if (filter == null) {
            return null;
        }
        String name = filter.getClass().getName();
        if (name.indexOf("struts2") < 0 && name.indexOf("Struts") < 0) {
            return null;
        }
        Object direct = getFieldValueQuietly(filter, "dispatcher");
        if (direct != null) {
            return direct;
        }
        String[] opsFields = new String[]{"execute", "prepare"};
        for (int i = 0; i < opsFields.length; i++) {
            Object ops = getFieldValueQuietly(filter, opsFields[i]);
            if (ops != null) {
                Object d = getFieldValueQuietly(ops, "dispatcher");
                if (d != null) {
                    return d;
                }
            }
        }
        return null;
    }

    private static int inspectStruts2Dispatcher(Object dispatcher, Map<String, Class> loadedByName,
                                                Map<Class<?>, List<ComponentDescriptor>> components) {
        Object configManager = firstAvailable(dispatcher, new String[]{"getConfigurationManager"}, new String[]{"configurationManager"});
        if (configManager == null) {
            return 0;
        }
        Object configuration = firstAvailable(configManager, new String[]{"getConfiguration"}, new String[]{"configuration"});
        if (configuration == null) {
            return 0;
        }
        Object packagesObj = firstAvailable(configuration, new String[]{"getPackageConfigs"}, new String[]{"packageContexts"});
        if (!(packagesObj instanceof Map)) {
            return 0;
        }
        int added = 0;
        for (Object pkgObj : ((Map) packagesObj).values()) {
            if (pkgObj == null) {
                continue;
            }
            Object nsObj = firstAvailable(pkgObj, new String[]{"getNamespace"}, new String[]{"namespace"});
            String namespace = nsObj == null || String.valueOf(nsObj).length() == 0 ? "/" : String.valueOf(nsObj);
            Object actionsObj = firstAvailable(pkgObj, new String[]{"getActionConfigs"}, new String[]{"actionConfigs"});
            if (!(actionsObj instanceof Map)) {
                continue;
            }
            for (Object entryObj : ((Map) actionsObj).entrySet()) {
                Map.Entry entry = (Map.Entry) entryObj;
                String actionName = String.valueOf(entry.getKey());
                Object actionConfig = entry.getValue();
                if (actionConfig == null) {
                    continue;
                }
                Object classNameObj = firstAvailable(actionConfig, new String[]{"getClassName"}, new String[]{"className"});
                if (classNameObj == null) {
                    continue;
                }
                String className = String.valueOf(classNameObj);
                if (className.length() == 0) {
                    continue;
                }
                Class resolved = loadedByName.get(className);
                if (resolved == null) {
                    resolved = loadWith(dispatcher.getClass().getClassLoader(), className);
                }
                if (resolved == null) {
                    continue;
                }
                Object methodNameObj = firstAvailable(actionConfig, new String[]{"getMethodName"}, new String[]{"methodName"});
                String methodName = methodNameObj == null || String.valueOf(methodNameObj).length() == 0
                        ? "execute" : String.valueOf(methodNameObj);
                String ns = namespace.startsWith("/") ? namespace : "/" + namespace;
                String mapping = (ns.endsWith("/") ? ns + actionName : ns + "/" + actionName) + "#" + methodName;
                ComponentDescriptor desc = new ComponentDescriptor("Struts2", "Action", "action-configs",
                        namespace, actionName, mapping, "Struts2 ActionConfig is registered in Dispatcher")
                        .withIdentities(pkgObj, actionConfig);
                desc.strong = noCodeSource(resolved);
                add(components, resolved, desc);
                added += 1;
            }
        }
        return added;
    }

    private static ClassLoader webLogicClassLoader(Object context) {
        Object loader = invokeQuietly(context, "getClassLoader");
        if (loader instanceof ClassLoader) {
            return (ClassLoader) loader;
        }
        loader = getFieldValueQuietly(context, "classLoader");
        return loader instanceof ClassLoader ? (ClassLoader) loader : null;
    }

    private static String webLogicContextName(Object context) {
        String path = safeString(invokeQuietly(context, "getContextPath"));
        String className = context == null ? "" : context.getClass().getName();
        return path.length() == 0 ? className + "(/)" : className + "(" + path + ")";
    }

    private static String objectId(Object object) {
        return object == null ? "" : object.getClass().getName() + "@" + Integer.toHexString(System.identityHashCode(object));
    }

    private static void scanGenericJsr356WebSockets(Object context, String containerName, String contextName, Map<Class<?>, List<ComponentDescriptor>> components) {
        Object servletContext = null;
        try {
            servletContext = invoke(context, "getServletContext", null, null);
        } catch (Throwable ignored) {
        }
        if (servletContext == null) {
            return;
        }
        Object container = getServletContextAttribute(servletContext, "javax.websocket.server.ServerContainer");
        if (container == null) {
            container = getServletContextAttribute(servletContext, "jakarta.websocket.server.ServerContainer");
        }
        if (container == null) {
            return;
        }
        scanGenericEndpointMap(container, containerName, contextName, components);
    }

    private static void scanGenericEndpointMap(Object container, String containerName, String contextName, Map<Class<?>, List<ComponentDescriptor>> components) {
        String[] fields = new String[]{"configExactMatchMap", "configTemplateMatchMap", "endpointConfigs", "scannedClassMap", "endpoints"};
        for (int i = 0; i < fields.length; i++) {
            Object value = getFieldValueQuietly(container, fields[i]);
            scanGenericEndpointValues(value, containerName, "ServerContainer." + fields[i], contextName, components);
        }
    }

    private static void scanGenericEndpointValues(Object value, String containerName, String registry, String contextName, Map<Class<?>, List<ComponentDescriptor>> components) {
        if (value instanceof Map) {
            Map map = (Map) value;
            for (Object entryObject : map.entrySet()) {
                Map.Entry entry = (Map.Entry) entryObject;
                Object endpoint = entry.getValue();
                Class endpointClass = endpointClass(endpoint);
                if (endpointClass == null) {
                    endpointClass = endpointClass(getFieldValueQuietly(endpoint, "config"));
                }
                if (endpointClass != null) {
                    add(components, endpointClass, new ComponentDescriptor(containerName, "WebSocket", registry,
                            contextName, endpointClass.getName(), String.valueOf(entry.getKey()), "JSR356 WebSocket endpoint is registered in ServerContainer"));
                }
            }
            return;
        }
        for (Object endpoint : valuesOf(value)) {
            Class endpointClass = endpointClass(endpoint);
            if (endpointClass != null) {
                add(components, endpointClass, new ComponentDescriptor(containerName, "WebSocket", registry,
                        contextName, endpointClass.getName(), endpointPath(endpoint), "JSR356 WebSocket endpoint is registered in ServerContainer"));
            }
        }
    }

    private static Object firstAvailable(Object object, String[] methods, String[] fields) {
        if (object == null) {
            return null;
        }
        if (methods != null) {
            for (int i = 0; i < methods.length; i++) {
                Object value = invokeQuietly(object, methods[i]);
                if (value != null) {
                    return value;
                }
            }
        }
        if (fields != null) {
            for (int i = 0; i < fields.length; i++) {
                Object value = getFieldValueQuietly(object, fields[i]);
                if (value != null) {
                    return value;
                }
            }
        }
        return null;
    }

    private static List<Object> valuesOf(Object value) {
        ScanControl.checkpoint();
        List<Object> values = new ArrayList<Object>();
        if (value == null) {
            return values;
        }
        if (value.getClass().isArray()) {
            int length = Array.getLength(value);
            for (int i = 0; i < length; i++) {
                ScanControl.checkpoint();
                Object item = Array.get(value, i);
                if (item != null) {
                    values.add(item);
                }
            }
            return values;
        }
        if (value instanceof Map) {
            values.addAll(((Map) value).values());
            return values;
        }
        if (value instanceof Iterable) {
            for (Object item : (Iterable) value) {
                ScanControl.checkpoint();
                if (item != null) {
                    values.add(item);
                }
            }
            return values;
        }
        values.add(value);
        return values;
    }

    private static Class holderClass(Object holder, String instanceGetter, String[] instanceFields, String[] classGetters, String[] classFields) {
        if (holder == null) {
            return null;
        }
        Object clazz = firstAvailable(holder, classGetters, classFields);
        if (clazz instanceof Class) {
            return (Class) clazz;
        }
        Object className = firstAvailable(holder, new String[]{"getClassName", "getHeldClassName"}, new String[]{"_className", "className", "heldClassName"});
        if (className != null) {
            return loadWith(holder.getClass().getClassLoader(), String.valueOf(className));
        }
        Object instance = firstAvailable(holder, null, instanceFields);
        if (instance == null && instanceGetter != null && instanceGetter.length() > 0) {
            instance = invokeQuietly(holder, instanceGetter);
        }
        if (instance != null) {
            return instance.getClass();
        }
        return null;
    }

    private static String holderName(Object holder) {
        Object value = firstAvailable(holder, new String[]{"getName"}, new String[]{"_name", "name"});
        return safeString(value);
    }

    private static void addGenericListeners(String containerName, Object listeners, String contextName, Map<Class<?>, List<ComponentDescriptor>> components, String registry) {
        int index = 0;
        for (Object listener : valuesOf(listeners)) {
            if (listener != null) {
                add(components, listener.getClass(), new ComponentDescriptor(containerName, "Listener", registry,
                        contextName, listener.getClass().getName(), "#" + index, containerName + " Listener instance is registered"));
            }
            index += 1;
        }
    }

    private static void appendValues(List<String> values, Object source) {
        if (source == null) {
            return;
        }
        if (source.getClass().isArray()) {
            appendArrayValues(values, source);
            return;
        }
        if (source instanceof Iterable) {
            for (Object value : (Iterable) source) {
                if (value != null) {
                    values.add(String.valueOf(value));
                }
            }
            return;
        }
        if (source instanceof Map) {
            Map map = (Map) source;
            for (Object key : map.keySet()) {
                if (key != null) {
                    values.add(String.valueOf(key));
                }
            }
            return;
        }
        values.add(String.valueOf(source));
    }

    private static String capitalize(String value) {
        if (value == null || value.length() == 0) {
            return "";
        }
        return Character.toUpperCase(value.charAt(0)) + value.substring(1);
    }

    private static Class loadWith(ClassLoader loader, String className) {
        try {
            return Class.forName(className, false, loader);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static void add(Map<Class<?>, List<ComponentDescriptor>> components, Class clazz, ComponentDescriptor descriptor) {
        ScanControl.checkpoint();
        if (clazz == null || descriptor == null) {
            return;
        }
        descriptor.noCodeSource = noCodeSource(clazz);
        List<ComponentDescriptor> values = components.get(clazz);
        if (values == null) {
            values = new ArrayList<ComponentDescriptor>();
            components.put(clazz, values);
        }
        String key = descriptor.key();
        for (int i = 0; i < values.size(); i++) {
            if (descriptor.isSameRuntimeEndpoint(values.get(i))) {
                if (descriptor.hasPreferredContextOver(values.get(i))) {
                    values.set(i, descriptor);
                }
                return;
            }
            if (values.get(i).key().equals(key)) {
                return;
            }
        }
        values.add(descriptor);
    }

    private static void addProxyInvocationHandler(Map<Class<?>, List<ComponentDescriptor>> components, Object instance,
                                                   String container, String componentType, String registry,
                                                   String contextName, String name, String mapping, Object owner) {
        if (instance == null || !Proxy.isProxyClass(instance.getClass())) {
            return;
        }
        try {
            InvocationHandler handler = Proxy.getInvocationHandler(instance);
            if (handler == null) {
                return;
            }
            ComponentDescriptor descriptor = new ComponentDescriptor(container, "Proxy" + componentType, registry,
                    contextName, handler.getClass().getName(), mapping,
                    "JDK proxy " + componentType + " invocation handler is registered in the runtime component")
                    .withIdentities(owner == null ? instance : owner, handler);
            descriptor.strong = true;
            add(components, handler.getClass(), descriptor);
            addProxyHandlerDelegateFields(components, handler, container, "Proxy" + componentType,
                    registry, contextName, mapping);
        } catch (Throwable ignored) {
        }
    }

    private static boolean hasSuperType(Class type, String expectedName) {
        if (type == null || expectedName == null) {
            return false;
        }
        if (expectedName.equals(type.getName())) {
            return true;
        }
        Class[] interfaces = type.getInterfaces();
        for (int i = 0; i < interfaces.length; i++) {
            if (hasSuperType(interfaces[i], expectedName)) {
                return true;
            }
        }
        return hasSuperType(type.getSuperclass(), expectedName);
    }

    private static boolean noCodeSource(Class clazz) {
        String location = DetectionContext.fromClass(clazz).getLocation();
        return location == null || location.length() == 0;
    }

    private static Object getFieldValue(Object obj, String name) throws Exception {
        if (obj == null) {
            throw new NoSuchFieldException(name);
        }
        Class clazz = obj.getClass();
        while (clazz != null) {
            try {
                Field field = clazz.getDeclaredField(name);
                field.setAccessible(true);
                return field.get(obj);
            } catch (NoSuchFieldException ignored) {
                clazz = clazz.getSuperclass();
            }
        }
        throw new NoSuchFieldException(name);
    }

    private static Object invoke(Object obj, String methodName, Class[] paramTypes, Object[] args) throws Exception {
        if (obj == null) {
            throw new NoSuchMethodException(methodName);
        }
        Class clazz = obj instanceof Class ? (Class) obj : obj.getClass();
        while (clazz != null) {
            try {
                Method method = paramTypes == null ? clazz.getDeclaredMethod(methodName) : clazz.getDeclaredMethod(methodName, paramTypes);
                method.setAccessible(true);
                return method.invoke(obj instanceof Class ? null : obj, args);
            } catch (NoSuchMethodException ignored) {
                clazz = clazz.getSuperclass();
            }
        }
        throw new NoSuchMethodException(methodName);
    }

    private static Object getFieldValueQuietly(Object obj, String name) {
        try {
            return getFieldValue(obj, name);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static Object firstFieldValue(Object obj, String[] names) {
        if (names == null) {
            return null;
        }
        for (int i = 0; i < names.length; i++) {
            Object value = getFieldValueQuietly(obj, names[i]);
            if (value != null) {
                return value;
            }
        }
        return null;
    }

    private static boolean implementsInterface(Class clazz, String interfaceName) {
        if (clazz == null || interfaceName == null) {
            return false;
        }
        Class current = clazz;
        while (current != null && current != Object.class) {
            Class[] interfaces = current.getInterfaces();
            for (int i = 0; i < interfaces.length; i++) {
                if (interfaceName.equals(interfaces[i].getName()) || implementsInterface(interfaces[i], interfaceName)) {
                    return true;
                }
            }
            current = current.getSuperclass();
        }
        return false;
    }

    private static String springPathPatterns(Object mappedInterceptor) {
        List<String> values = new ArrayList<String>();
        appendArrayValues(values, firstFieldValue(mappedInterceptor, new String[]{"includePatterns", "pathPatterns"}));
        if (values.isEmpty()) {
            appendArrayValues(values, invokeQuietly(mappedInterceptor, "getIncludePathPatterns"));
        }
        if (values.isEmpty()) {
            appendArrayValues(values, invokeQuietly(mappedInterceptor, "getPathPatterns"));
        }
        return join(values);
    }

    private static Object invokeQuietly(Object obj, String methodName) {
        try {
            return invoke(obj, methodName, null, null);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static Object springBeanReference(Object applicationContext, String beanName) {
        if (applicationContext == null || beanName == null || beanName.length() == 0) {
            return null;
        }
        String canonicalName = beanName.charAt(0) == '&' ? beanName.substring(1) : beanName;
        Object beanFactory = getFieldValueQuietly(applicationContext, "beanFactory");
        if (beanFactory == null) {
            beanFactory = invokeQuietly(applicationContext, "getBeanFactory");
        }
        Object singleton = springExistingSingleton(beanFactory, canonicalName);
        if (singleton != null) {
            return singleton;
        }
        Class beanType = springBeanTypeWithoutInitialization(beanFactory, applicationContext, canonicalName);
        if (beanType != null) {
            return beanType;
        }
        diag("spring.bean.unresolved-without-initialization name=" + canonicalName);
        return null;
    }

    private static Object springExistingSingleton(Object beanFactory, String beanName) {
        if (beanFactory == null) {
            return null;
        }
        Object singletonObjects = getFieldValueQuietly(beanFactory, "singletonObjects");
        if (singletonObjects instanceof Map) {
            return ((Map) singletonObjects).get(beanName);
        }
        return null;
    }

    private static Class springBeanTypeWithoutInitialization(Object beanFactory, Object applicationContext, String beanName) {
        if (beanFactory != null) {
            try {
                Object type = invoke(beanFactory, "getType", new Class[]{String.class, Boolean.TYPE},
                        new Object[]{beanName, Boolean.FALSE});
                if (type instanceof Class) {
                    return (Class) type;
                }
            } catch (Throwable ignored) {
            }
            Object definitions = getFieldValueQuietly(beanFactory, "beanDefinitionMap");
            if (definitions instanceof Map) {
                Object definition = ((Map) definitions).get(beanName);
                Class definitionClass = springBeanDefinitionClass(definition, beanFactory, applicationContext);
                if (definitionClass != null) {
                    return definitionClass;
                }
            }
            try {
                Object type = invoke(beanFactory, "getType", new Class[]{String.class}, new Object[]{beanName});
                if (type instanceof Class) {
                    diag("spring.bean.type-resolved-with-legacy-metadata-access name=" + beanName);
                    return (Class) type;
                }
            } catch (Throwable ignored) {
            }
        }
        return null;
    }

    private static Class springBeanDefinitionClass(Object definition, Object beanFactory, Object applicationContext) {
        if (definition == null) {
            return null;
        }
        Object factoryMethodName = invokeQuietly(definition, "getFactoryMethodName");
        if (factoryMethodName != null && String.valueOf(factoryMethodName).length() > 0) {
            return null;
        }
        Object beanClass = getFieldValueQuietly(definition, "beanClass");
        if (beanClass instanceof Class) {
            return (Class) beanClass;
        }
        Object className = invokeQuietly(definition, "getBeanClassName");
        if (className == null) {
            className = getFieldValueQuietly(definition, "beanClassName");
        }
        if (className == null) {
            return null;
        }
        ClassLoader loader = null;
        Object candidate = getFieldValueQuietly(beanFactory, "beanClassLoader");
        if (candidate instanceof ClassLoader) {
            loader = (ClassLoader) candidate;
        }
        if (loader == null) {
            Object contextLoader = invokeQuietly(applicationContext, "getClassLoader");
            if (contextLoader instanceof ClassLoader) {
                loader = (ClassLoader) contextLoader;
            }
        }
        if (loader == null) {
            loader = applicationContext.getClass().getClassLoader();
        }
        try {
            return Class.forName(String.valueOf(className), false, loader);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static String contextName(Object context) {
        String path = "";
        try {
            Object servletContext = invoke(context, "getServletContext", null, null);
            path = safeString(invoke(servletContext, "getContextPath", null, null));
        } catch (Throwable ignored) {
        }
        String className = context == null ? "" : context.getClass().getName();
        if (path.length() == 0) {
            return className + "(/)";
        }
        return className + "(" + path + ")";
    }

    private static String servletContainerName(Object context) {
        return containerNameFromContext(context == null ? "" : context.getClass().getName());
    }

    private static String containerNameFromContext(String contextName) {
        if (contextName == null) {
            return "Tomcat";
        }
        return contextName.indexOf("com.tongweb.") >= 0 ? "TongWeb" : "Tomcat";
    }

    private static void appendArrayValues(List<String> values, Object array) {
        if (array == null || !array.getClass().isArray()) {
            return;
        }
        int length = Array.getLength(array);
        for (int i = 0; i < length; i++) {
            Object value = Array.get(array, i);
            if (value != null) {
                values.add(String.valueOf(value));
            }
        }
    }

    private static String join(List<String> values) {
        if (values == null || values.isEmpty()) {
            return "";
        }
        StringBuilder builder = new StringBuilder();
        for (int i = 0; i < values.size(); i++) {
            if (i > 0) {
                builder.append(",");
            }
            builder.append(values.get(i));
        }
        return builder.toString();
    }

    private static String safeString(Object value) {
        return value == null ? "" : String.valueOf(value);
    }

    private static void diag(String message) {
        if (diagnostics.size() >= MAX_DIAGNOSTICS) {
            return;
        }
        diagnostics.add(message == null ? "" : message);
    }

    private static String typeName(Object value) {
        return value == null ? "null" : value.getClass().getName();
    }

    public static final class ComponentDescriptor {
        private final String container;
        private final String type;
        private final String registry;
        private final String context;
        private final String name;
        private final String mapping;
        private final String detail;
        private String registryOwnerIdentity = "";
        private String componentIdentity = "";
        private boolean noCodeSource;
        private boolean strong;

        private ComponentDescriptor(String container, String type, String registry, String context, String name, String mapping, String detail) {
            this.container = container;
            this.type = type;
            this.registry = registry;
            this.context = context;
            this.name = name;
            this.mapping = mapping;
            this.detail = detail;
        }

        ComponentDescriptor withIdentities(Object owner, Object component) {
            this.registryOwnerIdentity = owner == null ? "" : objectId(owner);
            this.componentIdentity = component == null ? "" : objectId(component);
            return this;
        }

        public String getContainer() {
            return container;
        }

        public String getType() {
            return type;
        }

        public String getRegistry() {
            return registry;
        }

        public String getContext() {
            return context;
        }

        public String getName() {
            return name;
        }

        public String getMapping() {
            return mapping;
        }

        public String getDetail() {
            return detail;
        }

        public String getRegistryOwnerIdentity() {
            return registryOwnerIdentity;
        }

        public String getComponentIdentity() {
            return componentIdentity;
        }

        public boolean isNoCodeSource() {
            return noCodeSource;
        }

        public boolean isStrong() {
            return strong;
        }

        public String describe() {
            StringBuilder builder = new StringBuilder();
            builder.append(container).append(" ").append(type)
                    .append(" registered in ").append(registry);
            if (context != null && context.length() > 0) {
                builder.append(", context=").append(context);
            }
            if (name != null && name.length() > 0) {
                builder.append(", name=").append(name);
            }
            if (mapping != null && mapping.length() > 0) {
                builder.append(", mapping=").append(mapping);
            }
            if (detail != null && detail.length() > 0) {
                builder.append(", detail=").append(detail);
            }
            return builder.toString();
        }

        private String key() {
            return type + "|" + registry + "|" + context + "|" + name + "|" + mapping;
        }

        private boolean isSameRuntimeEndpoint(ComponentDescriptor other) {
            if (other == null || !"WebSocket".equals(type) || !"WebSocket".equals(other.type)) {
                return false;
            }
            return safeKey(container).equals(safeKey(other.container))
                    && safeKey(registry).equals(safeKey(other.registry))
                    && safeKey(name).equals(safeKey(other.name))
                    && safeKey(mapping).equals(safeKey(other.mapping));
        }

        private boolean hasPreferredContextOver(ComponentDescriptor other) {
            return contextRank(context) > contextRank(other == null ? null : other.context);
        }

        private int contextRank(String value) {
            if (value == null) {
                return 0;
            }
            if (value.indexOf("TomcatEmbeddedContext") >= 0 || value.indexOf("StandardContext") >= 0) {
                return 3;
            }
            if (value.indexOf("StandardHost") >= 0 || value.indexOf("StandardEngine") >= 0) {
                return 2;
            }
            if (value.indexOf("StandardWrapper") >= 0) {
                return 1;
            }
            return 0;
        }

        private String safeKey(String value) {
            return value == null ? "" : value;
        }
    }
}
