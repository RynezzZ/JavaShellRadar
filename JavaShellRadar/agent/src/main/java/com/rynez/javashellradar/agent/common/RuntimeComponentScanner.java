package com.rynez.javashellradar.agent.common;

import com.rynez.javashellradar.detector.DetectionContext;

import java.lang.reflect.Array;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.Collections;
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
    private static final List<String> diagnostics = new ArrayList<String>();

    public static Map<Class<?>, List<ComponentDescriptor>> scan() {
        return scan(null);
    }

    public static Map<Class<?>, List<ComponentDescriptor>> scan(Class[] loadedClasses) {
        diagnostics.clear();
        Map<Class<?>, List<ComponentDescriptor>> components = new LinkedHashMap<Class<?>, List<ComponentDescriptor>>();
        scanTomcat(loadedClasses, components);
        diag("runtime.component.class.count=" + components.size());
        return components;
    }

    public static List<String> diagnostics() {
        return new ArrayList<String>(diagnostics);
    }

    private static void scanTomcat(Class[] loadedClasses, Map<Class<?>, List<ComponentDescriptor>> components) {
        Set<Object> contexts = findTomcatContexts(loadedClasses);
        for (Object context : contexts) {
            String contextName = contextName(context);
            scanTomcatFilters(context, contextName, components);
            scanTomcatServlets(context, contextName, components);
            scanTomcatListeners(context, contextName, components);
            scanTomcatValves(context, contextName, components);
            scanTomcatWebSockets(context, contextName, components);
            scanTomcatUpgradeProtocols(context, contextName, components);
        }
    }

    private static Set<Object> findTomcatContexts(Class[] loadedClasses) {
        Set<Object> contexts = new LinkedHashSet<Object>();
        addContextsFromLoadedClassLoaders(loadedClasses, contexts);
        Set<Thread> threads = Thread.getAllStackTraces().keySet();
        for (Thread thread : threads) {
            if (thread == null) {
                continue;
            }
            String threadName = thread.getName();
            if (threadName != null && threadName.indexOf("ContainerBackgroundProcessor") >= 0) {
                try {
                    Object target = getFieldValue(thread, "target");
                    collectTomcatContexts(target, contexts, identitySet(), 0);
                    Object outer = getFieldValue(target, "this$0");
                    collectTomcatContexts(outer, contexts, identitySet(), 0);
                    Object childrenMap = getFieldValue(outer, "children");
                    addContextsFromChildren(childrenMap, contexts);
                } catch (Throwable ignored) {
                }
            }
            if (threadName != null && threadName.indexOf("Poller") >= 0 && threadName.indexOf("ajp") < 0) {
                try {
                    Object target = getFieldValue(thread, "target");
                    collectTomcatContexts(target, contexts, identitySet(), 0);
                    Object endpoint = getFieldValue(target, "this$0");
                    Object handler = getFieldValue(endpoint, "handler");
                    Object proto = getFieldValue(handler, "proto");
                    Object adapter = getFieldValue(proto, "adapter");
                    Object connector = getFieldValue(adapter, "connector");
                    Object service = getFieldValue(connector, "service");
                    Object engine = getFieldValue(service, "engine");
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

    private static void addContextsFromLoadedClassLoaders(Class[] loadedClasses, Set<Object> contexts) {
        if (loadedClasses == null || loadedClasses.length == 0) {
            return;
        }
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
            resources = invoke(loader, "getResources", null, null);
            diag("loader.getResources type=" + typeName(resources));
        } catch (Throwable ignored) {
            diag("loader.getResources failed=" + ignored.getClass().getName());
        }
        if (resources == null) {
            try {
                resources = getFieldValue(loader, "resources");
                diag("loader.resources field type=" + typeName(resources));
            } catch (Throwable ignored) {
                diag("loader.resources field failed=" + ignored.getClass().getName());
            }
        }
        if (resources == null) {
            diag("loader.resources empty");
            return;
        }
        collectTomcatContexts(resources, contexts, identitySet(), 0);
        Object context = null;
        try {
            context = invoke(resources, "getContext", null, null);
            diag("resources.getContext type=" + typeName(context));
        } catch (Throwable ignored) {
            diag("resources.getContext failed=" + ignored.getClass().getName());
        }
        if (context == null) {
            try {
                context = getFieldValue(resources, "context");
                diag("resources.context field type=" + typeName(context));
            } catch (Throwable ignored) {
                diag("resources.context field failed=" + ignored.getClass().getName());
            }
        }
        if (isTomcatContext(context)) {
            contexts.add(context);
            diag("context.added class=" + context.getClass().getName() + " hash=" + Integer.toHexString(System.identityHashCode(context)));
        } else {
            diag("context.not-tomcat type=" + typeName(context));
        }
    }

    private static void addContextsFromChildren(Object childrenMap, Set<Object> contexts) {
        if (childrenMap == null) {
            return;
        }
        if (isTomcatContext(childrenMap)) {
            contexts.add(childrenMap);
            return;
        }
        if (childrenMap instanceof Map) {
            Map map = (Map) childrenMap;
            for (Object child : map.values()) {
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
        if (object == null || depth > MAX_CONTEXT_GRAPH_DEPTH || visited.contains(object)) {
            return;
        }
        visited.add(object);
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
                collectTomcatContexts(value, contexts, visited, depth + 1);
            }
            return;
        }
        if (object instanceof Iterable) {
            for (Object value : (Iterable) object) {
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
                || name.startsWith("org.springframework.boot.web.embedded.tomcat.");
    }

    private static boolean isWebappClassLoader(ClassLoader loader) {
        String name = loader.getClass().getName();
        return name.indexOf("WebappClassLoader") >= 0
                || name.indexOf("ParallelWebappClassLoader") >= 0
                || name.indexOf("LaunchedURLClassLoader") >= 0;
    }

    private static boolean isTomcatContext(Object context) {
        if (context == null) {
            return false;
        }
        Class clazz = context.getClass();
        while (clazz != null && clazz != Object.class) {
            String name = clazz.getName();
            if (name.indexOf("StandardContext") >= 0
                    || name.indexOf("TomcatEmbeddedContext") >= 0
                    || "org.apache.catalina.core.ContainerBase".equals(name)) {
                return true;
            }
            Class[] interfaces = clazz.getInterfaces();
            for (int i = 0; i < interfaces.length; i++) {
                if ("org.apache.catalina.Context".equals(interfaces[i].getName())) {
                    return true;
                }
            }
            clazz = clazz.getSuperclass();
        }
        return false;
    }

    private static void scanTomcatFilters(Object context, String contextName, Map<Class<?>, List<ComponentDescriptor>> components) {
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
                    String filterName = String.valueOf(entry.getKey());
                    add(components, filter.getClass(), new ComponentDescriptor("Tomcat", "Filter", "filterConfigs/filterMaps",
                            contextName, filterName, findFilterPatterns(context, filterName), "Filter instance is registered in StandardContext"));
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
                    add(components, servletClass, new ComponentDescriptor("Tomcat", "Servlet", "children/servletMappings",
                            contextName, servletName, findServletMappings(context, servletName), "Servlet wrapper is registered in StandardContext"));
                }
                scanSpringMvcFromServlet(instance, contextName, components);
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
            Object bean = springBean(applicationContext, (String) handler);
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
                    add(components, listener.getClass(), new ComponentDescriptor("Tomcat", "Listener", registry,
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
                    add(components, listener.getClass(), new ComponentDescriptor("Tomcat", "Listener", registry,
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
        add(components, valve.getClass(), new ComponentDescriptor("Tomcat", "Valve", registry,
                contextName, valve.getClass().getName(), mapping, "Valve instance is registered in Pipeline"));
        if (Proxy.isProxyClass(valve.getClass())) {
            try {
                InvocationHandler handler = Proxy.getInvocationHandler(valve);
                if (handler != null) {
                    ComponentDescriptor descriptor = new ComponentDescriptor("Tomcat", "ProxyValve", registry,
                            contextName, handler.getClass().getName(), mapping, "JDK proxy Valve invocation handler is registered in Pipeline");
                    descriptor.strong = true;
                    add(components, handler.getClass(), descriptor);
                    addObjectField(components, handler, "proxyValve", contextName, "proxyValve-handler.proxyValve", "ProxyValve delegates to this object");
                    addObjectField(components, handler, "rawValve", contextName, "proxyValve-handler.rawValve", "ProxyValve wraps this raw Valve");
                }
            } catch (Throwable ignored) {
            }
        }
    }

    private static void addObjectField(Map<Class<?>, List<ComponentDescriptor>> components, Object owner, String fieldName, String contextName, String registry, String detail) {
        try {
            Object value = getFieldValue(owner, fieldName);
            if (value != null) {
                add(components, value.getClass(), new ComponentDescriptor("Tomcat", "ProxyValve", registry,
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
            Object engine = getFieldValue(getFieldValue(context, "parent"), "parent");
            Object service = getFieldValue(engine, "service");
            Object connectors = getFieldValue(service, "connectors");
            int length = connectors == null || !connectors.getClass().isArray() ? 0 : Array.getLength(connectors);
            for (int i = 0; i < length; i++) {
                Object connector = Array.get(connectors, i);
                Object protocolHandler = getFieldValue(connector, "protocolHandler");
                Object protocols = getFieldValue(protocolHandler, "httpUpgradeProtocols");
                if (protocols instanceof Map) {
                    for (Object entryObject : ((Map) protocols).entrySet()) {
                        Map.Entry entry = (Map.Entry) entryObject;
                        Object protocol = entry.getValue();
                        if (protocol != null) {
                            add(components, protocol.getClass(), new ComponentDescriptor("Tomcat", "UpgradeProtocol", "protocolHandler.httpUpgradeProtocols",
                                    contextName, String.valueOf(entry.getKey()), "", "HTTP upgrade protocol is registered in Connector"));
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
        }
    }

    private static Class loadWith(ClassLoader loader, String className) {
        try {
            return Class.forName(className, false, loader);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static void add(Map<Class<?>, List<ComponentDescriptor>> components, Class clazz, ComponentDescriptor descriptor) {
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

    private static Object springBean(Object applicationContext, String beanName) {
        if (applicationContext == null || beanName == null || beanName.length() == 0) {
            return null;
        }
        try {
            return invoke(applicationContext, "getBean", new Class[]{String.class}, new Object[]{beanName});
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
