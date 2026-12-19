package com.rynez.javashellradar.detector.bytecode;

import com.rynez.javashellradar.detector.score.RiskScore;

import java.util.regex.Pattern;

public final class BytecodeRules {
    private static final int CONTEXT = 10;
    private static final int SIGNAL = 15;

    public static final MethodRule[] METHOD_RULES = new MethodRule[]{
            new MethodRule("defineClass", "defineClass", "java\\.lang\\.ClassLoader|.*ClassLoader", "defineClass|defineClass0", RiskScore.HIGH),
            new MethodRule("defineAnonymousClass", "defineClass", "sun\\.misc\\.Unsafe|jdk\\.internal\\.misc\\.Unsafe", "defineAnonymousClass|defineClass|defineClass0", RiskScore.HIGH),
            new MethodRule("bcelClassLoader", "bcel", "com\\.sun\\.org\\.apache\\.bcel\\.internal\\.util\\.ClassLoader", "<init>|loadClass", RiskScore.HIGH),
            new MethodRule("URLClassLoader", "ClassLoader", "java\\.net\\.URLClassLoader", "<init>|loadClass", SIGNAL),
            new MethodRule("source.tomcat.input", "source", "org\\.apache\\.catalina\\.connector\\.Request", "getParameter|getParameterMap|getParameterValues|getAttribute", CONTEXT),
            new MethodRule("method.command.exec", "command", "java\\.lang\\.ProcessBuilder|java\\.lang\\.Runtime|java\\.lang\\.ProcessImpl|java\\.lang\\.UnixProcess|java\\.lang\\.Process", "<init>|start|exec|forkAndExec|getInputStream", RiskScore.MEDIUM),
            new MethodRule("method.system.load", "load", "java\\.lang\\.Runtime|java\\.lang\\.System|java\\.lang\\.ClassLoader", "load|load0|loadLibrary|loadLibrary0|loadLibraryWithClassLoader|loadLibraryWithPath", SIGNAL),
            new MethodRule("method.shutdownHook", "shutdownHook", "java\\.lang\\.Runtime|java\\.lang\\.Shutdown|java\\.lang\\.ApplicationShutdownHooks", "addShutdownHook|add", RiskScore.LOW),
            new MethodRule("method.script", "script", "javax\\.script\\..*|jdk\\.nashorn\\..*|com\\.sun\\.script\\.javascript\\.RhinoScriptEngine|javax\\.el\\.ELProcessor", "<init>|getEngineBy.*|eval.*|installClass|loadClass|findClass", RiskScore.MEDIUM),
            new MethodRule("method.decode.encode", "xml", "java\\.beans\\.XMLDecoder", "<init>|readObject", SIGNAL),
            new MethodRule("method.servlet", "tomcat.api", "org\\.apache\\.catalina\\.core\\.StandardContext|org\\.apache\\.catalina\\.Context", "addServletMapping|addServletMappingDecoded", RiskScore.HIGH),
            new MethodRule("method.filter", "tomcat.api", "org\\.apache\\.catalina\\.core\\.StandardContext|org\\.apache\\.catalina\\.Context", "addFilter|addFilterDef|addFilterMap|addFilterMapBefore|filterStart", RiskScore.HIGH),
            new MethodRule("method.addListener", "tomcat.api", "org\\.apache\\.catalina\\.core\\.StandardContext|org\\.apache\\.catalina\\.Context", "addApplicationEventListener|addWrapperListener|addApplicationListener|addNotificationListener", RiskScore.HIGH),
            new MethodRule("method.addValve", "tomcat.api", "org\\.apache\\.catalina\\.Pipeline|org\\.apache\\.catalina\\.core\\.StandardPipeline", "addValve", RiskScore.HIGH),
            new MethodRule("method.tongweb.servlet", "tongweb.api", "com\\.tongweb\\..*(StandardContext|Context)", "addServletMapping|addServletMappingDecoded|addChild", RiskScore.HIGH),
            new MethodRule("method.tongweb.filter", "tongweb.api", "com\\.tongweb\\..*(StandardContext|Context)", "addFilter|addFilterDef|addFilterMap|addFilterMapBefore|filterStart|findFilterDef|findFilterMaps", RiskScore.HIGH),
            new MethodRule("method.tongweb.listener", "tongweb.api", "com\\.tongweb\\..*(StandardContext|Context)", "addApplicationEventListener|addWrapperListener|addApplicationListener|addNotificationListener|setApplicationEventListeners", RiskScore.HIGH),
            new MethodRule("method.tongweb.valve", "tongweb.api", "com\\.tongweb\\..*(Pipeline|StandardPipeline)", "addValve", RiskScore.HIGH),
            new MethodRule("method.weblogic.filter", "weblogic.api", "weblogic\\.servlet\\.internal\\.(WebAppServletContext|FilterManager)", "getFilterManager|registerFilter|getServletMapping", SIGNAL),
            new MethodRule("method.weblogic.servlet", "weblogic.api", "weblogic\\.servlet\\.internal\\.(ServletStubImpl|URLMatchHelper)|weblogic\\.servlet\\.utils\\.URLMapping", "<init>|put|get", SIGNAL),
            new MethodRule("method.weblogic.listener", "weblogic.api", "weblogic\\.servlet\\.internal\\..*(EventsManager|WebAppServletContext)", "registerEventListener|getEventsManager", SIGNAL),
            new MethodRule("method.netty.pipeline", "netty.api", "io\\.netty\\.channel\\.ChannelPipeline|io\\.netty\\.channel\\.Channel", "addBefore|addAfter|addFirst|addLast|pipeline", SIGNAL),
            new MethodRule("source.netty.http", "source", "io\\.netty\\.handler\\.codec\\.http\\..*|io\\.netty\\.buffer\\.ByteBuf|io\\.netty\\.channel\\.ChannelHandlerContext", "uri|headers|get|content|toString|writeAndFlush|fireChannelRead|channel", CONTEXT),
            new MethodRule("source.webflux.http", "source", "org\\.springframework\\.web\\.server\\.ServerWebExchange|org\\.springframework\\.http\\.server\\.reactive\\.ServerHttpRequest|org\\.springframework\\.http\\.server\\.reactive\\.ServerHttpResponse|org\\.springframework\\.http\\.HttpHeaders", "getRequest|getResponse|getHeaders|getBody|getFirst|getContentType|getLocalAddress|writeWith|bufferFactory", CONTEXT),
            new MethodRule("method.reactor.tcp", "tunnel", "reactor\\.netty\\.tcp\\.TcpClient|reactor\\.netty\\.Connection|reactor\\.netty\\.NettyOutbound|reactor\\.netty\\.NettyInbound", "create|host|port|option|connect|handle|doOnConnected|doOnDisconnected|outbound|inbound|receive|sendByteArray", SIGNAL),
            new MethodRule("method.reactive.sink", "reactive", "reactor\\.core\\.publisher\\.Sinks\\$Many|reactor\\.core\\.publisher\\.Sinks|reactor\\.core\\.publisher\\.Flux|reactor\\.core\\.publisher\\.Mono", "many|unicast|onBackpressureBuffer|tryEmitNext|asFlux|flatMap|subscribe", CONTEXT),
            new MethodRule("MethodUtil.invoke", "invoke", "sun\\.reflect\\.misc\\.MethodUtil", "invoke", SIGNAL),
            new MethodRule("method.MethodAccessor", "invoke", "jdk\\.internal\\.reflect\\..*|sun\\.reflect\\..*", "invoke|getConstructorAccessor|getMethodAccessor|getReflectionFactory|getReplaceResolveForSerialization|newConstructor.*|newField.*|newMethod.*", SIGNAL),
            new MethodRule("method.reflection.invoke", "invoke", "java\\.lang\\.reflect\\.Method", "invoke", RiskScore.LOW),
            new MethodRule("method.reflection.instance", "instance", "java\\.lang\\.reflect\\.Constructor|java\\.lang\\.Class", "newInstance", RiskScore.LOW),
            new MethodRule("method.unsafe", "agent", "sun\\.misc\\.Unsafe|jdk\\.internal\\.misc\\.Unsafe", "allocateMemory|allocateInstance", SIGNAL),
            new MethodRule("method.InstrumentationImpl", "agent", "sun\\.instrument\\.InstrumentationImpl", "<init>|redefineClasses.*|.*Transformer|retransformClasses.*|setNative.*|getAllLoadedClasses.*|getInitiatedClasses.*|appendTo.+|addTransformer|findTransformerManager|loadClassAnd.*", RiskScore.HIGH),
            new MethodRule("method.selfattach", "agent", "com\\.sun\\.tools\\.attach\\.VirtualMachine", "attach|loadAgent", RiskScore.HIGH),
            new MethodRule("method.deserialize", "deserialize", "com\\.sun\\.org\\.apache\\.xalan\\.internal\\.xsltc\\.trax\\.TemplatesImpl|com\\.sun\\.rowset\\.JdbcRowSetImpl", "<init>|newTransformer|readObject|defineTransletClasses|writeObject|setDataSourceName|setAutoCommit", SIGNAL),
            new MethodRule("reflection-weblogic", "weblogic.api", "weblogic\\.work\\.ExecuteThread", "getCurrentWork|getServletClassLoader", SIGNAL),
            new MethodRule("tomcat.jni", "tomcat.jni", "org\\.apache\\.tomcat\\.jni\\.Proc", "alloc|fork|create|kill", SIGNAL),
            new MethodRule("jsp.jspWrapper", "jsp.api", "org\\.apache\\.jasper\\.compiler\\.JspRuntimeContext", "addWrapper|removeWrapper", SIGNAL),
            new MethodRule("jsp.tunnel", "tunnel", "java\\.nio\\.channels\\.(SocketChannel|AsynchronousSocketChannel)", "open|connect|socket|read|write", SIGNAL)
    };

    public static final FieldRule[] FIELD_RULES = new FieldRule[]{
            new FieldRule("field.evil.tomcat", "tomcat.field", "org\\.apache\\.catalina\\.core\\.StandardContext|org\\.apache\\.catalina\\.core\\.ApplicationContext|org\\.apache\\.catalina\\..*StandardContext|org\\.apache\\.catalina\\.util\\.LifecycleBase|org\\.apache\\.catalina\\.core\\.ContainerBase|org\\.apache\\.catalina\\.mapper\\.MappingData|org\\.apache\\.tomcat\\.util\\.http\\.mapper\\.MappingData|org\\.apache\\.catalina\\..*Wrapper|org\\.apache\\.catalina\\.connector\\..*|org\\.apache\\.coyote\\..*|org\\.apache\\.catalina\\.core\\.ApplicationDispatcher|org\\.apache\\.catalina\\.core\\.ApplicationFilterChain", "context|filterConfigs|state|listeners|wrapper|instance|protocolHandler|httpUpgradeProtocols|WRAP_SAME_OBJECT|lastServicedRequest|lastServicedResponse", SIGNAL),
            new FieldRule("field.tongweb", "tongweb.field", "com\\.tongweb\\..*", "filterConfigs|filterMaps|ApplicationFilterChain|StandardContextValve", SIGNAL),
            new FieldRule("field.evil.thread", "thread.field", ".*java\\.lang\\.Thread.*", ".*ClassLoader", SIGNAL),
            new FieldRule("field.evil.servlet", "servlet.field", "(javax|jakarta)\\.servlet\\.ServletContext|(javax|jakarta)\\.servlet\\.http\\.HttpServletRequest|(javax|jakarta)\\.servlet\\.Servlet|org\\.apache\\.jasper\\.servlet\\.JspServlet", "context|request|rctxt|config", SIGNAL),
            new FieldRule("field.evil.jsp", "jsp.field", "org\\.apache\\.jasper\\.compiler\\.JspRuntimeContext|org\\.apache\\.jasper\\.servlet\\.JspServletWrapper", "jsps|ctxt", SIGNAL),
            new FieldRule("field.unsafe", "unsafe", "sun\\.misc\\.Unsafe|jdk\\.internal\\.misc\\.Unsafe", "theUnsafe", SIGNAL),
            new FieldRule("field.attach.self", "attach", ".*VirtualMachine", "ALLOW_ATTACH_SELF", SIGNAL),
            new FieldRule("field.deserialize", "deserialize", "com\\.sun\\.org\\.apache\\.xalan\\.internal\\.xsltc\\.trax\\.TemplatesImpl", "_name|_bytecodes|_class|_outputProperties|_tfactory|_sdom|_uriResolver|_auxClasses", SIGNAL),
            new FieldRule("field.spring.mappings", "spring", ".*", "mappingRegistry|handlerMethod|adaptedInterceptors", SIGNAL),
            new FieldRule("field.weblogic", "weblogic", "weblogic\\.work\\.ExecuteThread|weblogic\\.servlet\\.internal\\..*", "workEntry|classLoader|cachedClasses|connectionHandler|filterManager|filterPatternList|servletMapping|eventsManager|requestListeners", SIGNAL),
            new FieldRule("field.jetty", "jetty", ".*", "_filterPathMappings|_servletHandler", SIGNAL),
            new FieldRule("field.netty", "netty", "io\\.netty\\..*|reactor\\.netty\\..*|.*Netty.*|.*Channel.*|.*Handler.*", "pipeline|handlerClass|doOnChannelInit|requestBody", SIGNAL),
            new FieldRule("field.WebSphere", "WebSphere", ".*", "currentThreadsIExtendedRequest|wsThreadLocals", SIGNAL),
            new FieldRule("raspSpy", "raspSpy", "com\\.qt\\.rasp\\.agent[0-9]\\.AgentBootstrap|.*", "spyInstance|NOP_SPY|raspClassLoader", SIGNAL)
    };

    private BytecodeRules() {
    }

    public static final class MethodRule {
        private final String id;
        private final String tag;
        private final Pattern ownerPattern;
        private final Pattern methodPattern;
        private final int score;

        public MethodRule(String id, String tag, String ownerRegex, String methodRegex, int score) {
            this.id = id;
            this.tag = tag;
            this.ownerPattern = Pattern.compile(ownerRegex);
            this.methodPattern = Pattern.compile(methodRegex);
            this.score = score;
        }

        public boolean matches(String owner, String method) {
            return owner != null && method != null && ownerPattern.matcher(owner).matches() && methodPattern.matcher(method).matches();
        }

        public String getId() {
            return id;
        }

        public String getTag() {
            return tag;
        }

        public int getScore() {
            return score;
        }
    }

    public static final class FieldRule {
        private final String id;
        private final String tag;
        private final Pattern ownerPattern;
        private final Pattern fieldPattern;
        private final int score;

        public FieldRule(String id, String tag, String ownerRegex, String fieldRegex, int score) {
            this.id = id;
            this.tag = tag;
            this.ownerPattern = Pattern.compile(ownerRegex);
            this.fieldPattern = Pattern.compile(fieldRegex);
            this.score = score;
        }

        public boolean matches(String owner, String field) {
            return owner != null && field != null && ownerPattern.matcher(owner).matches() && fieldPattern.matcher(field).matches();
        }

        public String getId() {
            return id;
        }

        public String getTag() {
            return tag;
        }

        public int getScore() {
            return score;
        }
    }
}
