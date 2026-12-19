# JavaShellRadar

简体中文 | [English](README.md)

JavaShellRadar 是一个独立、纯只读的 JVM 运行时内存马扫描工具。无需预先部署 Agent，也不依赖 Arthas，单 JAR Attach 到目标 Java 进程即可关联容器实时注册表、全 JVM `Instrumentation` 状态、运行态字节码行为与磁盘 `CodeSource` 一致性，输出便于应急排查和人工复核的取证报告。

工具全程只读，不会卸载类、修改方法字节码、移除容器组件或变更目标进程状态。

## 能力矩阵

### 1. 容器与框架运行时发现

扫描器在不触发组件懒加载的前提下读取运行时注册表，并在 JDK 17/21+ 下通过 JNI 穿透线程任务字段（零 `--add-opens` 依赖）。

| 容器 / 框架 | 支持发现的运行时挂载点 |
| --- | --- |
| **Apache Tomcat** | `Filter`、`Servlet`、`Listener`、`Valve`、`ProxyValve`（含代理底层目标类解包）、JSR 356 `WebSocket`、Connector `UpgradeProtocol` |
| **TongWeb（东方通）** | 兼容 Tomcat / Thor / Container 包结构的 `Filter`、`Servlet`、`Listener`、`Valve`、`ProxyValve`、`WebSocket`、`UpgradeProtocol` |
| **Eclipse Jetty（9–12）** | `Server` Handler 链（含穿透 `AbstractHandler` 自定义包装字段）、`ee8`/`ee9`/`ee10`/`ee11` `Filter` / `Servlet` / `Listener`、`HttpConfiguration.Customizer`、JSR 356 及原生 `WebSocketMappings` |
| **Undertow** | 顶层 `HttpHandler` 链、原生 `WebSocketProtocolHandshakeHandler` 回调、`Deployment` 中的 `Filter` / `Servlet` / `Listener` |
| **Spring MVC** | `HandlerInterceptor`、`Controller` / `HandlerMethod`、`HandlerMapping` 映射表、Spring `WebSocketHandler` |
| **Spring WebFlux** | `WebFilter`、`WebHandler`、`WebExceptionHandler`、`HandlerFunction`、`HandlerFilterFunction`、Reactive `WebSocketHandler`、`DispatcherHandler` 映射 |
| **Netty / Reactor Netty / XXL-Job** | `ChannelPipeline` 处理器（覆盖 NIO 与 Linux Epoll）、`ChannelInitializer` / `ServerBootstrapAcceptor` 子处理器、`ChannelPipelineConfigurer` |
| **Struts2** | `Dispatcher` -> `ActionConfig` 映射（兼容传统 `xwork2` 与 Struts 7 `org.apache.struts2`） |
| **企业级 Servlet 容器** | **WebLogic**、**宝兰德 BES**、**GlassFish / Payara / 中创 InforSuite**、**Resin**、**金蝶 Apusic**、**WebSphere / OpenLiberty**（`Filter`、`Servlet`、`Listener` 及 Catalina 系 `Valve`） |
| **其他类与字节码入口** | Apache / Alibaba Dubbo `Filter`、JSP 编译类、`ClassFileTransformer` 注入器 |

### 2. Agent 型内存马与字节码完整性（Mode A / B / C / D）

对受保护的请求链路宿主类（`ApplicationFilterChain`、`StandardContextValve`、`DispatcherServlet` 以及 Jetty / Undertow / TongWeb / BES / Apusic / WebSphere 等关键分发类），默认通过内置 C99 JVMTI 只读探针（`GetBytecodes` + `GetConstantPool`）直接核验运行态字节码，**全程不触发 `retransformClasses`**。

| 场景 | 检测行为与边界 |
| --- | --- |
| **Mode A（常驻 `ClassFileTransformer`）** | 全 JVM `InstrumentationImpl` 盘点可看到其他 Agent 注册的 Transformer；JVMTI 只读核验不会二次触发攻击者 `transform()` 回调；Pass-2 自动追扫 Hook 引用的外部 POJO Helper 类。 |
| **Mode B（改完即注销 Transformer）** | 直接从运行态 JVMTI 字节码检出篡改，**不会将内存 Hook 复原为磁盘基线**（避免漏报和破坏现场证据）。 |
| **Mode C（直接 `redefineClasses`）** | 通过运行态与磁盘规范化指令比对及短路/内联高危 Sink 扫描检出。 |
| **Mode D（磁盘 JAR 投毒）** | 独立扫描磁盘归档内对应类的字节码；命中后归类为 `disk-poisoned-agent-hook` 置顶于主报告（不降级、不截断分值），并提示磁盘归档不可信、需离线替换完整包。 |
| **合法 APM / RASP 共存** | 覆盖 SkyWalking、OpenTelemetry、Pinpoint、OpenRASP、JRASP、JaCoCo、Datadog、Elastic、NewRelic、ByteBuddy 等主流 Agent。强制校验 Transformer 存在真实磁盘落盘（`DiskEntryPresence.FOUND`），合法插桩归入 Agent 审计区 `BENIGN_APM_INSTRUMENTED`，主报告零误报；内存伪造同名包仍会被检出。 |

预编译原生 JVMTI 探针覆盖 `windows-x86_64`、`linux-x86_64`、`linux-aarch64`（GLIBC 2.17+）。在暂未提供原生探针的平台（如 macOS）上会自动降级为 `retransformClasses`，并在报告中显式标记 `bytecodeCaptureMethod="retransform-fallback"` 及 Mode B 风险边界。

### 3. 反混淆、磁盘一致校验与行为画像

- **反混淆与伪装检测**（严格限定仅对无 `CodeSource` 或内存-磁盘失配类生效，避免业务误报）：`<clinit>` AES 常量解密、密集 XOR 常量还原、多 `switch` 控制流平坦化、自定义 `invokedynamic` 引导方法、控制字符/保留字/不可见混淆类名，以及伪造 `$$Lambda$` / `$Proxy` 类名（结合 `Class.isHidden()` 与 `isModifiableClass()` 区分真 JVM 隐藏 Lambda）。
- **行为与隧道检测**：命令执行（`Runtime.exec`、`ProcessBuilder`、反射 `ProcessImpl.forkAndExec`）、反射访问 `Unsafe`、动态 `defineClass`、脚本/表达式引擎、反序列化、`Suo5` / `Suo5 v2` 流式代理、`ProxyHttp` Socket 隧道、WebSocket 命令马与代理。
- **现代框架与 JDK 适配**：完整支持 Spring Boot 3.2+/4.x `jar:nested:` 嵌套归档、Multi-Release JAR（`META-INF/versions/<ver>/`）、有界归档索引缓存、ASM 语义级字节码归一化（消除 JDK 11–25+ `JvmtiClassFileReconstituter` 元数据漂移误报），以及真隐藏 Lambda / SpringCGLIB 宿主核验。
- **字节码优先画像**：优先根据字节码和规则证据判定 Godzilla、Behinder、AntSword、NeoreGeorg、Suo5/Suo5 v2、WebSocket 马/代理、JSP 载荷加载器、Agent Hook 等类型，CFR 反编译失败或强混淆场景下不退化为 `unknown`。

## 构建

主代码模块（`detector-core`、`agent`、`cli`）编译目标为 **Java 6 字节码**，测试代码为 Java 8，建议使用 **JDK 8** 构建：

```bash
mvn clean package
```

本地已有 Maven 依赖缓存时可离线构建：

```bash
mvn -o clean package
```

构建产物：

- 独立 CLI（内嵌 `agent.jar` 与三平台原生探针）：`cli/target/javashellradar.jar`
- 独立 Agent：`agent/target/agent.jar`

## 使用方法

使用与目标 JVM 主版本一致的 JDK 运行（已在 JDK 8 / 17 / 21 实测，无需 `--add-opens`）：

```bash
java -jar cli/target/javashellradar.jar -p <pid>
```

在 `jps` 可用环境下也可交互选择进程：

```bash
java -jar cli/target/javashellradar.jar
```

### 常用参数

```text
-p, --pid <pid>                 目标 JVM 进程 ID
-c, --class <pattern>           仅扫描指定类名或通配符模式
--threshold <score>             进入报告的最低分（默认 30）
--bytecode-threshold <score>    进入字节码分析的外观分阈值（默认 10）
--bytecode-batch-size <count>   每批 Retransform 捕获的类数量（默认 64）
--class-budget-ms <ms>          单类软耗时预算，单位毫秒（默认 50）
--payload-sweep <priority|all>  载荷常量扫描范围（默认 priority）
--scan-mode <standard|deep>     候选规划策略（默认 standard）
--deep                          --scan-mode deep 的简写
--deep-confirm-threshold <n>    Deep 候选数超过该阈值时请求确认（默认 512，0 表示禁用）
--deep-force                    跳过 Deep 候选数交互确认
--no-agent-walk                 跳过全 JVM InstrumentationImpl / JVMTI 堆实例遍历（适用于超大堆）
--fail-on-finding               检出主报告威胁或被篡改宿主类时以退出码 2 结束（便于 CI/巡检集成）
--attach-timeout-sec <sec>      Attach 握手超时秒数（默认 300，0 表示禁用）
--scan-timeout-sec <sec>        全局扫描超时秒数（默认 300，0 表示禁用）
--json <true|false>             是否输出 result.json（默认 true）
--incremental                   基于 cache.json 标记 new/known 状态（实验性）
```

### 扫描模式说明

- `standard`（默认）：覆盖全部受保护 `AgentHookTargets`、全部无磁盘运行时注册组件、最多 256 个磁盘注册组件、可疑无磁盘 Transformer、高危入口接口形态以及超过 `--bytecode-threshold` 的类，兼顾速度与覆盖率。
- `deep`：额外对剩余运行时组件做磁盘预筛，并纳入磁盘缺失/变更类、异常应用 ClassLoader 及含高危磁盘字节码的类；超出 `--deep-confirm-threshold` 时会暂停确认（非交互模式需传 `--deep-force`）。

## 输出产物

每次扫描在 JAR 同级 `.javashellradar/runs/` 下生成独立目录：

```text
.javashellradar/runs/<timestamp>_pid<pid>_<process>_<id>/
├── result.md                   # 扫描摘要 + Agent/Transformer 审计摘要 + 主报告/应用风险双表 + 详情
├── result.txt                  # 终端安全纯文本报告（已转义 ANSI 与控制字符）
├── result.json                 # 严格 RFC 8259 JSON（protocolVersion: 2，含 agentAudit 与分组字段）
├── scan-status.properties      # 终态（completed/failed/timed_out/cancelled/busy）与核心统计计数
├── progress.log                # UTF-8 实时进度日志
├── class/                      # 捕获的 .class 字节码（按 identityHashCode 区分 Loader）
├── java/                       # UTF-8 编码的 CFR 反编译源码
└── logs/
    ├── javashellradar.log
    ├── allLoadedClasses.txt
    ├── registeredTransformers.txt
    ├── runtimeComponents.txt
    ├── runtimeDiscovery.txt
    └── bytecodeCapture.log
```

报告按风险性质分为两张主表：
- **内存威胁与活动运行时入口（主报告）**：无文件内存马、内存-磁盘字节码失配类、Mode D 磁盘投毒宿主类（`disk-poisoned-agent-hook`）、自定义 `indy` / 伪造动态类名、高置信度 JSP WebShell 及带强恶意行为的活动运行时入口。
- **磁盘一致的应用风险与注入器**：运行态字节码与本地磁盘完全一致的高危类（如业务自带脚本/管理入口或落盘注入器），与内存马分流展示，降低人工研判干扰。

## 使用边界与限制

- **纯只读取证**：工具只负责发现与留证，隔离、卸载和业务修复由安全运维人员执行。
- **仅覆盖已加载类**：从未被访问或编译加载进 JVM 的磁盘 JSP / 类文件不会出现在结果中，不能替代静态 WebShell 扫描。
- **降级模式边界**：在无内置原生 JVMTI 库的平台上会降级为 `retransformClasses`，此时 Mode B 一次性 Hook 在捕获阶段可能被 JVM 复原；请以 `result.json` 中的 `bytecodeCaptureMethod` 字段及 `result.md` 中的审计摘要为准。
- **Attach 权限要求**：遵循标准 JVM Attach 机制，需使用目标 JVM 同用户、同架构及兼容版本的 JDK 执行。

## 致谢

项目使用 ASM 进行字节码分析、CFR 进行反编译，并在 JVM Attach 与运行时定位思路上参考了 Arthas 与 copagent 的实践经验。
