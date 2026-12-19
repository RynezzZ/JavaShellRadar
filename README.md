# JavaShellRadar

简体中文 | [English](README.en.md)

JavaShellRadar 是一个独立、纯只读的 JVM 运行时内存马扫描工具。无需预先部署 Agent，也不依赖 Arthas，单 JAR Attach 到目标 Java 进程即可分析已加载类、运行态字节码与磁盘文件的一致性，输出便于应急排查和人工复核的取证报告。

工具全程只读，不会卸载类、修改字节码、移除容器组件或改变目标进程运行状态。

## 检测流程与能力概览

JavaShellRadar 的核心扫描基于 JVM 已加载类与字节码特征，**不局限于特定 Web 容器或框架版本**——即使面对未适配的小众容器、自研框架或普通 Java 进程，依然可以通过通用扫描链检出无文件内存马与字节码篡改。

一次完整扫描大致分为四个阶段：

1. **Agent 与 Transformer 盘点**  
   遍历全 JVM 的 `Instrumentation` 与已注册 `ClassFileTransformer`，识别外部 Agent 注册的转换器；同时通过内置 JVMTI 只读探针直接核验常见请求分发宿主类的运行态字节码，尽量避免触发 `retransformClasses`。
2. **运行时挂载关联（可选增强）**  
   在不触发组件懒加载的前提下，读取常见容器与框架（如 Tomcat/TongWeb、Jetty、Undertow、Spring MVC/WebFlux、Netty、Struts2 以及 WebLogic、BES、GlassFish、Resin、Apusic、WebSphere 等）的实时注册表，用来补抓无标准接口/注解的动态挂载，并在报告中关联具体生效路径。遇到未覆盖的容器或版本变化时会自动跳过，不影响主扫描流程。
3. **全量类初筛与字节码分析**  
   扫描全部已加载类，结合无 `CodeSource`、异常 `ClassLoader`、类名/注解/继承形态筛选高危候选，对字节码执行命令执行、动态加载、脚本引擎、内存代理/隧道及混淆伪装等规则检测，并与本地磁盘归档（支持普通 JAR、Spring Boot 3.2+ 嵌套归档及 Multi-Release JAR）做语义级比对。
4. **分级输出与取证留档**  
   将结果拆分为“内存威胁与活动运行时入口”和“磁盘一致的应用风险”两类，减少业务自带高危功能带来的误报干扰，并按需留存 `.class` 字节码与反编译源码。

### Agent 注入检测与合法 APM 共存

| 场景 | 检测说明 |
| --- | --- |
| **Mode A（常驻恶意 `ClassFileTransformer`）** | 盘点全 JVM 已注册的 Transformer（含其他 Agent）；对受保护宿主类走 JVMTI 只读核验，不二次触发目标回调，并自动追扫 Hook 引用的外部辅助类。 |
| **Mode B（改完后注销恶意 Transformer）** | 直接从运行态 JVMTI 字节码检出宿主类篡改，避免在捕获阶段将内存 Hook 复原而导致漏报或破坏现场。 |
| **Mode C（`redefineClasses` 修改字节码）** | 通过运行态与磁盘字节码差异及高危调用特征检出。 |
| **Mode D（磁盘 JAR 投毒）** | 独立核验磁盘归档内对应类的字节码；若本地 JAR 已被篡改，在主报告中置顶告警并提示离线替换完整包。 |
| **合法 APM / RASP 共存** | 对 SkyWalking、OpenTelemetry、Pinpoint、OpenRASP、JRASP、JaCoCo、Datadog、Elastic、NewRelic 等常见 Agent 校验磁盘落盘，合法插桩单独归入 Agent 审计区，主报告零误报；内存伪造同名包仍会被检出。 |

内置预编译 JVMTI 探针支持 `windows-x86_64`、`linux-x86_64`、`linux-aarch64`（GLIBC 2.17+）。在暂未提供原生探针的平台（如 macOS）上会自动回退为 `retransformClasses`，并在报告中标明降级状态及 Mode B 边界。

## 构建

主模块（`detector-core`、`agent`、`cli`）编译目标为 Java 6 字节码，测试代码为 Java 8，建议使用 **JDK 8** 构建：

```bash
mvn clean package
```

本地已有依赖缓存时可离线构建：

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

在 `jps` 可用环境下也可交互选择目标进程：

```bash
java -jar cli/target/javashellradar.jar
```

### 常用参数

```text
-p, --pid <pid>                 目标 JVM 进程 ID
-c, --class <pattern>           仅扫描指定类名或通配符模式
--threshold <score>             进入报告的最低分（默认 30）
--bytecode-threshold <score>    进入字节码分析的外观分阈值（默认 10）
--bytecode-batch-size <count>   每批字节码捕获的类数量（默认 64）
--class-budget-ms <ms>          单类软耗时预算，单位毫秒（默认 50）
--payload-sweep <priority|all>  载荷常量扫描范围（默认 priority）
--scan-mode <standard|deep>     扫描模式（默认 standard）
--deep                          --scan-mode deep 的简写
--deep-confirm-threshold <n>    Deep 候选数超过该阈值时请求确认（默认 512，0 禁用）
--deep-force                    跳过 Deep 候选数交互确认
--no-agent-walk                 跳过全 JVM 实例遍历（适用于超大堆场景）
--fail-on-finding               检出主报告威胁或被篡改宿主类时以退出码 2 退出
--attach-timeout-sec <sec>      Attach 握手超时秒数（默认 300，0 禁用）
--scan-timeout-sec <sec>        全局扫描超时秒数（默认 300，0 禁用）
--json <true|false>             是否输出 result.json（默认 true）
--incremental                   基于 cache.json 标记 new/known 状态（实验性）
```

### 扫描模式

- `standard`（默认）：优先覆盖受保护的 Agent 宿主类、无磁盘运行时组件、常见高危接口形态及外观分超阈值类，适合日常快速排查。
- `deep`：扩大磁盘预筛与异常 ClassLoader 类的字节码检查范围，适合应急深入排查；候选数超过 `--deep-confirm-threshold` 时会暂停确认（自动化执行可传 `--deep-force`）。

## 输出产物

每次扫描在 JAR 同级 `.javashellradar/runs/` 下生成独立目录：

```text
.javashellradar/runs/<timestamp>_pid<pid>_<process>_<id>/
├── result.md                   # 扫描摘要 + Agent 审计 + 主报告/应用风险双表 + 详情
├── result.txt                  # 终端安全纯文本报告（已转义控制字符）
├── result.json                 # 结构化 JSON 报告（protocolVersion: 2）
├── scan-status.properties      # 扫描终态与统计计数
├── progress.log                # 实时进度日志
├── class/                      # 捕获的 .class 字节码
├── java/                       # 反编译源码（UTF-8）
└── logs/
    ├── javashellradar.log
    ├── allLoadedClasses.txt
    ├── registeredTransformers.txt
    ├── runtimeComponents.txt
    ├── runtimeDiscovery.txt
    └── bytecodeCapture.log
```

## 使用边界

- **纯只读取证**：仅负责发现与留证，不做内存马卸载或业务热修复。
- **仅覆盖已加载类**：尚未被编译加载进 JVM 的磁盘 JSP 或未加载类不在本次运行态扫描范围内。
- **平台降级边界**：在无内置原生 JVMTI 库的平台上会退回 `retransformClasses`，此时 Mode B 一次性 Hook 在捕获阶段可能被 JVM 复原；具体模式以报告中的 `bytecodeCaptureMethod` 字段为准。
- **Attach 权限要求**：遵循标准 JVM Attach 机制，需使用目标 JVM 同用户、同架构及兼容版本的 JDK 运行。

## 致谢

项目使用 ASM 进行字节码分析、CFR 进行反编译，并在 JVM Attach 与运行时定位思路上参考了 Arthas 与 copagent 的实践经验。
