# JavaShellRadar

简体中文 | [English](README.md)

JavaShellRadar 是一个独立的 JVM 运行时扫描工具，用于发现 Java 内存马、恶意请求链路 Hook 和高风险 Web 入口。它会 Attach 到正在运行的 JVM，将已加载类与容器中的实时注册关系关联起来，对筛选后的类进行字节码检查和 CodeSource 一致性验证，并输出适合事件响应和人工研判的完整证据。

JavaShellRadar 只进行扫描，不会卸载类、删除组件或修改容器状态。

## 主要能力

- Attach 到运行中的 JVM 并检查已经加载的类。
- 在运行时结构允许安全访问时，读取 Filter、Servlet、Listener、Valve、WebSocket、Spring MVC/WebFlux、Jetty、Undertow、WebLogic、Netty 和 Reactor Netty 等组件注册关系。
- 综合类结构、注解、ClassLoader、CodeSource、运行时注册、字节码行为、载荷常量以及关键请求链路完整性，不依赖单一特征下结论。
- 将捕获的内存字节码与对应磁盘文件进行一致性验证，区分内存威胁和磁盘一致的应用风险。
- 提供适合日常生产扫描的快速 `standard` 模式，以及需要主动启用、覆盖范围更广的 `deep` 模式。
- 使用 Attach 超时、全局扫描超时、单任务锁、分批 Retransform、中断检查和终态文件保护生产环境稳定性。
- 输出 Markdown、文本和 JSON 报告，同时保留 Class 文件、反编译源码、运行时组件清单和诊断信息。

## 检测流程

一个类从扫描开始到进入报告，主要会经过以下阶段：

1. **Attach 与任务隔离**——CLI 为本次扫描创建独立输出目录并加载 Agent。
2. **运行时发现**——JavaShellRadar 枚举 JVM 已加载类，并先判断当前实际存在的容器或框架，启动相关的运行时扫描阶段。
3. **类的初步判断**——对每个符合条件的类检查继承关系、接口、注解、类名与包名特征、ClassLoader、CodeSource、运行时角色等低成本信号。
4. **候选规划**——`standard` 模式根据初步判断阶段的结果选择需要捕获字节码的类；`deep` 模式还会关注入口、重要框架类、缺失或发生变化的 CodeSource、异常应用 ClassLoader。
5. **受控字节码捕获**——候选类按限定批次执行 Retransform。
6. **字节码与载荷分析**——检查危险调用链、命令或脚本执行、动态类定义、反射、请求对象访问、代理与隧道行为、反序列化、内嵌 Class 载荷、加密与编码阶段，以及关键请求链路是否被 Agent 修改。
7. **CodeSource 验证与证据组合**——如果类具有可用的磁盘来源，会将内存中的表示与对应文件进行比较，然后综合运行时注册、字节码行为、载荷证据和磁盘一致性。
8. **分类与报告**——结果会包含行为分、内存风险判断、发现分类，以及在特征足够稳定时给出的类型画像。
9. **结束与清理**

单独的接口、注解、类名或 CodeSource 结果都不应被视为恶意结论，报告来自多维证据组合。

## 支持的运行环境

当前可以恢复以下运行时注册关系：

| 环境 | 运行时入口与关联 |
| --- | --- |
| Apache Tomcat | Filter、Servlet、Listener、Valve、JSR 356 WebSocket Endpoint、HTTP UpgradeProtocol |
| TongWeb | 支持的 TongWeb 包结构下与 Tomcat 兼容的 Filter、Servlet、Listener、Valve、WebSocket、应用 Context 和映射关系 |
| Eclipse Jetty | Filter、Servlet、Listener、JSR 356 WebSocket Endpoint、`HttpConfiguration.Customizer` |
| Undertow | Filter、Servlet、Listener |
| WebLogic | Filter、Servlet、Listener |
| Spring MVC | HandlerInterceptor、Controller/HandlerMethod、HandlerMap、RequestHandler 和 Spring WebSocket |
| Spring WebFlux | WebFilter、WebHandler、Controller/HandlerMethod、HandlerMap 和 Servlet Adapter 链路 |
| Netty / Reactor Netty | Handler、Reactor Netty PipelineConfigurer |

## 支持的入口和行为类型

JavaShellRadar 当前能够识别或优先检查以下入口类型和恶意行为：

- `javax.servlet` 与 `jakarta.servlet` Filter、Servlet、FilterChain、请求/Context Listener，以及 JSP 编译类。
- Tomcat 和 TongWeb Valve，以及被代理对象包装的容器组件。
- Spring MVC Controller、REST Mapping、HandlerInterceptor、HandlerAdapter、HttpRequestHandler、HandlerMapping 和 Spring WebSocket Handler。
- Spring WebFlux WebFilter、WebHandler、HandlerFunction、注解 HandlerMethod，以及 Reactor Netty 转发链路。
- JSR 356 `Endpoint`、`@ServerEndpoint`、MessageHandler 和已注册的 WebSocket Endpoint。
- Netty ChannelHandler、Inbound/Outbound Handler、Pipeline Hook 和 Reactor Netty PipelineConfigurer。
- Jetty Handler、`HttpConfiguration.Customizer`，以及 Undertow HttpHandler。
- Struts2 Action 与 Convention 注解入口。
- Apache Dubbo 和 Alibaba Dubbo Filter、服务注解及 ExporterListener 入口。
- Resin 请求链路 Hook 目标、WebSocket Listener，以及 Grizzly FilterChain 类型的类结构与字节码检测。
- 命令执行 Shell、加密动态加载 Shell、内嵌 Java Class 载荷、Agent 型 Hook 与注入器、通用动态类加载器、反序列化链路、脚本执行和 Socket/代理隧道。
- 在证据充分时，对 Godzilla、Behinder、AntSword、NeoreGeorg、suo5 Servlet/WebFlux/WebSocket 隧道、WebSocket 命令 Shell、JSP 载荷注入器及其辅助加载器进行行为画像。

以上列表表示检测覆盖范围，并不意味着所有产品版本都能提供完全一致的运行时元数据。

## 构建

JavaShellRadar 使用 Maven 构建，并以 Java 6 字节码为目标，以便兼容更广泛的应急响应环境。推荐使用 JDK 8 构建。

```bash
cd JavaShellRadar
mvn package
```

依赖已经缓存的离线开发环境可以使用：

```bash
mvn -o package
```

可执行 Jar 生成在：

```text
JavaShellRadar/cli/target/javashellradar.jar
```

## 使用方法

根据 PID 扫描目标 JVM：

```bash
java -jar JavaShellRadar/cli/target/javashellradar.jar -p <pid>
```

常用参数：

```text
-p, --pid <pid>                 目标 JVM 进程 ID
-c, --class <regex>             仅扫描匹配正则的类
--threshold <score>             进入报告的最低分，默认 30
--bytecode-threshold <score>    进入字节码检测的外观分阈值，默认 10
--class-budget-ms <ms>          单类软时间预算，默认 50
--payload-sweep <priority|all>  载荷常量扫描模式，默认 priority
--bytecode-batch-size <count>   每批捕获字节码的类数量，默认 64
--attach-timeout-sec <seconds>  Attach 握手超时，默认 300；0 表示禁用
--scan-timeout-sec <seconds>    完整扫描超时，默认 300；0 表示禁用
--scan-mode <standard|deep>     字节码候选策略，默认 standard
--deep                          --scan-mode deep 的简写
--deep-confirm-threshold <n>    Deep 候选超过该数量时询问，默认 512
--deep-force                    跳过 Deep 候选数量确认
--json <true|false>             是否写入 result.json，默认 true
--incremental                   实验性的本地缓存状态标记
```

## 扫描模式

`standard` 是日常生产扫描的默认模式。它根据类的初步特征和运行时关系控制字节码捕获范围，使扫描耗时更加稳定、可预测。

`deep` 会扩大候选范围，进一步检查受保护的框架请求链路、高价值运行时组件、缺失或变化的 CodeSource、异常应用 ClassLoader 和包含高风险行为的磁盘字节码。对于数量较多的 Controller 或 Servlet，会优先使用磁盘字节码预筛选，减少对普通业务类的不必要 Retransform。

如果 Deep 模式计划捕获的类数量超过 `--deep-confirm-threshold`，交互式 CLI 会询问是否继续。非交互执行会安全拒绝过大的扫描，除非使用 `--deep-force` 或显式提高阈值。该阈值只是确认边界，不会截断扫描结果。

## 输出内容

每次扫描都会写入独立目录：

```text
.javashellradar/runs/<timestamp>_pid<pid>_<class-filter>_<random>/
```

常见文件包括：

- `result.md`、`result.txt` 和 `result.json` 扫描结果。
- 捕获的 `.class` 文件和反编译 Java 源码。
- 运行时组件与 Transformer 清单。
- 字节码捕获和 CodeSource 诊断信息。
- `scan-status.properties`，记录 `completed`、`failed`、`timed_out`、`cancelled`、`busy`，以及临时的 `confirmation_required` 状态。
- `cache.json` 扫描指纹缓存；跨扫描任务的增量状态标记目前仍属于实验能力。

Markdown 报告会将内存威胁和活动运行时入口，与磁盘一致的应用风险分开展示。行为严重程度和内存风险置信度相互独立，避免把危险但确实来自磁盘的业务功能与无文件内存马等同呈现。

## 局限性

- JavaShellRadar 检查目标 JVM 中已经加载的类，不能替代文件系统 WebShell 扫描。从未被请求或编译的 JSP 可能尚未形成已加载类，因此不会出现在结果中。
- 运行时注册恢复属于尽力而为，可能受到容器版本、厂商补丁、模块访问限制和应用拓扑影响。
- 如果攻击者通过可 Retransform 的 Transformer 修改已加载类，并在扫描前注销该 Transformer，JavaShellRadar 后续为捕获字节码而触发 Retransform 时，可能只能取得修改前的基线字节码，同时将目标方法体恢复到基线。这会导致修改证据丢失并改变当前运行状态；该现象已在 JDK 8、11、17 和 25 上复现。
- JavaShellRadar 输出证据和分析材料，隔离、清除和应用修复仍需由操作人员完成。

## 致谢

JavaShellRadar 借鉴了 Arthas、copagent 的部分思路和代码路径，以及 RASP 运行时分析的实践经验。项目使用 ASM 进行字节码分析，并使用 CFR 完成反编译。
