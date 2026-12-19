# JavaShellRadar

[简体中文](README.zh-CN.md) | English

JavaShellRadar is a standalone, read-only JVM memory-shell scanner. Attach it to a running Java process with a single JAR — no Arthas or agent pre-installation required — to correlate live container registrations, JVM `Instrumentation` state, bytecode behavior, and on-disk `CodeSource` integrity into structured incident-response reports.

It never unloads classes, patches methods, removes filters/transformers, or mutates container state.

## What It Detects

### 1. Container & Framework Runtime Matrix

JavaShellRadar inspects live container registries (without triggering lazy component instantiation) and resolves `Thread` runnables via JNI on JDK 17/21+ with zero `--add-opens` flags.

| Container / Framework | Runtime Entries Discovered |
| --- | --- |
| **Apache Tomcat** | `Filter`, `Servlet`, `Listener`, `Valve`, `ProxyValve` (including unwrapped delegate targets), JSR 356 `WebSocket`, Connector `UpgradeProtocol` |
| **TongWeb** | Tomcat/Thor/Container-compatible `Filter`, `Servlet`, `Listener`, `Valve`, `ProxyValve`, `WebSocket`, `UpgradeProtocol` |
| **Eclipse Jetty (9–12)** | `Server` handler tree (including custom `AbstractHandler` delegate wrappers), `ee8`/`ee9`/`ee10`/`ee11` `Filter`, `Servlet`, `Listener`, `HttpConfiguration.Customizer`, JSR 356 & native `WebSocketMappings` |
| **Undertow** | `HttpHandler` chain, native `WebSocketProtocolHandshakeHandler` callbacks, `Deployment` `Filter`, `Servlet`, `Listener` |
| **Spring MVC** | `HandlerInterceptor`, `Controller` / `HandlerMethod`, `HandlerMapping` maps, Spring `WebSocketHandler` |
| **Spring WebFlux** | `WebFilter`, `WebHandler`, `WebExceptionHandler`, `HandlerFunction`, `HandlerFilterFunction`, Reactive `WebSocketHandler`, `DispatcherHandler` mappings |
| **Netty / Reactor Netty / XXL-Job** | `ChannelPipeline` handlers (NIO & Linux Epoll), `ChannelInitializer` / `ServerBootstrapAcceptor` child handlers, `ChannelPipelineConfigurer` |
| **Struts2** | `Dispatcher` -> `ActionConfig` mappings (both `xwork2` and Struts 7 `org.apache.struts2`) |
| **Enterprise Servlet Containers** | **WebLogic**, **BES**, **GlassFish / Payara / InforSuite**, **Resin**, **Apusic**, **WebSphere / OpenLiberty** (`Filter`, `Servlet`, `Listener`, and Catalina-style `Valve`) |
| **Other Class/Bytecode Entries** | Apache/Alibaba Dubbo `Filter`, JSP-generated classes, `ClassFileTransformer` injectors |

### 2. Agent Injection & Bytecode Integrity Matrix

Protected request-path classes (`ApplicationFilterChain`, `StandardContextValve`, `DispatcherServlet`, Jetty/Undertow/TongWeb/BES/Apusic/WebSphere hook targets) are audited directly from live JVM memory via a bundled C99 JVMTI probe (`GetBytecodes` + `GetConstantPool`) without calling `retransformClasses`.

| Scenario | Behavior |
| --- | --- |
| **Mode A** (resident `ClassFileTransformer`) | Full-JVM `InstrumentationImpl` walk locates third-party transformers (even in separate agents); JVMTI probe inspects tampered host without re-triggering the attacker's `transform()` callback; Pass-2 automatically captures and scans external POJO helper classes. |
| **Mode B** (one-shot transformer removed after hook) | Detected directly from live JVMTI bytecodes **without reverting the live hook** (no false negative, no evidence destruction). |
| **Mode C** (direct `redefineClasses`) | Detected via live vs. on-disk normalized instruction diff and short-circuit/inline-sink inspection. |
| **Mode D** (poisoned on-disk JAR) | On-disk class bytes are independently scanned for hooks/sinks; reported in primary findings as `disk-poisoned-agent-hook` (never demoted to disk-backed risk or score-capped) with an offline package-replacement warning. |
| **Legitimate APM / RASP Coexistence** | On-disk verified agents (SkyWalking, OpenTelemetry, Pinpoint, OpenRASP, JRASP, JaCoCo, Datadog, Elastic, NewRelic, ByteBuddy, etc.) are recorded as `KNOWN_BENIGN_APM` / `BENIGN_APM_INSTRUMENTED` in the Agent audit section with zero false positives in the primary findings table. In-memory spoofed APM package names without a disk entry are still flagged. |

Bundled native JVMTI probe binaries cover `windows-x86_64`, `linux-x86_64`, and `linux-aarch64` (GLIBC 2.17+). On other platforms, JavaShellRadar falls back to `retransformClasses` and explicitly marks `bytecodeCaptureMethod="retransform-fallback"` along with the Mode B caveat in reports.

### 3. Anti-Evasion, Disk Verification & Profiling

- **Obfuscation & Evasion Rules** (gated to memory-only or disk-mismatched classes to avoid business noise): `<clinit>` AES constant decryption, dense XOR string decoding, control-flow flattening (multi-switch + XOR), custom `invokedynamic` bootstrap methods, illegal/invisible/confusable identifiers, and spoofed `$$Lambda$` / `$Proxy` class names (distinguished from genuine JVM hidden Lambdas via `Class.isHidden()` and `isModifiableClass()`).
- **Behavior & Tunnel Rules**: Command execution (`Runtime.exec`, `ProcessBuilder`, `ProcessImpl.forkAndExec` reflection), `Unsafe` reflection, dynamic class definition, script/EL/SpEL engines, deserialization, `Suo5` / `Suo5 v2` streaming proxies, `ProxyHttp` socket tunnels, WebSocket command shells and tunnels.
- **Disk & Framework Accuracy**: Supports Spring Boot 3.2+/4.x `jar:nested:` archives, Multi-Release JARs (`META-INF/versions/<ver>/`), bounded nested archive indexing, ASM semantic bytecode normalization (filtering HotSpot `JvmtiClassFileReconstituter` metadata drift on JDK 11–25+), and host-class verification for genuine hidden Lambdas / SpringCGLIB proxies.
- **Bytecode-First Profiling**: Classifies Godzilla, Behinder, AntSword, NeoreGeorg, Suo5/Suo5 v2, WebSocket shells/proxies, JSP loaders, and Agent hooks from bytecode evidence first, using CFR decompiled source as enrichment when available.

## Build

Main modules compile to **Java 6 bytecode** (`detector-core`, `agent`, `cli`), and the test suite compiles at Java 8. Build with **JDK 8**:

```bash
mvn clean package
```

Offline build (with dependencies cached in `~/.m2`):

```bash
mvn -o clean package
```

Output JARs:

- Standalone CLI (bundles `agent.jar` + native probes): `cli/target/javashellradar.jar`
- Standalone Agent JAR: `agent/target/agent.jar`

## Usage

Run with the same JDK major version as the target JVM (JDK 8, 11, 17, 21+; no `--add-opens` needed):

```bash
java -jar cli/target/javashellradar.jar -p <pid>
```

Interactive PID selection (when `jps` is available):

```bash
java -jar cli/target/javashellradar.jar
```

### CLI Options

```text
-p, --pid <pid>                 Target JVM PID
-c, --class <pattern>           Scan a specific class name or wildcard pattern
--threshold <score>             Minimum score to report (default: 30)
--bytecode-threshold <score>    Minimum outlook score to capture bytecode (default: 10)
--bytecode-batch-size <count>   Classes per retransform batch (default: 64)
--class-budget-ms <ms>          Soft time budget per class (default: 50)
--payload-sweep <priority|all>  Payload constant sweep scope (default: priority)
--scan-mode <standard|deep>     Candidate strategy (default: standard)
--deep                          Shorthand for --scan-mode deep
--deep-confirm-threshold <n>    Confirm before deep mode captures > n classes (default: 512, 0 disables)
--deep-force                    Skip deep candidate-count confirmation
--no-agent-walk                 Skip full-JVM InstrumentationImpl / JVMTI heap walk on very large heaps
--fail-on-finding               Exit with code 2 if primary findings or tampered agent hosts are detected
--attach-timeout-sec <sec>      Attach handshake timeout (default: 300, 0 disables)
--scan-timeout-sec <sec>        Global scan timeout (default: 300, 0 disables)
--json <true|false>             Write result.json (default: true)
--incremental                   Mark findings as new/known against cache.json (experimental)
```

### Scan Modes

- `standard` (default): Covers all protected `AgentHookTargets`, all memory-only runtime-registered components, up to 256 disk-backed registered components, suspicious transformers, high-value entry shapes, and classes exceeding `--bytecode-threshold`.
- `deep`: Expands analysis to remaining runtime components, missing/modified disk artifacts, unusual class loaders, and disk pre-filtered risky classes. Prompts before exceeding `--deep-confirm-threshold` unless `--deep-force` is set.

## Output Structure

Each run writes to an isolated directory next to the JAR:

```text
.javashellradar/runs/<timestamp>_pid<pid>_<process>_<id>/
├── result.md                   # Summary + Agent/Transformer Audit + Primary/App-Risk tables + details
├── result.txt                  # Terminal-safe plain-text report (ANSI/control chars escaped)
├── result.json                 # Strict RFC 8259 JSON (protocolVersion: 2, includes agentAudit & grouping)
├── scan-status.properties      # Terminal state (completed/failed/timed_out/cancelled/busy) + counts
├── progress.log                # UTF-8 timestamped progress stream
├── class/                      # Captured .class bytecode (indexed by identityHashCode)
├── java/                       # UTF-8 CFR decompiled source
└── logs/
    ├── javashellradar.log
    ├── allLoadedClasses.txt
    ├── registeredTransformers.txt
    ├── runtimeComponents.txt
    ├── runtimeDiscovery.txt
    └── bytecodeCapture.log
```

Findings are split into two sections:
- **Primary findings**: fileless memory shells, tampered live classes, Mode D disk-poisoned agent hooks (`disk-poisoned-agent-hook`), custom-`indy`/spoofed-name evasions, high-confidence JSP webshells, and active runtime hooks with strong malicious behavior.
- **Disk-backed application risks**: classes whose live bytecode matches the local archive on disk (such as legitimate admin/script features or disk-backed injectors), kept separate so operators can triage memory threats first.

## Scope & Boundaries

- **Read-only forensics**: JavaShellRadar only collects evidence and writes reports. Quarantine, unloading, and remediation stay with the operator.
- **Loaded classes only**: Uncompiled JSPs or unreferenced classes on disk that have never been loaded by the JVM are outside runtime scan scope.
- **Fallback mode**: On platforms without a bundled native JVMTI library (for example macOS), bytecode capture falls back to `retransformClasses`; in fallback mode, a transient Mode B hook may be reverted during capture. Check `bytecodeCaptureMethod` in `result.json` or the Agent Audit section of `result.md`.
- **Same-architecture / same-user attach**: Standard JVM Attach API rules apply (run under the target JVM's OS user, matching architecture and compatible JDK version).

## Credits

Built with ASM and CFR, informed by JVM Attach / instrumentation tooling patterns from Arthas and copagent.
