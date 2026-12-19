# JavaShellRadar

[简体中文](README.md) | English

JavaShellRadar is a standalone, read-only JVM memory-shell scanner. Attach it to a running Java process with a single JAR — no Arthas or agent pre-installation required — to inspect loaded classes, live bytecode behavior, and on-disk archive integrity, producing structured reports for incident response and manual triage.

It is strictly read-only: it never unloads classes, patches bytecode, removes container components, or mutates target process state.

## Detection Workflow & Capabilities

JavaShellRadar's core scan works on JVM loaded classes and bytecode characteristics rather than relying on a specific web container or minor version. Even on unlisted containers, custom frameworks, or plain Java services, the generic scan pipeline can still detect fileless memory shells and bytecode tampering.

A typical scan runs in four stages:

1. **Agent & Transformer Audit**  
   Enumerates `Instrumentation` instances and registered `ClassFileTransformer` chains across the JVM (including third-party agents), and checks protected request-dispatch host classes through a bundled read-only JVMTI probe without triggering `retransformClasses`.
2. **Runtime Registration Enrichment (Optional)**  
   Inspects live registries of common containers and frameworks (such as Tomcat/TongWeb, Jetty, Undertow, Spring MVC/WebFlux, Netty, Struts2, WebLogic, BES, GlassFish, Resin, Apusic, and WebSphere) without triggering lazy instantiation. This catches dynamically mounted POJOs/handlers that lack standard interfaces or annotations and attaches active routing context to findings. Unrecognized containers or version differences are skipped gracefully without blocking the main scan.
3. **Loaded-Class Triage & Bytecode Analysis**  
   Screens all loaded classes by missing `CodeSource`, unusual `ClassLoader`, name/annotation/type signals, then runs bytecode rules (command execution, dynamic class loading, script engines, memory proxies/tunnels, obfuscation anomalies) and compares live bytecode against on-disk archives (including regular JARs, Spring Boot 3.2+ nested JARs, and Multi-Release JARs).
4. **Tiered Reporting & Evidence Capture**  
   Separates **memory threats & active runtime hooks** from **disk-backed application risks** to cut down noise from legitimate admin/script code, and saves captured `.class` files and decompiled source for verification.

### Agent Injection & APM Coexistence

| Scenario | Behavior |
| --- | --- |
| **Mode A (Resident Malicious `ClassFileTransformer`)** | Inventories transformers across the JVM; audits protected hosts via JVMTI without re-triggering target callbacks, and automatically captures external helper classes referenced by hooks. |
| **Mode B (Removed Transformer After Hook)** | Detects tampered protected hosts directly from live JVMTI bytecode without reverting active hooks during capture. |
| **Mode C (Bytecode Modified via `redefineClasses`)** | Detected via live vs. on-disk bytecode diffs and risky inline sink calls. |
| **Mode D (Poisoned On-Disk JAR)** | Scans on-disk class bytes independently; promotes compromised host archives to primary findings with a warning to replace the package offline. |
| **Legitimate APM / RASP Agents** | Verifies on-disk presence for common agents (SkyWalking, OpenTelemetry, Pinpoint, OpenRASP, JRASP, JaCoCo, Datadog, Elastic, NewRelic, etc.) and records benign instrumentation in the Agent audit section with zero primary-table noise; in-memory spoofed package names are still flagged. |

Prebuilt native JVMTI probes are bundled for `windows-x86_64`, `linux-x86_64`, and `linux-aarch64` (GLIBC 2.17+). On platforms without a bundled native probe (such as macOS), capture falls back to `retransformClasses` and flags the fallback status and Mode B caveat in the report.

## Build

Main modules (`detector-core`, `agent`, `cli`) target Java 6 bytecode while tests target Java 8. Build with **JDK 8**:

```bash
mvn clean package
```

Offline build (when dependencies are cached in `~/.m2`):

```bash
mvn -o clean package
```

Artifacts:

- Standalone CLI (bundles `agent.jar` and native probes): `cli/target/javashellradar.jar`
- Standalone Agent: `agent/target/agent.jar`

## Usage

Run with the same JDK major version as the target JVM (tested on JDK 8, 17, and 21 with zero `--add-opens` flags):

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
--bytecode-batch-size <count>   Classes per bytecode capture batch (default: 64)
--class-budget-ms <ms>          Soft time budget per class in ms (default: 50)
--payload-sweep <priority|all>  Payload constant sweep scope (default: priority)
--scan-mode <standard|deep>     Scan mode (default: standard)
--deep                          Shorthand for --scan-mode deep
--deep-confirm-threshold <n>    Prompt before deep mode captures > n classes (default: 512, 0 disables)
--deep-force                    Skip deep candidate-count confirmation
--no-agent-walk                 Skip full-JVM heap instance walk on very large heaps
--fail-on-finding               Exit with code 2 if primary findings or tampered hosts are detected
--attach-timeout-sec <sec>      Attach handshake timeout in seconds (default: 300, 0 disables)
--scan-timeout-sec <sec>        Global scan timeout in seconds (default: 300, 0 disables)
--json <true|false>             Write result.json (default: true)
--incremental                   Mark findings as new/known against cache.json (experimental)
```

### Scan Modes

- `standard` (default): Covers protected Agent host targets, fileless runtime components, high-risk entry shapes, and classes exceeding `--bytecode-threshold` for fast triage.
- `deep`: Expands disk pre-filtering and unusual ClassLoader inspection for thorough incident response; prompts when candidates exceed `--deep-confirm-threshold` unless `--deep-force` is set.

## Output Structure

Each scan writes to an isolated directory next to the JAR:

```text
.javashellradar/runs/<timestamp>_pid<pid>_<process>_<id>/
├── result.md                   # Summary + Agent audit + primary/app-risk tables + details
├── result.txt                  # Terminal-safe plain-text report (control chars escaped)
├── result.json                 # Structured JSON report (protocolVersion: 2)
├── scan-status.properties      # Terminal status and summary counts
├── progress.log                # Live progress log
├── class/                      # Captured .class bytecode
├── java/                       # Decompiled source (UTF-8)
└── logs/
    ├── javashellradar.log
    ├── allLoadedClasses.txt
    ├── registeredTransformers.txt
    ├── runtimeComponents.txt
    ├── runtimeDiscovery.txt
    └── bytecodeCapture.log
```

## Scope & Boundaries

- **Read-only forensics**: Discovery and evidence collection only; unloading and remediation remain with the operator.
- **Loaded classes only**: Uncompiled JSPs or unreferenced classes on disk that have never been loaded into the JVM are outside runtime scan scope.
- **Fallback mode**: Platforms without a bundled native JVMTI probe fall back to `retransformClasses`, where a transient Mode B hook may revert during capture; check `bytecodeCaptureMethod` in the report.
- **Attach permissions**: Standard JVM Attach rules apply (run as the target JVM's OS user with matching architecture and compatible JDK version).

## Credits

Built with ASM and CFR, informed by JVM Attach and runtime inspection patterns from Arthas and copagent.
