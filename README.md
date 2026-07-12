# JavaShellRadar

[简体中文](README.zh-CN.md) | English

JavaShellRadar is a standalone JVM runtime scanner for Java memory shells, malicious request-path hooks, and high-risk web entry points. It attaches to a running JVM, correlates loaded classes with live container registrations, inspects selected bytecode, verifies CodeSource consistency, and writes evidence-rich reports for incident response.

JavaShellRadar is scan-only. It does not unload classes, remove components, or modify container state.

## Features

- Attach to a running JVM and inspect already loaded classes without restarting the application.
- Recover live Filter, Servlet, Listener, Valve, WebSocket, Spring MVC/WebFlux, Jetty, Undertow, WebLogic, Netty, and Reactor Netty registrations where the runtime exposes them safely.
- Combine class shape, annotations, class loaders, CodeSource, runtime registration, bytecode behavior, payload constants, and protected request-path integrity instead of relying on a single indicator.
- Compare captured memory bytecode with the corresponding disk artifact when it is available, separating memory threats from disk-backed application risk.
- Use a fast `standard` mode for routine production scans and an opt-in `deep` mode for broader candidate analysis.
- Guard Attach and scanning with timeouts, a single-scan lock, batched retransformation, cancellation checks, and terminal status files.
- Produce Markdown, text, and JSON reports together with captured class files, decompiled source, runtime inventories, and diagnostics.

## Detection Flow

A class moves through the following stages before it appears in a report:

1. **Attach and scan isolation** — the CLI creates a unique run directory and attaches the agent. The Attach Listener only accepts the request and starts a guarded scan worker, then returns. Attach and end-to-end scan timeouts are tracked independently.
2. **Runtime discovery** — JavaShellRadar inventories loaded classes and first checks which supported containers or frameworks are actually present. Only relevant runtime scanners are activated. Recoverable registrations, mappings, contexts, and pipeline positions are associated with their concrete classes.
3. **Initial class assessment** — every eligible class is evaluated using its hierarchy, interfaces, annotations, name and package shape, class loader, CodeSource, runtime role, and other low-cost signals. A common framework package is not treated as a blanket whitelist.
4. **Candidate planning** — `standard` mode selects bytecode candidates from the initial assessment. `deep` mode additionally considers high-value runtime entries, protected framework hooks, missing or changed CodeSource artifacts, unusual application class loaders, and risky disk bytecode. Disk pre-filtering prevents ordinary business entry classes from all requiring JVM retransformation.
5. **Controlled bytecode capture** — candidates are retransformed in bounded batches. The temporary capture transformer is removed after use, while global and per-class cancellation checks prevent one slow class from holding the complete scan indefinitely.
6. **Bytecode and payload analysis** — captured code is inspected for dangerous invocation chains, command or script execution, dynamic class definition, reflection, request access, proxy/tunnel behavior, deserialization, embedded class payloads, encryption/encoding stages, and modifications to protected request paths.
7. **CodeSource verification and correlation** — when a class has a usable disk origin, its in-memory representation is compared with the corresponding artifact. Runtime registration, bytecode behavior, payload evidence, and disk consistency are then evaluated together. Disk-backed business risk remains visible but is separated from likely fileless or modified memory threats.
8. **Classification and reporting** — findings receive a behavior score, a memory-risk assessment, a category, and a profile where a stable family or behavior pattern can be identified. Repeated payloads across multiple class loaders are grouped in the report index while every affected class loader and application context remains available in the details and JSON output.
9. **Completion and cleanup** — the CLI waits for a terminal scan state, reports timeout or cancellation explicitly, and exits non-zero unless the scan completed successfully.

No individual interface, annotation, class name, or CodeSource result is intended to prove maliciousness on its own. Reporting is based on correlated evidence.

## Supported Runtime Environments

Runtime registration recovery currently covers:

| Environment | Runtime entries and relationships |
| --- | --- |
| Apache Tomcat | Filter, Servlet, Listener, Valve, JSR 356 WebSocket endpoint, HTTP upgrade protocol, web application context, and embedded Spring MVC/WebFlux entries |
| TongWeb | Tomcat-compatible Filter, Servlet, Listener, Valve and WebSocket paths across supported TongWeb package variants, plus application contexts and mappings |
| Eclipse Jetty | Filter, Servlet, Listener, JSR 356 WebSocket endpoint, `HttpConfiguration.Customizer`, and embedded Spring MVC/WebFlux entries |
| Undertow | Deployment Filter, Servlet and Listener definitions, managed Filter/Servlet instances, and embedded Spring MVC/WebFlux entries |
| WebLogic | Web application Filter, Servlet and request Listener registrations and mappings |
| Spring MVC | HandlerInterceptor, Controller/handler method, handler map, request handler, and Spring WebSocket registration |
| Spring WebFlux | WebFilter, WebHandler, controller/handler method, handler map, and servlet-adapter chains |
| Netty / Reactor Netty | ChannelPipeline handlers and Reactor Netty pipeline configurers |

Runtime internals differ between product versions and vendor builds. When a registration table cannot be recovered safely, class-shape and bytecode detection still run, and the missing runtime relationship is recorded as diagnostic information rather than silently treated as trusted.

## Supported Entry and Behavior Types

JavaShellRadar currently recognizes or prioritizes the following classes of entry points and malicious behavior:

- `javax.servlet` and `jakarta.servlet` Filter, Servlet, FilterChain, request/context Listener, and JSP-generated classes.
- Tomcat and TongWeb Valve implementations and proxy-wrapped container components.
- Spring MVC Controller, REST mapping, HandlerInterceptor, HandlerAdapter, HttpRequestHandler, handler mappings, and Spring WebSocket handlers.
- Spring WebFlux WebFilter, WebHandler, HandlerFunction, annotated handler methods, and Reactor Netty forwarding chains.
- JSR 356 `Endpoint`, `@ServerEndpoint`, message handlers, and registered WebSocket endpoints.
- Netty ChannelHandler, inbound/outbound handler, pipeline hook, and Reactor Netty pipeline configurer.
- Jetty Handler and `HttpConfiguration.Customizer`; Undertow HttpHandler.
- Struts2 Action and convention annotations.
- Apache Dubbo and Alibaba Dubbo Filter, service annotation, and exporter-listener entry points.
- Resin request-path hook targets and WebSocket listeners, plus Grizzly filter-chain entries at class/bytecode level.
- Command shells, encrypted dynamic-loader shells, embedded Java class payloads, agent-based hooks and injectors, generic dynamic class loaders, deserialization paths, script execution, and socket/proxy tunnels.
- Behavioral profiles for Godzilla-like, Behinder-like, AntSword-like, NeoreGeorg-like, suo5-style servlet/WebFlux/WebSocket tunnels, WebSocket command shells, JSP payload injectors, and related loader helpers when sufficient evidence is present.

This list describes detection coverage, not a claim that every version of every product exposes identical runtime metadata.

## Build

JavaShellRadar is built with Maven and targets Java 6 bytecode for broad incident-response compatibility. Building with JDK 8 is recommended.

```bash
cd JavaShellRadar
mvn package
```

In an offline development environment with dependencies already cached:

```bash
mvn -o package
```

The runnable jar is generated at:

```text
JavaShellRadar/cli/target/javashellradar.jar
```

## Usage

Scan a target JVM by PID:

```bash
java -jar JavaShellRadar/cli/target/javashellradar.jar -p <pid>
```

Useful options:

```text
-p, --pid <pid>                 target JVM process id
-c, --class <regex>             only scan classes matching the regex
--threshold <score>             minimum score to report, default 30
--bytecode-threshold <score>    minimum outlook score to run bytecode detectors, default 10
--class-budget-ms <ms>          soft scan budget per class, default 50
--payload-sweep <priority|all>  payload constant sweep mode, default priority
--bytecode-batch-size <count>   classes per bytecode capture batch, default 64
--attach-timeout-sec <seconds>  attach handshake timeout, default 300, 0 disables timeout
--scan-timeout-sec <seconds>    end-to-end scan timeout, default 300, 0 disables timeout
--scan-mode <standard|deep>     bytecode candidate strategy, default standard
--deep                          shorthand for --scan-mode deep
--deep-confirm-threshold <n>    ask before deep mode captures more than n classes, default 512
--deep-force                    skip the deep candidate-count confirmation
--json <true|false>             write result.json, default true
--incremental                   experimental local-cache status marking
```

## Scan Modes

`standard` is the default for routine production scans. It uses the initial class and runtime assessment to keep bytecode capture focused and predictable.

`deep` broadens candidate analysis for protected framework hooks, high-value runtime components, missing or changed CodeSource artifacts, unexpected application class loaders, and risky disk bytecode. Large Controller or Servlet sets are first inspected from disk where possible, limiting unnecessary retransformation of ordinary business classes.

If the planned deep capture count exceeds `--deep-confirm-threshold`, an interactive CLI asks whether to continue. Non-interactive execution rejects the oversized scan safely unless `--deep-force` is supplied or the threshold is explicitly raised. The threshold is a confirmation boundary, not a truncation limit.

## Output

Each scan is written to a separate directory:

```text
.javashellradar/runs/<timestamp>_pid<pid>_<class-filter>_<random>/
```

Common artifacts include:

- `result.md`, `result.txt`, and `result.json` findings.
- Captured `.class` files and decompiled Java source.
- Runtime component and transformer inventories.
- Bytecode capture and CodeSource diagnostics.
- `scan-status.properties`, which records `completed`, `failed`, `timed_out`, `cancelled`, `busy`, or the temporary `confirmation_required` state.
- `cache.json`, the scan fingerprint cache; cross-run incremental status marking remains experimental.

The Markdown report separates memory threats and active runtime hooks from disk-backed application risks. Behavior severity and memory-risk confidence are shown independently so a dangerous but legitimate disk-backed business function is not presented as equivalent to a fileless memory shell.

## Limitations

- JavaShellRadar inspects classes already loaded in the target JVM; it does not replace filesystem webshell scanning.
- A JSP that has never been requested or compiled may not exist as a loaded class.
- Runtime registration recovery is best-effort and can vary with container versions, vendor patches, module access, and application topology.
- Disk consistency lowers memory-shell confidence but does not prove that the underlying application code is safe.
- JavaShellRadar reports evidence and artifacts; containment, removal, and application repair remain operator actions.

## Credits

JavaShellRadar builds on ideas and code paths from copagent and on lessons from RASP-style runtime analysis. It uses ASM for bytecode inspection and CFR for decompilation.
